//! Workspace tree operations: workspaces, nested folders, requests with
//! immutable revisions, environments, profiles and secrets.

use crate::cleanup::{ATTACHMENT_GRACE, UndecodableObject};
use crate::{App, AppError, Result};
use anvil_domain::Id;
use anvil_domain::auth::AuthConfig;
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::request::{AttachmentRef, Protocol, RequestSpec};
use anvil_domain::secret::{SecretRef, SensitiveValue};
use anvil_domain::tls::{ProxyProfile, TlsProfile};
use anvil_domain::workspace::*;
use anvil_storage::{StoreError, StoreRead, StoreTx, kind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize)]
pub struct TreeNode {
    pub id: Id,
    pub kind: &'static str,
    pub name: String,
    pub method: Option<String>,
    /// Wire protocol of a request (none for a folder), so a tree can label a
    /// WebSocket, gRPC, SSE, TCP or UDP request instead of showing its method.
    pub protocol: Option<Protocol>,
    pub url: Option<String>,
    pub favorite: bool,
    pub children: Vec<TreeNode>,
}

/// The tree of a workspace's `folders` and `reqs`: under each parent its
/// folders, then its requests, each by sort key with ties in list order. What
/// no chain of parents links to the top level is left out, and so is what is
/// nested more than 64 folders deep.
fn tree_of(folders: Vec<Folder>, reqs: Vec<RequestDefinition>) -> Vec<TreeNode> {
    /// The children of each parent (`None`: the top level), in list order.
    #[derive(Default)]
    struct Children {
        folders: HashMap<Option<Id>, Vec<Folder>>,
        requests: HashMap<Option<Id>, Vec<RequestDefinition>>,
    }
    fn build(parent: Option<Id>, children: &mut Children, depth: usize) -> Vec<TreeNode> {
        if depth > 64 {
            return vec![];
        }
        // Ids are unique, so each parent is built once and can take its group.
        let mut fs = children.folders.remove(&parent).unwrap_or_default();
        fs.sort_by(|a, b| a.sort_key.partial_cmp(&b.sort_key).unwrap_or(std::cmp::Ordering::Equal));
        let mut out: Vec<TreeNode> = fs
            .into_iter()
            .map(|f| TreeNode {
                id: f.meta.id,
                kind: "folder",
                name: f.name,
                method: None,
                protocol: None,
                url: None,
                favorite: false,
                children: build(Some(f.meta.id), children, depth + 1),
            })
            .collect();
        let mut rs = children.requests.remove(&parent).unwrap_or_default();
        rs.sort_by(|a, b| a.sort_key.partial_cmp(&b.sort_key).unwrap_or(std::cmp::Ordering::Equal));
        out.extend(rs.into_iter().map(|r| TreeNode {
            id: r.meta.id,
            kind: "request",
            name: r.name,
            method: Some(r.spec.method),
            protocol: Some(r.spec.protocol),
            url: Some(r.spec.url),
            favorite: r.favorite,
            children: vec![],
        }));
        out
    }
    let mut children = Children::default();
    for f in folders {
        children.folders.entry(f.parent_id).or_default().push(f);
    }
    for r in reqs {
        children.requests.entry(r.folder_id).or_default().push(r);
    }
    build(None, &mut children, 0)
}

/// Every request of workspace `ws`.
pub(crate) fn requests_in(r: &StoreRead<'_>, ws: &Id) -> anvil_storage::store::Result<Vec<RequestDefinition>> {
    #[cfg(test)]
    tests::REQUEST_LISTS.set(tests::REQUEST_LISTS.get() + 1);
    r.list(kind::REQUEST, Some(ws))
}

/// Every folder of workspace `ws`.
pub(crate) fn folders_in(r: &StoreRead<'_>, ws: &Id) -> anvil_storage::store::Result<Vec<Folder>> {
    #[cfg(test)]
    {
        tests::FOLDER_LISTS.set(tests::FOLDER_LISTS.get() + 1);
        tests::between_reads();
    }
    r.list(kind::FOLDER, Some(ws))
}

/// The bytes of stored attachment `sha256`, if it is stored.
pub(crate) fn attachment_in(r: &StoreRead<'_>, sha256: &str) -> anvil_storage::store::Result<Option<Vec<u8>>> {
    let idx: Option<serde_json::Value> = r.get(kind::IMPORT_SOURCE, &attachment_index_id(sha256))?;
    let Some(idx) = idx else { return Ok(None) };
    let blob = idx.get("blob").and_then(|b| b.as_str()).unwrap_or_default();
    Ok(r.get_blob(blob)?.map(|z| z.to_vec()))
}

/// Where in `reqs` the request each of `keys` names is, by id, name or
/// `Folder/Sub/Name` path. An exact id wins; names and paths ignore ASCII
/// case. `folders` is called once, and only when a key is no id. The first
/// key that names no single request is the error.
fn locate_requests(
    reqs: &[RequestDefinition],
    folders: impl FnOnce() -> anvil_storage::store::Result<Vec<Folder>>,
    keys: &[&str],
) -> anvil_storage::store::Result<Result<Vec<usize>>> {
    let ids: HashMap<String, usize> = reqs.iter().enumerate().map(|(i, r)| (r.meta.id.to_string(), i)).collect();
    // The keys that are no id, in ASCII lowercase, each with the requests
    // named so far. Only these are kept, never the path of every request.
    let mut named: HashMap<String, Named> =
        keys.iter().filter(|key| !ids.contains_key(**key)).map(|key| (key.to_ascii_lowercase(), Named::Nothing)).collect();
    if !named.is_empty() {
        name_requests(reqs, &folders()?, &mut named);
    }
    let locate = |key: &&str| match ids.get(*key) {
        Some(at) => Ok(*at),
        None => match named.get(&key.to_ascii_lowercase()) {
            Some(Named::One(at)) => Ok(*at),
            Some(Named::Several) => Err(AppError::Invalid(format!("'{key}' matches several requests; use the folder path or id"))),
            Some(Named::Nothing) | None => Err(AppError::NotFound(format!("request '{key}'"))),
        },
    };
    Ok(keys.iter().map(locate).collect())
}

/// What a name or path names in a list of requests.
#[derive(Clone, Copy)]
enum Named {
    Nothing,
    One(usize),
    Several,
}

/// Record in `named`, whose keys are in ASCII lowercase, the requests whose
/// name or path is one of its keys.
fn name_requests(reqs: &[RequestDefinition], folders: &[Folder], named: &mut HashMap<String, Named>) {
    let folders: HashMap<Id, &Folder> = folders.iter().map(|f| (f.meta.id, f)).collect();
    // A path is put together only when it is as long as a key.
    let lengths: HashSet<usize> = named.keys().map(String::len).collect();
    for (i, r) in reqs.iter().enumerate() {
        let mut parts = vec![r.name.as_str()];
        let mut length = r.name.len();
        let mut cur = r.folder_id;
        // `seen` stops the walk at a parent cycle (possible in saved or
        // imported data) instead of looping forever.
        let mut seen = HashSet::new();
        while let Some(c) = cur
            && seen.insert(c)
            && let Some(f) = folders.get(&c)
        {
            parts.push(&f.name);
            length += 1 + f.name.len();
            cur = f.parent_id;
        }
        let mut record = |text: String| {
            if let Some(found) = named.get_mut(&text.to_ascii_lowercase()) {
                *found = match *found {
                    Named::Nothing => Named::One(i),
                    // A request at the top level has its name as its path.
                    Named::One(at) if at == i => Named::One(at),
                    _ => Named::Several,
                };
            }
        };
        if lengths.contains(&r.name.len()) {
            record(r.name.clone());
        }
        if parts.len() > 1 && lengths.contains(&length) {
            parts.reverse();
            record(parts.join("/"));
        }
    }
}

/// What a move checked against import isolation did.
#[derive(Debug)]
pub enum Move<T> {
    Moved(T),
    /// Refused, with nothing written: the move would take what it moves out
    /// of this import root, which is not open to its workspace, and the
    /// caller did not confirm leaving it. Out of it, a request resolves the
    /// workspace's variables, environment and auth, as opening the root does
    /// ([`App::set_import_root_workspace_scope`]).
    LeavesImport(Box<Folder>),
}

impl<T> Move<T> {
    /// What a move that could leave every import root moved.
    fn moved(self) -> T {
        match self {
            Move::Moved(t) => t,
            Move::LeavesImport(_) => unreachable!("every import root may be left"),
        }
    }
}

/// A gateway profile's console link (a Ferrum Foundry or Nexus page), as
/// Anvil opens it: in the system browser, read-only, never fetched by Anvil.
/// Only an absolute `https`/`http` URL with a host and no user name or
/// password is accepted; the refusal never quotes the link.
pub fn console_link(raw: &str) -> Result<url::Url> {
    let u = url::Url::parse(raw.trim()).map_err(|_| AppError::Invalid("the console link is not an absolute URL".into()))?;
    if !matches!(u.scheme(), "https" | "http") {
        return Err(AppError::Invalid(format!("the console link must be an https or http URL, not {}:", u.scheme())));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(AppError::Invalid("the console link has no host".into()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(AppError::Invalid("the console link must not carry a user name or password".into()));
    }
    Ok(u)
}

/// Refuse to save a gateway profile whose console link [`console_link`]
/// would not open.
fn check_console_link(p: &IntegrationProfile) -> Result<()> {
    let IntegrationKind::FerrumGateway { console_url, .. } = &p.kind;
    if let Some(raw) = console_url.as_deref() {
        console_link(raw)?;
    }
    Ok(())
}

/// Gives imported workspaces names no other workspace has, case ignored as
/// names are looked up ([`names_match`]): a name already taken becomes
/// `"{name} (imported)"`, or `"{name} (imported N)"` with the smallest N from 2
/// that is free, so a second import of the same bundle does not create
/// another workspace a name cannot tell apart. Names are kept by their
/// lowercase form, and each base name remembers where its search stopped,
/// so many incoming workspaces with one name cost linear work.
pub(crate) struct ImportedNames {
    taken: HashSet<String>,
    next: std::collections::HashMap<String, u64>,
}

impl ImportedNames {
    /// An allocator with `names` taken.
    pub(crate) fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        ImportedNames { taken: names.into_iter().map(str::to_lowercase).collect(), next: Default::default() }
    }

    /// `name` if it is free, taken from then on; `None` if it is taken.
    pub(crate) fn reserve(&mut self, name: &str) -> Option<String> {
        self.taken.insert(name.to_lowercase()).then(|| name.to_string())
    }

    /// `name` if it is free, else the first free imported form of it; the
    /// name returned is taken from then on.
    pub(crate) fn claim(&mut self, name: &str) -> String {
        if self.taken.insert(name.to_lowercase()) {
            return name.to_string();
        }
        let base = name.to_lowercase();
        let mut n = self.next.get(&base).copied().unwrap_or(1);
        loop {
            let candidate = if n == 1 { format!("{name} (imported)") } else { format!("{name} (imported {n})") };
            n += 1;
            if self.taken.insert(candidate.to_lowercase()) {
                self.next.insert(base, n);
                return candidate;
            }
        }
    }
}

pub fn spec_hash(spec: &RequestSpec) -> String {
    hex::encode(Sha256::digest(serde_json::to_vec(spec).unwrap_or_default()))
}

impl App {
    // ------------------------------------------------------------ workspaces

    pub fn create_workspace(&self, name: &str) -> Result<Workspace> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::Invalid("workspace name is empty".into()));
        }
        let w = Workspace {
            meta: Meta::new(),
            name: name.into(),
            description: String::new(),
            settings: Default::default(),
            variables: vec![],
            auth: AuthConfig::None,
            active_environment_id: None,
        };
        self.store.put(kind::WORKSPACE, &w.meta.id, None, None, 0.0, &w)?;
        Ok(w)
    }

    pub fn workspaces(&self) -> Result<Vec<Workspace>> {
        let mut v: Vec<Workspace> = self.store.list(kind::WORKSPACE, None)?;
        v.sort_by_key(|a| a.name.to_lowercase());
        Ok(v)
    }

    pub fn workspace(&self, id: &Id) -> Result<Workspace> {
        self.store.get(kind::WORKSPACE, id)?.ok_or_else(|| AppError::NotFound("workspace".into()))
    }

    /// The workspace `id_or_name` names: its id, or its name with case
    /// ignored ([`names_match`]) when no other workspace has it. An id wins
    /// over another workspace's name. A name several workspaces share is
    /// refused with their ids ([`AppError::Invalid`]): nothing is written to,
    /// sent from or exported out of a workspace picked on a guess.
    pub fn find_workspace(&self, id_or_name: &str) -> Result<Workspace> {
        let mut all = self.workspaces()?;
        if let Some(i) = all.iter().position(|w| w.meta.id.to_string() == id_or_name) {
            return Ok(all.swap_remove(i));
        }
        let mut named: Vec<Workspace> = all.into_iter().filter(|w| names_match(&w.name, id_or_name)).collect();
        match named.len() {
            0 => Err(AppError::NotFound(format!("workspace '{id_or_name}'"))),
            1 => Ok(named.remove(0)),
            n => Err(AppError::Invalid(format!(
                "{n} workspaces are named '{id_or_name}'; name the one you mean by its id: {}",
                named.iter().map(|w| w.meta.id.to_string()).collect::<Vec<_>>().join(", ")
            ))),
        }
    }

    pub fn save_workspace(&self, mut w: Workspace) -> Result<Workspace> {
        w.meta.updated_at = anvil_domain::Timestamp::now();
        self.store.put(kind::WORKSPACE, &w.meta.id, None, None, 0.0, &w)?;
        Ok(w)
    }

    /// Delete a workspace with everything in it, and release the stored
    /// files its items held that no item of another workspace references,
    /// in one write transaction. A file a user attached within
    /// [`ATTACHMENT_GRACE`] is kept: a request or dataset of another
    /// workspace not saved yet may hold it, and the cleanup of files attached
    /// and never saved decides it once the period is over. Its load runs are
    /// then stopped, and the engine drops its connections, sessions, OAuth
    /// tokens and other cached state.
    pub fn delete_workspace(&self, id: &Id) -> Result<()> {
        let cutoff = grace_cutoff();
        self.store.atomically(|s| {
            let entries = attachment_entries_in(&s.as_read())?;
            let stored = entries.into_iter().filter(|e| !attached_recently(e, cutoff)).map(|e| e.attachment).collect();
            let held = workspace_attachments_in(s, id, stored)?;
            // The linked-file bindings of its requests and datasets: they are
            // not owned by the workspace, so its delete leaves them.
            let ws = id.to_string();
            let mut owned = HashSet::new();
            for k in [kind::REQUEST, kind::DATASET] {
                let rows = s.object_meta(k)?.into_iter().filter(|m| m.workspace_id.as_deref() == Some(ws.as_str()));
                owned.extend(rows.filter_map(|m| m.id.parse::<Id>().ok()));
            }
            crate::linked_files::drop_bindings_in(s, &owned)?;
            s.delete_workspace(id)?;
            for sha in unreferenced_in(s, held)? {
                drop_attachment_in(s, &sha)?;
            }
            Ok(())
        })?;
        // Only after the storage delete is committed. A context built for the
        // workspace takes its epoch before it reads the workspace from
        // storage (`App::build_context`), and the engine keeps nothing for
        // an epoch taken before `clear_isolation`: a build that still read
        // the workspace then keeps nothing either. Cleared first, a build
        // between the clear and the commit would take a post-delete epoch
        // and keep cookies, tokens and connections for the deleted workspace
        // that a workspace restored with the same id would pick up. A delete
        // that fails leaves the engine as it was.
        self.stop_load_runs_of(id);
        self.engine.clear_isolation(&id.to_string());
        Ok(())
    }

    // ------------------------------------------------------------ folders

    pub fn folders(&self, ws: &Id) -> Result<Vec<Folder>> {
        Ok(self.store.read_consistently(|r| folders_in(r, ws))?)
    }

    pub fn folder(&self, id: &Id) -> Result<Folder> {
        self.store.get(kind::FOLDER, id)?.ok_or_else(|| AppError::NotFound("folder".into()))
    }

    pub fn create_folder(&self, ws: &Id, parent: Option<Id>, name: &str) -> Result<Folder> {
        let mut f = Folder {
            meta: Meta::new(),
            workspace_id: *ws,
            parent_id: parent,
            name: name.trim().into(),
            description: String::new(),
            sort_key: 0.0,
            settings: Default::default(),
            variables: vec![],
            auth: AuthConfig::Inherit,
            tags: vec![],
            import_root: false,
            import_environment_ids: vec![],
            use_workspace_scope: false,
        };
        self.store.atomically(|s| {
            validate_folder_parent_in(s, ws, parent)?;
            let siblings: Vec<Folder> = s.list(kind::FOLDER, Some(ws))?;
            f.sort_key = siblings.iter().filter(|f| f.parent_id == parent).count() as f64 + 1.0;
            s.put(kind::FOLDER, &f.meta.id, Some(ws), parent.as_ref(), f.sort_key, &f)
        })?;
        Ok(f)
    }

    /// Save a folder. A stored folder stays under its stored parent: it
    /// moves only through [`App::move_folder_keeping_isolation`], which
    /// checks what the move takes out of an import root. Whether it is an
    /// import root, and whether that root is open to the workspace, are kept
    /// as stored: only a spec import makes an import root, and only
    /// [`App::set_import_root_workspace_scope`] opens one.
    pub fn save_folder_in_place(&self, mut f: Folder) -> Result<Folder> {
        self.store.atomically(|s| {
            let stored: Option<Folder> = s.get(kind::FOLDER, &f.meta.id)?;
            if let Some(stored) = &stored {
                f.parent_id = stored.parent_id;
            }
            validate_folder_parent_in(s, &f.workspace_id, f.parent_id)?;
            f.import_root = stored.as_ref().is_some_and(|s| s.import_root);
            f.import_environment_ids = stored.as_ref().map(|s| s.import_environment_ids.clone()).unwrap_or_default();
            f.use_workspace_scope = stored.as_ref().is_some_and(|s| s.use_workspace_scope);
            f.meta.updated_at = anvil_domain::Timestamp::now();
            s.put(kind::FOLDER, &f.meta.id, Some(&f.workspace_id), f.parent_id.as_ref(), f.sort_key, &f)
        })?;
        Ok(f)
    }

    /// The user's explicit choice on this device to let requests under an
    /// import root also resolve the workspace's variables, active
    /// environment and auth, and this device's workload identity and token
    /// files (`Folder::use_workspace_scope`). An import never sets this.
    pub fn set_import_root_workspace_scope(&self, id: &Id, allow: bool) -> Result<Folder> {
        self.store.atomically(|s| {
            let Some(mut f) = s.get::<Folder>(kind::FOLDER, id)? else {
                return Ok(Err(AppError::NotFound("folder".into())));
            };
            if !f.import_root {
                return Ok(Err(AppError::Invalid("only the root folder of an imported collection has a scope of its own".into())));
            }
            f.use_workspace_scope = allow;
            f.meta.updated_at = anvil_domain::Timestamp::now();
            s.put(kind::FOLDER, &f.meta.id, Some(&f.workspace_id), f.parent_id.as_ref(), f.sort_key, &f)?;
            Ok(Ok(f))
        })?
    }

    /// Move a folder under a new parent (None = root) at `sort_key`,
    /// refusing moves that would create an ancestry cycle.
    pub fn move_folder(&self, id: &Id, new_parent: Option<Id>, sort_key: f64) -> Result<Folder> {
        self.move_folder_guarded(id, new_parent, sort_key, |_| true).map(Move::moved)
    }

    /// [`App::move_folder`], refused with [`Move::LeavesImport`] when it
    /// would take the folder's contents out of an import root that is not
    /// open to its workspace, unless that root is `may_leave`. Moving an
    /// import root itself takes nothing out of it.
    pub fn move_folder_keeping_isolation(
        &self,
        id: &Id,
        new_parent: Option<Id>,
        sort_key: f64,
        may_leave: Option<Id>,
    ) -> Result<Move<Folder>> {
        self.move_folder_guarded(id, new_parent, sort_key, |root| Some(root.meta.id) == may_leave)
    }

    fn move_folder_guarded(
        &self,
        id: &Id,
        new_parent: Option<Id>,
        sort_key: f64,
        may_leave: impl Fn(&Folder) -> bool,
    ) -> Result<Move<Folder>> {
        // Check the ancestry and save in one transaction, so two concurrent
        // moves (a under b and b under a) cannot both pass the check.
        self.store.atomically(|s| {
            let Some(mut f) = s.get::<Folder>(kind::FOLDER, id)? else { return Ok(Err(AppError::NotFound("folder".into()))) };
            if let Some(p) = new_parent {
                // `seen` stops the walk at a parent cycle already in saved or
                // imported data instead of looping forever.
                let mut seen = HashSet::new();
                let mut cur = Some(p);
                while let Some(c) = cur {
                    if c == *id {
                        return Ok(Err(AppError::Invalid("a folder cannot be moved into itself or one of its subfolders".into())));
                    }
                    if !seen.insert(c) {
                        return Ok(Err(AppError::Invalid("the target folder's ancestry is cyclic".into())));
                    }
                    let Some(a) = s.get::<Folder>(kind::FOLDER, &c)? else { return Ok(Err(AppError::NotFound("folder".into()))) };
                    if a.workspace_id != f.workspace_id {
                        return Ok(Err(AppError::Invalid("cannot move a folder to another workspace".into())));
                    }
                    cur = a.parent_id;
                }
            }
            if !f.import_root
                && let Some(root) = leaves_import_in(s, f.parent_id, new_parent)?.filter(|root| !may_leave(root))
            {
                return Ok(Ok(Move::LeavesImport(Box::new(root))));
            }
            f.parent_id = new_parent;
            f.sort_key = sort_key;
            f.meta.updated_at = anvil_domain::Timestamp::now();
            s.put(kind::FOLDER, &f.meta.id, Some(&f.workspace_id), f.parent_id.as_ref(), f.sort_key, &f)?;
            Ok(Ok(Move::Moved(f)))
        })?
    }

    /// Delete a folder, its subfolders and their requests, and release the
    /// stored files those requests held as [`App::delete_request`] does.
    pub fn delete_folder(&self, id: &Id) -> Result<()> {
        // Read the folder and its tree inside the transaction, so a folder or
        // request created under a doomed folder meanwhile is deleted with it,
        // not orphaned.
        let deleted = self.store.atomically(|s| {
            let Some(f) = s.get::<Folder>(kind::FOLDER, id)? else { return Ok(false) };
            let all: Vec<Folder> = s.list(kind::FOLDER, Some(&f.workspace_id))?;
            // `seen` stops the walk at a parent cycle (possible in saved or
            // imported data) instead of looping forever.
            let mut seen = HashSet::from([*id]);
            let mut doomed = vec![*id];
            let mut i = 0;
            while i < doomed.len() {
                let cur = doomed[i];
                doomed.extend(all.iter().filter(|x| x.parent_id == Some(cur) && seen.insert(x.meta.id)).map(|x| x.meta.id));
                i += 1;
            }
            let reqs: Vec<RequestDefinition> = s.list(kind::REQUEST, Some(&f.workspace_id))?;
            let reqs: Vec<RequestDefinition> = reqs.into_iter().filter(|r| r.folder_id.is_some_and(|fid| seen.contains(&fid))).collect();
            delete_requests_in(s, &reqs)?;
            for d in &doomed {
                s.delete(kind::FOLDER, d)?;
            }
            Ok(true)
        })?;
        if !deleted {
            return Err(AppError::NotFound("folder".into()));
        }
        Ok(())
    }

    // ------------------------------------------------------------ requests

    pub fn requests(&self, ws: &Id) -> Result<Vec<RequestDefinition>> {
        Ok(self.store.read_consistently(|r| requests_in(r, ws))?)
    }

    pub fn request(&self, id: &Id) -> Result<RequestDefinition> {
        #[cfg(test)]
        crate::exec::REQUESTS_READ.with(|n| n.set(n.get() + 1));
        self.store.get(kind::REQUEST, id)?.ok_or_else(|| AppError::NotFound("request".into()))
    }

    /// Create a request in `folder` of workspace `ws`, after the requests
    /// already there. That the workspace and the folder exist and belong
    /// together is checked in the write transaction that stores the request,
    /// so a delete of either that commits first refuses the create and one
    /// that commits later deletes the request with them: a request is never
    /// left under a deleted workspace or folder.
    pub fn create_request(&self, ws: &Id, folder: Option<Id>, name: &str, spec: RequestSpec) -> Result<RequestDefinition> {
        self.create_request_between_phases(ws, folder, name, spec, || {})
    }

    /// [`App::create_request`], calling `between` before its write
    /// transaction, so a test can write where another connection could. Not
    /// for other callers.
    #[doc(hidden)]
    pub fn create_request_between_phases(
        &self,
        ws: &Id,
        folder: Option<Id>,
        name: &str,
        spec: RequestSpec,
        between: impl FnOnce(),
    ) -> Result<RequestDefinition> {
        between();
        self.create_request_holding(ws, folder, name, spec, None)
    }

    /// [`App::create_request`], where the stored files `also` names count as
    /// held already (see [`App::save_request`]). The request is placed in
    /// [`App::save_request_holding`], in its write transaction.
    fn create_request_holding(
        &self,
        ws: &Id,
        folder: Option<Id>,
        name: &str,
        spec: RequestSpec,
        also: Option<&RequestSpec>,
    ) -> Result<RequestDefinition> {
        let r = RequestDefinition {
            meta: Meta::new(),
            workspace_id: *ws,
            folder_id: folder,
            name: name.trim().into(),
            description: String::new(),
            tags: vec![],
            favorite: false,
            sort_key: 0.0,
            spec,
            revision_id: None,
        };
        self.save_request_holding(r, also, true)
    }

    /// Explicit save: persists the definition and appends an immutable revision
    /// when the spec changed. A stored attachment the saved request did not
    /// hold yet must still be stored: a file released between being attached
    /// and this save is refused, so the request never names content that is
    /// gone. The check and the save run in one write transaction.
    ///
    /// A save never places a request that is already stored: it keeps the
    /// folder and position the store holds, read in the same transaction.
    /// A changed workspace is refused. The editor's copy may predate a move
    /// ([`App::move_request`]), which writing back its placement would undo.
    /// A new request is placed where `r` puts it.
    ///
    /// Only a stored request is saved: one that is not stored is refused, not
    /// recreated. The editor's copy may outlive the request, its folder or
    /// its workspace, and recreating it could file it under a deleted folder
    /// or another workspace's. New requests come from [`App::create_request`]
    /// and [`App::duplicate_request`].
    pub fn save_request(&self, r: RequestDefinition) -> Result<RequestDefinition> {
        self.save_request_holding(r, None, false)
    }

    /// [`App::save_request`], where the stored files `also` names count as
    /// held already: those of the request a duplicate copies, which it may
    /// name even when one of them is no longer stored. With `new`, `r` is a
    /// request [`App::create_request`] made, stored here for the first time:
    /// its workspace and folder are checked and it is placed after the
    /// requests already there, in the same transaction.
    fn save_request_holding(&self, mut r: RequestDefinition, also: Option<&RequestSpec>, new: bool) -> Result<RequestDefinition> {
        let hash = spec_hash(&r.spec);
        let spec = serde_json::to_value(&r.spec)?;
        let also = also.map(serde_json::to_value).transpose()?;
        self.store.atomically(|s| {
            let held: Option<RequestDefinition> = s.get(kind::REQUEST, &r.meta.id)?;
            match &held {
                Some(h) => {
                    if r.workspace_id != h.workspace_id {
                        return Err(StoreError::Ownership);
                    }
                    (r.folder_id, r.sort_key) = (h.folder_id, h.sort_key);
                }
                None if !new => return Ok(Err(AppError::NotFound("request (it was deleted)".into()))),
                None => {
                    if s.get::<Workspace>(kind::WORKSPACE, &r.workspace_id)?.is_none() {
                        return Ok(Err(AppError::NotFound("workspace".into())));
                    }
                    if let Some(f) = r.folder_id {
                        let Some(f) = s.get::<Folder>(kind::FOLDER, &f)? else { return Ok(Err(AppError::NotFound("folder".into()))) };
                        if f.workspace_id != r.workspace_id {
                            return Ok(Err(AppError::Invalid("folder belongs to another workspace".into())));
                        }
                    }
                    let siblings: Vec<RequestDefinition> = s.list(kind::REQUEST, Some(&r.workspace_id))?;
                    r.sort_key = siblings.iter().filter(|q| q.folder_id == r.folder_id).count() as f64 + 1.0;
                }
            }
            let mut held: Vec<serde_json::Value> = held.map(|h| serde_json::to_value(&h.spec)).transpose()?.into_iter().collect();
            held.extend(also);
            if let Some(gone) = first_unstored_attachment_in(s, &spec, &held)? {
                return Ok(Err(unstored(&gone)));
            }
            let prev: Option<RequestRevision> = match r.revision_id {
                Some(rid) => s.get(kind::REVISION, &rid)?,
                None => None,
            };
            if prev.as_ref().is_some_and(|p| p.request_id != r.meta.id) {
                return Err(StoreError::Ownership);
            }
            if prev.as_ref().map(|p| p.spec_sha256 != hash).unwrap_or(true) {
                // Revisions authenticate ownership through the sealed parent
                // request. Create that parent first, in this same transaction.
                // Any later failure rolls both rows back.
                if new {
                    s.put(kind::REQUEST, &r.meta.id, Some(&r.workspace_id), r.folder_id.as_ref(), r.sort_key, &r)?;
                }
                let rev = RequestRevision {
                    id: Id::new(),
                    request_id: r.meta.id,
                    created_at: anvil_domain::Timestamp::now(),
                    spec_sha256: hash,
                    spec: r.spec.clone(),
                };
                s.put(kind::REVISION, &rev.id, Some(&r.workspace_id), Some(&r.meta.id), 0.0, &rev)?;
                r.revision_id = Some(rev.id);
            }
            r.meta.updated_at = anvil_domain::Timestamp::now();
            s.put(kind::REQUEST, &r.meta.id, Some(&r.workspace_id), r.folder_id.as_ref(), r.sort_key, &r)?;
            Ok(Ok(()))
        })??;
        Ok(r)
    }

    pub fn revision(&self, id: &Id) -> Result<RequestRevision> {
        self.store.get(kind::REVISION, id)?.ok_or_else(|| AppError::NotFound("revision".into()))
    }

    /// Move a request to `folder` of its own workspace at `sort_key`. Only
    /// the placement changes: the request is read and written back in one
    /// write transaction, so a save or a linked-file relocation of it that
    /// lands meanwhile is kept, never replaced by an older copy.
    pub fn move_request(&self, id: &Id, folder: Option<Id>, sort_key: f64) -> Result<RequestDefinition> {
        self.move_request_guarded(id, folder, sort_key, |_| true).map(Move::moved)
    }

    /// [`App::move_request`], refused with [`Move::LeavesImport`] when it
    /// would take the request out of an import root that is not open to its
    /// workspace, unless that root is `may_leave`.
    pub fn move_request_keeping_isolation(
        &self,
        id: &Id,
        folder: Option<Id>,
        sort_key: f64,
        may_leave: Option<Id>,
    ) -> Result<Move<RequestDefinition>> {
        self.move_request_guarded(id, folder, sort_key, |root| Some(root.meta.id) == may_leave)
    }

    fn move_request_guarded(
        &self,
        id: &Id,
        folder: Option<Id>,
        sort_key: f64,
        may_leave: impl Fn(&Folder) -> bool,
    ) -> Result<Move<RequestDefinition>> {
        self.store.atomically(|s| {
            let Some(mut r) = s.get::<RequestDefinition>(kind::REQUEST, id)? else {
                return Ok(Err(AppError::NotFound("request".into())));
            };
            if let Some(f) = folder {
                let Some(f) = s.get::<Folder>(kind::FOLDER, &f)? else { return Ok(Err(AppError::NotFound("folder".into()))) };
                if f.workspace_id != r.workspace_id {
                    return Ok(Err(AppError::Invalid("cannot move a request to another workspace".into())));
                }
            }
            if let Some(root) = leaves_import_in(s, r.folder_id, folder)?.filter(|root| !may_leave(root)) {
                return Ok(Ok(Move::LeavesImport(Box::new(root))));
            }
            r.folder_id = folder;
            r.sort_key = sort_key;
            r.meta.updated_at = anvil_domain::Timestamp::now();
            s.put(kind::REQUEST, &r.meta.id, Some(&r.workspace_id), r.folder_id.as_ref(), r.sort_key, &r)?;
            Ok(Ok(Move::Moved(r)))
        })?
    }

    /// Save a copy of a request. The copy names the stored files the request
    /// holds, stored or not.
    pub fn duplicate_request(&self, id: &Id) -> Result<RequestDefinition> {
        self.duplicate_request_between_phases(id, || {})
    }

    /// [`App::duplicate_request`], calling `between` after it reads the
    /// request and before its write transaction, so a test can write where
    /// another connection could. Not for other callers.
    #[doc(hidden)]
    pub fn duplicate_request_between_phases(&self, id: &Id, between: impl FnOnce()) -> Result<RequestDefinition> {
        let r = self.request(id)?;
        between();
        self.create_request_holding(&r.workspace_id, r.folder_id, &format!("{} (copy)", r.name), r.spec.clone(), Some(&r.spec))
    }

    /// Delete a request with its revisions, and release the stored
    /// attachments it held that nothing else references any more, in one
    /// write transaction. A file a user attached within [`ATTACHMENT_GRACE`]
    /// is kept: a request or dataset not saved yet may hold it, and the
    /// cleanup of files attached and never saved decides it once the period
    /// is over.
    pub fn delete_request(&self, id: &Id) -> Result<()> {
        self.store.atomically(|s| match s.get::<RequestDefinition>(kind::REQUEST, id)? {
            Some(r) => delete_requests_in(s, &[r]),
            None => Ok(()),
        })?;
        Ok(())
    }

    /// Find a request by id, name or `Folder/Sub/Name` path.
    pub fn find_request(&self, ws: &Id, key: &str) -> Result<RequestDefinition> {
        let (mut reqs, at) = self.locate_requests(ws, &[key])?;
        let at = at.first().copied().ok_or_else(|| AppError::NotFound(format!("request '{key}'")))?;
        Ok(reqs.swap_remove(at))
    }

    /// The id of the request each of `keys` names, in their order, as
    /// [`App::find_request`] finds it. Every key is looked up in one listing
    /// of the workspace; the first that names no single request fails it.
    pub fn find_request_ids(&self, ws: &Id, keys: &[String]) -> Result<Vec<Id>> {
        if keys.is_empty() {
            return Ok(vec![]);
        }
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let (reqs, at) = self.locate_requests(ws, &keys)?;
        Ok(at.into_iter().map(|at| reqs[at].meta.id).collect())
    }

    /// The requests of `ws` and where among them each of `keys` is. Requests
    /// and folders are read in one read transaction, so a path never joins a
    /// request with folders of another version of the workspace.
    fn locate_requests(&self, ws: &Id, keys: &[&str]) -> Result<(Vec<RequestDefinition>, Vec<usize>)> {
        let (reqs, at) = self.store.read_consistently(|r| {
            let reqs = requests_in(r, ws)?;
            let at = locate_requests(&reqs, || folders_in(r, ws), keys)?;
            Ok((reqs, at))
        })?;
        Ok((reqs, at?))
    }

    pub fn tree(&self, ws: &Id) -> Result<Vec<TreeNode>> {
        let folders = self.folders(ws)?;
        let reqs = self.requests(ws)?;
        Ok(tree_of(folders, reqs))
    }

    // ------------------------------------------------------------ environments

    pub fn environments(&self, ws: &Id) -> Result<Vec<Environment>> {
        Ok(self.store.list(kind::ENVIRONMENT, Some(ws))?)
    }

    pub fn save_environment(&self, mut e: Environment) -> Result<Environment> {
        e.meta.updated_at = anvil_domain::Timestamp::now();
        self.store.put(kind::ENVIRONMENT, &e.meta.id, Some(&e.workspace_id), None, 0.0, &e)?;
        Ok(e)
    }

    pub fn delete_environment(&self, id: &Id) -> Result<()> {
        self.store.atomically(|s| {
            let Some(env) = s.get::<Environment>(kind::ENVIRONMENT, id)? else { return Ok(()) };
            s.delete(kind::ENVIRONMENT, id)?;
            if let Some(mut ws) = s.get::<Workspace>(kind::WORKSPACE, &env.workspace_id)?
                && ws.active_environment_id == Some(*id)
            {
                ws.active_environment_id = None;
                ws.meta.updated_at = anvil_domain::Timestamp::now();
                s.put(kind::WORKSPACE, &ws.meta.id, None, None, 0.0, &ws)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Create an environment named `name` (trimmed) in `ws`, refused when
    /// the workspace has one of that name (case ignored), and make it the
    /// active one when `activate`: one transaction.
    pub fn create_named_environment(&self, ws: &Id, name: &str, activate: bool) -> Result<Environment> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::Invalid("an environment needs a name".into()));
        }
        self.store.atomically(|s| {
            let Some(mut w) = s.get::<Workspace>(kind::WORKSPACE, ws)? else {
                return Ok(Err(AppError::NotFound(format!("workspace '{ws}'"))));
            };
            if s.list::<Environment>(kind::ENVIRONMENT, Some(ws))?.iter().any(|e| names_match(e.name.trim(), name)) {
                return Ok(Err(AppError::Invalid(format!("the workspace already has an environment named '{name}'"))));
            }
            let e = Environment { meta: Meta::new(), workspace_id: *ws, name: name.into(), variables: vec![] };
            s.put(kind::ENVIRONMENT, &e.meta.id, Some(ws), None, 0.0, &e)?;
            if activate {
                w.active_environment_id = Some(e.meta.id);
                w.meta.updated_at = anvil_domain::Timestamp::now();
                s.put(kind::WORKSPACE, &w.meta.id, None, None, 0.0, &w)?;
            }
            Ok(Ok(e))
        })?
    }

    /// Set variable `name` of environment `env` to `value`, in one
    /// transaction with the environment read again inside it, so a
    /// concurrent edit of its other variables is not lost. The variable is
    /// enabled, and further variables of the same name are removed, so the
    /// value set is the one that resolves.
    ///
    /// A secret keeps its value in the vault, owned by the environment's
    /// workspace: the environment holds only the reference. The variable is
    /// secret when `secret` asks for it or any variable of the name is
    /// secret or held in the vault: it is never made plain here. The vault
    /// entry a replaced variable held stays in the vault, as when the
    /// desktop moves a value into it: a desktop draft or an export being
    /// written may still name it.
    pub fn set_environment_variable(&self, env: &Id, name: &str, value: &str, secret: bool) -> Result<Environment> {
        // `{{$name}}` is a dynamic value, never a variable.
        if name.is_empty() || name.trim() != name || name.starts_with('$') || name.contains("{{") || name.contains("}}") {
            return Err(AppError::Invalid(format!("'{name}' is not a variable name")));
        }
        self.store.atomically(|s| {
            let Some(mut e) = s.get::<Environment>(kind::ENVIRONMENT, env)? else {
                return Ok(Err(AppError::NotFound("environment".into())));
            };
            let secret = secret || e.variables.iter().any(|v| v.name == name && v.is_secret());
            let stored = if secret {
                let id = Id::new();
                s.put_secret(&id, Some(&e.workspace_id), name, value)?;
                SensitiveValue::Secret { secret: SecretRef { id, label: name.into() } }
            } else {
                SensitiveValue::template(value)
            };
            match e.variables.iter().position(|v| v.name == name) {
                Some(i) => {
                    let v = &mut e.variables[i];
                    v.value = stored;
                    v.secret = secret;
                    v.enabled = true;
                    let mut seen = false;
                    e.variables.retain(|v| v.name != name || !std::mem::replace(&mut seen, true));
                }
                None => e.variables.push(Variable { name: name.into(), value: stored, secret, enabled: true, description: String::new() }),
            }
            e.meta.updated_at = anvil_domain::Timestamp::now();
            s.put(kind::ENVIRONMENT, &e.meta.id, Some(&e.workspace_id), None, 0.0, &e)?;
            Ok(Ok(e))
        })?
    }

    /// Remove every variable named `name` from environment `env`, in one
    /// transaction. Returns the environment and whether anything was
    /// removed. Vault entries they held stay, as for `set`.
    pub fn unset_environment_variable(&self, env: &Id, name: &str) -> Result<(Environment, bool)> {
        self.store.atomically(|s| {
            let Some(mut e) = s.get::<Environment>(kind::ENVIRONMENT, env)? else {
                return Ok(Err(AppError::NotFound("environment".into())));
            };
            let before = e.variables.len();
            e.variables.retain(|v| v.name != name);
            let removed = e.variables.len() != before;
            if removed {
                e.meta.updated_at = anvil_domain::Timestamp::now();
                s.put(kind::ENVIRONMENT, &e.meta.id, Some(&e.workspace_id), None, 0.0, &e)?;
            }
            Ok(Ok((e, removed)))
        })?
    }

    /// Make `env` the active environment of workspace `ws` (`None`: no
    /// environment is active), in one transaction. The environment must
    /// belong to the workspace.
    pub fn set_active_environment(&self, ws: &Id, env: Option<&Id>) -> Result<Workspace> {
        self.store.atomically(|s| {
            let Some(mut w) = s.get::<Workspace>(kind::WORKSPACE, ws)? else {
                return Ok(Err(AppError::NotFound(format!("workspace '{ws}'"))));
            };
            if let Some(env) = env {
                match s.get::<Environment>(kind::ENVIRONMENT, env)? {
                    Some(e) if e.workspace_id == *ws => {}
                    _ => return Ok(Err(AppError::NotFound("environment in this workspace".into()))),
                }
            }
            w.active_environment_id = env.copied();
            w.meta.updated_at = anvil_domain::Timestamp::now();
            s.put(kind::WORKSPACE, &w.meta.id, None, None, 0.0, &w)?;
            Ok(Ok(w))
        })?
    }

    // ------------------------------------------------------------ secrets

    /// Store a new secret owned by workspace `ws`, which must exist: a
    /// request resolves only secrets its own workspace owns.
    pub fn set_secret(&self, ws: &Id, label: &str, value: &str) -> Result<SecretRef> {
        self.workspace(ws)?;
        let id = Id::new();
        self.store.put_secret(&id, Some(ws), label, value)?;
        Ok(SecretRef { id, label: label.into() })
    }

    /// [`App::set_secret`], written only while `gate` allows it: the gate is
    /// checked inside the vault transaction, so a lock or profile switch it
    /// detects before the commit stores nothing (`Locked`), and a secret
    /// committed before one stays stored and is returned.
    pub fn set_secret_fenced(&self, ws: &Id, label: &str, value: &str, gate: impl FnOnce() -> bool) -> Result<SecretRef> {
        self.set_secret_guarded(ws, label, value, || gate().then_some(()))
    }

    /// Validate ownership and write in one transaction. Acquire the caller's
    /// lifecycle guard only once the store transaction has begun, and retain
    /// it through commit/rollback so revocation cannot cross the write.
    pub(crate) fn set_secret_guarded<G>(&self, ws: &Id, label: &str, value: &str, gate: impl FnOnce() -> Option<G>) -> Result<SecretRef> {
        let id = Id::new();
        let mut guard = None;
        let result = self.store.atomically(|tx| {
            guard = gate();
            if guard.is_none() {
                return Err(StoreError::Locked);
            }
            let _: Workspace = tx.get(kind::WORKSPACE, ws)?.ok_or_else(|| StoreError::NotFound(ws.to_string()))?;
            tx.put_secret(&id, Some(ws), label, value)?;
            Ok(SecretRef { id, label: label.into() })
        });
        drop(guard);
        Ok(result?)
    }

    // ------------------------------------------------------------ profiles

    pub fn tls_profiles(&self, ws: &Id) -> Result<Vec<TlsProfile>> {
        Ok(self.store.list(kind::TLS_PROFILE, Some(ws))?)
    }

    pub fn save_tls_profile(&self, mut p: TlsProfile) -> Result<TlsProfile> {
        p.updated_at = anvil_domain::Timestamp::now();
        self.store.put(kind::TLS_PROFILE, &p.id, Some(&p.workspace_id), None, 0.0, &p)?;
        Ok(p)
    }

    pub fn proxy_profiles(&self, ws: &Id) -> Result<Vec<ProxyProfile>> {
        Ok(self.store.list(kind::PROXY_PROFILE, Some(ws))?)
    }

    pub fn save_proxy_profile(&self, mut p: ProxyProfile) -> Result<ProxyProfile> {
        p.updated_at = anvil_domain::Timestamp::now();
        self.store.put(kind::PROXY_PROFILE, &p.id, Some(&p.workspace_id), None, 0.0, &p)?;
        Ok(p)
    }

    pub fn integrations(&self, ws: &Id) -> Result<Vec<IntegrationProfile>> {
        Ok(self.store.list(kind::INTEGRATION, Some(ws))?)
    }

    pub fn save_integration(&self, mut p: IntegrationProfile) -> Result<IntegrationProfile> {
        check_console_link(&p)?;
        p.updated_at = anvil_domain::Timestamp::now();
        self.store.put(kind::INTEGRATION, &p.id, Some(&p.workspace_id), None, 0.0, &p)?;
        Ok(p)
    }

    /// Save `p` (a Ferrum gateway profile for `host`) unless a saved profile
    /// of its workspace already covers `host` on every port
    /// ([`covers_host`]). The check and the save are one write transaction,
    /// so concurrent saves for one host leave one profile.
    pub fn save_gateway_unless_covered(&self, mut p: IntegrationProfile, host: &str) -> Result<GatewaySave> {
        check_console_link(&p)?;
        p.updated_at = anvil_domain::Timestamp::now();
        Ok(self.store.atomically(|s| {
            let saved: Vec<IntegrationProfile> = s.list(kind::INTEGRATION, Some(&p.workspace_id))?;
            if let Some(c) = saved.into_iter().find(|i| covers_host(i, host)) {
                return Ok(GatewaySave::Covered(c));
            }
            s.put(kind::INTEGRATION, &p.id, Some(&p.workspace_id), None, 0.0, &p)?;
            Ok(GatewaySave::Saved(p))
        })?)
    }

    /// The console link (Foundry/Nexus) of saved gateway profile `id`,
    /// checked by [`console_link`]: what the desktop hands to the system
    /// browser. It is read from the store, never taken from the caller.
    pub fn integration_console_link(&self, id: &Id) -> Result<url::Url> {
        let p: IntegrationProfile = self.store.get(kind::INTEGRATION, id)?.ok_or_else(|| AppError::NotFound("gateway profile".into()))?;
        let IntegrationKind::FerrumGateway { console_url, .. } = &p.kind;
        match console_url.as_deref() {
            Some(raw) => console_link(raw),
            None => Err(AppError::Invalid("this gateway profile has no console link".into())),
        }
    }

    /// Delete a Ferrum gateway profile: sends to its hosts are no longer
    /// trusted as a Ferrum gateway unless another profile matches them (trust
    /// follows the remaining profiles' hosts). Settings that name it by id
    /// keep the id, which then matches no profile. A vault secret its lookup
    /// credential names is kept, as other deletes keep theirs.
    pub fn delete_integration(&self, id: &Id) -> Result<()> {
        self.store.delete(kind::INTEGRATION, id)?;
        Ok(())
    }

    pub fn scenarios(&self, ws: &Id) -> Result<Vec<Scenario>> {
        Ok(self.store.list(kind::SCENARIO, Some(ws))?)
    }

    pub fn save_scenario(&self, s: Scenario) -> Result<Scenario> {
        self.store.put(kind::SCENARIO, &s.meta.id, Some(&s.workspace_id), None, 0.0, &s)?;
        Ok(s)
    }

    pub fn datasets(&self, ws: &Id) -> Result<Vec<Dataset>> {
        Ok(self.store.list(kind::DATASET, Some(ws))?)
    }

    /// Save a dataset. A stored file the saved dataset did not hold yet must
    /// still be stored (see [`App::save_request`]), and the stored file it
    /// replaces is released unless something else references it or a user
    /// attached it within [`ATTACHMENT_GRACE`]. Both run in the write
    /// transaction that saves it.
    pub fn save_dataset(&self, d: Dataset) -> Result<Dataset> {
        let attachment = serde_json::to_value(&d.attachment)?;
        self.store.atomically(|s| {
            let held: Option<Dataset> = s.get(kind::DATASET, &d.meta.id)?;
            let before = held.as_ref().map(|h| serde_json::to_value(&h.attachment)).transpose()?;
            if let Some(gone) = first_unstored_attachment_in(s, &attachment, before.as_slice())? {
                return Ok(Err(unstored(&gone)));
            }
            s.put(kind::DATASET, &d.meta.id, Some(&d.workspace_id), None, 0.0, &d)?;
            if let Some(AttachmentRef::Stored { sha256, .. }) = held.map(|h| h.attachment)
                && !matches!(&d.attachment, AttachmentRef::Stored { sha256: kept, .. } if *kept == sha256)
            {
                release_held_attachment_in(s, &sha256)?;
            }
            Ok(Ok(()))
        })??;
        Ok(d)
    }

    /// Store an attachment a user adds (content-addressed by sha256): a
    /// request body or multipart file, a gRPC schema file or a dataset. The
    /// blob, its pin and its index entry are written together or not at all.
    /// The item that will hold it is saved later, in another call, so the
    /// entry is marked as added by a user: no automatic cleanup (such as a
    /// reimport releasing the source file it replaces) releases it, only
    /// deleting or replacing an item that held it, once nothing references
    /// it any more. A file larger than one bundle entry
    /// ([`anvil_portability::bundle::MAX_ENTRY_BYTES`], 128 MiB) is refused:
    /// it could be sent, but its workspace could never be exported.
    pub fn put_attachment(
        &self,
        file_name: &str,
        bytes: &[u8],
        media_type: Option<String>,
    ) -> Result<anvil_domain::request::AttachmentRef> {
        let (size, max) = (bytes.len() as u64, anvil_portability::bundle::MAX_ENTRY_BYTES);
        if size > max {
            let why = format!("'{file_name}' is {size} bytes; an attached file can be at most {max} bytes (128 MiB)");
            return Err(AppError::Invalid(format!("{why}, the most a bundle can carry. Link the file instead; nothing was attached.")));
        }
        Ok(self.store.atomically(|s| store_attachment_in(s, file_name, bytes, media_type, true))?)
    }

    /// Pin the blob of every stored attachment (idempotent), then release
    /// the history response bodies no record uses. Profiles created before
    /// blobs were pinned could lose attachments to history retention; this
    /// protects whatever is still there. Retention sweeps bodies only when it
    /// removes a record, so a body left by an earlier build (whose clear did
    /// not release them) is collected here. The index is read, every pin
    /// written and the bodies swept in one write transaction, so retention on
    /// any connection runs before or after all of it, never between the read
    /// and a pin.
    pub(crate) fn pin_attachment_blobs(&self) -> Result<()> {
        Ok(self.store.atomically(|s| {
            let idx: Vec<serde_json::Value> = s.list(kind::IMPORT_SOURCE, None)?;
            for i in idx {
                if let (Some(_), Some(blob)) = (i.get("attachment"), i.get("blob").and_then(|b| b.as_str())) {
                    s.pin_blob(blob)?;
                }
            }
            s.sweep_history_bodies()?;
            Ok(())
        })?)
    }

    /// The index entry and the blob it names are read in one read
    /// transaction: a re-attachment that moves the entry to a new blob and
    /// releases the old one ([`index_attachment_in`]) commits before or after
    /// both reads, never between them.
    pub fn get_attachment(&self, sha256: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.store.read_consistently(|r| attachment_in(r, sha256))?)
    }
}

/// The import root a request in `folder` resolves under when it is not open
/// to its workspace, as [`App::build_context`] decides it: the innermost
/// import root of the folder's ancestry, unless the user opened it.
fn sealed_root_in(s: &StoreTx<'_>, folder: Option<Id>) -> anvil_storage::store::Result<Option<Folder>> {
    // `seen` stops the walk at a parent cycle (a context is never built there).
    let mut seen = HashSet::new();
    let mut cur = folder;
    while let Some(c) = cur.filter(|c| seen.insert(*c)) {
        let Some(f) = s.get::<Folder>(kind::FOLDER, &c)? else { return Ok(None) };
        if f.import_root {
            return Ok((!f.use_workspace_scope).then_some(f));
        }
        cur = f.parent_id;
    }
    Ok(None)
}

/// The import root, not open to its workspace, that a move from under
/// `from` to under `to` takes what it moves out of, if any.
fn leaves_import_in(s: &StoreTx<'_>, from: Option<Id>, to: Option<Id>) -> anvil_storage::store::Result<Option<Folder>> {
    let Some(root) = sealed_root_in(s, from)? else { return Ok(None) };
    let stays = sealed_root_in(s, to)?.is_some_and(|r| r.meta.id == root.meta.id);
    Ok((!stays).then_some(root))
}

/// Validate placement under the same write lock as a folder create/save.
/// A concurrent delete cannot leave the new row under a deleted owner or
/// parent; a foreign parent cannot supply another workspace's inherited scope.
fn validate_folder_parent_in(s: &StoreTx<'_>, ws: &Id, parent: Option<Id>) -> anvil_storage::store::Result<()> {
    if s.get::<Workspace>(kind::WORKSPACE, ws)?.is_none() {
        return Err(StoreError::NotFound("workspace".into()));
    }
    if let Some(id) = parent {
        let folder: Folder = s.get(kind::FOLDER, &id)?.ok_or_else(|| StoreError::NotFound("folder".into()))?;
        if folder.workspace_id != *ws {
            return Err(StoreError::ForeignFolderParent);
        }
    }
    Ok(())
}

/// Store an attachment inside the caller's transaction, so it is rolled
/// back with everything else the caller writes. Unlike [`App::put_attachment`]
/// it does not mark the attachment as added by a user (an entry already
/// marked stays marked): what the caller stores is referenced by what it
/// writes in the same transaction.
pub(crate) fn put_attachment_in(
    s: &StoreTx<'_>,
    file_name: &str,
    bytes: &[u8],
    media_type: Option<String>,
) -> anvil_storage::store::Result<AttachmentRef> {
    store_attachment_in(s, file_name, bytes, media_type, false)
}

fn store_attachment_in(
    s: &StoreTx<'_>,
    file_name: &str,
    bytes: &[u8],
    media_type: Option<String>,
    user: bool,
) -> anvil_storage::store::Result<AttachmentRef> {
    let sha = hex::encode(Sha256::digest(bytes));
    let blob = s.put_blob(bytes)?;
    s.pin_blob(&blob)?;
    index_attachment_in(s, &sha, &blob, user)?;
    Ok(AttachmentRef::Stored { sha256: sha, size: bytes.len() as u64, file_name: file_name.into(), media_type })
}

/// The index entry of a stored attachment. Entries written before the mark
/// existed have neither `user` nor `attached_at`, and read as not marked.
#[derive(Serialize, Deserialize)]
pub(crate) struct AttachmentIndex {
    pub(crate) attachment: String,
    pub(crate) blob: String,
    /// Added by a user (see [`App::put_attachment`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) user: bool,
    /// When a user last added it, in unix milliseconds: what the cleanup of
    /// files attached and never saved ages them by (see
    /// [`crate::cleanup::ATTACHMENT_GRACE`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) attached_at: Option<i64>,
}

/// The time, in unix milliseconds, before which a file a user attached has
/// waited [`ATTACHMENT_GRACE`].
pub(crate) fn grace_cutoff() -> i64 {
    anvil_domain::Timestamp::now().unix_millis().saturating_sub(ATTACHMENT_GRACE.as_millis() as i64)
}

/// Whether a user attached `entry` at `cutoff` ([`grace_cutoff`]) or later:
/// a request or dataset not saved yet may hold it, so no release other than
/// deleting or replacing a saved item that held it takes it before the
/// period is over. A mark without a time (entries written before the time
/// was recorded) counts as recent: its age is unknown. The cleanup at
/// profile open records the time it first sees one, so it ages from then.
pub(crate) fn attached_recently(entry: &AttachmentIndex, cutoff: i64) -> bool {
    entry.user && entry.attached_at.is_none_or(|t| t >= cutoff)
}

/// Every attachment index entry that decodes. One that does not is skipped:
/// its file stays stored.
pub(crate) fn attachment_entries_in(s: &StoreRead<'_>) -> anvil_storage::store::Result<Vec<AttachmentIndex>> {
    let mut entries = Vec::new();
    for m in s.object_meta(kind::IMPORT_SOURCE)? {
        let Ok(id) = m.id.parse::<Id>() else { continue };
        match s.get::<AttachmentIndex>(kind::IMPORT_SOURCE, &id) {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) | Err(StoreError::Integrity | StoreError::Serde(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(entries)
}

/// Whether deleting or replacing an item that held attachment `sha` leaves
/// it stored: a user attached it at `cutoff` ([`grace_cutoff`]) or later
/// ([`attached_recently`]), so a request or dataset not saved yet may hold
/// it, and the cleanup of files attached and never saved decides it once
/// the period is over.
fn held_release_waits_in(s: &StoreTx<'_>, sha: &str, cutoff: i64) -> anvil_storage::store::Result<bool> {
    Ok(attachment_entry_in(&s.as_read(), sha)?.is_some_and(|e| attached_recently(&e, cutoff)))
}

/// The index entry of attachment `sha`, if it has one that decodes.
fn attachment_entry_in(s: &StoreRead<'_>, sha: &str) -> anvil_storage::store::Result<Option<AttachmentIndex>> {
    match s.get::<AttachmentIndex>(kind::IMPORT_SOURCE, &attachment_index_id(sha)) {
        Ok(entry) => Ok(entry),
        Err(StoreError::Integrity | StoreError::Serde(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write the index entry of attachment `sha` stored in `blob`. `user` marks
/// one a user added (see [`App::put_attachment`]) and records when; an entry
/// already marked stays marked, with the time it was marked.
///
/// Blob ids derive from the data key, and key rotation keeps the stored ids,
/// so the same bytes stored again after a rotation get a new blob. The entry
/// is the only reference to the blob it named before, so that blob is
/// released here, in the same transaction, instead of staying pinned with
/// nothing that can ever release it.
pub(crate) fn index_attachment_in(s: &StoreTx<'_>, sha: &str, blob: &str, user: bool) -> anvil_storage::store::Result<()> {
    let id = attachment_index_id(sha);
    let held: Option<serde_json::Value> = s.get(kind::IMPORT_SOURCE, &id)?;
    let held = held.and_then(|h| serde_json::from_value::<AttachmentIndex>(h).ok());
    if let Some(previous) = held.as_ref().map(|h| h.blob.as_str()).filter(|b| *b != blob) {
        s.release_blob(previous)?;
    }
    let (user, attached_at) = match held {
        _ if user => (true, Some(anvil_domain::Timestamp::now().unix_millis())),
        Some(h) if h.user => (true, h.attached_at),
        _ => (false, None),
    };
    let index = AttachmentIndex { attachment: sha.into(), blob: blob.into(), user, attached_at };
    s.put(kind::IMPORT_SOURCE, &id, None, None, 0.0, &index)?;
    Ok(())
}

/// Whether an attachment index entry is marked as added by a user. Entries
/// written before the mark existed are not.
fn user_added(index: &serde_json::Value) -> bool {
    index.get("user").and_then(|u| u.as_bool()).unwrap_or(false)
}

/// Delete stored attachment `sha256`, in the caller's transaction, once
/// nothing references it any more. Content addressing means several
/// requests, revisions, datasets or spec sources can share one attachment,
/// so every object that can hold one is checked first; what the caller wrote
/// before is checked as a reference too, and the release is rolled back with
/// everything else the caller writes. An attachment a user added
/// ([`App::put_attachment`]) is kept: an item not saved yet may hold it.
/// Returns whether it was deleted.
pub(crate) fn release_attachment_in(s: &StoreTx<'_>, sha256: &str) -> anvil_storage::store::Result<bool> {
    release_in(s, sha256, false)
}

/// Release attachment `sha256` after the caller deleted or replaced, in this
/// transaction, an item that held it: unlike [`release_attachment_in`], one a
/// user added is released too, once nothing references it any more, unless
/// a user attached it within [`ATTACHMENT_GRACE`] ([`held_release_waits_in`]).
pub(crate) fn release_held_attachment_in(s: &StoreTx<'_>, sha256: &str) -> anvil_storage::store::Result<bool> {
    release_in(s, sha256, true)
}

fn release_in(s: &StoreTx<'_>, sha256: &str, held: bool) -> anvil_storage::store::Result<bool> {
    let kept = if held {
        held_release_waits_in(s, sha256, grace_cutoff())?
    } else {
        let idx: Option<serde_json::Value> = s.get(kind::IMPORT_SOURCE, &attachment_index_id(sha256))?;
        idx.as_ref().is_none_or(user_added)
    };
    if kept {
        return Ok(false);
    }
    if unreferenced_in(s, HashSet::from([sha256.to_string()]))?.is_empty() {
        return Ok(false);
    }
    drop_attachment_in(s, sha256)
}

/// Delete the index entry of attachment `sha256` and release its blob,
/// without any check. Returns whether it had an entry.
pub(crate) fn drop_attachment_in(s: &StoreTx<'_>, sha256: &str) -> anvil_storage::store::Result<bool> {
    let id = attachment_index_id(sha256);
    let idx: Option<serde_json::Value> = s.get(kind::IMPORT_SOURCE, &id)?;
    let Some(idx) = idx else { return Ok(false) };
    if let Some(blob) = idx.get("blob").and_then(|b| b.as_str()) {
        s.release_blob(blob)?;
    }
    s.delete(kind::IMPORT_SOURCE, &id)?;
    Ok(true)
}

/// The kinds of object that can reference a stored attachment.
pub(crate) const REFERRERS: [&str; 6] = [kind::REQUEST, kind::REVISION, kind::DATASET, kind::SPEC_SOURCE, kind::SCENARIO, kind::LOAD_PLAN];

/// Of `candidates`, the attachments that no object of a [`REFERRERS`] kind
/// references, in one pass over those objects. The match is on each
/// object's JSON text, so a spec source's `original_sha256` counts too. An
/// object that does not decode could reference any of them, so then none is
/// returned: a file is kept rather than deleted while something may use it.
/// Each such object is logged as a warning (see [`reference_scan_in`]).
pub(crate) fn unreferenced_in(s: &StoreTx<'_>, candidates: HashSet<String>) -> anvil_storage::store::Result<HashSet<String>> {
    Ok(reference_scan_in(&s.as_read(), candidates, &HashSet::new())?.0)
}

/// [`unreferenced_in`], with the objects that did not decode, and without
/// the revisions `revisions` names by id (ones about to be removed). Once
/// one object keeps every candidate, the scan goes on only to name the
/// others, and each is logged as a warning by kind and id, never content, so
/// a damaged row that stops every release can be found and repaired or
/// deleted.
pub(crate) fn reference_scan_in(
    s: &StoreRead<'_>,
    mut candidates: HashSet<String>,
    revisions: &HashSet<String>,
) -> anvil_storage::store::Result<(HashSet<String>, Vec<UndecodableObject>)> {
    let mut undecodable = Vec::new();
    for k in REFERRERS {
        for m in s.object_meta(k)? {
            if candidates.is_empty() && undecodable.is_empty() {
                return Ok((candidates, undecodable));
            }
            if k == kind::REVISION && revisions.contains(&m.id) {
                continue;
            }
            let decoded = match m.id.parse::<Id>() {
                Ok(id) => match (|| {
                    if k == kind::REVISION
                        && let Some(refs) = s.orphan_revision_attachment_refs_for_retention(&id)?
                    {
                        candidates.retain(|sha| !refs.contains(sha));
                        return Ok(None);
                    }
                    s.get::<serde_json::Value>(k, &id)
                })() {
                    Ok(Some(o)) => Some(o.to_string()),
                    Ok(None) => continue,
                    Err(StoreError::Integrity | StoreError::Serde(_)) => None,
                    Err(e) => return Err(e),
                },
                Err(_) => None,
            };
            match decoded {
                Some(text) => candidates.retain(|sha| !text.contains(sha.as_str())),
                None => {
                    tracing::warn!(kind = k, id = %m.id, "a stored object does not decode; stored files are kept until it is repaired");
                    undecodable.push(UndecodableObject { kind: k.to_string(), id: m.id });
                }
            }
        }
    }
    if !undecodable.is_empty() {
        candidates.clear();
    }
    Ok((candidates, undecodable))
}

/// Of the stored attachments `stored`, those the items of workspace `ws`
/// name: each whose hash appears in the JSON text of one of them, matched as
/// [`unreferenced_in`] matches. An item that does not decode names none, so
/// the files it may hold are kept.
fn workspace_attachments_in(s: &StoreTx<'_>, ws: &Id, stored: Vec<String>) -> anvil_storage::store::Result<HashSet<String>> {
    let ws = ws.to_string();
    let mut held = HashSet::new();
    if stored.is_empty() {
        return Ok(held);
    }
    for k in REFERRERS {
        for m in s.object_meta(k)? {
            if m.workspace_id.as_deref() != Some(ws.as_str()) {
                continue;
            }
            let Ok(id) = m.id.parse::<Id>() else { continue };
            let text = match s.get::<serde_json::Value>(k, &id) {
                Ok(Some(o)) => o.to_string(),
                Ok(None) | Err(StoreError::Integrity | StoreError::Serde(_)) => continue,
                Err(e) => return Err(e),
            };
            held.extend(stored.iter().filter(|sha| text.contains(sha.as_str())).cloned());
        }
    }
    Ok(held)
}

/// The first stored attachment `value` names that none of `held` (what the
/// item held when last saved, if it was) names, and that is not stored:
/// added since that save and released, or never stored here.
fn first_unstored_attachment_in(
    s: &StoreTx<'_>,
    value: &serde_json::Value,
    held: &[serde_json::Value],
) -> anvil_storage::store::Result<Option<String>> {
    let mut kept = HashSet::new();
    for held in held {
        crate::exec::collect_attachments(held, &mut |sha| {
            kept.insert(sha.to_string());
        });
    }
    let mut added = Vec::new();
    crate::exec::collect_attachments(value, &mut |sha| {
        if !kept.contains(sha) {
            added.push(sha.to_string());
        }
    });
    for sha in added {
        if !attachment_stored_in(s, &sha)? {
            return Ok(Some(sha));
        }
    }
    Ok(None)
}

/// Whether attachment `sha256` is stored: its index entry and its content.
fn attachment_stored_in(s: &StoreTx<'_>, sha256: &str) -> anvil_storage::store::Result<bool> {
    let idx: Option<serde_json::Value> = s.get(kind::IMPORT_SOURCE, &attachment_index_id(sha256))?;
    match idx.as_ref().and_then(|i| i.get("blob")).and_then(|b| b.as_str()) {
        Some(blob) => s.has_blob(blob),
        None => Ok(false),
    }
}

/// The refusal of a save naming stored attachment `sha256`, which is not
/// stored.
fn unstored(sha256: &str) -> AppError {
    let short = sha256.get(..12).unwrap_or(sha256);
    AppError::Invalid(format!("an attached file (sha256 {short}...) is no longer stored; attach it again, then save"))
}

/// What [`App::save_gateway_unless_covered`] did.
pub enum GatewaySave {
    /// The profile was saved.
    Saved(IntegrationProfile),
    /// This saved profile already covers the host, so nothing was saved.
    Covered(IntegrationProfile),
}

/// Whether Ferrum gateway profile `p` covers `host` on every port: a binding
/// without a port whose host matches as the engine matches hosts (the same
/// name or a `*.suffix` over it, case ignored).
pub fn covers_host(p: &IntegrationProfile, host: &str) -> bool {
    let IntegrationKind::FerrumGateway { hosts, .. } = &p.kind;
    hosts.iter().any(|h| h.port.is_none() && anvil_engine::http_exec::host_matches(&h.host, host))
}

/// Delete `requests` with their revisions, then release the stored
/// attachments they held that nothing else references any more, including
/// ones a user added, unless a user attached it within [`ATTACHMENT_GRACE`]
/// ([`held_release_waits_in`]), as [`release_held_attachment_in`] does, in
/// one pass over the referrers.
pub(crate) fn delete_requests_in(s: &StoreTx<'_>, requests: &[RequestDefinition]) -> anvil_storage::store::Result<()> {
    let mut specs = Vec::new();
    for r in requests {
        specs.push(serde_json::to_value(&r.spec)?);
    }
    // Every writer files a revision under its request (`parent_id`), so only
    // these requests' revisions are decrypted.
    let ids: HashSet<String> = requests.iter().map(|r| r.meta.id.to_string()).collect();
    for m in s.object_meta(kind::REVISION)? {
        if !m.parent_id.as_ref().is_some_and(|p| ids.contains(p)) {
            continue;
        }
        let Ok(id) = m.id.parse::<Id>() else { continue };
        // Preserve an undecodable revision as an orphan: dropping its row
        // would lose the only record of the files it may still name.
        match s.get::<RequestRevision>(kind::REVISION, &id) {
            Ok(Some(rev)) => specs.push(serde_json::to_value(&rev.spec)?),
            Ok(None) | Err(StoreError::Integrity | StoreError::Serde(_)) => continue,
            Err(e) => return Err(e),
        }
        s.delete(kind::REVISION, &id)?;
    }
    // Keep the parents until their revisions have authenticated their owners.
    // Both kinds disappear in this same transaction before attachment release.
    for r in requests {
        s.delete(kind::REQUEST, &r.meta.id)?;
    }
    crate::linked_files::drop_bindings_in(s, &requests.iter().map(|r| r.meta.id).collect())?;
    let mut held = HashSet::new();
    for spec in &specs {
        crate::exec::collect_attachments(spec, &mut |sha| {
            held.insert(sha.to_string());
        });
    }
    let cutoff = grace_cutoff();
    let mut candidates = HashSet::new();
    for sha in held {
        if !held_release_waits_in(s, &sha, cutoff)? {
            candidates.insert(sha);
        }
    }
    for sha in unreferenced_in(s, candidates)? {
        drop_attachment_in(s, &sha)?;
    }
    Ok(())
}

/// Deterministic object id for the attachment index entry of a content hash.
pub(crate) fn attachment_index_id(sha: &str) -> Id {
    let d = Sha256::digest(format!("anvil-attachment-index:{sha}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    Id(uuid::Builder::from_custom_bytes(b).into_uuid())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use anvil_storage::KdfParams;
    use std::cell::{Cell, RefCell};

    thread_local! {
        /// Runs before this thread's next [`between_reads`] point.
        pub(crate) static BETWEEN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// How often this thread listed a workspace's requests
        /// ([`requests_in`]) and folders ([`folders_in`]).
        pub(crate) static REQUEST_LISTS: Cell<usize> = const { Cell::new(0) };
        pub(crate) static FOLDER_LISTS: Cell<usize> = const { Cell::new(0) };
    }

    /// A point between two reads, where a test can write on another
    /// connection ([`BETWEEN`]).
    pub(crate) fn between_reads() {
        let write = BETWEEN.take();
        if let Some(write) = write {
            write();
        }
    }

    /// The profile of `app` ([`new_app`]) opened again, on its own connection.
    pub(crate) fn second_app(app: &App) -> App {
        use crate::profiles::{ProfileManager, Unlock};
        let (h, key) = ProfileManager::unlock(&app.dir, Unlock::Passphrase("correct horse battery")).unwrap();
        App::open(app.dir.clone(), h, key).unwrap()
    }

    /// What `f` returns, with how many request and folder lists it read.
    pub(crate) fn lists_read<T>(f: impl FnOnce() -> T) -> (T, (usize, usize)) {
        REQUEST_LISTS.set(0);
        FOLDER_LISTS.set(0);
        let out = f();
        (out, (REQUEST_LISTS.get(), FOLDER_LISTS.get()))
    }

    pub(crate) fn new_app(root: &std::path::Path) -> App {
        let pm = crate::profiles::ProfileManager::new(root);
        let (s, dek, _recovery) = pm.create_passphrase("t", "correct horse battery", KdfParams::testing()).unwrap();
        let h = anvil_storage::vault::read_header(&s.dir).unwrap();
        App::open(s.dir, h, dek).unwrap()
    }

    /// Store `f` as it is, without the checks of a folder save: a parent
    /// cycle or a missing parent can be in saved or imported data.
    pub(crate) fn put_folder(app: &App, f: &Folder) {
        app.store.put(kind::FOLDER, &f.meta.id, Some(&f.workspace_id), f.parent_id.as_ref(), f.sort_key, f).unwrap();
    }

    fn folder(ws: Id, parent: Option<Id>, name: &str, sort_key: f64) -> Folder {
        let v = serde_json::json!({"workspace_id": ws, "parent_id": parent, "name": name, "sort_key": sort_key});
        let mut all = serde_json::to_value(Meta::new()).unwrap();
        all.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
        serde_json::from_value(all).unwrap()
    }

    fn request(ws: Id, folder_id: Option<Id>, name: &str, sort_key: f64) -> RequestDefinition {
        RequestDefinition {
            meta: Meta::new(),
            workspace_id: ws,
            folder_id,
            name: name.into(),
            description: String::new(),
            tags: vec![],
            favorite: name.len().is_multiple_of(2),
            sort_key,
            spec: RequestSpec::http("GET", &format!("https://api.invalid/{name}")),
            revision_id: None,
        }
    }

    /// The tree by definition: under each parent, the rows of both full lists
    /// that name it.
    fn tree_by_scanning(parent: Option<Id>, folders: &[Folder], reqs: &[RequestDefinition], depth: usize) -> Vec<TreeNode> {
        if depth > 64 {
            return vec![];
        }
        let mut fs: Vec<&Folder> = folders.iter().filter(|f| f.parent_id == parent).collect();
        fs.sort_by(|a, b| a.sort_key.partial_cmp(&b.sort_key).unwrap());
        let mut rs: Vec<&RequestDefinition> = reqs.iter().filter(|r| r.folder_id == parent).collect();
        rs.sort_by(|a, b| a.sort_key.partial_cmp(&b.sort_key).unwrap());
        let folder = |f: &&Folder| TreeNode {
            id: f.meta.id,
            kind: "folder",
            name: f.name.clone(),
            method: None,
            protocol: None,
            url: None,
            favorite: false,
            children: tree_by_scanning(Some(f.meta.id), folders, reqs, depth + 1),
        };
        let request = |r: &&RequestDefinition| TreeNode {
            id: r.meta.id,
            kind: "request",
            name: r.name.clone(),
            method: Some(r.spec.method.clone()),
            protocol: Some(r.spec.protocol),
            url: Some(r.spec.url.clone()),
            favorite: r.favorite,
            children: vec![],
        };
        fs.iter().map(folder).chain(rs.iter().map(request)).collect()
    }

    #[test]
    fn the_tree_groups_children_as_scanning_every_row_per_folder_does() {
        let ws = Id::new();
        let (mut folders, mut reqs) = (vec![], vec![]);
        // Wide, with sort keys that tie and run against the list order.
        for i in 0..40 {
            let f = folder(ws, None, &format!("wide {i}"), f64::from(i % 3));
            for j in 0..5 {
                reqs.push(request(ws, Some(f.meta.id), &format!("r{i}-{j}"), f64::from((5 - j) / 2)));
            }
            reqs.push(request(ws, None, &format!("top {i}"), f64::from(i % 4)));
            folders.push(f);
        }
        // Deeper than the limit, children listed before their parents.
        let mut chain: Vec<Folder> = vec![];
        for i in 0..70 {
            let f = folder(ws, chain.last().map(|p| p.meta.id), &format!("deep {i}"), 0.0);
            reqs.push(request(ws, Some(f.meta.id), &format!("deep r{i}"), 0.0));
            chain.push(f);
        }
        folders.extend(chain.into_iter().rev());
        // A missing parent and a parent cycle: neither is reached.
        let orphan = folder(ws, Some(Id::new()), "orphan", 0.0);
        let mut a = folder(ws, None, "cycle a", 0.0);
        let b = folder(ws, Some(a.meta.id), "cycle b", 0.0);
        a.parent_id = Some(b.meta.id);
        for f in [orphan, a, b] {
            reqs.push(request(ws, Some(f.meta.id), "unreached", 0.0));
            folders.push(f);
        }
        reqs.push(request(ws, Some(Id::new()), "unreached", 0.0));

        let want = serde_json::to_string(&tree_by_scanning(None, &folders, &reqs, 0)).unwrap();
        assert!(want.contains("deep r63") && !want.contains("deep r64"), "{want}");
        assert!(!want.contains("unreached") && !want.contains("orphan") && !want.contains("cycle"), "{want}");
        assert_eq!(serde_json::to_string(&tree_of(folders, reqs)).unwrap(), want);
        assert!(tree_of(vec![], vec![]).is_empty());
    }

    #[test]
    fn request_keys_are_resolved_in_one_version_of_the_workspace() {
        let root = tempfile::tempdir().unwrap();
        let app = new_app(root.path());
        let ws = app.create_workspace("Renamed").unwrap().meta.id;
        let folder = app.create_folder(&ws, None, "Admin").unwrap();
        let users = app.create_request(&ws, Some(folder.meta.id), "Users", RequestSpec::http("GET", "https://api.invalid/")).unwrap();
        let id = users.meta.id;
        // Once the requests are read, both names change together.
        let other = second_app(&app);
        BETWEEN.set(Some(Box::new(move || {
            let mut folder = folder;
            folder.name = "Administration".into();
            put_folder(&other, &folder);
            let mut users = users;
            users.name = "Members".into();
            other.save_request(users).unwrap();
        })));
        let e = app.find_request_ids(&ws, &[id.to_string(), "Administration/Users".into()]).unwrap_err();
        assert!(matches!(e, AppError::NotFound(_)), "{e}");
        assert!(BETWEEN.take().is_none(), "the rename ran");
        assert_eq!(app.find_request(&ws, "administration/members").unwrap().meta.id, id);
    }

    /// Only the texts asked for are kept, however long the paths are.
    #[test]
    fn only_requested_texts_are_recorded() {
        let ws = Id::new();
        let long = folder(ws, None, &"f".repeat(4096), 0.0);
        let reqs: Vec<RequestDefinition> = (0..50).map(|i| request(ws, Some(long.meta.id), &format!("r{i}"), 0.0)).collect();
        let path = format!("{}/r7", "F".repeat(4096)).to_ascii_lowercase();
        let mut named =
            HashMap::from([("r3".to_string(), Named::Nothing), (path.clone(), Named::Nothing), ("r99".to_string(), Named::Nothing)]);
        name_requests(&reqs, &[long], &mut named);
        assert_eq!(named.len(), 3);
        assert!(matches!(named["r3"], Named::One(3)));
        assert!(matches!(named[&path], Named::One(7)));
        assert!(matches!(named["r99"], Named::Nothing));
    }

    #[test]
    fn request_keys_are_resolved_from_one_listing() {
        let root = tempfile::tempdir().unwrap();
        let app = new_app(root.path());
        let ws = app.create_workspace("Keys").unwrap().meta.id;
        let http = || RequestSpec::http("GET", "https://api.invalid/");
        let orders = app.create_folder(&ws, None, "Orders").unwrap().meta.id;
        let old = app.create_folder(&ws, Some(orders), "Old").unwrap().meta.id;
        let get = app.create_request(&ws, Some(orders), "Get", http()).unwrap().meta.id;
        let get_old = app.create_request(&ws, Some(old), "Get", http()).unwrap().meta.id;
        let ping = app.create_request(&ws, None, "Ping", http()).unwrap().meta.id;
        // Named as another request's id, which the id still finds.
        let shadow = app.create_request(&ws, None, &ping.to_string(), http()).unwrap().meta.id;
        // Named as another request's path.
        app.create_request(&ws, None, "orders/OLD/get", http()).unwrap();
        // In folders that are each other's parent.
        let mut a = app.create_folder(&ws, None, "A").unwrap();
        let b = app.create_folder(&ws, Some(a.meta.id), "B").unwrap();
        let looped = app.create_request(&ws, Some(b.meta.id), "Looped", http()).unwrap().meta.id;
        a.parent_id = Some(b.meta.id);
        put_folder(&app, &a);

        let find = |keys: &[&str]| {
            let keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
            lists_read(|| app.find_request_ids(&ws, &keys))
        };
        let (ping_id, old_id) = (ping.to_string(), get_old.to_string());
        let (got, lists) = find(&["PING", "orders/get", &ping_id, "Looped", "a/b/looped", &old_id, "ping", &shadow.to_string()]);
        assert_eq!(got.unwrap(), [ping, get, ping, looped, looped, get_old, ping, shadow]);
        assert_eq!(lists, (1, 1), "one request list and one folder list for every key");
        let (got, lists) = find(&[&ping_id, &old_id]);
        assert_eq!((got.unwrap(), lists), (vec![ping, get_old], (1, 0)), "ids need no folders");
        let (got, lists) = find(&[]);
        assert_eq!((got.unwrap(), lists), (vec![], (0, 0)));

        // The first key that fails is the one reported, as `find_request` does.
        for (keys, bad) in [
            (vec!["Ping", "Get", "Gone"], "Get"),
            (vec!["Ping", "Gone", "Get"], "Gone"),
            (vec!["Orders/Old/Get"], "Orders/Old/Get"),
            (vec!["Ping", "Orders/Get", "Orders/Gone"], "Orders/Gone"),
        ] {
            let e = find(&keys).0.unwrap_err().to_string();
            assert_eq!(e, app.find_request(&ws, bad).unwrap_err().to_string(), "{keys:?}");
        }
        assert!(find(&["Get"]).0.unwrap_err().to_string().contains("matches several requests"));
        assert!(matches!(find(&["Gone"]).0, Err(AppError::NotFound(_))));
        assert_eq!(app.find_request(&ws, "ORDERS/GET").unwrap().meta.id, get);
    }

    #[test]
    fn imported_names_skip_taken_forms_case_ignored() {
        let mut names = ImportedNames::new(["Same", "same (IMPORTED)", "Other"]);
        assert_eq!(names.claim("New"), "New");
        assert_eq!(names.claim("new"), "new (imported)");
        assert_eq!(names.claim("SAME"), "SAME (imported 2)");
        assert_eq!(names.claim("Same"), "Same (imported 3)");
        // A reserved name is skipped by later suffixes.
        assert_eq!(names.reserve("Other (imported)"), Some("Other (imported)".into()));
        assert_eq!(names.reserve("other (imported)"), None);
        assert_eq!(names.claim("Other"), "Other (imported 2)");
    }

    /// Many incoming workspaces with one name: each search resumes where the
    /// last one for that name stopped, so this stays linear.
    #[test]
    fn many_workspaces_with_one_name_get_distinct_names() {
        let mut names = ImportedNames::new(["Same", "same (imported)"]);
        let got: Vec<String> = (0..20_000).map(|_| names.claim("Same")).collect();
        assert_eq!(got[0], "Same (imported 2)");
        assert_eq!(got[19_999], "Same (imported 20001)");
        let distinct: std::collections::HashSet<&String> = got.iter().collect();
        assert_eq!(distinct.len(), got.len());
    }
}
