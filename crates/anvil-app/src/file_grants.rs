//! Native-dialog file grants for the desktop shell.
//!
//! The webview never names a file on disk. The backend shows the native
//! open/save dialog itself, records what the user picked here and hands the
//! webview an opaque, unguessable token bound to one purpose. File commands
//! accept only such a token, so the renderer reaches exactly the files the
//! user chose for that purpose in this session, and nothing else.
//!
//! - A read grant pins the canonical path (and the file's identity)
//!   at selection time; if the file or a folder on its path is replaced
//!   afterwards, the read is refused. The file is reached without following
//!   a link at any folder on its path, so one swapped in while it is being
//!   opened is refused too (`crate::no_follow`).
//! - Certificate reads return only validated certificate blocks. A private
//!   key selection belongs to its issuing vault, is consumed once and keeps
//!   its revocation generation fenced through the vault commit. Only a
//!   secret reference returns, never bytes to the renderer.
//! - A write grant pins the canonical folder (and its identity) and the
//!   chosen file name. The folder is opened without following a link at any
//!   folder on its path and must still be the one chosen. Data goes to a
//!   newly created temporary file in that opened folder (never through an
//!   existing file or link) that is then renamed over the chosen name within
//!   it. A successful write spends the grant.
//! - Grants expire, are bounded in number and are all revoked on lock and
//!   when the desktop opens another profile. A choice that was still in
//!   progress then grants nothing.
//!
//! A JWT-SVID token file (`jwt_svid_file`) is different: it is re-read at
//! every send, so the choice is kept as a persistent binding in the vault
//! (`anvil_app::token_files`) rather than as a session grant. So is a linked
//! local file a saved request or dataset names (`linked_file`, or
//! `linked_file_relocate` to repoint it to a new location,
//! `anvil_app::linked_files`).

use crate::no_follow::Dir;
use anvil_domain::Id;
use anvil_domain::secret::SecretRef;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// How long a selection stays usable.
pub const GRANT_TTL: Duration = Duration::from_secs(30 * 60);
/// Outstanding grants kept at most; the oldest is dropped beyond this.
pub const MAX_GRANTS: usize = 32;

/// What a chosen file may be used for. A grant is honoured only by the
/// command that serves its purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilePurpose {
    /// Read an Anvil bundle or backup to import.
    BundleImport,
    /// Read a file into a request as a stored attachment.
    Attachment,
    /// Read PEM certificates into the renderer, refusing private keys.
    PemCertificate,
    /// Ingest a PEM private key into the vault once; never return its text.
    PemPrivateKey,
    /// Read a PKCS#12 keystore (carried as base64).
    Pkcs12File,
    /// Read an API spec or collection to import.
    SpecSource,
    /// Read a CSV/JSON load-test dataset.
    Dataset,
    /// Read an API-standards ruleset (YAML or JSON) to keep in the profile.
    Ruleset,
    /// Write an Anvil bundle or backup.
    BundleExport,
    /// Write a load-test report.
    LoadReportExport,
    /// Write a collection-run report.
    RunReportExport,
    /// Write an API-standards lint report (JSON or SARIF).
    LintReportExport,
    /// Write a description revised with contract-drift suggestions, or its
    /// JSON Patch.
    SpecRevisionExport,
    /// Write a JMeter test plan (`.jmx`) and, beside it, its dataset as
    /// `<name>.dataset.csv` (the backend derives that name).
    JmeterExport,
    /// Write the secrets of a JMeter export (a properties file for
    /// `jmeter -q`), readable only by its owner.
    JmeterSecretsExport,
    /// Read a JMeter result file (JTL), streamed rather than read whole.
    JtlImport,
    /// Bind a JWT-SVID token file that the backend reads at send time.
    JwtSvidFile,
    /// Bind a linked local file that a saved request or dataset names, so
    /// the backend may read it at send time.
    LinkedFile,
    /// Repoint a linked local file that a saved request or dataset names to
    /// a file the user picked at a new location, and bind it for that
    /// request or dataset.
    LinkedFileRelocate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Open dialog; the file is read through a session grant.
    Read,
    /// Save dialog; the file is written through a session grant.
    Write,
    /// Open dialog; the choice is bound persistently in the vault and the
    /// backend reads the file itself (never through a grant).
    Bind,
}

impl FilePurpose {
    pub fn access(self) -> Access {
        match self {
            FilePurpose::BundleExport
            | FilePurpose::LoadReportExport
            | FilePurpose::RunReportExport
            | FilePurpose::LintReportExport
            | FilePurpose::SpecRevisionExport
            | FilePurpose::JmeterExport
            | FilePurpose::JmeterSecretsExport => Access::Write,
            FilePurpose::BundleImport
            | FilePurpose::Attachment
            | FilePurpose::PemCertificate
            | FilePurpose::PemPrivateKey
            | FilePurpose::Pkcs12File
            | FilePurpose::SpecSource
            | FilePurpose::Dataset
            | FilePurpose::Ruleset
            | FilePurpose::JtlImport => Access::Read,
            FilePurpose::JwtSvidFile | FilePurpose::LinkedFile | FilePurpose::LinkedFileRelocate => Access::Bind,
        }
    }

    /// Whether a written file is created readable only by its owner (Unix):
    /// bundles, backups and a JMeter export's secrets file carry secrets.
    pub fn owner_only(self) -> bool {
        matches!(self, FilePurpose::BundleExport | FilePurpose::JmeterSecretsExport)
    }

    /// Largest file read for this purpose (0 for write purposes).
    pub fn max_read_bytes(self) -> u64 {
        const MIB: u64 = 1024 * 1024;
        match self {
            FilePurpose::BundleImport => 2 * 1024 * MIB,
            FilePurpose::Attachment => 256 * MIB,
            FilePurpose::PemCertificate | FilePurpose::PemPrivateKey | FilePurpose::Pkcs12File => MIB,
            FilePurpose::SpecSource => 32 * MIB,
            FilePurpose::Dataset => 64 * MIB,
            FilePurpose::Ruleset => MIB,
            // Streamed (`FileGrants::open_read`); the importer bounds it again.
            FilePurpose::JtlImport => 4 * 1024 * MIB,
            FilePurpose::BundleExport
            | FilePurpose::LoadReportExport
            | FilePurpose::RunReportExport
            | FilePurpose::LintReportExport
            | FilePurpose::SpecRevisionExport
            | FilePurpose::JmeterExport
            | FilePurpose::JmeterSecretsExport
            | FilePurpose::JwtSvidFile
            | FilePurpose::LinkedFile
            | FilePurpose::LinkedFileRelocate => 0,
        }
    }
}

/// What the webview receives for a chosen file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileGrant {
    /// Opaque token that file commands accept in place of a path.
    pub token: String,
    /// The chosen file's name without its folder, for display.
    pub file_name: String,
    /// Only for a bound file (`jwt_svid_file`, `linked_file`,
    /// `linked_file_relocate`): the bound path, which the auth setting or
    /// linked-file reference names. The backend reads it only while it is
    /// bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Contents of a file read through a grant.
#[derive(Debug)]
pub struct ReadFile {
    pub bytes: Vec<u8>,
    pub file_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error("the file selection is unknown or has expired; choose the file again")]
    Unknown,
    #[error("this file was chosen for a different purpose; choose the file again")]
    WrongPurpose,
    #[error("the chosen file changed after it was selected; choose the file again")]
    Changed,
    #[error("Anvil locked while the file was being chosen; choose the file again")]
    Revoked,
    #[error("{0}")]
    Invalid(String),
    #[error("the file is larger than {0}")]
    TooLarge(String),
    #[error("{0}")]
    Io(String),
}

fn io(err: std::io::Error) -> GrantError {
    GrantError::Io(err.to_string())
}

/// Identifies the file a path named when it was chosen, so a replacement
/// under the same name is noticed: device and inode on Unix, volume serial
/// number and file index on Windows.
pub(crate) type FileId = (u64, u64);

#[cfg(unix)]
pub(crate) fn file_id(_file: &File, meta: &Metadata) -> std::io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(windows)]
pub(crate) fn file_id(file: &File, _meta: &Metadata) -> std::io::Result<FileId> {
    let info = winapi_util::file::information(file)?;
    Ok((info.volume_serial_number(), info.file_index()))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn file_id(_file: &File, _meta: &Metadata) -> std::io::Result<FileId> {
    Ok((0, 0))
}

#[derive(Debug, Clone)]
enum Target {
    Read { path: PathBuf, id: FileId },
    Write { dir: PathBuf, id: FileId, name: OsString },
}

/// The profile and data key that the private-key chooser was shown for.
/// Reopening the same vault preserves its identity; revocation still fences
/// every claim from the earlier session.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Vault {
    dir: PathBuf,
    profile_id: String,
    key_check: String,
}

impl Vault {
    fn of(app: &crate::App) -> Self {
        Self { dir: app.dir.clone(), profile_id: app.header.profile_id.clone(), key_check: app.header.key_check.clone() }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    purpose: FilePurpose,
    /// Required for private-key grants; never supplied by the renderer.
    vault: Option<Vault>,
    target: Target,
    file_name: String,
    issued: Instant,
    /// Issue order, for dropping the oldest grant.
    seq: u64,
}

struct State {
    entries: HashMap<String, Entry>,
    /// Bumped by `revoke_all`. A grant is recorded only while the generation
    /// its choice started in is still current. A private-key claim checks
    /// this again under the same mutex held through its vault commit.
    generation: u64,
}

/// The session's outstanding grants.
pub struct FileGrants {
    state: Mutex<State>,
    next_seq: AtomicU64,
    ttl: Duration,
}

/// A spent private-key grant awaiting its vault write. Its bytes stay native
/// and zeroize on every exit, including abandonment before the write.
pub struct PrivateKeyImport<'a> {
    grants: &'a FileGrants,
    app: &'a crate::App,
    generation: u64,
    bytes: Zeroizing<Vec<u8>>,
}

impl PrivateKeyImport<'_> {
    /// Write only if the claim has not been revoked and the caller's session
    /// gate still allows it. The revocation mutex stays held through the
    /// vault transaction's commit, not just through the generation check.
    pub fn store(self, workspace: &Id, label: &str, gate: impl FnOnce() -> bool) -> crate::Result<SecretRef> {
        let text = std::str::from_utf8(&self.bytes).map_err(|_| crate::AppError::Invalid("the file is not UTF-8 text".into()))?;
        self.app.set_secret_guarded(workspace, label, text, || {
            let state = self.grants.state.lock();
            if state.generation != self.generation || !gate() {
                return None;
            }
            Some(state)
        })
    }
}

impl Default for FileGrants {
    fn default() -> Self {
        FileGrants::new(GRANT_TTL)
    }
}

impl FileGrants {
    pub fn new(ttl: Duration) -> Self {
        FileGrants { state: Mutex::new(State { entries: HashMap::new(), generation: 0 }), next_seq: AtomicU64::new(0), ttl }
    }

    /// The current revocation generation. Take it before showing a dialog and
    /// pass it to the corresponding `grant_*_at` issuer, so that a lock while
    /// the dialog was open grants nothing.
    pub fn generation(&self) -> u64 {
        self.state.lock().generation
    }

    /// Record a file the user picked in the native open dialog for `purpose`.
    pub fn grant_read(&self, purpose: FilePurpose, picked: &Path) -> Result<FileGrant, GrantError> {
        self.grant_read_at(purpose, picked, self.generation())
    }

    /// `grant_read` for a choice that started in `generation`.
    pub fn grant_read_at(&self, purpose: FilePurpose, picked: &Path, generation: u64) -> Result<FileGrant, GrantError> {
        if purpose == FilePurpose::PemPrivateKey {
            return Err(GrantError::WrongPurpose);
        }
        self.grant_read_for(purpose, picked, generation, None)
    }

    /// Record a private-key choice for its issuing vault. The generic read
    /// issuer cannot create unbound private-key grants.
    pub fn grant_private_key(&self, app: &crate::App, picked: &Path) -> Result<FileGrant, GrantError> {
        self.grant_private_key_at(app, picked, self.generation())
    }

    /// A private-key choice whose dialog started in `generation` for `app`.
    pub fn grant_private_key_at(&self, app: &crate::App, picked: &Path, generation: u64) -> Result<FileGrant, GrantError> {
        if app.is_locked() {
            return Err(GrantError::Revoked);
        }
        self.grant_read_for(FilePurpose::PemPrivateKey, picked, generation, Some(Vault::of(app)))
    }

    fn grant_read_for(&self, purpose: FilePurpose, picked: &Path, generation: u64, vault: Option<Vault>) -> Result<FileGrant, GrantError> {
        if purpose.access() != Access::Read {
            return Err(GrantError::WrongPurpose);
        }
        if !picked.is_absolute() {
            return Err(GrantError::Invalid("the chosen file has no absolute path".into()));
        }
        let path = std::fs::canonicalize(picked).map_err(io)?;
        let Some((file, meta)) = open_regular(&path).map_err(io)? else {
            return Err(GrantError::Invalid("not a regular file".into()));
        };
        let id = file_id(&file, &meta).map_err(io)?;
        let file_name = display_name(path.file_name());
        self.insert(purpose, Target::Read { id, path }, file_name, generation, vault)
    }

    /// Record a destination the user picked in the native save dialog for
    /// `purpose`.
    pub fn grant_write(&self, purpose: FilePurpose, picked: &Path) -> Result<FileGrant, GrantError> {
        self.grant_write_at(purpose, picked, self.generation())
    }

    /// `grant_write` for a choice that started in `generation`.
    pub fn grant_write_at(&self, purpose: FilePurpose, picked: &Path, generation: u64) -> Result<FileGrant, GrantError> {
        if purpose.access() != Access::Write {
            return Err(GrantError::WrongPurpose);
        }
        if !picked.is_absolute() {
            return Err(GrantError::Invalid("the chosen destination has no absolute path".into()));
        }
        let (Some(parent), Some(name)) = (picked.parent(), picked.file_name()) else {
            return Err(GrantError::Invalid("choose a file name, not a folder".into()));
        };
        if is_reserved_export_lock_name(name) {
            return Err(GrantError::Invalid(format!(
                "'{}' is reserved for Anvil's export lock; choose another filename",
                crate::no_follow::EXPORT_LOCK_NAME
            )));
        }
        let not_folder = || GrantError::Invalid("the destination folder is not a folder".into());
        let dir = std::fs::canonicalize(parent).map_err(io)?;
        if !std::fs::metadata(&dir).map_err(io)?.is_dir() {
            return Err(not_folder());
        }
        // The folder chosen, which a write must still find at its path.
        let folder = Dir::open(&dir).map_err(io)?.ok_or_else(not_folder)?;
        if folder.entry_aliases_export_lock(name).map_err(io)? {
            return Err(GrantError::Invalid(format!(
                "'{}' is reserved for Anvil's export lock; choose another filename",
                crate::no_follow::EXPORT_LOCK_NAME
            )));
        }
        let id = folder.id().map_err(io)?;
        refuse_directory(&dir.join(name))?;
        let file_name = display_name(Some(name));
        self.insert(purpose, Target::Write { dir, id, name: name.to_owned() }, file_name, generation, None)
    }

    /// Read the file behind a readable grant issued for `purpose`. The grant
    /// stays usable until it expires or the app locks. Private-key grants are
    /// refused here and served only by one-shot vault ingestion.
    pub fn read(&self, token: &str, purpose: FilePurpose) -> Result<ReadFile, GrantError> {
        if purpose.access() != Access::Read || matches!(purpose, FilePurpose::PemPrivateKey | FilePurpose::JtlImport) {
            return Err(GrantError::WrongPurpose);
        }
        self.read_file(self.lookup(token, purpose)?, purpose)
    }

    /// Open the file behind a JTL grant for streaming, with its name. The
    /// same checks as [`FileGrants::read`] apply (still the chosen file, not
    /// reached through a link, within the purpose's size limit); the caller
    /// reads it with its own bounds.
    pub fn open_read(&self, token: &str, purpose: FilePurpose) -> Result<(File, String), GrantError> {
        if purpose != FilePurpose::JtlImport {
            return Err(GrantError::WrongPurpose);
        }
        let entry = self.lookup(token, purpose)?;
        let Target::Read { path, id } = entry.target else {
            return Err(GrantError::WrongPurpose);
        };
        if std::fs::canonicalize(&path).map_err(io)? != path {
            return Err(GrantError::Changed);
        }
        let Some((file, meta)) = open_regular(&path).map_err(io)? else {
            return Err(GrantError::Changed);
        };
        if file_id(&file, &meta).map_err(io)? != id {
            return Err(GrantError::Changed);
        }
        if meta.len() > purpose.max_read_bytes() {
            return Err(GrantError::TooLarge(size_label(purpose.max_read_bytes())));
        }
        Ok((file, entry.file_name))
    }

    /// The name chosen for a write grant (without its folder), so a command
    /// can name a file it writes beside it before writing.
    pub fn chosen_name(&self, token: &str, purpose: FilePurpose) -> Result<String, GrantError> {
        if purpose.access() != Access::Write {
            return Err(GrantError::WrongPurpose);
        }
        let entry = self.lookup(token, purpose)?;
        match entry.target {
            Target::Write { name, .. } => Ok(display_name(Some(&name))),
            Target::Read { .. } => Err(GrantError::WrongPurpose),
        }
    }

    /// The chosen destination of a write grant (its pinned folder and name),
    /// for a command that must keep several destinations apart. Never sent
    /// to the renderer.
    pub fn destination(&self, token: &str, purpose: FilePurpose) -> Result<PathBuf, GrantError> {
        match self.lookup(token, purpose)?.target {
            Target::Write { dir, name, .. } => Ok(dir.join(name)),
            Target::Read { .. } => Err(GrantError::WrongPurpose),
        }
    }

    /// [`FileGrants::write`] for a JMeter export: the test plan to the chosen
    /// file and, when given, its dataset beside it as
    /// `<chosen stem>.dataset.csv` in the same chosen folder (owner-only when
    /// it holds secrets). The sibling's name is derived here, never supplied
    /// by the renderer, and an existing sibling (which the save dialog never
    /// confirmed) is replaced only with `replace_dataset`, the user's
    /// explicit choice; nothing is written otherwise.
    pub fn write_with_dataset(
        &self,
        token: &str,
        bytes: &[u8],
        dataset: Option<(&[u8], bool)>,
        replace_dataset: bool,
    ) -> Result<usize, GrantError> {
        self.write_jmeter_export(token, bytes, dataset, replace_dataset, None).map(|(n, _)| n)
    }

    /// Stage and publish a JMeter export (plan, optional sibling dataset, and
    /// optional separate secrets file) as one coordinated operation:
    ///
    /// 1. Validates platform owner-only support and claims both grants under
    ///    one lock so an expired secrets grant fails before touching disk.
    /// 2. Stages every temporary file in its pinned folder before publishing
    ///    any destination.
    /// 3. Publishes no-clobber destinations first (secrets, then an unconfirmed
    ///    dataset) via atomic no-clobber linking before replacing the plan.
    /// 4. On any pre-publish error, cleans up all staged temporaries and
    ///    restores the grants; on an unavoidable mid-publish error, reports
    ///    which files were already published.
    pub fn write_jmeter_export(
        &self,
        plan_token: &str,
        jmx_bytes: &[u8],
        dataset: Option<(&[u8], bool)>,
        replace_dataset: bool,
        secrets: Option<(&str, &[u8])>,
    ) -> Result<(usize, Vec<String>), GrantError> {
        let plan_purpose = FilePurpose::JmeterExport;
        let secrets_purpose = FilePurpose::JmeterSecretsExport;
        if (dataset.is_some_and(|(_, owner_only)| owner_only) || secrets.is_some()) && !OWNER_ONLY_FILES {
            return Err(GrantError::Invalid(OWNER_ONLY_UNAVAILABLE.into()));
        }
        // Claim both grants atomically under one state lock so an invalid or
        // expired secrets grant fails before anything is staged or written.
        let (plan_entry, secrets_entry, generation) = {
            let mut g = self.state.lock();
            self.prune(&mut g.entries);
            let generation = g.generation;
            let plan_entry = match g.entries.get(plan_token) {
                Some(e) if e.purpose == plan_purpose => e.clone(),
                Some(_) => return Err(GrantError::WrongPurpose),
                None => return Err(GrantError::Unknown),
            };
            let secrets_entry = match secrets {
                Some((sec_tok, _)) => match g.entries.get(sec_tok) {
                    Some(e) if e.purpose == secrets_purpose => Some((sec_tok.to_owned(), e.clone())),
                    Some(_) => return Err(GrantError::WrongPurpose),
                    None => return Err(GrantError::Unknown),
                },
                None => None,
            };
            g.entries.remove(plan_token);
            if let Some((ref sec_tok, _)) = secrets_entry {
                g.entries.remove(sec_tok);
            }
            (plan_entry, secrets_entry, generation)
        };
        let restore_grants = |plan_entry: Entry, secrets_entry: Option<(String, Entry)>| {
            let mut g = self.state.lock();
            if g.generation == generation {
                self.admit(&mut g, plan_token.to_owned(), plan_entry);
                if let Some((sec_tok, sec_entry)) = secrets_entry {
                    self.admit(&mut g, sec_tok, sec_entry);
                }
            }
        };

        let Target::Write { dir: plan_dir, id: plan_id, name: plan_name } = &plan_entry.target else {
            restore_grants(plan_entry, secrets_entry);
            return Err(GrantError::WrongPurpose);
        };
        let sibling_name = dataset.map(|_| dataset_name(plan_name));
        if is_reserved_export_lock_name(plan_name)
            || sibling_name.as_deref().is_some_and(is_reserved_export_lock_name)
            || secrets_entry
                .as_ref()
                .is_some_and(|(_, e)| matches!(&e.target, Target::Write { name, .. } if is_reserved_export_lock_name(name)))
        {
            restore_grants(plan_entry, secrets_entry);
            return Err(GrantError::Invalid(format!(
                "'{}' is reserved for Anvil's export lock; choose another filename. Nothing was written",
                crate::no_follow::EXPORT_LOCK_NAME
            )));
        }

        // Early existence check for an unconfirmed sibling dataset (enforced
        // again atomically at publication via publish_no_clobber).
        if let Some(ref sibling) = sibling_name
            && !replace_dataset
            && std::fs::symlink_metadata(plan_dir.join(sibling)).is_ok()
        {
            let label = display_name(Some(sibling));
            restore_grants(plan_entry, secrets_entry);
            return Err(GrantError::Invalid(format!(
                "{label} already exists beside the chosen file; choose to replace it, or choose another name. Nothing was written"
            )));
        }

        // Open and verify pinned folder(s) and stage every file before
        // publishing any destination.
        let plan_folder = match open_pinned_write_dir(plan_dir, *plan_id) {
            Ok(f) => f,
            Err(e) => {
                restore_grants(plan_entry, secrets_entry);
                return Err(e);
            }
        };
        if !plan_folder.has_file_identity() {
            restore_grants(plan_entry, secrets_entry);
            return Err(GrantError::Io(
                "cannot verify file identities on this platform; refusing multi-file export. Nothing was written".into(),
            ));
        }
        let reliable_identity = if sibling_name.is_some() {
            match plan_folder.supports_reliable_identity() {
                Ok(v) => v,
                Err(e) => {
                    restore_grants(plan_entry, secrets_entry);
                    return Err(io(e));
                }
            }
        } else {
            false
        };
        if let Some(ref sibling) = sibling_name
            && replace_dataset
            && !reliable_identity
        {
            match plan_folder.entry_identity(sibling) {
                Ok(Some(_)) => {
                    restore_grants(plan_entry, secrets_entry);
                    return Err(GrantError::Io(
                        "cannot safely replace an existing dataset file on a filesystem without reliable file identity or atomic exclusive rename"
                            .into(),
                    ));
                }
                Ok(None) => {}
                Err(e) => {
                    restore_grants(plan_entry, secrets_entry);
                    return Err(io(e));
                }
            }
        }
        if let Err(e) = refuse_directory(&plan_dir.join(plan_name)) {
            restore_grants(plan_entry, secrets_entry);
            return Err(e);
        }
        if let Some(ref sibling) = sibling_name
            && let Err(e) = refuse_directory(&plan_dir.join(sibling))
        {
            restore_grants(plan_entry, secrets_entry);
            return Err(e);
        }
        let secrets_target = match (&secrets_entry, secrets) {
            (Some((_, se)), Some((_, sec_bytes))) => {
                let Target::Write { dir: sec_dir, id: sec_id, name: sec_name } = &se.target else {
                    restore_grants(plan_entry, secrets_entry);
                    return Err(GrantError::WrongPurpose);
                };
                if std::fs::symlink_metadata(sec_dir.join(sec_name)).is_ok() {
                    restore_grants(plan_entry, secrets_entry);
                    return Err(GrantError::Invalid(
                        "the secrets file already exists; it is never written over an existing file. Nothing was written".into(),
                    ));
                }
                let sec_folder = match open_pinned_write_dir(sec_dir, *sec_id) {
                    Ok(f) => f,
                    Err(e) => {
                        restore_grants(plan_entry, secrets_entry);
                        return Err(e);
                    }
                };
                if let Err(e) = refuse_directory(&sec_dir.join(sec_name)) {
                    restore_grants(plan_entry, secrets_entry);
                    return Err(e);
                }
                Some((sec_folder, sec_name.clone(), sec_bytes))
            }
            _ => None,
        };

        // Stage all temporary files first. Keep the dataset's live handle open
        // through settlement so its OS identity cannot be recycled before JMX
        // commit or quarantine verification.
        let (jmx_tmp, _, jmx_live) = match stage_in(&plan_folder, jmx_bytes, plan_purpose.owner_only(), false) {
            Ok(t) => t,
            Err(e) => {
                restore_grants(plan_entry, secrets_entry);
                return Err(e);
            }
        };
        drop(jmx_live);
        let dataset_tmp = match dataset {
            Some((csv, owner_only)) => match stage_in(&plan_folder, csv, owner_only, reliable_identity) {
                Ok(t) => Some(t),
                Err(e) => {
                    plan_folder.cleanup_staged(&jmx_tmp);
                    restore_grants(plan_entry, secrets_entry);
                    return Err(e);
                }
            },
            None => None,
        };
        let secrets_tmp = match &secrets_target {
            Some((sec_folder, _, sec_bytes)) => match stage_in(sec_folder, sec_bytes, true, false) {
                Ok((tmp, id, live)) => {
                    drop(live);
                    Some((tmp, id))
                }
                Err(e) => {
                    plan_folder.cleanup_staged(&jmx_tmp);
                    if let Some((dt, _, live)) = dataset_tmp {
                        drop(live);
                        plan_folder.cleanup_staged(&dt);
                    }
                    restore_grants(plan_entry, secrets_entry);
                    return Err(e);
                }
            },
            None => None,
        };

        // Publish no-clobber files first, then the plan. Track every published
        // filename and OS file identity (both staged and post-publish, so
        // filesystems such as FAT32/exFAT where rename changes file IDs stay
        // protected) so an unavoidable mid-publish error reports what landed
        // and a Unicode-normalization alias (e.g. APFS NFC/NFD) can never
        // replace a newly published sibling file.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum PublishedRole {
            Secrets,
            Dataset,
        }
        let mut published: Vec<(PublishedRole, String)> = Vec::new();
        let format_published = |items: &[(PublishedRole, String)]| items.iter().map(|(_, s)| s.as_str()).collect::<Vec<_>>().join(", ");
        let mut protected: Vec<FileId> = Vec::new();
        let cleanup_remaining = |jmx_t: Option<&crate::no_follow::StagedFile>,
                                 ds_t: Option<(crate::no_follow::StagedFile, FileId, Option<File>)>,
                                 sec_t: Option<&crate::no_follow::StagedFile>| {
            if let Some(t) = jmx_t {
                plan_folder.cleanup_staged(t);
            }
            if let Some((t, _, live)) = ds_t {
                drop(live);
                plan_folder.cleanup_staged(&t);
            }
            if let (Some((sf, _, _)), Some(t)) = (&secrets_target, sec_t) {
                sf.cleanup_staged(t);
            }
        };
        let mut sec_tmp = secrets_tmp;
        let mut ds_tmp = dataset_tmp;
        let mut jmx_t = Some(jmx_tmp);

        if let (Some((sec_folder, sec_name, _)), Some((tmp, staged_id))) = (&secrets_target, sec_tmp.take()) {
            let sec_alias = match sec_folder.entry_aliases_export_lock(sec_name) {
                Ok(true) => Some(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("secrets destination aliases reserved '{}'", crate::no_follow::EXPORT_LOCK_NAME),
                )),
                Ok(false) => None,
                Err(err) => Some(err),
            };
            let sec_res = match sec_alias {
                Some(err) => Err(err),
                None => sec_folder.publish_staged_no_clobber(&tmp, sec_name),
            };
            if let Err(err) = sec_res {
                sec_folder.cleanup_staged(&tmp);
                cleanup_remaining(jmx_t.as_ref(), ds_tmp.take(), None);
                restore_grants(plan_entry, secrets_entry);
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    return Err(GrantError::Invalid(
                        "the secrets file already exists; it is never written over an existing file. Nothing was written".into(),
                    ));
                }
                return Err(io(err));
            }
            published.push((PublishedRole::Secrets, display_name(Some(sec_name))));
            protected.push(staged_id);
            match sec_folder.entry_identity(sec_name) {
                Ok(Some((false, Some(pub_id)))) => {
                    if pub_id != staged_id {
                        protected.push(pub_id);
                    }
                }
                Ok(_) => {
                    cleanup_remaining(jmx_t.as_ref(), ds_tmp.take(), None);
                    return Err(GrantError::Io(format!(
                        "cannot verify published secrets file identity (already written: {}; the remaining files were not written)",
                        format_published(&published)
                    )));
                }
                Err(err) => {
                    cleanup_remaining(jmx_t.as_ref(), ds_tmp.take(), None);
                    return Err(GrantError::Io(format!(
                        "cannot verify published secrets file identity: {err} (already written: {}; the remaining files were not written)",
                        format_published(&published)
                    )));
                }
            }
        }

        // Serialize concurrent dataset+JMX publications targeting the same
        // directory so two replacements can never interleave and pair one
        // export's JMX with another export's dataset sidecar. Protect the lock
        // file's OS identity so no filesystem-equivalent spelling or link can
        // replace the locked inode.
        let _plan_dir_lock = if sibling_name.is_some() && ds_tmp.is_some() {
            match plan_folder.lock_exclusive() {
                Ok((lock, lock_id)) => {
                    protected.push(lock_id);
                    Some(lock)
                }
                Err(err) => {
                    cleanup_remaining(jmx_t.as_ref(), ds_tmp.take(), None);
                    if published.is_empty() {
                        restore_grants(plan_entry, secrets_entry);
                        return Err(io(err));
                    }
                    return Err(GrantError::Io(format!(
                        "{err} (already written: {}; the remaining files were not written)",
                        format_published(&published)
                    )));
                }
            }
        } else {
            None
        };

        let mut ds_backup: Option<crate::no_follow::ExistingBackup> = None;
        let mut ds_owned_handle: Option<File> = None;
        let mut ds_pending_meta: Option<crate::no_follow::PendingMetadata> = None;
        if let (Some(sibling), Some((mut tmp, staged_id, ds_live))) = (sibling_name.as_ref(), ds_tmp.take()) {
            let target_blocked = match plan_folder.entry_identity(sibling) {
                Ok(Some((true, _))) => {
                    Some(std::io::Error::new(std::io::ErrorKind::InvalidInput, "dataset destination is a symbolic link"))
                }
                Ok(Some((false, Some(id)))) if protected.contains(&id) => Some(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "dataset destination aliases a protected sibling or lock file",
                )),
                Ok(Some((false, None))) => Some(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "cannot verify dataset destination identity on a platform without file identities",
                )),
                Ok(_) => match plan_folder.entry_aliases_export_lock(sibling) {
                    Ok(true) => Some(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("dataset destination aliases reserved '{}'", crate::no_follow::EXPORT_LOCK_NAME),
                    )),
                    Ok(false) => None,
                    Err(err) => Some(err),
                },
                Err(err) => Some(err),
            };
            let mut abort_recovery = String::new();
            let res = if let Some(err) = target_blocked {
                Err(err)
            } else if replace_dataset && reliable_identity {
                match plan_folder.backup_existing_regular(sibling) {
                    Ok(backup) => {
                        ds_backup = backup;
                        // `backup_existing_regular` atomically vacates any
                        // existing destination first, so always publish with
                        // no-clobber to ensure a concurrently installed file is
                        // never overwritten.
                        let r = plan_folder.publish_staged_no_clobber(&tmp, sibling);
                        if r.is_err()
                            && let Some(backup) = ds_backup.take()
                            && let Err((backup_name, restore_err)) = plan_folder.abort_backup(backup, sibling)
                        {
                            abort_recovery = format!(
                                "; could not restore moved dataset backup ({restore_err}), previous dataset backup preserved at {}",
                                display_name(Some(&backup_name))
                            );
                        }
                        r
                    }
                    Err(err) => Err(err),
                }
            } else {
                plan_folder.publish_staged_no_clobber(&tmp, sibling)
            };
            if let Err(err) = res {
                drop(ds_live);
                plan_folder.cleanup_staged(&tmp);
                cleanup_remaining(jmx_t.as_ref(), None, None);
                if published.is_empty() && abort_recovery.is_empty() {
                    restore_grants(plan_entry, secrets_entry);
                    if !replace_dataset && err.kind() == std::io::ErrorKind::AlreadyExists {
                        let label = display_name(Some(sibling));
                        return Err(GrantError::Invalid(format!(
                            "{label} already exists beside the chosen file; choose to replace it, or choose another name. Nothing was written"
                        )));
                    }
                    return Err(io(err));
                }
                if published.is_empty() {
                    return Err(GrantError::Io(format!("{err}{abort_recovery}")));
                }
                return Err(GrantError::Io(format!(
                    "{err} (already written: {}; the remaining files were not written{abort_recovery})",
                    format_published(&published)
                )));
            }
            ds_pending_meta = tmp.take_pending_metadata();
            published.push((PublishedRole::Dataset, display_name(Some(sibling))));
            protected.push(staged_id);
            let identity_res = {
                let mut attempt = 0;
                loop {
                    match plan_folder.entry_identity(sibling) {
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted && attempt < 3 => {
                            attempt += 1;
                        }
                        res => break res,
                    }
                }
            };
            match identity_res {
                Ok(Some((false, Some(pub_id)))) => {
                    let live_matches =
                        ds_live.as_ref().and_then(|h| h.metadata().and_then(|m| file_id(h, &m)).ok()).is_some_and(|lid| lid == pub_id);
                    if live_matches {
                        ds_owned_handle = ds_live;
                    } else {
                        drop(ds_live);
                        if pub_id != staged_id {
                            protected.push(pub_id);
                        }
                    }
                }
                Ok(_) => {
                    drop(ds_live);
                    cleanup_remaining(jmx_t.as_ref(), None, None);
                    published.retain(|(role, _)| *role != PublishedRole::Dataset);
                    // Ownership of `sibling` could not be verified (entry is
                    // missing or replaced by a symlink), so do not unlink or
                    // overwrite it; preserve any backup for recovery.
                    let mut recovery = ds_backup
                        .take()
                        .map(|b| format!("; previous dataset backup preserved at {}", display_name(Some(b.name()))))
                        .unwrap_or_default();
                    if let Some(meta) = ds_pending_meta.take()
                        && let Err(merr) = plan_folder.finalize_metadata(meta)
                    {
                        recovery.push_str(&format!("; could not finalize dataset permissions/ACL ({merr})"));
                    }
                    if published.is_empty() {
                        return Err(GrantError::Io(format!(
                            "cannot verify published dataset file identity: entry is missing or changed (the remaining files were not written{recovery})"
                        )));
                    }
                    return Err(GrantError::Io(format!(
                        "cannot verify published dataset file identity: entry is missing or changed (already written: {}; the remaining files were not written{recovery})",
                        format_published(&published)
                    )));
                }
                Err(err) => {
                    cleanup_remaining(jmx_t.as_ref(), None, None);
                    let mut recovery = String::new();
                    if let Some(live_handle) = ds_live {
                        match plan_folder.rollback_owned(sibling, live_handle, ds_backup.take()) {
                            #[cfg(any(unix, windows))]
                            crate::no_follow::RollbackOutcome::Restored { quarantine_left } => {
                                published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                if let Some((q_name, q_err)) = quarantine_left {
                                    recovery.push_str(&format!(
                                        "; quarantined dataset copy could not be removed ({q_err}), left at {}",
                                        display_name(Some(&q_name))
                                    ));
                                }
                            }
                            crate::no_follow::RollbackOutcome::Skipped { backup_name, quarantine_left } => {
                                published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                recovery.push_str(
                                    "; dataset rollback was skipped (entry missing, changed concurrently, or could not be quarantined)",
                                );
                                if let Some(name) = backup_name {
                                    recovery.push_str(&format!(", previous dataset backup preserved at {}", display_name(Some(&name))));
                                }
                                if let Some((q_name, q_err)) = quarantine_left {
                                    recovery.push_str(&format!(
                                        "; concurrent dataset entry could not be returned from quarantine ({q_err}), preserved at {}",
                                        display_name(Some(&q_name))
                                    ));
                                }
                                if let Some(meta) = ds_pending_meta.take()
                                    && let Err(merr) = plan_folder.finalize_metadata(meta)
                                {
                                    recovery.push_str(&format!("; could not finalize dataset permissions/ACL ({merr})"));
                                }
                            }
                            #[cfg(any(unix, windows))]
                            crate::no_follow::RollbackOutcome::Failed { backup_name, err: restore_err, quarantine_left } => {
                                published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                recovery.push_str(&format!(
                                    "; dataset rollback failed ({restore_err}), previous dataset backup preserved at {}",
                                    display_name(Some(&backup_name))
                                ));
                                if let Some((q_name, q_err)) = quarantine_left {
                                    recovery.push_str(&format!(
                                        "; quarantined dataset copy could not be removed ({q_err}), left at {}",
                                        display_name(Some(&q_name))
                                    ));
                                }
                            }
                        }
                    } else {
                        if let Some(b) = ds_backup.take() {
                            recovery.push_str(&format!("; previous dataset backup preserved at {}", display_name(Some(b.name()))));
                        }
                        if let Some(meta) = ds_pending_meta.take()
                            && let Err(merr) = plan_folder.finalize_metadata(meta)
                        {
                            recovery.push_str(&format!("; could not finalize dataset permissions/ACL ({merr})"));
                        }
                    }
                    if published.is_empty() && recovery.is_empty() {
                        return Err(GrantError::Io(format!("cannot verify published dataset file identity: {err} (nothing was written)")));
                    }
                    if published.is_empty() {
                        return Err(GrantError::Io(format!(
                            "cannot verify published dataset file identity: {err} (the remaining files were not written{recovery})"
                        )));
                    }
                    return Err(GrantError::Io(format!(
                        "cannot verify published dataset file identity: {err} (already written: {}; the remaining files were not written{recovery})",
                        format_published(&published)
                    )));
                }
            }
        }

        let mut jmx_pending_meta: Option<crate::no_follow::PendingMetadata> = None;
        if let Some(mut tmp) = jmx_t.take() {
            // Before committing the JMX, verify the live dataset object we
            // published is still installed at `sibling` (when reliable identity
            // is available) so we never pair our JMX with a concurrently
            // replaced dataset.
            if let Some(ref sibling) = sibling_name
                && reliable_identity
            {
                let verify_res = match ds_owned_handle.as_ref() {
                    Some(h) => {
                        let mut attempt = 0;
                        loop {
                            match plan_folder.verify_live_entry(sibling, h) {
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted && attempt < 3 => {
                                    attempt += 1;
                                }
                                res => break res,
                            }
                        }
                    }
                    None => Ok(false),
                };
                match verify_res {
                    Ok(true) => {}
                    Ok(false) => {
                        plan_folder.cleanup_staged(&tmp);
                        drop(ds_owned_handle);
                        published.retain(|(role, _)| *role != PublishedRole::Dataset);
                        let mut recovery = ds_backup
                            .take()
                            .map(|b| format!("; previous dataset backup preserved at {}", display_name(Some(b.name()))))
                            .unwrap_or_default();
                        if let Some(meta) = ds_pending_meta.take()
                            && let Err(merr) = plan_folder.finalize_metadata(meta)
                        {
                            recovery.push_str(&format!("; could not finalize dataset permissions/ACL ({merr})"));
                        }
                        if published.is_empty() {
                            return Err(GrantError::Io(format!(
                                "published dataset entry is missing or changed concurrently before test plan commit (the test plan was not written{recovery})"
                            )));
                        }
                        return Err(GrantError::Io(format!(
                            "published dataset entry is missing or changed concurrently before test plan commit (already written: {}; the test plan was not written{recovery})",
                            format_published(&published)
                        )));
                    }
                    Err(verify_err) => {
                        plan_folder.cleanup_staged(&tmp);
                        let mut recovery = String::new();
                        if let Some(live_handle) = ds_owned_handle.take() {
                            match plan_folder.rollback_owned(sibling, live_handle, ds_backup.take()) {
                                #[cfg(any(unix, windows))]
                                crate::no_follow::RollbackOutcome::Restored { quarantine_left } => {
                                    published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                    if let Some((q_name, q_err)) = quarantine_left {
                                        recovery.push_str(&format!(
                                            "; quarantined dataset copy could not be removed ({q_err}), left at {}",
                                            display_name(Some(&q_name))
                                        ));
                                    }
                                }
                                crate::no_follow::RollbackOutcome::Skipped { backup_name, quarantine_left } => {
                                    published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                    recovery.push_str(
                                        "; dataset rollback was skipped (entry missing, changed concurrently, or could not be quarantined)",
                                    );
                                    if let Some(name) = backup_name {
                                        recovery.push_str(&format!(", previous dataset backup preserved at {}", display_name(Some(&name))));
                                    }
                                    if let Some((q_name, q_err)) = quarantine_left {
                                        recovery.push_str(&format!(
                                            "; concurrent dataset entry could not be returned from quarantine ({q_err}), preserved at {}",
                                            display_name(Some(&q_name))
                                        ));
                                    }
                                    if let Some(meta) = ds_pending_meta.take()
                                        && let Err(merr) = plan_folder.finalize_metadata(meta)
                                    {
                                        recovery.push_str(&format!("; could not finalize dataset permissions/ACL ({merr})"));
                                    }
                                }
                                #[cfg(any(unix, windows))]
                                crate::no_follow::RollbackOutcome::Failed { backup_name, err: restore_err, quarantine_left } => {
                                    published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                    recovery = format!(
                                        "; dataset rollback failed ({restore_err}), previous dataset backup preserved at {}",
                                        display_name(Some(&backup_name))
                                    );
                                    if let Some((q_name, q_err)) = quarantine_left {
                                        recovery.push_str(&format!(
                                            "; quarantined dataset copy could not be removed ({q_err}), left at {}",
                                            display_name(Some(&q_name))
                                        ));
                                    }
                                }
                            }
                        }
                        if published.is_empty() && recovery.is_empty() {
                            restore_grants(plan_entry, secrets_entry);
                            return Err(io(verify_err));
                        }
                        if published.is_empty() {
                            return Err(GrantError::Io(format!(
                                "could not verify published dataset entry before test plan commit: {verify_err} (the test plan was not written{recovery})"
                            )));
                        }
                        return Err(GrantError::Io(format!(
                            "could not verify published dataset entry before test plan commit: {verify_err} (already written: {}; the test plan was not written{recovery})",
                            format_published(&published)
                        )));
                    }
                }
            }
            let target_blocked = match plan_folder.entry_identity(plan_name) {
                Ok(Some((true, _))) => Some(std::io::Error::new(std::io::ErrorKind::InvalidInput, "plan destination is a symbolic link")),
                Ok(Some((false, Some(id)))) if protected.contains(&id) => {
                    Some(std::io::Error::new(std::io::ErrorKind::InvalidInput, "plan destination aliases a protected sibling or lock file"))
                }
                Ok(Some((false, None))) => Some(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "cannot verify plan destination identity on a platform without file identities",
                )),
                Ok(_) => match plan_folder.entry_aliases_export_lock(plan_name) {
                    Ok(true) => Some(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("plan destination aliases reserved '{}'", crate::no_follow::EXPORT_LOCK_NAME),
                    )),
                    Ok(false) => None,
                    Err(err) => Some(err),
                },
                Err(err) => Some(err),
            };
            let res = match target_blocked {
                Some(err) => Err(err),
                None => plan_folder.rename_staged(&tmp, plan_name),
            };
            if let Err(err) = res {
                plan_folder.cleanup_staged(&tmp);
                // Roll back the companion dataset sidecar ONLY when ownership is
                // verified against our live staged handle through atomic
                // quarantine; preserve any backup and report recovery paths
                // otherwise. Note that `ds_pending_meta` has not yet been
                // applied so a macOS file-inheritable `DELETE` denial ACE
                // cannot block rollback.
                let mut recovery = String::new();
                if let Some(ref sibling) = sibling_name {
                    if let Some(live_handle) = ds_owned_handle.take() {
                        match plan_folder.rollback_owned(sibling, live_handle, ds_backup.take()) {
                            #[cfg(any(unix, windows))]
                            crate::no_follow::RollbackOutcome::Restored { quarantine_left } => {
                                published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                if let Some((q_name, q_err)) = quarantine_left {
                                    recovery.push_str(&format!(
                                        "; quarantined dataset copy could not be removed ({q_err}), left at {}",
                                        display_name(Some(&q_name))
                                    ));
                                }
                            }
                            crate::no_follow::RollbackOutcome::Skipped { backup_name, quarantine_left } => {
                                published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                recovery.push_str(
                                    "; dataset rollback was skipped (entry missing, changed concurrently, or could not be quarantined)",
                                );
                                if let Some(name) = backup_name {
                                    recovery.push_str(&format!(", previous dataset backup preserved at {}", display_name(Some(&name))));
                                }
                                if let Some((q_name, q_err)) = quarantine_left {
                                    recovery.push_str(&format!(
                                        "; concurrent dataset entry could not be returned from quarantine ({q_err}), preserved at {}",
                                        display_name(Some(&q_name))
                                    ));
                                }
                                // Rollback may have been skipped before moving our
                                // dataset file (e.g. quarantine failed); settle
                                // its deferred mode/ACL through our own retained
                                // descriptor so it is never left at `0600`.
                                if let Some(meta) = ds_pending_meta.take()
                                    && let Err(merr) = plan_folder.finalize_metadata(meta)
                                {
                                    recovery.push_str(&format!("; could not finalize dataset permissions/ACL ({merr})"));
                                }
                            }
                            #[cfg(any(unix, windows))]
                            crate::no_follow::RollbackOutcome::Failed { backup_name, err: restore_err, quarantine_left } => {
                                published.retain(|(role, _)| *role != PublishedRole::Dataset);
                                recovery = format!(
                                    "; dataset rollback failed ({restore_err}), previous dataset backup preserved at {}",
                                    display_name(Some(&backup_name))
                                );
                                if let Some((q_name, q_err)) = quarantine_left {
                                    recovery.push_str(&format!(
                                        "; quarantined dataset copy could not be removed ({q_err}), left at {}",
                                        display_name(Some(&q_name))
                                    ));
                                }
                            }
                        }
                    } else {
                        if let Some(backup) = ds_backup.take() {
                            recovery = format!(
                                "; published dataset ownership could not be verified against the live staged file so rollback was skipped, previous dataset backup preserved at {}",
                                display_name(Some(backup.name()))
                            );
                        }
                        if let Some(meta) = ds_pending_meta.take()
                            && let Err(merr) = plan_folder.finalize_metadata(meta)
                        {
                            recovery.push_str(&format!("; could not finalize dataset permissions/ACL ({merr})"));
                        }
                    }
                }
                if published.is_empty() && recovery.is_empty() {
                    restore_grants(plan_entry, secrets_entry);
                    return Err(io(err));
                }
                if published.is_empty() {
                    return Err(GrantError::Io(format!("{err} (the test plan was not written{recovery})")));
                }
                return Err(GrantError::Io(format!(
                    "{err} (already written: {}; the test plan was not written{recovery})",
                    format_published(&published)
                )));
            }
            jmx_pending_meta = tmp.take_pending_metadata();
        }

        let mut written = vec![display_name(Some(plan_name))];
        if let Some(ref sibling) = sibling_name {
            written.push(display_name(Some(sibling)));
        }
        if let Some((_, sec_name, _)) = &secrets_target {
            written.push(display_name(Some(sec_name)));
        }

        // Now that JMX has landed, discard any replaced dataset backup and
        // apply deferred non-secret mode/ACL metadata to the settled outputs.
        // Never roll back the dataset after JMX publication; surface any
        // post-publish failure together with all already-written files.
        let mut post_errors: Vec<String> = Vec::new();
        if let Some(backup) = ds_backup.take()
            && let Err((backup_name, err)) = plan_folder.discard_backup(backup)
        {
            post_errors
                .push(format!("could not remove replaced dataset backup ({err}), backup left at {}", display_name(Some(&backup_name))));
        }
        drop(ds_owned_handle);
        if let Some(meta) = ds_pending_meta.take()
            && let Err(err) = plan_folder.finalize_metadata(meta)
        {
            post_errors.push(format!("could not apply final permissions/ACL to {}: {err}", display_name(sibling_name.as_deref())));
        }
        if let Some(meta) = jmx_pending_meta.take()
            && let Err(err) = plan_folder.finalize_metadata(meta)
        {
            post_errors.push(format!("could not apply final permissions/ACL to {}: {err}", display_name(Some(plan_name))));
        }
        if !post_errors.is_empty() {
            return Err(GrantError::Io(format!("{} (already written: {})", post_errors.join("; "), written.join(", "))));
        }
        let total = jmx_bytes.len() + dataset.map_or(0, |(csv, _)| csv.len()) + secrets.map_or(0, |(_, s)| s.len());
        Ok((total, written))
    }

    /// [`FileGrants::read`], deciding from the start of the file how much of
    /// it may be read before the rest is: `limit` gets its first `prefix`
    /// bytes (all of them when the file is shorter) and its size, and
    /// returns the largest size accepted for this file, or why it is refused.
    /// The purpose's own limit still applies.
    pub fn read_checked(
        &self,
        token: &str,
        purpose: FilePurpose,
        prefix: usize,
        limit: impl FnOnce(&[u8], u64) -> Result<u64, String>,
    ) -> Result<ReadFile, GrantError> {
        if purpose.access() != Access::Read || matches!(purpose, FilePurpose::PemPrivateKey | FilePurpose::JtlImport) {
            return Err(GrantError::WrongPurpose);
        }
        self.read_file_checked(self.lookup(token, purpose)?, purpose, prefix, limit)
    }

    /// Consume a private-key selection and store it in the workspace vault.
    /// The purpose and disposition are fixed here, not supplied by a renderer.
    /// A failed ingestion also spends the grant; a retry needs a fresh choice.
    pub fn import_private_key(&self, app: &crate::App, token: &str, workspace: &Id, label: &str) -> crate::Result<SecretRef> {
        self.claim_private_key(app, token)?.store(workspace, label, || true)
    }

    /// Spend the grant before reading, retaining its issuing vault and claim
    /// generation through the later atomic write. There is no bytes/text
    /// accessor on the returned claim.
    pub fn claim_private_key<'a>(&'a self, app: &'a crate::App, token: &str) -> crate::Result<PrivateKeyImport<'a>> {
        // Taking the grant under its mutex prevents concurrent ingestion or
        // reuse, including after a read or vault write fails.
        let (entry, generation) = self.take(token, FilePurpose::PemPrivateKey).map_err(|err| crate::AppError::Invalid(err.to_string()))?;
        if entry.vault.as_ref() != Some(&Vault::of(app)) {
            return Err(crate::AppError::Invalid("the file selection belongs to a different vault; choose the file again".into()));
        }
        let file = self.read_file(entry, FilePurpose::PemPrivateKey).map_err(|err| crate::AppError::Invalid(err.to_string()))?;
        Ok(PrivateKeyImport { grants: self, app, generation, bytes: Zeroizing::new(file.bytes) })
    }

    fn read_file(&self, entry: Entry, purpose: FilePurpose) -> Result<ReadFile, GrantError> {
        self.read_file_checked(entry, purpose, 0, |_, _| Ok(u64::MAX))
    }

    fn read_file_checked(
        &self,
        entry: Entry,
        purpose: FilePurpose,
        prefix: usize,
        limit: impl FnOnce(&[u8], u64) -> Result<u64, String>,
    ) -> Result<ReadFile, GrantError> {
        let Target::Read { path, id } = entry.target else {
            return Err(GrantError::WrongPurpose);
        };
        // A folder on the path (or the file itself) swapped for a link now
        // resolves somewhere else.
        if std::fs::canonicalize(&path).map_err(io)? != path {
            return Err(GrantError::Changed);
        }
        let Some((file, meta)) = open_regular(&path).map_err(io)? else {
            return Err(GrantError::Changed);
        };
        if file_id(&file, &meta).map_err(io)? != id {
            return Err(GrantError::Changed);
        }
        let mut max = purpose.max_read_bytes();
        if meta.len() > max {
            return Err(GrantError::TooLarge(size_label(max)));
        }
        let mut bytes = Vec::new();
        // The start first: what it says can refuse the file before the rest is read.
        (&file).take(prefix as u64).read_to_end(&mut bytes).map_err(io)?;
        max = max.min(limit(&bytes, meta.len()).map_err(GrantError::Invalid)?);
        if meta.len() > max {
            return Err(GrantError::TooLarge(size_label(max)));
        }
        bytes.reserve(meta.len().saturating_sub(bytes.len() as u64) as usize);
        // Bounded even if the file grows while it is read.
        file.take((max + 1).saturating_sub(bytes.len() as u64)).read_to_end(&mut bytes).map_err(io)?;
        if bytes.len() as u64 > max {
            return Err(GrantError::TooLarge(size_label(max)));
        }
        if purpose == FilePurpose::PemCertificate {
            let selected = Zeroizing::new(bytes);
            bytes = certificate_pem(&selected)?.into_bytes();
        }
        Ok(ReadFile { bytes, file_name: entry.file_name })
    }

    /// Replace the destination behind a write grant issued for `purpose` with
    /// `bytes`. The grant is spent when the write succeeds; after a failure it
    /// stays usable for a retry, unless the app locked in the meantime.
    pub fn write(&self, token: &str, purpose: FilePurpose, bytes: &[u8]) -> Result<usize, GrantError> {
        if purpose.access() != Access::Write {
            return Err(GrantError::WrongPurpose);
        }
        if purpose == FilePurpose::JmeterSecretsExport && !OWNER_ONLY_FILES {
            return Err(GrantError::Invalid(OWNER_ONLY_UNAVAILABLE.into()));
        }
        let (entry, generation) = self.take(token, purpose)?;
        let result = write_target(&entry.target, bytes, purpose.owner_only());
        if result.is_err() {
            let mut g = self.state.lock();
            if g.generation == generation {
                self.admit(&mut g, token.to_owned(), entry);
            }
        }
        result.map(|()| bytes.len())
    }

    /// Drop every grant (on lock); choices still in progress grant nothing.
    pub fn revoke_all(&self) {
        let mut g = self.state.lock();
        g.entries.clear();
        g.generation = g.generation.wrapping_add(1);
    }

    /// Outstanding, unexpired grants.
    pub fn len(&self) -> usize {
        let mut g = self.state.lock();
        self.prune(&mut g.entries);
        g.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn insert(
        &self,
        purpose: FilePurpose,
        target: Target,
        file_name: String,
        generation: u64,
        vault: Option<Vault>,
    ) -> Result<FileGrant, GrantError> {
        let token = format!("fg-{}", uuid::Uuid::new_v4().simple());
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let mut g = self.state.lock();
        if g.generation != generation {
            return Err(GrantError::Revoked);
        }
        let entry = Entry { purpose, vault, target, file_name: file_name.clone(), issued: Instant::now(), seq };
        self.admit(&mut g, token.clone(), entry);
        Ok(FileGrant { token, file_name, path: None })
    }

    /// Add a grant, dropping the oldest ones beyond `MAX_GRANTS`.
    fn admit(&self, g: &mut State, token: String, entry: Entry) {
        self.prune(&mut g.entries);
        g.entries.insert(token, entry);
        while g.entries.len() > MAX_GRANTS {
            let Some(oldest) = g.entries.iter().min_by_key(|(_, e)| e.seq).map(|(k, _)| k.clone()) else { break };
            g.entries.remove(&oldest);
        }
    }

    fn prune(&self, entries: &mut HashMap<String, Entry>) {
        entries.retain(|_, e| e.issued.elapsed() < self.ttl);
    }

    fn lookup(&self, token: &str, purpose: FilePurpose) -> Result<Entry, GrantError> {
        let mut g = self.state.lock();
        self.prune(&mut g.entries);
        let entry = g.entries.get(token).cloned().ok_or(GrantError::Unknown)?;
        if entry.purpose != purpose {
            // Presenting a grant to the wrong command revokes it.
            g.entries.remove(token);
            return Err(GrantError::WrongPurpose);
        }
        Ok(entry)
    }

    /// Remove a grant for use, with the generation it was taken in.
    fn take(&self, token: &str, purpose: FilePurpose) -> Result<(Entry, u64), GrantError> {
        let mut g = self.state.lock();
        self.prune(&mut g.entries);
        let entry = g.entries.remove(token).ok_or(GrantError::Unknown)?;
        if entry.purpose != purpose {
            return Err(GrantError::WrongPurpose);
        }
        Ok((entry, g.generation))
    }
}

/// Return only complete certificate blocks, never comments or other PEM
/// material. Validate the DER as certificates too: changing a private key's
/// PEM label to CERTIFICATE must not make it readable by the renderer.
fn certificate_pem(bytes: &[u8]) -> Result<String, GrantError> {
    let invalid = || GrantError::Invalid("choose a certificate-only PEM file; private keys stay in the vault".into());
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut pem = String::new();
    let mut in_certificate = false;
    let mut certificates = 0;
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        match line {
            "-----BEGIN CERTIFICATE-----" if !in_certificate => {
                in_certificate = true;
            }
            "-----END CERTIFICATE-----" if in_certificate => {
                in_certificate = false;
                certificates += 1;
                pem.push_str(line);
                pem.push('\n');
                continue;
            }
            _ if line.contains("-----BEGIN") || line.contains("-----END") => return Err(invalid()),
            _ if !in_certificate => continue,
            _ => {}
        }
        pem.push_str(line);
        pem.push('\n');
    }
    if in_certificate || certificates == 0 {
        return Err(invalid());
    }
    // Reuse the transport's certificate DER validation without system roots,
    // a client identity, or any network access. Do not expose parser errors
    // that could quote untrusted file contents.
    let settings = anvil_transport::tls::TlsSettings { extra_roots_pem: vec![pem.clone()], ..Default::default() };
    anvil_transport::tls::prepare(&settings).map_err(|_| invalid())?;
    Ok(pem)
}

/// Open the absolute, canonical `path` for reading if it is a regular file;
/// `None` when it is not, a link included. Callers canonicalize `path` just
/// before, so a link at it or at a folder on it was swapped in since: it is
/// opened without following one (`crate::no_follow`). A FIFO or device found
/// at the path never blocks the open, even one swapped in just before it, and
/// the opened handle is checked. The path is checked first as a cheap filter.
pub(crate) fn open_regular(path: &Path) -> std::io::Result<Option<(File, Metadata)>> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Ok(None);
    }
    crate::no_follow::open_regular(path)
}

/// Open `path` for reading if it leads to a regular file; `None` when it does
/// not. For a path named on the command line (`anvil import`), not a grant:
/// links are followed as for any path a user types (there is no selection
/// made earlier for a swapped-in link to redirect, and system paths such as
/// macOS's `/tmp` are links). A FIFO or device never blocks the open, even
/// one swapped in after a check of the path: on Unix it is opened
/// non-blocking (which does not change how a regular file reads) and never as
/// a controlling terminal, and the opened handle is checked.
pub fn open_regular_file(path: &Path) -> std::io::Result<Option<(File, Metadata)>> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        File::from(rustix::fs::open(path, flags, Mode::empty())?)
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    // The check that counts is on the opened handle.
    let meta = file.metadata()?;
    Ok(meta.is_file().then_some((file, meta)))
}

fn eq_filename(a: &OsStr, b: &OsStr) -> bool {
    if cfg!(any(windows, target_os = "macos")) { a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()) } else { a == b }
}

/// Unicode default-ignorable and HFS+ TN1150 ignorable characters stripped
/// during filesystem-equivalent filename comparison (macOS HFS+/APFS, Windows).
fn is_fs_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Whether `name` matches Anvil's reserved export directory lock filename or
/// any filesystem-equivalent spelling of it (Unicode/ASCII case folding such as
/// Kelvin sign `K` -> `k`, HFS+/Unicode default-ignorable characters, and
/// Windows trailing dots/spaces or NTFS alternate data streams).
pub fn is_reserved_export_lock_name(name: &OsStr) -> bool {
    let text = name.to_string_lossy();
    let base = if cfg!(windows) { text.split(':').next().unwrap_or("").trim_end_matches(['.', ' ']) } else { text.as_ref() };
    let mut folded = String::with_capacity(base.len());
    for ch in base.chars() {
        if is_fs_ignorable(ch) {
            continue;
        }
        match ch {
            '\u{0130}' | '\u{0131}' => folded.push('i'),
            '\u{017F}' => folded.push('s'),
            '\u{212A}' => folded.push('k'),
            other => {
                for lc in other.to_lowercase() {
                    if !is_fs_ignorable(lc) {
                        folded.push(lc);
                    }
                }
            }
        }
    }
    folded == crate::no_follow::EXPORT_LOCK_NAME
}

/// An opaque OS file identity (device + inode on Unix, volume serial + file
/// index on Windows) for checking whether two paths alias the same file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedFileId(FileId);

/// Return the OS file identity of an already-opened file handle.
pub fn opened_file_id(file: &File, meta: &Metadata) -> std::io::Result<PinnedFileId> {
    file_id(file, meta).map(PinnedFileId)
}

/// The OS file identity of an open regular file, whatever it was opened for;
/// `None` for a device, a pipe or a folder.
pub fn regular_file_id(file: &File) -> std::io::Result<Option<PinnedFileId>> {
    // The metadata of a pipe or console handle cannot be read on Windows.
    #[cfg(windows)]
    if !winapi_util::file::typ(file)?.is_disk() {
        return Ok(None);
    }
    let meta = file.metadata()?;
    if meta.is_file() { opened_file_id(file, &meta).map(Some) } else { Ok(None) }
}

/// An output destination whose parent folder is pinned via [`Dir`],
/// so retargeting a parent symlink after validation cannot redirect the final
/// atomic publish.
pub struct PinnedOutput {
    dir: Dir,
    dir_id: FileId,
    name: OsString,
}

impl PinnedOutput {
    /// Pin `path`'s parent directory without following links, then validate
    /// relative to the pinned directory that `path`'s leaf is not a symlink.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let name = path
            .file_name()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "destination has no file name"))?
            .to_os_string();
        if is_reserved_export_lock_name(&name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("'{}' is reserved for Anvil's export lock; choose another filename", crate::no_follow::EXPORT_LOCK_NAME),
            ));
        }
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let canon_parent = std::fs::canonicalize(parent)?;
        let dir = Dir::open(&canon_parent)?.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "destination parent is a symbolic link or not a directory")
        })?;
        if !dir.has_file_identity() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "cannot verify file identities on this platform; refusing guarded output",
            ));
        }
        if dir.entry_aliases_export_lock(&name)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("destination aliases reserved '{}'; choose another filename", crate::no_follow::EXPORT_LOCK_NAME),
            ));
        }
        if matches!(dir.entry_identity(&name)?, Some((true, _))) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "destination is a symbolic link; refusing to write through or replace a symlink",
            ));
        }
        let dir_id = dir.id()?;
        Ok(Self { dir, dir_id, name })
    }

    /// Whether this pinned destination aliases an already-opened input file
    /// (same directory entry, symlink target, or hard link), using no-follow
    /// metadata lookup that does not require read access to the target.
    pub fn aliases_file(&self, file: &File, meta: &Metadata, file_path: &Path) -> std::io::Result<bool> {
        let canon = std::fs::canonicalize(file_path).ok();
        let same_entry = canon
            .as_deref()
            .and_then(|p| p.parent().zip(p.file_name()))
            .and_then(|(parent, name)| Dir::open(parent).ok().flatten().and_then(|d| d.id().ok()).map(|id| (id, name)))
            .is_some_and(|(id, name)| id == self.dir_id && eq_filename(name, &self.name));
        if same_entry {
            return Ok(true);
        }
        if let Some((false, Some(existing_id))) = self.dir.entry_identity(&self.name)? {
            return Ok(existing_id == file_id(file, meta)?);
        }
        Ok(false)
    }

    /// Whether two pinned destinations target the same directory entry (or
    /// existing file inode when both already exist).
    pub fn aliases_output(&self, other: &Self) -> std::io::Result<bool> {
        if self.dir_id == other.dir_id && eq_filename(&self.name, &other.name) {
            return Ok(true);
        }
        if let (Some((false, Some(aid))), Some((false, Some(bid)))) =
            (self.dir.entry_identity(&self.name)?, other.dir.entry_identity(&other.name)?)
        {
            return Ok(aid == bid);
        }
        Ok(false)
    }

    /// Stage `bytes` into a new temporary file inside the pinned directory,
    /// returning a [`StagedPinnedOutput`] that cleans up on drop unless
    /// published via [`StagedPinnedOutput::publish_guarded`]. When
    /// `keep_live_handle` is true and the filesystem supports reliable
    /// identity, keeps a handle to the staged file object open through
    /// settlement so its OS identity cannot be recycled before verification.
    pub fn stage(&self, bytes: &[u8], owner_only: bool) -> std::io::Result<StagedPinnedOutput<'_>> {
        self.stage_with_options(bytes, owner_only, false)
    }

    /// Like [`PinnedOutput::stage`], keeping a live OS handle open when
    /// `keep_live` is true (from the caller's preflight
    /// [`Self::supports_reliable_identity`] check) so dataset ownership can be
    /// verified against the live file object through JMX commit or rollback,
    /// surfacing any handle-pinning failure before publication.
    pub fn stage_owned(&self, bytes: &[u8], owner_only: bool, keep_live: bool) -> std::io::Result<StagedPinnedOutput<'_>> {
        self.stage_with_options(bytes, owner_only, keep_live)
    }

    fn stage_with_options(&self, bytes: &[u8], owner_only: bool, keep_live: bool) -> std::io::Result<StagedPinnedOutput<'_>> {
        if owner_only && !OWNER_ONLY_FILES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "secret output is written only where an owner-only file can be created (macOS and Linux)",
            ));
        }
        let (mut f, tmp) = self.dir.stage_new(owner_only)?;
        let stage = (|| -> std::io::Result<(FileId, Option<File>)> {
            std::io::Write::write_all(&mut f, bytes)?;
            f.sync_all()?;
            let meta = f.metadata()?;
            let id = file_id(&f, &meta)?;
            if keep_live {
                let live = self.dir.staged_keepalive(&tmp, f)?;
                Ok((id, Some(live)))
            } else {
                drop(f);
                Ok((id, None))
            }
        })();
        match stage {
            Ok((staged_id, live_handle)) => Ok(StagedPinnedOutput { output: self, tmp, staged_id, live_handle, published: false }),
            Err(err) => {
                self.dir.cleanup_staged(&tmp);
                Err(err)
            }
        }
    }

    /// Whether this pinned destination currently has any entry (file, link, or
    /// folder) inside its pinned directory, checked without following links.
    pub fn entry_exists(&self) -> std::io::Result<bool> {
        Ok(self.dir.entry_identity(&self.name)?.is_some())
    }

    /// Whether this pinned destination's directory sits on a filesystem with
    /// reliable file identities across renames and atomic exclusive rename.
    pub fn supports_reliable_identity(&self) -> std::io::Result<bool> {
        self.dir.supports_reliable_identity()
    }

    /// Verify that this pinned destination still names the exact live OS file
    /// object pinned by `live_handle`.
    pub fn verify_live_entry(&self, live_handle: &File) -> std::io::Result<bool> {
        self.dir.verify_live_entry(&self.name, live_handle)
    }

    /// Acquire an exclusive cross-process lock on this destination's pinned
    /// directory so multi-file exports sharing a sidecar publish atomically as
    /// a pair, returning both the lock file handle and its OS file identity so
    /// callers can protect the locked inode against overwrites.
    pub fn lock_dir(&self) -> std::io::Result<(File, PinnedFileId)> {
        self.dir.lock_exclusive().map(|(file, id)| (file, PinnedFileId(id)))
    }

    /// Roll back this destination only if it still names the live object pinned
    /// by `live_handle` through atomic quarantine verification, restoring any
    /// backup via atomic no-clobber rename so concurrent entries are never lost.
    pub fn rollback_owned(&self, live_handle: File, backup: Option<PinnedBackup<'_>>) -> PinnedRollback {
        let raw = backup.and_then(|mut b| b.backup.take());
        match self.dir.rollback_owned(&self.name, live_handle, raw) {
            #[cfg(any(unix, windows))]
            crate::no_follow::RollbackOutcome::Restored { quarantine_left } => PinnedRollback::Restored { quarantine_left },
            crate::no_follow::RollbackOutcome::Skipped { backup_name, quarantine_left } => {
                PinnedRollback::Skipped { backup_name, quarantine_left }
            }
            #[cfg(any(unix, windows))]
            crate::no_follow::RollbackOutcome::Failed { backup_name, err, quarantine_left } => {
                PinnedRollback::Failed { backup_name, err, quarantine_left }
            }
        }
    }

    /// Back up an existing regular file at this pinned destination after
    /// verifying it is neither a symlink nor in `protected`, so a companion
    /// publish failure can restore the previous file.
    pub fn backup_existing_regular_guarded(&self, protected: &[PinnedFileId]) -> std::io::Result<Option<PinnedBackup<'_>>> {
        match self.dir.entry_identity(&self.name)? {
            None => return Ok(None),
            Some((true, _)) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "destination is a symbolic link; refusing to back up or replace a symlink",
                ));
            }
            Some((false, Some(existing_id))) if protected.contains(&PinnedFileId(existing_id)) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "destination resolves to a protected input or sibling output file; refusing to overwrite",
                ));
            }
            Some((false, None)) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "cannot verify destination identity on a platform without file identities",
                ));
            }
            Some((false, Some(_))) => {}
        }
        Ok(self.dir.backup_existing_regular(&self.name)?.map(|backup| PinnedBackup { output: self, backup: Some(backup), replaced: false }))
    }

    /// Apply deferred non-secret mode/ACL metadata returned by
    /// [`StagedPinnedOutput::publish_guarded_owned`] after multi-file
    /// publication has settled.
    pub fn finalize_metadata(&self, meta: PendingOutputMetadata) -> std::io::Result<()> {
        self.dir.finalize_metadata(meta.0)
    }

    /// Remove a freshly published file at this destination during rollback.
    pub fn remove_published(&self) -> std::io::Result<()> {
        self.dir.remove_file(&self.name)
    }

    /// Stage `bytes` into a new file inside the pinned directory and atomically
    /// publish it after verifying the leaf is neither a symlink nor any
    /// `protected` file identity.
    pub fn write_atomic_guarded(&self, bytes: &[u8], protected: &[PinnedFileId]) -> std::io::Result<PinnedFileId> {
        self.stage(bytes, false)?.publish_guarded(false, protected).map_err(Into::into)
    }
}

/// Deferred post-publish mode/ACL metadata for a non-secret output published
/// via [`StagedPinnedOutput::publish_guarded_owned`]. Apply via
/// [`PinnedOutput::finalize_metadata`] once companion publication has settled
/// so a macOS file-inheritable `DELETE` denial ACE cannot block rollback.
pub struct PendingOutputMetadata(crate::no_follow::PendingMetadata);

/// Outcome of [`PinnedOutput::rollback_owned`].
pub enum PinnedRollback {
    Restored { quarantine_left: Option<(OsString, std::io::Error)> },
    Skipped { backup_name: Option<OsString>, quarantine_left: Option<(OsString, std::io::Error)> },
    Failed { backup_name: OsString, err: std::io::Error, quarantine_left: Option<(OsString, std::io::Error)> },
}

/// A backup of a pre-existing file at a [`PinnedOutput`] destination that
/// aborts safely via no-clobber on drop if replacement never landed, and
/// preserves the backup on disk if dropped after replacement without settlement.
pub struct PinnedBackup<'a> {
    output: &'a PinnedOutput,
    backup: Option<crate::no_follow::ExistingBackup>,
    replaced: bool,
}

impl PinnedBackup<'_> {
    /// Record that the replacement file has landed at the destination.
    pub fn mark_replaced(&mut self) {
        self.replaced = true;
    }

    /// Abort the moved backup before replacement landed, restoring it via
    /// atomic no-clobber rename and returning the preserved backup filename on
    /// failure.
    pub fn abort(mut self) -> std::result::Result<(), (OsString, std::io::Error)> {
        if let Some(backup) = self.backup.take() {
            self.output.dir.abort_backup(backup, &self.output.name)?;
        }
        Ok(())
    }

    /// Preserve the backup file on disk without restoring or deleting it (used
    /// when ownership of the published entry could not be verified), returning
    /// its filename for user recovery.
    pub fn preserve(mut self) -> Option<OsString> {
        self.backup.take().map(crate::no_follow::ExistingBackup::into_name)
    }

    /// Discard the backup after the companion output succeeded, returning the
    /// preserved backup filename and error if removal fails.
    pub fn discard(mut self) -> std::result::Result<(), (OsString, std::io::Error)> {
        if let Some(backup) = self.backup.take() {
            self.output.dir.discard_backup(backup)?;
        }
        Ok(())
    }
}

impl Drop for PinnedBackup<'_> {
    fn drop(&mut self) {
        if let Some(backup) = self.backup.take()
            && !self.replaced
        {
            let _ = self.output.dir.abort_backup(backup, &self.output.name);
        }
    }
}

/// A staged temporary file inside a [`PinnedOutput`]'s pinned directory.
pub struct StagedPinnedOutput<'a> {
    output: &'a PinnedOutput,
    tmp: crate::no_follow::StagedFile,
    staged_id: FileId,
    live_handle: Option<File>,
    published: bool,
}

impl StagedPinnedOutput<'_> {
    /// The OS file identity captured directly from this staged file's handle.
    pub fn staged_id(&self) -> PinnedFileId {
        PinnedFileId(self.staged_id)
    }
}

impl Drop for StagedPinnedOutput<'_> {
    fn drop(&mut self) {
        drop(self.live_handle.take());
        if !self.published {
            self.output.dir.cleanup_staged(&self.tmp);
        }
    }
}

/// Error returned by [`StagedPinnedOutput::publish_guarded`], indicating
/// whether the staged file already landed at the destination before a
/// post-publish verification step failed.
pub struct PublishError {
    pub published: bool,
    pub source: std::io::Error,
    live_handle: Option<File>,
    pending_meta: Option<PendingOutputMetadata>,
}

impl std::fmt::Debug for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishError")
            .field("published", &self.published)
            .field("source", &self.source)
            .field("has_live_handle", &self.live_handle.is_some())
            .field("has_pending_meta", &self.pending_meta.is_some())
            .finish()
    }
}

impl PublishError {
    /// Take the retained live file handle when post-publish verification failed
    /// after the staged file already landed, so callers can attempt guarded
    /// rollback via [`PinnedOutput::rollback_owned`].
    pub fn take_live_handle(&mut self) -> Option<File> {
        self.live_handle.take()
    }

    /// Take any deferred non-secret mode/ACL metadata retained after a
    /// post-publish verification failure so callers can settle permissions if
    /// the published file remains in place.
    pub fn take_pending_metadata(&mut self) -> Option<PendingOutputMetadata> {
        self.pending_meta.take()
    }
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl From<PublishError> for std::io::Error {
    fn from(err: PublishError) -> Self {
        err.source
    }
}

impl StagedPinnedOutput<'_> {
    /// Atomically publish the staged file inside the pinned directory after
    /// checking via no-follow metadata lookup (`entry_identity`) that the leaf
    /// is neither a symlink nor any `protected` file identity. Any metadata
    /// lookup error other than `NotFound` fails closed without publishing.
    pub fn publish_guarded(self, no_clobber: bool, protected: &[PinnedFileId]) -> Result<PinnedFileId, PublishError> {
        let output = self.output;
        let (id, live, pending_meta) = match self.publish_guarded_owned(no_clobber, protected) {
            Ok(ok) => ok,
            Err(mut err) => {
                drop(err.take_live_handle());
                if let Some(meta) = err.take_pending_metadata()
                    && let Err(merr) = output.finalize_metadata(meta)
                {
                    err.source = std::io::Error::new(
                        err.source.kind(),
                        format!("{}; additionally failed to apply final permissions/ACL: {merr}", err.source),
                    );
                }
                return Err(err);
            }
        };
        drop(live);
        if let Some(meta) = pending_meta {
            output.finalize_metadata(meta).map_err(|source| PublishError {
                published: true,
                source,
                live_handle: None,
                pending_meta: None,
            })?;
        }
        Ok(id)
    }

    /// Like [`StagedPinnedOutput::publish_guarded`], returning the live file
    /// handle (when the published destination still matches that live object)
    /// and any deferred [`PendingOutputMetadata`] so multi-file callers can
    /// verify ownership and keep dataset files free of macOS delete-denial
    /// ACLs until companion publication settles.
    pub fn publish_guarded_owned(
        mut self,
        no_clobber: bool,
        protected: &[PinnedFileId],
    ) -> Result<(PinnedFileId, Option<File>, Option<PendingOutputMetadata>), PublishError> {
        let pre = |source| PublishError { published: false, source, live_handle: None, pending_meta: None };
        if self.output.dir.entry_aliases_export_lock(&self.output.name).map_err(pre)? {
            return Err(pre(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("destination aliases reserved '{}'; refusing to overwrite", crate::no_follow::EXPORT_LOCK_NAME),
            )));
        }
        match self.output.dir.entry_identity(&self.output.name).map_err(pre)? {
            None => {}
            Some((true, _)) => {
                return Err(pre(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "destination is a symbolic link; refusing to write through or replace a symlink",
                )));
            }
            Some((false, Some(existing_id))) if protected.contains(&PinnedFileId(existing_id)) => {
                return Err(pre(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "destination resolves to a protected input or sibling output file; refusing to overwrite",
                )));
            }
            Some((false, None)) => {
                return Err(pre(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "cannot verify destination identity on a platform without file identities",
                )));
            }
            Some((false, Some(_))) => {}
        }
        if no_clobber {
            self.output.dir.publish_staged_no_clobber(&self.tmp, &self.output.name).map_err(pre)?;
        } else {
            self.output.dir.rename_staged(&self.tmp, &self.output.name).map_err(pre)?;
        }
        self.published = true;
        let pending_meta = self.tmp.take_pending_metadata().map(PendingOutputMetadata);
        let live_handle = self.live_handle.take();
        // Re-read the published entry's file identity so filesystems where
        // rename changes FileId (e.g. FAT32/exFAT) still protect the published
        // sibling from subsequent aliasing writes; retry transient EINTR and,
        // on failure, return the retained live handle and deferred metadata so
        // multi-file callers can attempt guarded rollback BEFORE finalizing
        // permissions/ACLs.
        let identity_res = {
            let mut attempt = 0;
            loop {
                match self.output.dir.entry_identity(&self.output.name) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted && attempt < 3 => {
                        attempt += 1;
                    }
                    res => break res,
                }
            }
        };
        match identity_res {
            Ok(Some((false, Some(id)))) => {
                let verified_live = live_handle.and_then(|h| {
                    let lid = h.metadata().and_then(|m| file_id(&h, &m)).ok()?;
                    (lid == id).then_some(h)
                });
                Ok((PinnedFileId(id), verified_live, pending_meta))
            }
            Ok(_) => Err(PublishError {
                published: true,
                source: std::io::Error::other("cannot verify published file identity"),
                live_handle: None,
                pending_meta,
            }),
            Err(err) => Err(PublishError { published: true, source: err, live_handle, pending_meta }),
        }
    }
}

fn write_target(target: &Target, bytes: &[u8], owner_only: bool) -> Result<(), GrantError> {
    let Target::Write { dir, id, name } = target else {
        return Err(GrantError::WrongPurpose);
    };
    // The folder itself (or one above it) swapped for a link now resolves
    // somewhere else.
    if std::fs::canonicalize(dir).map_err(io)? != *dir {
        return Err(GrantError::Changed);
    }
    write_in(dir, *id, name, bytes, owner_only)
}

fn open_pinned_write_dir(dir: &Path, id: FileId) -> Result<Dir, GrantError> {
    if std::fs::canonicalize(dir).map_err(io)? != *dir {
        return Err(GrantError::Changed);
    }
    let Some(folder) = Dir::open(dir).map_err(io)? else {
        return Err(GrantError::Changed);
    };
    if folder.id().map_err(io)? != id {
        return Err(GrantError::Changed);
    }
    Ok(folder)
}

fn stage_in(
    folder: &Dir,
    bytes: &[u8],
    owner_only: bool,
    keep_live: bool,
) -> Result<(crate::no_follow::StagedFile, FileId, Option<File>), GrantError> {
    let (mut file, tmp) = folder.stage_new(owner_only).map_err(io)?;
    let res = (|| -> std::io::Result<(FileId, Option<File>)> {
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        let meta = file.metadata()?;
        let id = file_id(&file, &meta)?;
        if keep_live {
            let live = folder.staged_keepalive(&tmp, file)?;
            Ok((id, Some(live)))
        } else {
            drop(file);
            Ok((id, None))
        }
    })();
    match res {
        Ok((id, live)) => Ok((tmp, id, live)),
        Err(err) => {
            folder.cleanup_staged(&tmp);
            Err(io(err))
        }
    }
}

/// Replace `name` in the folder at the canonical `dir`, which must still be
/// the folder `id` chosen, with `bytes`.
fn write_in(dir: &Path, id: FileId, name: &OsStr, bytes: &[u8], owner_only: bool) -> Result<(), GrantError> {
    // Walked without following a link, so one swapped in for a folder on the
    // path since the check above is refused. Everything below is done in the
    // opened folder, so its path is not resolved again.
    let Some(folder) = Dir::open(dir).map_err(io)? else {
        return Err(GrantError::Changed);
    };
    if folder.id().map_err(io)? != id {
        return Err(GrantError::Changed);
    }
    let reserved_err = || {
        GrantError::Invalid(format!(
            "'{}' is reserved for Anvil's export lock; choose another filename",
            crate::no_follow::EXPORT_LOCK_NAME
        ))
    };
    if is_reserved_export_lock_name(name) || folder.entry_aliases_export_lock(name).map_err(io)? {
        return Err(reserved_err());
    }
    refuse_directory(&dir.join(name))?;
    // A fresh, exclusively created file (staged inside an owner-only private
    // directory on macOS when `owner_only` is true or in shared/ACL-bearing
    // folders): an existing file or link under the temporary name is never
    // opened or followed.
    let (file, mut tmp) = folder.stage_new(owner_only).map_err(io)?;
    if let Err(err) = write_synced(file, bytes) {
        folder.cleanup_staged(&tmp);
        return Err(io(err));
    }
    // Recheck lock identity right before publication in case an export lock
    // appeared while staging.
    match folder.entry_aliases_export_lock(name) {
        Ok(true) => {
            folder.cleanup_staged(&tmp);
            return Err(reserved_err());
        }
        Ok(false) => {}
        Err(err) => {
            folder.cleanup_staged(&tmp);
            return Err(io(err));
        }
    }
    // Only a file created here is removed when the write fails, never an
    // entry that was already there under the temporary name. Renaming
    // replaces the destination entry itself; a link there is replaced, not
    // followed.
    match folder.rename_staged(&tmp, name) {
        Ok(()) => {
            if let Some(pending) = tmp.take_pending_metadata()
                && let Err(err) = folder.finalize_metadata(pending)
            {
                return Err(GrantError::Io(format!(
                    "could not apply final permissions/ACL after writing {}: {err}",
                    display_name(Some(name))
                )));
            }
            Ok(())
        }
        Err(err) => {
            folder.cleanup_staged(&tmp);
            Err(io(err))
        }
    }
}

/// Write `bytes` to `file` and flush them to disk; the file is closed
/// before it is renamed.
fn write_synced(mut file: File, bytes: &[u8]) -> std::io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

fn refuse_directory(dest: &Path) -> Result<(), GrantError> {
    match std::fs::symlink_metadata(dest) {
        Ok(m) if m.is_dir() => Err(GrantError::Invalid("the destination is a folder".into())),
        _ => Ok(()),
    }
}

/// Whether a write creates a file only its owner can read. On Unix the file
/// is created 0600; elsewhere it inherits its folder's access list, so
/// secret material that must stay private is refused there.
pub const OWNER_ONLY_FILES: bool = cfg!(unix);
const OWNER_ONLY_UNAVAILABLE: &str = "secret output is written only where an owner-only file can be created (macOS and Linux); on this platform a new file inherits its folder's access list, so others could read it";

/// The dataset file written beside a JMeter test plan: `<stem>.dataset.csv`.
pub fn dataset_name(plan_file: &OsStr) -> OsString {
    let stem = Path::new(plan_file)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "plan".into());
    OsString::from(format!("{stem}.dataset.csv"))
}

fn display_name(name: Option<&std::ffi::OsStr>) -> String {
    name.map(|n| n.to_string_lossy().into_owned()).filter(|n| !n.is_empty()).unwrap_or_else(|| "file".into())
}

fn size_label(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes.is_multiple_of(GIB) { format!("{} GiB", bytes / GIB) } else { format!("{} MiB", bytes >> 20) }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{Dir, GrantError, open_regular, write_in};
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    /// A temporary folder by its canonical path, as a chosen path is recorded
    /// (on macOS the temporary folder sits below a link, /var).
    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(dir.path()).unwrap();
        (dir, path)
    }

    #[test]
    fn a_link_at_the_last_component_is_not_followed() {
        let (_dir, dir) = canonical_tempdir();
        let target = dir.join("rows.csv");
        std::fs::write(&target, "id\n1\n").unwrap();
        let (_, meta) = open_regular(&target).unwrap().unwrap();
        assert_eq!(meta.len(), 5);
        let link = dir.join("link.csv");
        symlink(&target, &link).unwrap();
        assert!(open_regular(&link).unwrap().is_none());
    }

    /// The path was checked to resolve to itself, then a folder on it was
    /// swapped for a link to a folder with the same layout before the open.
    #[test]
    fn a_folder_swapped_for_a_link_after_the_check_is_not_read_through() {
        let (_dir, root) = canonical_tempdir();
        let chosen = root.join("chosen");
        std::fs::create_dir_all(chosen.join("data")).unwrap();
        let path = chosen.join("data/rows.csv");
        std::fs::write(&path, "id\n1\n").unwrap();
        assert_eq!(std::fs::canonicalize(&path).unwrap(), path);
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("data")).unwrap();
        std::fs::write(elsewhere.join("data/rows.csv"), "secret\n").unwrap();
        std::fs::rename(&chosen, root.join("moved")).unwrap();
        symlink(&elsewhere, &chosen).unwrap();
        assert!(open_regular(&path).unwrap().is_none());
    }

    /// The folder was checked to resolve to itself, then it (or a folder
    /// above it) was swapped for a link before the write: nothing is written
    /// through the link.
    #[test]
    fn an_export_folder_swapped_for_a_link_after_the_check_is_not_written_through() {
        let (_dir, root) = canonical_tempdir();
        let parent = root.join("parent");
        let chosen = parent.join("exports");
        std::fs::create_dir_all(&chosen).unwrap();
        let id = Dir::open(&chosen).unwrap().unwrap().id().unwrap();
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("exports")).unwrap();
        std::fs::rename(&parent, root.join("moved")).unwrap();
        symlink(&elsewhere, &parent).unwrap();
        let name = OsStr::new("bundle.anvil");
        assert_eq!(write_in(&chosen, id, name, b"bundle", true).unwrap_err(), GrantError::Changed);
        std::fs::remove_file(&parent).unwrap();
        symlink(elsewhere.join("exports"), &parent).unwrap();
        assert_eq!(write_in(&parent, id, name, b"bundle", true).unwrap_err(), GrantError::Changed);
        assert!(std::fs::read_dir(elsewhere.join("exports")).unwrap().next().is_none());
        assert!(std::fs::read_dir(root.join("moved/exports")).unwrap().next().is_none());
    }

    /// The folder was replaced by another real folder at the same path: the
    /// write is refused rather than landing in a folder that was not chosen.
    #[test]
    fn an_export_folder_replaced_after_the_choice_is_not_written_to() {
        let (_dir, root) = canonical_tempdir();
        let chosen = root.join("exports");
        std::fs::create_dir_all(&chosen).unwrap();
        let id = Dir::open(&chosen).unwrap().unwrap().id().unwrap();
        let name = OsStr::new("report.json");
        write_in(&chosen, id, name, b"{}", false).unwrap();
        assert_eq!(std::fs::read(chosen.join("report.json")).unwrap(), b"{}");
        std::fs::rename(&chosen, root.join("moved")).unwrap();
        std::fs::create_dir_all(&chosen).unwrap();
        assert_eq!(write_in(&chosen, id, name, b"{}", false).unwrap_err(), GrantError::Changed);
        assert!(std::fs::read_dir(&chosen).unwrap().next().is_none());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::{Dir, GrantError, open_regular, write_in};
    use crate::no_follow::windows_tests::junction;
    use std::ffi::OsStr;

    /// The folder was chosen, then a folder above it was moved aside and a
    /// junction to a folder with the same layout put in its place: nothing is
    /// read or written through the junction.
    #[test]
    fn an_export_folder_reached_through_a_junction_is_not_written_through() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let chosen = root.join("parent").join("exports");
        std::fs::create_dir_all(&chosen).unwrap();
        let id = Dir::open(&chosen).unwrap().unwrap().id().unwrap();
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("exports")).unwrap();
        std::fs::rename(root.join("parent"), root.join("moved")).unwrap();
        junction(&temp.path().join("parent"), &temp.path().join("elsewhere"));
        let name = OsStr::new("bundle.anvil");
        assert_eq!(write_in(&chosen, id, name, b"bundle", true).unwrap_err(), GrantError::Changed);
        assert!(std::fs::read_dir(elsewhere.join("exports")).unwrap().next().is_none());
        assert!(std::fs::read_dir(root.join("moved").join("exports")).unwrap().next().is_none());
        std::fs::write(elsewhere.join("exports").join("rows.csv"), "secret\n").unwrap();
        assert!(open_regular(&chosen.join("rows.csv")).unwrap().is_none());
    }
}
