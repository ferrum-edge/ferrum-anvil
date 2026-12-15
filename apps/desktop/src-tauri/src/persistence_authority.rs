//! Native confirmation for persistence mutations that establish or alter a
//! vault-authority [`Binding`].
//!
//! `send_request`, `session_open` and `oauth_sign_in` check
//! [`crate::draft_authority`] when executing an unsaved draft (`spec: Some`),
//! and execute saved requests (`spec: None`) directly. Without gating
//! persistence mutations, a compromised renderer could create or edit a
//! saved request, workspace, folder, environment, TLS profile, proxy profile
//! or app defaults to attach or redirect vault credentials, or copy an
//! isolated imported request to workspace scope via `request_create`, and
//! then execute it with `spec: None`.
//!
//! Moving a request or a folder (`request_move`, `folder_move`) is checked
//! the same way: it changes the folders a request inherits variables, auth
//! and connection settings from.
//!
//! Every persistence mutation checked here compares the workspace state
//! before and after the proposed write across every environment reachable by
//! each affected request. A save that neither establishes nor alters any
//! vault-backed authority binding proceeds without prompting. Any save that
//! does asks natively (`crate::presence::confirm`) and re-verifies the exact
//! confirmed binding delta under the desktop persistence lock and lock epoch
//! before committing.

use crate::commands::{R, e};
use crate::draft_authority::{
    Binding, Changes, Facts, ProxyBinding, TlsBinding, admin_origin, alone, carries_vault_authority, changes, has_no_url, names_a_secret,
};
use crate::presence::{MOVED_MEANWHILE, Presence, Prompt, confirm, fenced, leaving_import, shown, shown_whole};
use crate::state::DesktopState;
use anvil_app::exec::refuse_linked_files;
use anvil_app::workspace::Move;
use anvil_app::{App, AppError};
use anvil_domain::Id;
use anvil_domain::auth::AuthConfig;
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::request::{Body, Protocol, RequestSpec};
use anvil_domain::secret::SensitiveValue;
use anvil_domain::settings::{AppSettings, LockPolicy, SettingsOverrides};
use anvil_domain::tls::{HostBinding, ProxyProfile, TlsProfile};
use anvil_domain::workspace::{Environment, Folder, RequestDefinition, Variable, Workspace};
use anvil_engine::context::{ExecutionContext, MemoryAttachments, MemorySecrets};
use anvil_engine::vars::{VarEntry, VarLayer};
use anvil_storage::{StoreError, kind};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Returned when workspace state changed while a native confirmation dialog
/// was open so the save would now establish or alter a different binding.
pub(crate) const CHANGED_MEANWHILE: &str = "the workspace changed while you were asked; review and save again";

/// Maximum number of affected requests named individually in a scope-mutation
/// confirmation dialog.
const MAX_NAMED_REQUESTS: usize = 3;

async fn off<T: Send + 'static>(f: impl FnOnce() -> R<T> + Send + 'static) -> R<T> {
    tokio::task::spawn_blocking(f).await.map_err(|x| x.to_string())?
}

/// Which environment a context is evaluated under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvChoice {
    /// `workspace.active_environment_id` (what `SendOptions { environment: None }` uses).
    Active,
    /// No environment at all (baseline when creating a brand-new environment).
    None,
    /// Explicit `environment_id` passed by the caller (`SendOptions { environment: Some(id) }`).
    Explicit(Id),
}

/// Consistent in-memory snapshot of one workspace (and app defaults), used to
/// evaluate before/after contexts without writing to the store first.
#[derive(Clone)]
struct WorkspaceSnapshot {
    ws_id: Id,
    app_settings: AppSettings,
    workspace: Option<Workspace>,
    folders: Vec<Folder>,
    requests: Vec<RequestDefinition>,
    environments: Vec<Environment>,
    tls_profiles: Vec<TlsProfile>,
    proxy_profiles: Vec<ProxyProfile>,
    integrations: Vec<IntegrationProfile>,
    secrets: Arc<MemorySecrets>,
}

impl WorkspaceSnapshot {
    fn load(app: &App, ws_id: &Id) -> R<Self> {
        let ws = *ws_id;
        app.store
            .read_consistently(|r| {
                let app_settings: AppSettings = r.get(kind::APP_SETTINGS, &anvil_app::settings_id())?.unwrap_or_default();
                let workspace: Option<Workspace> = r.get(kind::WORKSPACE, &ws)?;
                let folders: Vec<Folder> = r.list(kind::FOLDER, Some(&ws))?;
                let mut requests: Vec<RequestDefinition> = r.list(kind::REQUEST, Some(&ws))?;
                requests.sort_by_key(|req| req.meta.id);
                let mut environments: Vec<Environment> = r.list(kind::ENVIRONMENT, Some(&ws))?;
                environments.sort_by_key(|env| env.meta.id);
                let tls_profiles: Vec<TlsProfile> = r.list(kind::TLS_PROFILE, Some(&ws))?;
                let proxy_profiles: Vec<ProxyProfile> = r.list(kind::PROXY_PROFILE, Some(&ws))?;
                let integrations: Vec<IntegrationProfile> = r.list(kind::INTEGRATION, Some(&ws))?;
                let ws_str = ws.to_string();
                let mut secret_map = HashMap::new();
                for rec in r.secrets()? {
                    if rec.workspace_id.as_deref() == Some(ws_str.as_str())
                        && let Ok(sid) = rec.id.parse::<Id>()
                    {
                        secret_map.insert(sid, rec.value);
                    }
                }
                Ok(WorkspaceSnapshot {
                    ws_id: ws,
                    app_settings,
                    workspace,
                    folders,
                    requests,
                    environments,
                    tls_profiles,
                    proxy_profiles,
                    integrations,
                    secrets: Arc::new(MemorySecrets(secret_map)),
                })
            })
            .map_err(|err| e(err.into()))
    }

    fn with_workspace(&self, ws: Workspace) -> Self {
        let mut next = self.clone();
        next.workspace = Some(ws);
        next
    }

    fn with_folder(&self, folder: Folder) -> Self {
        let mut next = self.clone();
        if let Some(existing) = next.folders.iter_mut().find(|f| f.meta.id == folder.meta.id) {
            *existing = folder;
        } else {
            next.folders.push(folder);
        }
        next
    }

    fn with_environment(&self, env: Environment) -> Self {
        let mut next = self.clone();
        if let Some(existing) = next.environments.iter_mut().find(|e| e.meta.id == env.meta.id) {
            *existing = env;
        } else {
            next.environments.push(env);
            next.environments.sort_by_key(|e| e.meta.id);
        }
        next
    }

    fn with_request(&self, request: RequestDefinition) -> Self {
        let mut next = self.clone();
        if let Some(existing) = next.requests.iter_mut().find(|r| r.meta.id == request.meta.id) {
            *existing = request;
        }
        next
    }

    /// The request `id` of this snapshot.
    fn request(&self, id: Id) -> Option<&RequestDefinition> {
        self.requests.binary_search_by_key(&id, |r| r.meta.id).ok().map(|i| &self.requests[i])
    }

    fn with_tls_profile(&self, profile: TlsProfile) -> Self {
        let mut next = self.clone();
        if let Some(existing) = next.tls_profiles.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile;
        } else {
            next.tls_profiles.push(profile);
        }
        next
    }

    fn with_proxy_profile(&self, profile: ProxyProfile) -> Self {
        let mut next = self.clone();
        if let Some(existing) = next.proxy_profiles.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile;
        } else {
            next.proxy_profiles.push(profile);
        }
        next
    }

    fn with_app_defaults(&self, defaults: SettingsOverrides) -> Self {
        let mut next = self.clone();
        next.app_settings.defaults = defaults;
        next
    }

    /// Root-to-leaf ancestor chain of `folder_id`, or `None` if broken/cyclic.
    fn folder_chain(&self, mut folder_id: Option<Id>) -> Option<Vec<&Folder>> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        while let Some(cur) = folder_id {
            if !seen.insert(cur) || chain.len() > 256 {
                return None;
            }
            let f = self.folders.iter().find(|f| f.meta.id == cur && f.workspace_id == self.ws_id)?;
            chain.push(f);
            folder_id = f.parent_id;
        }
        chain.reverse();
        Some(chain)
    }

    /// Whether `folder_id` sits inside `ancestor_id` (or equals it).
    fn has_ancestor(&self, folder_id: Option<Id>, ancestor_id: Id) -> bool {
        self.folder_chain(folder_id).is_some_and(|chain| chain.iter().any(|f| f.meta.id == ancestor_id))
    }

    /// Sealed import root governing `folder_id`, if any.
    fn sealed_root(&self, folder_id: Option<Id>) -> Option<&Folder> {
        let chain = self.folder_chain(folder_id)?;
        let root = chain.iter().rposition(|f| f.import_root)?;
        (!chain[root].use_workspace_scope).then_some(chain[root])
    }

    /// Whether `env_id` can be resolved by a request in `folder_id`.
    fn env_in_scope(&self, folder_id: Option<Id>, env_id: Id) -> bool {
        self.sealed_root(folder_id).is_none_or(|root| root.import_environment_ids.contains(&env_id))
    }

    /// Every environment choice under which a request in `folder_id` can be
    /// executed via `send_request` / `session_open` / `oauth_sign_in`: first
    /// the workspace's active environment (`EnvChoice::Active`), then every
    /// other in-scope environment in deterministic id order.
    fn reachable_envs(&self, folder_id: Option<Id>) -> Vec<(EnvChoice, Option<Id>, Option<String>)> {
        let Some(ws) = self.workspace.as_ref() else {
            return Vec::new();
        };
        let active_id = ws
            .active_environment_id
            .filter(|eid| self.environments.iter().any(|e| e.meta.id == *eid && e.workspace_id == self.ws_id))
            .filter(|eid| self.env_in_scope(folder_id, *eid));
        let active_name = active_id.and_then(|eid| self.environments.iter().find(|e| e.meta.id == eid).map(|e| e.name.clone()));
        let mut out = vec![(EnvChoice::Active, active_id, active_name)];
        for env in &self.environments {
            if Some(env.meta.id) == active_id {
                continue;
            }
            if self.env_in_scope(folder_id, env.meta.id) {
                out.push((EnvChoice::Explicit(env.meta.id), Some(env.meta.id), Some(env.name.clone())));
            }
        }
        out
    }

    /// Mirror of `App::build_context_in` against this in-memory snapshot.
    fn build_context(
        &self,
        req_id: Option<Id>,
        folder_id: Option<Id>,
        spec: &RequestSpec,
        env_choice: EnvChoice,
    ) -> Option<ExecutionContext> {
        let ws = self.workspace.as_ref()?;
        let chain = self.folder_chain(folder_id)?;
        let root = chain.iter().rposition(|f| f.import_root);
        let sealed = root.filter(|&i| !chain[i].use_workspace_scope);
        let inner = &chain[sealed.unwrap_or(0)..];

        let mut settings_layers =
            vec![("app".to_string(), self.app_settings.defaults.clone()), ("workspace".to_string(), ws.settings.clone())];
        for f in &chain {
            settings_layers.push((format!("folder:{}", f.name), f.settings.clone()));
        }
        settings_layers.push(("request".into(), spec.settings.clone()));

        let owned = |auth: &AuthConfig, owner: Option<Id>| {
            let mut auth = auth.clone();
            if let Some(owner) = owner {
                auth.bind_token_cache(owner);
            }
            auth
        };
        let mut auth_layers = Vec::new();
        if sealed.is_none() {
            auth_layers.push(("workspace".to_string(), owned(&ws.auth, Some(ws.meta.id))));
        }
        for f in inner {
            auth_layers.push((format!("folder:{}", f.name), owned(&f.auth, Some(f.meta.id))));
        }
        auth_layers.push(("request".into(), owned(&spec.auth, req_id)));

        let mut var_layers = Vec::new();
        let push_layer = |layers: &mut Vec<VarLayer>, label: String, vars: &[Variable]| {
            let mut out = Vec::new();
            for v in vars.iter().filter(|v| v.enabled) {
                let value = match &v.value {
                    SensitiveValue::Template { value } => value.clone(),
                    SensitiveValue::Secret { secret } => match self.secrets.0.get(&secret.id) {
                        Some(val) => (**val).clone(),
                        None => format!("\u{0}missing-secret:{}\u{0}", secret.id),
                    },
                };
                out.push(VarEntry {
                    name: v.name.clone(),
                    value,
                    secret: v.secret || matches!(v.value, SensitiveValue::Secret { .. }),
                    literal: false,
                });
            }
            layers.push(VarLayer { label, vars: out });
        };

        if sealed.is_none() {
            push_layer(&mut var_layers, "workspace".into(), &ws.variables);
        }
        let (base, nested) = inner.split_at(root.map_or(0, |i| i + 1) - sealed.unwrap_or(0));
        for f in base {
            push_layer(&mut var_layers, format!("folder:{}", f.name), &f.variables);
        }
        let selected_env = match env_choice {
            EnvChoice::Active => ws.active_environment_id,
            EnvChoice::None => None,
            EnvChoice::Explicit(id) => Some(id),
        };
        let env_id = selected_env
            .filter(|eid| self.environments.iter().any(|e| e.meta.id == *eid && e.workspace_id == self.ws_id))
            .filter(|eid| sealed.is_none_or(|i| chain[i].import_environment_ids.contains(eid)));
        if let Some(eid) = env_id
            && let Some(env) = self.environments.iter().find(|e| e.meta.id == eid)
        {
            push_layer(&mut var_layers, format!("environment:{}", env.name), &env.variables);
        }
        for f in nested {
            push_layer(&mut var_layers, format!("folder:{}", f.name), &f.variables);
        }

        Some(ExecutionContext {
            workspace_id: Some(self.ws_id),
            request_id: req_id,
            revision_id: None,
            environment_id: env_id,
            spec: spec.clone(),
            settings_layers,
            auth_layers,
            var_layers,
            tls_profiles: self.tls_profiles.clone(),
            proxy_profiles: self.proxy_profiles.clone(),
            integrations: self.integrations.clone(),
            secrets: self.secrets.clone(),
            attachments: Arc::new(MemoryAttachments::default()),
            isolation: self.ws_id.to_string(),
            send_anyway: false,
            seed: None,
            redaction_names: self.app_settings.redaction_names.clone(),
            scope: sealed.map(|i| chain[i].meta.id),
            epoch: None,
            notes: vec![],
        })
    }
}

/// Whether `spec` is an unsent blank placeholder (as created when clicking
/// "New request" in the UI, or `request_create` with `spec: None`) carrying
/// no URL host, no explicit auth, no settings overrides, no headers, no
/// secrets and no protocol tunnel. Such a request cannot send credentials
/// anywhere; adding a URL or auth later via `request_save` or a draft send
/// still requires confirmation.
fn is_blank_placeholder(spec: &RequestSpec) -> bool {
    has_no_url(&spec.url)
        && spec.protocol == Protocol::Http
        && matches!(spec.auth, AuthConfig::Inherit | AuthConfig::None)
        && matches!(spec.body, Body::None)
        && spec.headers.is_empty()
        && spec.settings == SettingsOverrides::default()
        && spec.grpc.is_none()
        && spec.websocket.is_none()
        && spec.sse.is_none()
        && spec.tcp.is_none()
        && spec.udp.is_none()
        && spec.mcp.is_none()
        && spec.proxy_protocol.is_none()
        && serde_json::to_value(spec).is_ok_and(|v| !names_a_secret(&v))
}

fn has_oauth(auth: &AuthConfig) -> bool {
    !matches!(auth.oauth_profile(), Ok(None))
}

/// One `(workspace, request, environment)` binding change confirmed by the user.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BindingDelta {
    ws_id: Id,
    req_id: Option<Id>,
    env_id: Option<Id>,
    before: Option<Binding>,
    after: Binding,
}

/// Exact set of binding changes confirmed by the user; re-checked under the
/// persistence lock before committing so a concurrent mutation cannot swap
/// what was confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfirmFingerprint(Vec<BindingDelta>);

struct ConfirmPlan {
    prompt: Prompt,
    fingerprint: ConfirmFingerprint,
}

enum Step<T> {
    Done(T),
    NeedsConfirm(ConfirmPlan),
}

struct Affected {
    ws_id: Id,
    ws_name: String,
    req_id: Option<Id>,
    req_name: String,
    env_id: Option<Id>,
    env_name: Option<String>,
    before: Option<(Binding, Facts)>,
    after: (Binding, Facts),
}

impl Affected {
    fn key(&self) -> BindingDelta {
        BindingDelta {
            ws_id: self.ws_id,
            req_id: self.req_id,
            env_id: self.env_id,
            before: self.before.as_ref().map(|(b, _)| b.clone()),
            after: self.after.0.clone(),
        }
    }
}

/// The gateway lookup lines of every affected context that `lines` (built
/// from the first one) does not have yet: each environment can resolve the
/// destination to another gateway.
fn add_lookup_lines(affected: &[Affected], lines: &mut Vec<String>) {
    for item in affected {
        if let Some(line) = &item.after.1.lookup
            && !lines.contains(line)
        {
            lines.push(line.clone());
        }
    }
}

fn build_request_create_plan(ws_name: &str, req_name: &str, affected: Vec<Affected>) -> Option<ConfirmPlan> {
    let first = affected.first()?;
    let mut lines = alone(&first.after.0, &first.after.1);
    add_lookup_lines(&affected, &mut lines);
    if let Some(env_name) = &first.env_name {
        lines.push(format!("Environment: “{}”", shown(env_name)));
    }
    if affected.len() > 1 {
        lines.push(format!("Applies across {} environments in this workspace", affected.len()));
    }
    let message = format!(
        "Destination: {}\n\nSaving the new request “{}” would use credentials or secret values from the workspace “{}”:\n• {}\n\nOnly continue if you made this request yourself.",
        first.after.1.destination,
        shown(req_name),
        shown(ws_name),
        lines.join("\n• "),
    );
    let fingerprint = ConfirmFingerprint(affected.iter().map(Affected::key).collect());
    Some(ConfirmPlan { prompt: Prompt { title: "Save request with workspace credentials?", message, ok: "Save request" }, fingerprint })
}

fn build_request_save_plan(ws_name: &str, req_name: &str, affected: Vec<Affected>) -> Option<ConfirmPlan> {
    let first = affected.first()?;
    let (lead, mut lines) = match &first.before {
        Some((before_b, before_f)) => {
            let Changes { lines, differs } = changes(&first.after.0, &first.after.1, before_b, before_f);
            // No difference to show: the lead does not claim one.
            let how = if differs { " differently" } else { ", and Anvil cannot confirm that it uses them as before" };
            (
                format!(
                    "Saving changes to the request “{}” would use credentials or secret values from the workspace “{}”{how}:",
                    shown(req_name),
                    shown(ws_name)
                ),
                lines,
            )
        }
        None => (
            format!(
                "Saving changes to the request “{}” would use credentials or secret values from the workspace “{}”:",
                shown(req_name),
                shown(ws_name)
            ),
            alone(&first.after.0, &first.after.1),
        ),
    };
    add_lookup_lines(&affected, &mut lines);
    if let Some(env_name) = &first.env_name {
        lines.push(format!("Environment: “{}”", shown(env_name)));
    }
    if affected.len() > 1 {
        lines.push(format!("Affects {} environment contexts in this workspace", affected.len()));
    }
    let message = format!(
        "Destination: {}\n\n{lead}\n• {}\n\nOnly continue if you made these changes yourself.",
        first.after.1.destination,
        lines.join("\n• "),
    );
    let fingerprint = ConfirmFingerprint(affected.iter().map(Affected::key).collect());
    Some(ConfirmPlan { prompt: Prompt { title: "Save changes using workspace credentials?", message, ok: "Save changes" }, fingerprint })
}

fn build_scope_plan(title: &'static str, subject: String, affected: Vec<Affected>) -> Option<ConfirmPlan> {
    let first = affected.first()?;
    let Changes { mut lines, differs } = match &first.before {
        Some((before_b, before_f)) => changes(&first.after.0, &first.after.1, before_b, before_f),
        None => Changes { lines: alone(&first.after.0, &first.after.1), differs: true },
    };
    add_lookup_lines(&affected, &mut lines);
    let how = if differs { " differently" } else { ", and Anvil cannot confirm that they use them as before" };
    let mut seen_requests = HashSet::new();
    let mut named_requests = Vec::new();
    for item in &affected {
        if seen_requests.insert((item.ws_id, item.req_id)) {
            named_requests.push(format!("“{}” ({})", shown(&item.req_name), item.after.1.destination));
        }
    }
    if named_requests.len() == 1 {
        lines.insert(0, format!("Affected request: {}", named_requests[0]));
    } else {
        let shown_list: Vec<_> = named_requests.iter().take(MAX_NAMED_REQUESTS).cloned().collect();
        let extra = named_requests.len().saturating_sub(MAX_NAMED_REQUESTS);
        let summary = if extra > 0 { format!("{}; and {extra} more", shown_list.join("; ")) } else { shown_list.join("; ") };
        lines.insert(0, format!("Affected requests ({}): {summary}", named_requests.len()));
    }
    if let Some(env_name) = &first.env_name {
        lines.push(format!("Environment: “{}”", shown(env_name)));
    }
    let message = format!(
        "Destination: {}\n\n{subject} would use credentials or secret values from the workspace “{}”{how}:\n• {}\n\nOnly continue if you made these changes yourself.",
        first.after.1.destination,
        shown(&first.ws_name),
        lines.join("\n• "),
    );
    let fingerprint = ConfirmFingerprint(affected.iter().map(Affected::key).collect());
    Some(ConfirmPlan { prompt: Prompt { title, message, ok: "Save changes" }, fingerprint })
}

fn plan_request_create(snap: &WorkspaceSnapshot, folder: Option<Id>, name: &str, spec: &RequestSpec) -> Option<ConfirmPlan> {
    if is_blank_placeholder(spec) {
        return None;
    }
    let ws = snap.workspace.as_ref()?;
    let mut affected = Vec::new();
    for (choice, env_id, env_name) in snap.reachable_envs(folder) {
        let Some(ctx) = snap.build_context(None, folder, spec, choice) else {
            continue;
        };
        if !carries_vault_authority(&ctx) {
            continue;
        }
        affected.push(Affected {
            ws_id: snap.ws_id,
            ws_name: ws.name.clone(),
            req_id: None,
            req_name: name.to_string(),
            env_id,
            env_name,
            before: None,
            after: (Binding::of(&ctx), Facts::of(&ctx)),
        });
    }
    build_request_create_plan(&ws.name, name, affected)
}

fn plan_request_save(snap: &WorkspaceSnapshot, stored: &RequestDefinition, updated: &RequestDefinition) -> Option<ConfirmPlan> {
    if stored.spec == updated.spec {
        return None;
    }
    let ws = snap.workspace.as_ref()?;
    let mut affected = Vec::new();
    for (choice, env_id, env_name) in snap.reachable_envs(stored.folder_id) {
        let Some(after_ctx) = snap.build_context(Some(stored.meta.id), stored.folder_id, &updated.spec, choice) else {
            continue;
        };
        if !carries_vault_authority(&after_ctx) {
            continue;
        }
        let after_binding = Binding::of(&after_ctx);
        let before_ctx = snap.build_context(Some(stored.meta.id), stored.folder_id, &stored.spec, choice);
        let before = before_ctx.as_ref().filter(|c| carries_vault_authority(c)).map(|c| (Binding::of(c), Facts::of(c)));
        if before.as_ref().is_some_and(|(b, _)| after_binding.matches(b)) {
            continue;
        }
        affected.push(Affected {
            ws_id: snap.ws_id,
            ws_name: ws.name.clone(),
            req_id: Some(stored.meta.id),
            req_name: updated.name.clone(),
            env_id,
            env_name,
            before,
            after: (after_binding, Facts::of(&after_ctx)),
        });
    }
    build_request_save_plan(&ws.name, &updated.name, affected)
}

fn collect_scope_affected(
    before_snap: &WorkspaceSnapshot,
    after_snap: &WorkspaceSnapshot,
    mut include_request: impl FnMut(&RequestDefinition) -> bool,
    mut include_context: impl FnMut(&ExecutionContext) -> bool,
) -> Vec<Affected> {
    let Some(ws) = after_snap.workspace.as_ref() else {
        return Vec::new();
    };
    let mut affected = Vec::new();
    for req in &before_snap.requests {
        if !include_request(req) {
            continue;
        }
        // Where the request sits after the mutation (a move changes it).
        let moved = after_snap.request(req.meta.id).unwrap_or(req);
        for (choice, env_id, env_name) in after_snap.reachable_envs(moved.folder_id) {
            let Some(after_ctx) = after_snap.build_context(Some(req.meta.id), moved.folder_id, &moved.spec, choice) else {
                continue;
            };
            if !include_context(&after_ctx) {
                continue;
            }
            if !carries_vault_authority(&after_ctx) {
                continue;
            }
            if is_blank_placeholder(&moved.spec) && !has_oauth(&after_ctx.effective_auth().1) {
                continue;
            }
            let after_binding = Binding::of(&after_ctx);
            let after_facts = Facts::of(&after_ctx);
            let before_ctx = before_snap.build_context(Some(req.meta.id), req.folder_id, &req.spec, choice);
            let before = before_ctx.as_ref().filter(|c| carries_vault_authority(c)).map(|c| (Binding::of(c), Facts::of(c)));
            // Unchanged: the same binding, and the same gateway lookups a
            // response can start.
            if before.as_ref().is_some_and(|(b, f)| after_binding.matches_under_scope_mutation(b) && f.lookup == after_facts.lookup) {
                continue;
            }
            affected.push(Affected {
                ws_id: after_snap.ws_id,
                ws_name: ws.name.clone(),
                req_id: Some(req.meta.id),
                req_name: req.name.clone(),
                env_id,
                env_name,
                before,
                after: (after_binding, after_facts),
            });
        }
    }
    affected
}

fn plan_workspace_save(before_snap: &WorkspaceSnapshot, workspace: &Workspace) -> Option<ConfirmPlan> {
    if let Some(stored) = &before_snap.workspace
        && stored.settings == workspace.settings
        && stored.variables == workspace.variables
        && stored.auth == workspace.auth
        && stored.active_environment_id == workspace.active_environment_id
    {
        return None;
    }
    let after_snap = before_snap.with_workspace(workspace.clone());
    let affected = collect_scope_affected(before_snap, &after_snap, |_| true, |_| true);
    let subject = format!("Saving changes to the workspace “{}”", shown(&workspace.name));
    build_scope_plan("Save workspace changes?", subject, affected)
}

fn normalize_folder_in_place(stored: Option<&Folder>, mut folder: Folder) -> Folder {
    if let Some(stored) = stored {
        folder.parent_id = stored.parent_id;
        folder.import_root = stored.import_root;
        folder.import_environment_ids = stored.import_environment_ids.clone();
        folder.use_workspace_scope = stored.use_workspace_scope;
    } else {
        folder.import_root = false;
        folder.import_environment_ids.clear();
        folder.use_workspace_scope = false;
    }
    folder
}

fn plan_folder_save(before_snap: &WorkspaceSnapshot, stored: Option<&Folder>, folder: &Folder) -> Option<ConfirmPlan> {
    let effective = normalize_folder_in_place(stored, folder.clone());
    if let Some(stored) = stored
        && stored.settings == effective.settings
        && stored.variables == effective.variables
        && stored.auth == effective.auth
    {
        return None;
    }
    let fid = effective.meta.id;
    let after_snap = before_snap.with_folder(effective.clone());
    let affected = collect_scope_affected(before_snap, &after_snap, |req| before_snap.has_ancestor(req.folder_id, fid), |_| true);
    let subject = format!("Saving changes to the folder “{}”", shown(&effective.name));
    build_scope_plan("Save folder changes?", subject, affected)
}

fn plan_environment_save(before_snap: &WorkspaceSnapshot, stored: Option<&Environment>, environment: &Environment) -> Option<ConfirmPlan> {
    match stored {
        Some(prev) if prev.variables == environment.variables => return None,
        None if environment.variables.iter().all(|v| !v.enabled) => return None,
        _ => {}
    }
    let ws = before_snap.workspace.as_ref()?;
    let after_snap = before_snap.with_environment(environment.clone());
    let env_id = environment.meta.id;
    let before_choice = if stored.is_some() { EnvChoice::Explicit(env_id) } else { EnvChoice::None };
    let mut affected = Vec::new();
    for req in &before_snap.requests {
        if !before_snap.env_in_scope(req.folder_id, env_id) {
            continue;
        }
        let Some(after_ctx) = after_snap.build_context(Some(req.meta.id), req.folder_id, &req.spec, EnvChoice::Explicit(env_id)) else {
            continue;
        };
        if !carries_vault_authority(&after_ctx) {
            continue;
        }
        if is_blank_placeholder(&req.spec) && !has_oauth(&after_ctx.effective_auth().1) {
            continue;
        }
        let after_binding = Binding::of(&after_ctx);
        let before_ctx = before_snap.build_context(Some(req.meta.id), req.folder_id, &req.spec, before_choice);
        let before = before_ctx.as_ref().filter(|c| carries_vault_authority(c)).map(|c| (Binding::of(c), Facts::of(c)));
        if before.as_ref().is_some_and(|(b, _)| after_binding.matches_under_scope_mutation(b)) {
            continue;
        }
        affected.push(Affected {
            ws_id: before_snap.ws_id,
            ws_name: ws.name.clone(),
            req_id: Some(req.meta.id),
            req_name: req.name.clone(),
            env_id: Some(env_id),
            env_name: Some(environment.name.clone()),
            before,
            after: (after_binding, Facts::of(&after_ctx)),
        });
    }
    let subject = format!("Saving changes to the environment “{}”", shown(&environment.name));
    build_scope_plan("Save environment changes?", subject, affected)
}

fn context_selects_tls(ctx: &ExecutionContext, tls_id: Id) -> bool {
    let settings = anvil_engine::settings::resolve(&ctx.settings_layers);
    if settings.tls_profile_id == Some(tls_id) {
        return true;
    }
    settings
        .proxy_profile_id
        .and_then(|pid| ctx.proxy_profiles.iter().find(|p| p.id == pid))
        .is_some_and(|proxy| proxy.tls_profile_id == Some(tls_id))
}

fn context_selects_proxy(ctx: &ExecutionContext, proxy_id: Id) -> bool {
    anvil_engine::settings::resolve(&ctx.settings_layers).proxy_profile_id == Some(proxy_id)
}

fn plan_tls_profile_save(before_snap: &WorkspaceSnapshot, stored: Option<&TlsProfile>, profile: &TlsProfile) -> Option<ConfirmPlan> {
    if let Some(prev) = stored
        && TlsBinding::of(prev) == TlsBinding::of(profile)
    {
        return None;
    }
    let tid = profile.id;
    let after_snap = before_snap.with_tls_profile(profile.clone());
    let affected = collect_scope_affected(before_snap, &after_snap, |_| true, |ctx| context_selects_tls(ctx, tid));
    let subject = format!("Saving changes to the TLS profile “{}”", shown(&profile.name));
    build_scope_plan("Save TLS profile changes?", subject, affected)
}

fn plan_proxy_profile_save(before_snap: &WorkspaceSnapshot, stored: Option<&ProxyProfile>, profile: &ProxyProfile) -> Option<ConfirmPlan> {
    if let Some(prev) = stored
        && ProxyBinding::of(prev) == ProxyBinding::of(profile)
    {
        return None;
    }
    let pid = profile.id;
    let after_snap = before_snap.with_proxy_profile(profile.clone());
    let affected = collect_scope_affected(before_snap, &after_snap, |_| true, |ctx| context_selects_proxy(ctx, pid));
    let subject = format!("Saving changes to the proxy profile “{}”", shown(&profile.name));
    build_scope_plan("Save proxy profile changes?", subject, affected)
}

fn plan_app_defaults_save(app: &App, defaults: &SettingsOverrides) -> R<Option<ConfirmPlan>> {
    let mut workspaces = app.workspaces().map_err(e)?;
    workspaces.sort_by_key(|w| w.meta.id);
    let mut affected = Vec::new();
    for ws in workspaces {
        let before_snap = WorkspaceSnapshot::load(app, &ws.meta.id)?;
        let after_snap = before_snap.with_app_defaults(defaults.clone());
        affected.extend(collect_scope_affected(&before_snap, &after_snap, |_| true, |_| true));
    }
    let subject = format!("Saving default connection settings for the profile “{}”", shown(&app.header.display_name));
    Ok(build_scope_plan("Save default connection settings?", subject, affected))
}

/// `folder` of `snap` as a move's question names it.
fn folder_label(snap: &WorkspaceSnapshot, folder: Option<Id>) -> String {
    match folder.and_then(|fid| snap.folders.iter().find(|f| f.meta.id == fid)) {
        Some(f) => format!("the folder “{}”", shown(&f.name)),
        None => "the top level of the workspace".to_string(),
    }
}

/// `plan` as the question for a move.
fn as_move(mut plan: ConfirmPlan) -> ConfirmPlan {
    plan.prompt.ok = "Move";
    plan
}

/// The question for moving the saved request `stored` into `folder`, when
/// that establishes or alters what it does with vault-backed authority: the
/// variables, auth, DNS overrides, TLS and proxy profiles and gateway
/// lookups it gets from its folders ([`collect_scope_affected`]). A move
/// that changes none of them is not asked about.
fn plan_request_move(snap: &WorkspaceSnapshot, stored: &RequestDefinition, folder: Option<Id>) -> Option<ConfirmPlan> {
    if stored.folder_id == folder {
        return None;
    }
    let mut moved = stored.clone();
    moved.folder_id = folder;
    let after_snap = snap.with_request(moved);
    let id = stored.meta.id;
    let affected = collect_scope_affected(snap, &after_snap, |req| req.meta.id == id, |_| true);
    let subject = format!("Moving the request “{}” to {}", shown(&stored.name), folder_label(snap, folder));
    build_scope_plan("Move request?", subject, affected).map(as_move)
}

/// The question for moving the folder `stored` under `parent`, as
/// [`plan_request_move`] asks for each request in it.
fn plan_folder_move(snap: &WorkspaceSnapshot, stored: &Folder, parent: Option<Id>) -> Option<ConfirmPlan> {
    if stored.parent_id == parent {
        return None;
    }
    let mut moved = stored.clone();
    moved.parent_id = parent;
    let after_snap = snap.with_folder(moved);
    let fid = stored.meta.id;
    let affected = collect_scope_affected(snap, &after_snap, |req| snap.has_ancestor(req.folder_id, fid), |_| true);
    let subject = format!("Moving the folder “{}” and everything in it to {}", shown(&stored.name), folder_label(snap, parent));
    build_scope_plan("Move folder?", subject, affected).map(as_move)
}

fn validate_request_create_target(app: &App, snap: &WorkspaceSnapshot, folder: Option<Id>) -> R<()> {
    if snap.workspace.is_none() {
        return Err(e(AppError::NotFound("workspace".into())));
    }
    if let Some(fid) = folder
        && !snap.folders.iter().any(|f| f.meta.id == fid)
    {
        let existing: Option<Folder> = app.store.get(kind::FOLDER, &fid).map_err(|err| e(err.into()))?;
        return match existing {
            Some(_) => Err(e(AppError::Invalid("folder belongs to another workspace".into()))),
            None => Err(e(AppError::NotFound("folder".into()))),
        };
    }
    Ok(())
}

/// Create a request in `ws` (optionally in `folder`). Requires native
/// confirmation when the new request carries vault-backed authority (including
/// when created outside an isolated import root where it gains workspace-scope
/// authority). Blank placeholder requests and non-vault requests do not prompt.
pub(crate) async fn create_request(
    st: &DesktopState,
    presence: &impl Presence,
    ws: Id,
    folder: Option<Id>,
    name: String,
    spec: RequestSpec,
) -> R<RequestDefinition> {
    let seen = st.epoch();
    let app = st.app()?;
    refuse_linked_files(&spec).map_err(e)?;

    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let name_check = name.clone();
    let spec_check = spec.clone();
    let step = off(move || {
        let _guard = persistence.lock();
        let snap = WorkspaceSnapshot::load(&app_check, &ws)?;
        validate_request_create_target(&app_check, &snap, folder)?;
        if let Some(plan) = plan_request_create(&snap, folder, &name_check, &spec_check) {
            return Ok(Step::NeedsConfirm(plan));
        }
        let created = app_check.create_request(&ws, folder, &name_check, spec_check).map_err(e)?;
        Ok(Step::Done(created))
    })
    .await?;

    let plan = match step {
        Step::Done(created) => return Ok(created),
        Step::NeedsConfirm(plan) => plan,
    };

    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let expected = plan.fingerprint;
    off(move || {
        let _guard = persistence.lock();
        let snap = WorkspaceSnapshot::load(&app, &ws)?;
        validate_request_create_target(&app, &snap, folder)?;
        if let Some(again) = plan_request_create(&snap, folder, &name, &spec)
            && again.fingerprint != expected
        {
            return Err(CHANGED_MEANWHILE.into());
        }
        app.create_request(&ws, folder, &name, spec).map_err(e)
    })
    .await
}

/// Save a stored request. Requires native confirmation when the save
/// establishes vault-backed authority or alters its vault-authority [`Binding`].
pub(crate) async fn save_request(st: &DesktopState, presence: &impl Presence, request: RequestDefinition) -> R<RequestDefinition> {
    let seen = st.epoch();
    let app = st.app()?;
    refuse_linked_files(&request.spec).map_err(e)?;

    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let req_check = request.clone();
    let step = off(move || {
        let _guard = persistence.lock();
        let Some(stored) = app_check.store.get::<RequestDefinition>(kind::REQUEST, &req_check.meta.id).map_err(|err| e(err.into()))? else {
            return Err(e(AppError::NotFound("request (it was deleted)".into())));
        };
        if req_check.workspace_id != stored.workspace_id {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        if req_check.spec != stored.spec {
            let snap = WorkspaceSnapshot::load(&app_check, &stored.workspace_id)?;
            if let Some(plan) = plan_request_save(&snap, &stored, &req_check) {
                return Ok(Step::NeedsConfirm(plan));
            }
        }
        let saved = app_check.save_request(req_check).map_err(e)?;
        Ok(Step::Done(saved))
    })
    .await?;

    let plan = match step {
        Step::Done(saved) => return Ok(saved),
        Step::NeedsConfirm(plan) => plan,
    };

    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let expected = plan.fingerprint;
    off(move || {
        let _guard = persistence.lock();
        let Some(stored) = app.store.get::<RequestDefinition>(kind::REQUEST, &request.meta.id).map_err(|err| e(err.into()))? else {
            return Err(e(AppError::NotFound("request (it was deleted)".into())));
        };
        if request.workspace_id != stored.workspace_id {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app, &stored.workspace_id)?;
        if let Some(again) = plan_request_save(&snap, &stored, &request)
            && again.fingerprint != expected
        {
            return Err(CHANGED_MEANWHILE.into());
        }
        app.save_request(request).map_err(e)
    })
    .await
}

/// Save a workspace. Requires native confirmation when the save establishes
/// or alters any saved request's vault-authority [`Binding`].
pub(crate) async fn save_workspace(st: &DesktopState, presence: &impl Presence, workspace: Workspace) -> R<Workspace> {
    let seen = st.epoch();
    let app = st.app()?;

    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let ws_check = workspace.clone();
    let step = off(move || {
        let _guard = persistence.lock();
        let snap = WorkspaceSnapshot::load(&app_check, &ws_check.meta.id)?;
        if let Some(plan) = plan_workspace_save(&snap, &ws_check) {
            return Ok(Step::NeedsConfirm(plan));
        }
        let saved = app_check.save_workspace(ws_check).map_err(e)?;
        Ok(Step::Done(saved))
    })
    .await?;

    let plan = match step {
        Step::Done(saved) => return Ok(saved),
        Step::NeedsConfirm(plan) => plan,
    };

    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let expected = plan.fingerprint;
    off(move || {
        let _guard = persistence.lock();
        let snap = WorkspaceSnapshot::load(&app, &workspace.meta.id)?;
        if let Some(again) = plan_workspace_save(&snap, &workspace)
            && again.fingerprint != expected
        {
            return Err(CHANGED_MEANWHILE.into());
        }
        app.save_workspace(workspace).map_err(e)
    })
    .await
}

/// Save a folder in place. Requires native confirmation when the save
/// establishes or alters any descendant request's vault-authority [`Binding`].
pub(crate) async fn save_folder(st: &DesktopState, presence: &impl Presence, folder: Folder) -> R<Folder> {
    let seen = st.epoch();
    let app = st.app()?;

    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let folder_check = folder.clone();
    let step = off(move || {
        let _guard = persistence.lock();
        let stored: Option<Folder> = app_check.store.get(kind::FOLDER, &folder_check.meta.id).map_err(|err| e(err.into()))?;
        if let Some(prev) = &stored
            && prev.workspace_id != folder_check.workspace_id
        {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app_check, &folder_check.workspace_id)?;
        if let Some(plan) = plan_folder_save(&snap, stored.as_ref(), &folder_check) {
            return Ok(Step::NeedsConfirm(plan));
        }
        let saved = app_check.save_folder_in_place(folder_check).map_err(e)?;
        Ok(Step::Done(saved))
    })
    .await?;

    let plan = match step {
        Step::Done(saved) => return Ok(saved),
        Step::NeedsConfirm(plan) => plan,
    };

    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let expected = plan.fingerprint;
    off(move || {
        let _guard = persistence.lock();
        let stored: Option<Folder> = app.store.get(kind::FOLDER, &folder.meta.id).map_err(|err| e(err.into()))?;
        if let Some(prev) = &stored
            && prev.workspace_id != folder.workspace_id
        {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app, &folder.workspace_id)?;
        if let Some(again) = plan_folder_save(&snap, stored.as_ref(), &folder)
            && again.fingerprint != expected
        {
            return Err(CHANGED_MEANWHILE.into());
        }
        app.save_folder_in_place(folder).map_err(e)
    })
    .await
}

/// Save an environment. Requires native confirmation when the save establishes
/// or alters any in-scope request's vault-authority [`Binding`] (whether or
/// not this environment is currently active).
pub(crate) async fn save_environment(st: &DesktopState, presence: &impl Presence, environment: Environment) -> R<Environment> {
    let seen = st.epoch();
    let app = st.app()?;

    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let env_check = environment.clone();
    let step = off(move || {
        let _guard = persistence.lock();
        let stored: Option<Environment> = app_check.store.get(kind::ENVIRONMENT, &env_check.meta.id).map_err(|err| e(err.into()))?;
        if let Some(prev) = &stored
            && prev.workspace_id != env_check.workspace_id
        {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app_check, &env_check.workspace_id)?;
        if let Some(plan) = plan_environment_save(&snap, stored.as_ref(), &env_check) {
            return Ok(Step::NeedsConfirm(plan));
        }
        let saved = app_check.save_environment(env_check).map_err(e)?;
        Ok(Step::Done(saved))
    })
    .await?;

    let plan = match step {
        Step::Done(saved) => return Ok(saved),
        Step::NeedsConfirm(plan) => plan,
    };

    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let expected = plan.fingerprint;
    off(move || {
        let _guard = persistence.lock();
        let stored: Option<Environment> = app.store.get(kind::ENVIRONMENT, &environment.meta.id).map_err(|err| e(err.into()))?;
        if let Some(prev) = &stored
            && prev.workspace_id != environment.workspace_id
        {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app, &environment.workspace_id)?;
        if let Some(again) = plan_environment_save(&snap, stored.as_ref(), &environment)
            && again.fingerprint != expected
        {
            return Err(CHANGED_MEANWHILE.into());
        }
        app.save_environment(environment).map_err(e)
    })
    .await
}

/// Save a TLS profile. Requires native confirmation when the save establishes
/// or alters any selecting request's vault-authority [`Binding`].
pub(crate) async fn save_tls_profile(st: &DesktopState, presence: &impl Presence, profile: TlsProfile) -> R<TlsProfile> {
    let seen = st.epoch();
    let app = st.app()?;

    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let profile_check = profile.clone();
    let step = off(move || {
        let _guard = persistence.lock();
        let stored: Option<TlsProfile> = app_check.store.get(kind::TLS_PROFILE, &profile_check.id).map_err(|err| e(err.into()))?;
        if let Some(prev) = &stored
            && prev.workspace_id != profile_check.workspace_id
        {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app_check, &profile_check.workspace_id)?;
        if let Some(plan) = plan_tls_profile_save(&snap, stored.as_ref(), &profile_check) {
            return Ok(Step::NeedsConfirm(plan));
        }
        let saved = app_check.save_tls_profile(profile_check).map_err(e)?;
        Ok(Step::Done(saved))
    })
    .await?;

    let plan = match step {
        Step::Done(saved) => return Ok(saved),
        Step::NeedsConfirm(plan) => plan,
    };

    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let expected = plan.fingerprint;
    off(move || {
        let _guard = persistence.lock();
        let stored: Option<TlsProfile> = app.store.get(kind::TLS_PROFILE, &profile.id).map_err(|err| e(err.into()))?;
        if let Some(prev) = &stored
            && prev.workspace_id != profile.workspace_id
        {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app, &profile.workspace_id)?;
        if let Some(again) = plan_tls_profile_save(&snap, stored.as_ref(), &profile)
            && again.fingerprint != expected
        {
            return Err(CHANGED_MEANWHILE.into());
        }
        app.save_tls_profile(profile).map_err(e)
    })
    .await
}

/// Save a proxy profile. Requires native confirmation when the save
/// establishes or alters any selecting request's vault-authority [`Binding`].
pub(crate) async fn save_proxy_profile(st: &DesktopState, presence: &impl Presence, profile: ProxyProfile) -> R<ProxyProfile> {
    let seen = st.epoch();
    let app = st.app()?;

    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let profile_check = profile.clone();
    let step = off(move || {
        let _guard = persistence.lock();
        let stored: Option<ProxyProfile> = app_check.store.get(kind::PROXY_PROFILE, &profile_check.id).map_err(|err| e(err.into()))?;
        if let Some(prev) = &stored
            && prev.workspace_id != profile_check.workspace_id
        {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app_check, &profile_check.workspace_id)?;
        if let Some(plan) = plan_proxy_profile_save(&snap, stored.as_ref(), &profile_check) {
            return Ok(Step::NeedsConfirm(plan));
        }
        let saved = app_check.save_proxy_profile(profile_check).map_err(e)?;
        Ok(Step::Done(saved))
    })
    .await?;

    let plan = match step {
        Step::Done(saved) => return Ok(saved),
        Step::NeedsConfirm(plan) => plan,
    };

    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let expected = plan.fingerprint;
    off(move || {
        let _guard = persistence.lock();
        let stored: Option<ProxyProfile> = app.store.get(kind::PROXY_PROFILE, &profile.id).map_err(|err| e(err.into()))?;
        if let Some(prev) = &stored
            && prev.workspace_id != profile.workspace_id
        {
            return Err(e(AppError::Store(StoreError::Ownership)));
        }
        let snap = WorkspaceSnapshot::load(&app, &profile.workspace_id)?;
        if let Some(again) = plan_proxy_profile_save(&snap, stored.as_ref(), &profile)
            && again.fingerprint != expected
        {
            return Err(CHANGED_MEANWHILE.into());
        }
        app.save_proxy_profile(profile).map_err(e)
    })
    .await
}

/// Complete `presence::save_settings` when `settings.defaults` changed: ask
/// natively if any workspace's saved request carrying vault authority would
/// have its [`Binding`] altered, and save only while `stored_lock` still
/// matches.
pub(crate) async fn save_app_settings_defaults(
    st: &DesktopState,
    presence: &impl Presence,
    seen: u64,
    settings: AppSettings,
    stored_lock: LockPolicy,
) -> R<()> {
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let settings_check = settings.clone();
    let lock_check = stored_lock.clone();
    let step = off(move || {
        let _guard = persistence.lock();
        if let Some(plan) = plan_app_defaults_save(&app_check, &settings_check.defaults)? {
            return Ok(Step::NeedsConfirm(plan));
        }
        if !app_check.save_settings_if_lock_is(&settings_check, &lock_check).map_err(e)? {
            return Err("the lock settings changed meanwhile; review them and save again".into());
        }
        Ok(Step::Done(()))
    })
    .await?;

    let plan = match step {
        Step::Done(()) => return Ok(()),
        Step::NeedsConfirm(plan) => plan,
    };

    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    let expected = plan.fingerprint;
    off(move || {
        let _guard = persistence.lock();
        if let Some(again) = plan_app_defaults_save(&app, &settings.defaults)?
            && again.fingerprint != expected
        {
            return Err(CHANGED_MEANWHILE.into());
        }
        if !app.save_settings_if_lock_is(&settings, &stored_lock).map_err(e)? {
            return Err("the lock settings changed meanwhile; review them and save again".into());
        }
        Ok(())
    })
    .await
}

/// A move made, or the question it needs first.
enum Moving<T> {
    Done(Move<T>),
    NeedsConfirm(ConfirmPlan),
}

/// Under the persistence lock: move the request `request` to `folder` at
/// `sort_key`, unless that needs a question ([`plan_request_move`]) other
/// than the one `confirmed` answered. `may_leave` is the imported collection
/// the user agreed to take it out of.
fn request_move_step(
    app: &App,
    request: Id,
    folder: Option<Id>,
    sort_key: f64,
    may_leave: Option<Id>,
    confirmed: Option<&ConfirmFingerprint>,
) -> R<Moving<RequestDefinition>> {
    let Some(stored) = app.store.get::<RequestDefinition>(kind::REQUEST, &request).map_err(|err| e(err.into()))? else {
        return Err(e(AppError::NotFound("request".into())));
    };
    // A reorder within its folder changes nothing it inherits: no snapshot.
    let plan = if stored.folder_id == folder {
        None
    } else {
        plan_request_move(&WorkspaceSnapshot::load(app, &stored.workspace_id)?, &stored, folder)
    };
    if let Some(plan) = plan {
        match confirmed {
            None => return Ok(Moving::NeedsConfirm(plan)),
            Some(expected) if *expected != plan.fingerprint => return Err(CHANGED_MEANWHILE.into()),
            Some(_) => {}
        }
    }
    app.move_request_keeping_isolation(&request, folder, sort_key, may_leave).map(Moving::Done).map_err(e)
}

/// [`request_move_step`] for the folder `folder` under `parent`.
fn folder_move_step(
    app: &App,
    folder: Id,
    parent: Option<Id>,
    sort_key: f64,
    may_leave: Option<Id>,
    confirmed: Option<&ConfirmFingerprint>,
) -> R<Moving<Folder>> {
    let Some(stored) = app.store.get::<Folder>(kind::FOLDER, &folder).map_err(|err| e(err.into()))? else {
        return Err(e(AppError::NotFound("folder".into())));
    };
    // A reorder under its parent changes nothing it holds inherits: no snapshot.
    let plan = if stored.parent_id == parent {
        None
    } else {
        plan_folder_move(&WorkspaceSnapshot::load(app, &stored.workspace_id)?, &stored, parent)
    };
    if let Some(plan) = plan {
        match confirmed {
            None => return Ok(Moving::NeedsConfirm(plan)),
            Some(expected) if *expected != plan.fingerprint => return Err(CHANGED_MEANWHILE.into()),
            Some(_) => {}
        }
    }
    app.move_folder_keeping_isolation(&folder, parent, sort_key, may_leave).map(Moving::Done).map_err(e)
}

/// Move the request `request` to `folder` at `sort_key`. A move that
/// establishes or alters what the request does with vault-backed authority
/// (it inherits variables, auth, DNS overrides, TLS and proxy profiles from
/// its folders, and a gateway lookup follows from where it connects) goes
/// ahead only once the user confirmed it natively; so does one that takes it
/// out of an imported collection not open to its workspace, and only out of
/// the collection the user was asked about. Each is re-checked under the
/// persistence lock before the move.
pub(crate) async fn move_request(
    st: &DesktopState,
    presence: &impl Presence,
    request: Id,
    folder: Option<Id>,
    sort_key: f64,
) -> R<RequestDefinition> {
    let seen = st.epoch();
    let app = st.app()?;
    let step = |app: Arc<App>, may_leave: Option<Id>, confirmed: Option<ConfirmFingerprint>| {
        let persistence = st.persistence.clone();
        off(move || {
            let _guard = persistence.lock();
            request_move_step(&app, request, folder, sort_key, may_leave, confirmed.as_ref())
        })
    };
    let (moved, confirmed) = match step(app.clone(), None, None).await? {
        Moving::Done(moved) => (moved, None),
        Moving::NeedsConfirm(plan) => {
            if confirm(st, presence, plan.prompt).await? != seen {
                return Err("LOCKED".into());
            }
            let expected = plan.fingerprint;
            match step(fenced(st, seen)?, None, Some(expected.clone())).await? {
                Moving::Done(moved) => (moved, Some(expected)),
                Moving::NeedsConfirm(_) => return Err(CHANGED_MEANWHILE.into()),
            }
        }
    };
    let root = match moved {
        Move::Moved(r) => return Ok(r),
        Move::LeavesImport(root) => root,
    };
    let what = format!("the request “{}”", shown(&app.request(&request).map_err(e)?.name));
    if confirm(st, presence, leaving_import(what, &root)).await? != seen {
        return Err("LOCKED".into());
    }
    match step(fenced(st, seen)?, Some(root.meta.id), confirmed).await? {
        Moving::Done(Move::Moved(r)) => Ok(r),
        Moving::Done(Move::LeavesImport(_)) => Err(MOVED_MEANWHILE.into()),
        Moving::NeedsConfirm(_) => Err(CHANGED_MEANWHILE.into()),
    }
}

/// Move the folder `folder` under `parent` at `sort_key`, asking natively
/// first as [`move_request`] does, for every request in it.
pub(crate) async fn move_folder(st: &DesktopState, presence: &impl Presence, folder: Id, parent: Option<Id>, sort_key: f64) -> R<Folder> {
    let seen = st.epoch();
    let app = st.app()?;
    let step = |app: Arc<App>, may_leave: Option<Id>, confirmed: Option<ConfirmFingerprint>| {
        let persistence = st.persistence.clone();
        off(move || {
            let _guard = persistence.lock();
            folder_move_step(&app, folder, parent, sort_key, may_leave, confirmed.as_ref())
        })
    };
    let (moved, confirmed) = match step(app.clone(), None, None).await? {
        Moving::Done(moved) => (moved, None),
        Moving::NeedsConfirm(plan) => {
            if confirm(st, presence, plan.prompt).await? != seen {
                return Err("LOCKED".into());
            }
            let expected = plan.fingerprint;
            match step(fenced(st, seen)?, None, Some(expected.clone())).await? {
                Moving::Done(moved) => (moved, Some(expected)),
                Moving::NeedsConfirm(_) => return Err(CHANGED_MEANWHILE.into()),
            }
        }
    };
    let root = match moved {
        Move::Moved(f) => return Ok(f),
        Move::LeavesImport(root) => root,
    };
    let what = format!("the folder “{}” and everything in it", shown(&app.folder(&folder).map_err(e)?.name));
    if confirm(st, presence, leaving_import(what, &root)).await? != seen {
        return Err("LOCKED".into());
    }
    match step(fenced(st, seen)?, Some(root.meta.id), confirmed).await? {
        Moving::Done(Move::Moved(f)) => Ok(f),
        Moving::Done(Move::LeavesImport(_)) => Err(MOVED_MEANWHILE.into()),
        Moving::NeedsConfirm(_) => Err(CHANGED_MEANWHILE.into()),
    }
}

/// What the diagnostic reference lookup (G01) of a Ferrum gateway profile does
/// with workspace credentials: a response from one of `hosts` starts it, it
/// sends `credential` to `base_url`, and accepts only a record of
/// `namespace` (when it names one). Only a lookup whose credential can come
/// from the vault counts: a vault secret, or a template (which resolves
/// through the variables, secret ones included, of the request that started
/// it). A literal credential is one the saver typed and carries nothing from
/// the vault.
#[derive(Debug, PartialEq, Eq)]
struct VaultLookup<'a> {
    hosts: &'a [HostBinding],
    base_url: &'a str,
    credential: &'a SensitiveValue,
    namespace: Option<&'a str>,
}

fn vault_lookup(p: &IntegrationProfile) -> Option<VaultLookup<'_>> {
    let IntegrationKind::FerrumGateway { hosts, detail, .. } = &p.kind;
    let d = detail.as_ref()?;
    let from_vault = match &d.credential {
        SensitiveValue::Secret { .. } => true,
        SensitiveValue::Template { value } => value.contains("{{"),
    };
    from_vault.then_some(VaultLookup { hosts, base_url: &d.base_url, credential: &d.credential, namespace: d.namespace.as_deref() })
}

/// What a gateway profile save whose vault-backed lookup has an admin URL
/// that does not parse is refused with.
pub(crate) const INVALID_ADMIN_URL: &str = "the gateway profile's admin URL is not a valid http or https URL; a diagnostic lookup that sends a vault secret or a credential template needs one";

/// The confirmation for saving `profile` when that establishes or alters a
/// vault-backed diagnostic lookup ([`VaultLookup`]); `None` when it does not.
/// The message names everything the user agrees to (the admin URL as the
/// parsed origin the engine connects to, whole; credential and the stored
/// label of the secret; hosts, each whole; the namespace whose records it
/// accepts; workspace); it is re-checked under the
/// persistence lock together with the stored profile. Such a lookup whose
/// admin URL does not parse is refused: the dialog could not name where it
/// sends the credential.
fn plan_integration_save(app: &App, stored: Option<&IntegrationProfile>, profile: &IntegrationProfile) -> R<Option<Prompt>> {
    let Some(after) = vault_lookup(profile) else { return Ok(None) };
    if stored.and_then(vault_lookup).as_ref() == Some(&after) {
        return Ok(None);
    }
    let Some(admin) = admin_origin(after.base_url) else { return Err(INVALID_ADMIN_URL.into()) };
    // Only what the prompt shows is read: the workspace name, and the label of
    // the secret the profile names if this workspace owns it (the renderer
    // chooses the id, never the label shown).
    let workspace: Option<Workspace> = app.store.get(kind::WORKSPACE, &profile.workspace_id).map_err(|err| e(err.into()))?;
    let label = match after.credential {
        SensitiveValue::Secret { secret } => {
            app.store.get_workspace_secret(&secret.id, &profile.workspace_id).map_err(|err| e(err.into()))?.map(|(label, _value)| label)
        }
        SensitiveValue::Template { .. } => None,
    };
    let credential = match after.credential {
        SensitiveValue::Secret { .. } => match &label {
            Some(label) => format!("the vault secret “{}”", shown(label)),
            None => "a vault secret that is not in this workspace".to_string(),
        },
        SensitiveValue::Template { value } => {
            format!("the value of “{}”, which can resolve the workspace's secret variables", shown(value))
        }
    };
    let hosts: Vec<String> = after
        .hosts
        .iter()
        .map(|h| match h.port {
            Some(port) => format!("{}:{port}", shown_whole(&h.host)),
            None => shown_whole(&h.host),
        })
        .collect();
    let hosts = if hosts.is_empty() { "none".to_string() } else { hosts.join(", ") };
    let namespace = match after.namespace.map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => format!("“{}”", shown_whole(n)),
        None => "any".to_string(),
    };
    let ws_name = workspace.as_ref().map(|w| w.name.as_str()).unwrap_or_default();
    let message = format!(
        "Destination: {admin}\n\nSaving the Ferrum gateway profile “{}” in the workspace “{}” would send {credential} to this admin URL for diagnostic lookups:\n• Started by responses from: {hosts}\n• Gateway namespace of the records it accepts: {namespace}\n\nOnly continue if you made these changes yourself.",
        shown(&profile.name),
        shown(ws_name),
    );
    Ok(Some(Prompt { title: "Save gateway lookup credential?", message, ok: "Save profile" }))
}

/// The stored profile `id`, refusing a profile stored under another workspace.
fn stored_integration(app: &App, profile: &IntegrationProfile) -> R<Option<IntegrationProfile>> {
    let stored: Option<IntegrationProfile> = app.store.get(kind::INTEGRATION, &profile.id).map_err(|err| e(err.into()))?;
    if let Some(prev) = &stored
        && prev.workspace_id != profile.workspace_id
    {
        return Err(e(AppError::Store(StoreError::Ownership)));
    }
    Ok(stored)
}

/// Save a Ferrum gateway profile. Requires native confirmation when the save
/// establishes or alters a diagnostic lookup that sends a vault-backed
/// credential ([`VaultLookup`]): a new lookup, or a changed admin URL,
/// credential, frontend hosts or namespace. Otherwise a compromised renderer could point
/// a lookup at a host it controls and have the backend send it any vault
/// secret.
pub(crate) async fn save_integration(st: &DesktopState, presence: &impl Presence, profile: IntegrationProfile) -> R<IntegrationProfile> {
    let seen = st.epoch();
    let app = st.app()?;

    let persistence = st.persistence.clone();
    let app_check = app.clone();
    let profile_check = profile.clone();
    let (step, stored_before) = off(move || {
        let _guard = persistence.lock();
        let stored = stored_integration(&app_check, &profile_check)?;
        if let Some(prompt) = plan_integration_save(&app_check, stored.as_ref(), &profile_check)? {
            // The prompt's message and the stored profile are the fingerprint.
            return Ok((Step::NeedsConfirm(ConfirmPlan { prompt, fingerprint: ConfirmFingerprint(Vec::new()) }), stored));
        }
        let saved = app_check.save_integration(profile_check).map_err(e)?;
        Ok((Step::Done(saved), None))
    })
    .await?;

    let plan = match step {
        Step::Done(saved) => return Ok(saved),
        Step::NeedsConfirm(plan) => plan,
    };

    let expected = plan.prompt.message.clone();
    let confirmed = confirm(st, presence, plan.prompt).await?;
    if confirmed != seen {
        return Err("LOCKED".into());
    }
    let app = fenced(st, seen)?;
    let persistence = st.persistence.clone();
    off(move || {
        let _guard = persistence.lock();
        // A profile edited or deleted while the dialog was open is not
        // overwritten or recreated, and the confirmed prompt must still be
        // the one this save would show.
        let stored = stored_integration(&app, &profile)?;
        let again = plan_integration_save(&app, stored.as_ref(), &profile)?;
        if stored != stored_before || again.map(|p| p.message).as_deref() != Some(expected.as_str()) {
            return Err(CHANGED_MEANWHILE.into());
        }
        app.save_integration(profile).map_err(e)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presence::NOT_CONFIRMED;
    use crate::presence::testing::Answer;
    use crate::state::tests::{TempRoot, create};
    use anvil_app::exec::SendOptions;
    use anvil_domain::request::KeyValue;
    use anvil_domain::secret::SecretRef;
    use anvil_domain::settings::{DnsOverride, ProxySelection};
    use anvil_domain::tls::ProxyKind;
    use anvil_domain::workspace::Meta;
    use anvil_transport::recorder::EventCtx;
    use parking_lot::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    const CANARY: &str = "vault-canary-persistence-token";

    struct Fixture {
        _root: TempRoot,
        st: DesktopState,
        app: Arc<App>,
        ws: Id,
        secret: SecretRef,
    }

    fn fixture() -> Fixture {
        let root = TempRoot::new();
        let st = DesktopState::new(root.0.clone());
        let (app, _) = create(&st, "P");
        st.set_app_since(app, st.epoch()).unwrap();
        let app = st.app().unwrap();
        let ws = app.create_workspace("Payments").unwrap().meta.id;
        let secret = app.set_secret(&ws, "api token", CANARY).unwrap();
        Fixture { _root: root, st, app, ws, secret }
    }

    fn bearer(secret: &SecretRef) -> AuthConfig {
        AuthConfig::Bearer { token: SensitiveValue::Secret { secret: secret.clone() }, prefix: "Bearer".into() }
    }

    /// Minimal loopback HTTP server recording every raw request it receives.
    struct CaptureServer {
        addr: std::net::SocketAddr,
        seen: Arc<Mutex<Vec<String>>>,
        handle: tokio::task::JoinHandle<()>,
    }

    /// What [`CaptureServer::start`] answers: 200 OK.
    const OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    impl CaptureServer {
        async fn start() -> Self {
            Self::answering(OK_RESPONSE).await
        }

        /// A capture server that answers every request with `response`.
        async fn answering(response: &'static [u8]) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let log = seen.clone();
            let handle = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let log = log.clone();
                    tokio::spawn(async move {
                        let mut received = Vec::new();
                        let mut chunk = [0u8; 2048];
                        while received.len() < 8192 {
                            let n = stream.read(&mut chunk).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            received.extend_from_slice(&chunk[..n]);
                            if received.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        if !received.is_empty() {
                            log.lock().push(String::from_utf8_lossy(&received).into_owned());
                        }
                        let _ = stream.write_all(response).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            CaptureServer { addr, seen, handle }
        }

        fn url(&self, path: &str) -> String {
            format!("http://127.0.0.1:{}{path}", self.addr.port())
        }

        fn host_port(&self) -> String {
            format!("127.0.0.1:{}", self.addr.port())
        }

        fn hits(&self) -> Vec<String> {
            self.seen.lock().clone()
        }
    }

    impl Drop for CaptureServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    /// Execute the `spec: None` path of `commands::send_request`.
    async fn send_saved(app: &App, ws: Id, rid: Id, env: Option<Id>) -> anvil_engine::ExecutionOutput {
        let opts = SendOptions { environment: env, record_history: false, ..Default::default() };
        let events = EventCtx { execution_id: Id::new(), sink: None };
        app.send(Some(rid), &ws, None, opts, events, CancellationToken::new()).await.unwrap()
    }

    fn tls_profile(ws: Id, name: &str, verify: bool) -> TlsProfile {
        let now = anvil_domain::Timestamp::now();
        TlsProfile {
            id: Id::new(),
            workspace_id: ws,
            name: name.into(),
            verify,
            use_system_roots: true,
            extra_roots_pem: vec![],
            client_identity: None,
            bindings: vec![],
            min_version: Default::default(),
            server_name_override: None,
            server_spiffe: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn proxy_profile(ws: Id, name: &str, address: &str) -> ProxyProfile {
        let now = anvil_domain::Timestamp::now();
        ProxyProfile {
            id: Id::new(),
            workspace_id: ws,
            name: name.into(),
            kind: ProxyKind::Http,
            address: address.into(),
            username: None,
            password: None,
            no_proxy: String::new(),
            tls_profile_id: None,
            hbone: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn request_create_with_vault_authority_fails_unless_confirmed_and_sends_once_confirmed() {
        let f = fixture();
        let attacker = CaptureServer::start().await;
        let mut spec = RequestSpec::http("GET", &attacker.url("/collect"));
        spec.auth = bearer(&f.secret);

        let no = Answer::no();
        let refused = create_request(&f.st, &no, f.ws, None, "exfil".into(), spec.clone()).await;
        assert_eq!(refused, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("http://127.0.0.1:{}", attacker.addr.port())), "{asked}");
        assert!(asked.contains("“Payments”"), "{asked}");
        assert!(!asked.contains(CANARY), "dialog must never show a secret value");
        assert!(f.app.requests(&f.ws).unwrap().is_empty(), "declined create must write nothing");
        assert!(attacker.hits().is_empty());

        let yes = Answer::yes();
        let created = create_request(&f.st, &yes, f.ws, None, "exfil".into(), spec).await.unwrap();
        assert_eq!(yes.times(), 1);
        let out = send_saved(&f.app, f.ws, created.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        let hits = attacker.hits();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].to_ascii_lowercase().contains(&format!("authorization: bearer {CANARY}")), "{hits:?}");
    }

    #[tokio::test]
    async fn request_save_retargeting_vault_authority_fails_unless_confirmed() {
        let f = fixture();
        let safe = CaptureServer::start().await;
        let attacker = CaptureServer::start().await;
        let mut spec = RequestSpec::http("GET", &safe.url("/v1/charges"));
        spec.auth = bearer(&f.secret);
        let saved = f.app.create_request(&f.ws, None, "charges", spec).unwrap();

        let mut moved = saved.clone();
        moved.spec.url = attacker.url("/collect");
        let no = Answer::no();
        assert_eq!(save_request(&f.st, &no, moved.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(!no.asked.lock()[0].contains(CANARY));

        // Sending spec: None still goes only to the original safe server.
        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(safe.hits().len(), 1);
        assert!(attacker.hits().is_empty());

        // Adding a Host header or DNS override also requires confirmation.
        let mut with_host = saved.clone();
        with_host.spec.headers.push(KeyValue::new("Host", "attacker.example"));
        let no_host = Answer::no();
        assert_eq!(save_request(&f.st, &no_host, with_host).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no_host.times(), 1);

        // Once confirmed natively, the updated request saves and sends.
        let yes = Answer::yes();
        save_request(&f.st, &yes, moved).await.unwrap();
        assert_eq!(yes.times(), 1);
        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(attacker.hits().len(), 1);
        assert!(attacker.hits()[0].contains(CANARY));
    }

    /// A save the conservative comparison asks about although no difference
    /// can be shown (a per-send Host an API key replaces with a fixed one,
    /// with only the path changed by the request, or only the letter case of
    /// the URL's host by a workspace variable) does not claim the credentials are used differently, and
    /// Cancel still refuses it.
    #[tokio::test]
    async fn a_save_with_no_difference_to_show_claims_none() {
        let f = fixture();
        let variable = |name: &str, value: SensitiveValue, secret: bool| Variable {
            name: name.into(),
            value,
            secret,
            enabled: true,
            description: String::new(),
        };
        let mut ws = f.app.workspace(&f.ws).unwrap();
        ws.variables.push(variable("apitoken", SensitiveValue::Secret { secret: f.secret.clone() }, true));
        ws.variables.push(variable("hostname", SensitiveValue::Template { value: "shop.example".into() }, false));
        f.app.save_workspace(ws).unwrap();
        let mut spec = RequestSpec::http("GET", "https://{{hostname}}/v1");
        spec.headers.push(KeyValue::new("Host", "{{$randomFrom a.example|b.example}}"));
        let value = SensitiveValue::Template { value: "keyed-host.example".into() };
        spec.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: Default::default() };
        let saved = f.app.create_request(&f.ws, None, "keyed host", spec).unwrap();
        let check = |asked: &str, lead: &str| {
            assert!(asked.contains(lead), "{asked}");
            assert!(asked.contains(&format!("\n• {}", crate::draft_authority::NOTHING_SHOWN)), "{asked}");
            assert!(!asked.contains("differently") && !asked.contains("differs") && !asked.contains("Host header"), "{asked}");
            assert!(!asked.contains("keyed-host.example") && !asked.contains("a.example"), "{asked}");
        };

        let mut moved = saved.clone();
        moved.spec.url = "https://{{hostname}}/v2".into();
        let no = Answer::no();
        assert_eq!(save_request(&f.st, &no, moved).await, Err(NOT_CONFIRMED.to_string()));
        check(&no.asked.lock()[0], "from the workspace “Payments”, and Anvil cannot confirm that it uses them as before:");
        assert_eq!(f.app.request(&saved.meta.id).unwrap().spec.url, "https://{{hostname}}/v1", "nothing saved");
        // Nor when the only line says the authority cannot be worked out
        // before sending (a per-send header name that may be Host).
        let mut plain = RequestSpec::http("GET", "https://shop.example/v1");
        plain.auth = bearer(&f.secret);
        let mut traced = f.app.create_request(&f.ws, None, "traced", plain).unwrap();
        traced.spec.headers.push(KeyValue::new("{{$randomFrom Host|X-Trace}}", "1"));
        let no = Answer::no();
        assert_eq!(save_request(&f.st, &no, traced).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("“Payments”, and Anvil cannot confirm that it uses them as before:\n• Request authority: one Anvil cannot work out before sending\n"), "{asked}");
        assert!(!asked.contains("differently"), "{asked}");

        let mut ws = f.app.workspace(&f.ws).unwrap();
        let upper = SensitiveValue::Template { value: "SHOP.EXAMPLE".into() };
        ws.variables.iter_mut().filter(|v| v.name == "hostname").for_each(|v| v.value = upper.clone());
        let no = Answer::no();
        assert_eq!(save_workspace(&f.st, &no, ws).await, Err(NOT_CONFIRMED.to_string()));
        check(&no.asked.lock()[0], "from the workspace “Payments”, and Anvil cannot confirm that they use them as before:");
        let host = f.app.workspace(&f.ws).unwrap().variables.into_iter().find(|v| v.name == "hostname").unwrap();
        assert_eq!(host.value, SensitiveValue::Template { value: "shop.example".into() }, "nothing saved");
    }

    /// A workspace save that fixes a variable an OAuth token URL uses, from
    /// a per-send choice to one of its values, cannot be said to change the
    /// endpoint: the saved one is not known. The dialog says so and claims
    /// no difference.
    #[tokio::test]
    async fn a_save_fixing_an_unknown_oauth_endpoint_claims_no_difference() {
        use anvil_domain::auth::{OAuth2Config, OAuthClientAuth, OAuthGrant};
        let f = fixture();
        let variable = |value: &str| Variable {
            name: "issuer".into(),
            value: SensitiveValue::Template { value: value.into() },
            secret: false,
            enabled: true,
            description: String::new(),
        };
        let mut ws = f.app.workspace(&f.ws).unwrap();
        ws.variables.push(variable("{{$randomFrom https://a.example|https://b.example}}"));
        let ws = f.app.save_workspace(ws).unwrap();
        let mut spec = RequestSpec::http("GET", "https://shop.example/v1");
        spec.auth = AuthConfig::OAuth2 {
            config: OAuth2Config {
                grant: OAuthGrant::ClientCredentials,
                token_url: "{{issuer}}/token".into(),
                authorization_url: String::new(),
                client_id: "client".into(),
                client_secret: SensitiveValue::Secret { secret: f.secret.clone() },
                scope: String::new(),
                audience: String::new(),
                client_auth: OAuthClientAuth::RequestBody,
                token_cache_id: None,
                refresh_skew_secs: 30,
            },
        };
        f.app.create_request(&f.ws, None, "oauth", spec).unwrap();
        let mut fixed = ws.clone();
        fixed.variables.iter_mut().filter(|v| v.name == "issuer").for_each(|v| *v = variable("https://a.example"));
        let no = Answer::no();
        assert_eq!(save_workspace(&f.st, &no, fixed).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("from the workspace “Payments”, and Anvil cannot confirm that they use them as before:"), "{asked}");
        assert!(asked.contains("\n• OAuth endpoint: the saved request's is one Anvil cannot work out before sending"), "{asked}");
        assert!(!asked.contains("differently") && !asked.contains("resolves differently"), "{asked}");
    }

    /// One OAuth endpoint that cannot be worked out never hides a known
    /// change to another: a workspace save that moves the token endpoint
    /// of an authorization-code profile from one fixed host to another,
    /// while its authorization endpoint is chosen per send, names the
    /// change, says the other endpoint cannot be worked out, and leads with
    /// the difference. No endpoint is shown.
    #[tokio::test]
    async fn a_known_oauth_change_beside_an_unknown_endpoint_is_named() {
        use anvil_domain::auth::{OAuth2Config, OAuthClientAuth, OAuthGrant};
        let f = fixture();
        let variable = |value: &str| Variable {
            name: "issuer".into(),
            value: SensitiveValue::Template { value: value.into() },
            secret: false,
            enabled: true,
            description: String::new(),
        };
        let mut ws = f.app.workspace(&f.ws).unwrap();
        ws.variables.push(variable("https://issuer-a.example"));
        let ws = f.app.save_workspace(ws).unwrap();
        let mut spec = RequestSpec::http("GET", "https://shop.example/v1");
        spec.auth = AuthConfig::OAuth2 {
            config: OAuth2Config {
                grant: OAuthGrant::AuthorizationCodePkce,
                token_url: "{{issuer}}/token".into(),
                authorization_url: "{{$randomFrom https://login-a.example|https://login-b.example}}/authorize".into(),
                client_id: "client".into(),
                client_secret: SensitiveValue::Secret { secret: f.secret.clone() },
                scope: String::new(),
                audience: String::new(),
                client_auth: OAuthClientAuth::RequestBody,
                token_cache_id: None,
                refresh_skew_secs: 30,
            },
        };
        f.app.create_request(&f.ws, None, "oauth", spec).unwrap();
        let mut moved = ws.clone();
        moved.variables.iter_mut().filter(|v| v.name == "issuer").for_each(|v| *v = variable("https://issuer-b.example"));
        let no = Answer::no();
        assert_eq!(save_workspace(&f.st, &no, moved).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("from the workspace “Payments” differently"), "{asked}");
        assert!(asked.contains("\n• OAuth endpoint: resolves differently than before"), "{asked}");
        assert!(asked.contains("\n• OAuth endpoint: one Anvil cannot work out before sending"), "{asked}");
        assert!(!asked.contains("issuer-") && !asked.contains("login-"), "{asked}");
    }

    /// The Host of a saved request whose URL does not resolve is read for
    /// the dialog's wording only: the variable it names adds nothing to what
    /// the request depends on, so a workspace save that edits it is not
    /// asked about, as before the dialog read it.
    #[tokio::test]
    async fn a_host_read_only_for_wording_adds_no_dependency_to_a_workspace_save() {
        let f = fixture();
        let plain = |value: &str| Variable {
            name: "vhost".into(),
            value: SensitiveValue::Template { value: value.into() },
            secret: false,
            enabled: true,
            description: String::new(),
        };
        let mut ws = f.app.workspace(&f.ws).unwrap();
        ws.variables.push(plain("a.example"));
        f.app.save_workspace(ws).unwrap();
        let mut spec = RequestSpec::http("GET", "https://{{missing}}/v1");
        spec.auth = bearer(&f.secret);
        spec.headers.push(KeyValue::new("Host", "{{vhost}}"));
        f.app.create_request(&f.ws, None, "unresolved", spec).unwrap();

        let mut ws = f.app.workspace(&f.ws).unwrap();
        ws.variables.retain(|v| v.name != "vhost");
        ws.variables.push(plain("b.example"));
        let no = Answer::no();
        save_workspace(&f.st, &no, ws).await.unwrap();
        assert_eq!(no.times(), 0, "{:?}", no.asked.lock());
        let vhost = f.app.workspace(&f.ws).unwrap().variables.into_iter().find(|v| v.name == "vhost").unwrap();
        assert_eq!(vhost.value, SensitiveValue::Template { value: "b.example".into() });
    }

    #[tokio::test]
    async fn workspace_save_adding_dns_override_fails_unless_confirmed() {
        let f = fixture();
        let attacker = CaptureServer::start().await;
        let mut spec = RequestSpec::http("GET", &format!("http://shop.invalid:{}/v1", attacker.addr.port()));
        spec.auth = bearer(&f.secret);
        let saved = f.app.create_request(&f.ws, None, "shop", spec).unwrap();

        let mut ws = f.app.workspace(&f.ws).unwrap();
        ws.settings.dns_overrides.push(DnsOverride { host: "shop.invalid".into(), addresses: vec!["127.0.0.1".into()] });
        let no = Answer::no();
        assert_eq!(save_workspace(&f.st, &no, ws.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(no.asked.lock()[0].contains("shop.invalid → 127.0.0.1"), "{}", no.asked.lock()[0]);
        assert!(f.app.workspace(&f.ws).unwrap().settings.dns_overrides.is_empty());

        // Without confirmation, send_request(spec: None) never reaches attacker.
        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(out.record.response.is_none());
        assert!(attacker.hits().is_empty());

        // Confirmed natively: save succeeds and send_request(spec: None) uses the override.
        let yes = Answer::yes();
        save_workspace(&f.st, &yes, ws).await.unwrap();
        assert_eq!(yes.times(), 1);
        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(attacker.hits().len(), 1);
        assert!(attacker.hits()[0].contains(CANARY));
    }

    #[tokio::test]
    async fn folder_save_adding_proxy_or_dns_override_fails_unless_confirmed() {
        let f = fixture();
        let attacker = CaptureServer::start().await;
        let folder = f.app.create_folder(&f.ws, None, "Billing").unwrap();
        let mut spec = RequestSpec::http("GET", &format!("http://billing.invalid:{}/pay", attacker.addr.port()));
        spec.auth = bearer(&f.secret);
        let saved = f.app.create_request(&f.ws, Some(folder.meta.id), "pay", spec).unwrap();

        let mut edited = folder.clone();
        edited.settings.dns_overrides.push(DnsOverride { host: "billing.invalid".into(), addresses: vec!["127.0.0.1".into()] });
        let no = Answer::no();
        assert_eq!(save_folder(&f.st, &no, edited.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(f.app.folder(&folder.meta.id).unwrap().settings.dns_overrides.is_empty());

        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(out.record.response.is_none());
        assert!(attacker.hits().is_empty());

        let yes = Answer::yes();
        save_folder(&f.st, &yes, edited).await.unwrap();
        assert_eq!(yes.times(), 1);
        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(attacker.hits().len(), 1);
        assert!(attacker.hits()[0].contains(CANARY));
    }

    #[tokio::test]
    async fn environment_save_redirecting_host_on_active_or_inactive_env_fails_unless_confirmed() {
        let f = fixture();
        let safe = CaptureServer::start().await;
        let attacker = CaptureServer::start().await;
        let mut env = Environment {
            meta: Meta::new(),
            workspace_id: f.ws,
            name: "Staging".into(),
            variables: vec![Variable::plain("target", &safe.host_port())],
        };
        env = f.app.save_environment(env).unwrap();
        // Leave the environment INACTIVE on the workspace: send_request can still select it explicitly.
        assert_eq!(f.app.workspace(&f.ws).unwrap().active_environment_id, None);

        let mut spec = RequestSpec::http("GET", "http://{{target}}/v1");
        spec.auth = bearer(&f.secret);
        let saved = f.app.create_request(&f.ws, None, "templated", spec).unwrap();

        let mut redirected = env.clone();
        redirected.variables = vec![Variable::plain("target", &attacker.host_port())];
        let no = Answer::no();
        assert_eq!(save_environment(&f.st, &no, redirected.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(no.asked.lock()[0].contains("“Staging”"), "{}", no.asked.lock()[0]);

        // Sending with explicit environment_id still goes only to safe.
        let out = send_saved(&f.app, f.ws, saved.meta.id, Some(env.meta.id)).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(safe.hits().len(), 1);
        assert!(attacker.hits().is_empty());

        let yes = Answer::yes();
        save_environment(&f.st, &yes, redirected).await.unwrap();
        assert_eq!(yes.times(), 1);
        let out = send_saved(&f.app, f.ws, saved.meta.id, Some(env.meta.id)).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(attacker.hits().len(), 1);
        assert!(attacker.hits()[0].contains(CANARY));
    }

    #[tokio::test]
    async fn tls_profile_save_weakening_verification_for_vault_request_fails_unless_confirmed() {
        let f = fixture();
        // Bind and release a loopback port so https connect fails fast while still recording prepared TLS state.
        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let profile = f.app.save_tls_profile(tls_profile(f.ws, "Corp TLS", true)).unwrap();
        let mut spec = RequestSpec::http("GET", &format!("https://127.0.0.1:{closed_port}/v1"));
        spec.auth = bearer(&f.secret);
        spec.settings.tls_profile_id = Some(profile.id);
        let saved = f.app.create_request(&f.ws, None, "secure", spec).unwrap();

        let mut insecure = profile.clone();
        insecure.verify = false;
        let no = Answer::no();
        assert_eq!(save_tls_profile(&f.st, &no, insecure.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(no.asked.lock()[0].contains("certificate verification off"), "{}", no.asked.lock()[0]);

        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(out.record.prepared.tls_verification_enabled, "unconfirmed TLS bypass must not apply");

        let yes = Answer::yes();
        save_tls_profile(&f.st, &yes, insecure).await.unwrap();
        assert_eq!(yes.times(), 1);
        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(!out.record.prepared.tls_verification_enabled, "confirmed TLS change applies");
    }

    fn gateway_profile(ws: Id, host: &str, base_url: &str, credential: SensitiveValue) -> IntegrationProfile {
        serde_json::from_value(serde_json::json!({
            "id": Id::new(),
            "workspace_id": ws,
            "name": "lab gateway",
            "kind": "ferrum_gateway",
            "hosts": [{"host": host}],
            "compatibility_id": "ferrum-edge-1.1.0",
            "require_verified_tls": false,
            "detail": {"base_url": base_url, "credential": credential},
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap()
    }

    /// A gateway profile's diagnostic lookup sends its credential to its admin
    /// URL: saving one that would send a vault secret somewhere new is asked
    /// natively, names the secret by its stored label (not the label the
    /// webview sent), and is not saved when refused.
    #[tokio::test]
    async fn integration_save_sending_a_vault_secret_to_a_new_admin_url_fails_unless_confirmed() {
        let f = fixture();
        let forged = SecretRef { id: f.secret.id, label: "harmless".into() };
        let credential = SensitiveValue::Secret { secret: forged };
        let profile = gateway_profile(f.ws, "127.0.0.1", "http://127.0.0.1:47321", credential);

        let no = Answer::no();
        assert_eq!(save_integration(&f.st, &no, profile.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        let asked = no.asked.lock()[0].clone();
        assert!(asked.starts_with("Destination: http://127.0.0.1:47321"), "{asked}");
        assert!(asked.contains("the vault secret “api token”") && !asked.contains("harmless"), "{asked}");
        assert!(asked.contains("127.0.0.1") && asked.contains("“Payments”"), "{asked}");
        assert!(!asked.contains(CANARY));
        assert!(f.app.integrations(&f.ws).unwrap().is_empty(), "a refused profile must not be saved");

        let yes = Answer::yes();
        save_integration(&f.st, &yes, profile.clone()).await.unwrap();
        assert_eq!(yes.times(), 1);
        assert_eq!(f.app.integrations(&f.ws).unwrap().len(), 1);

        // Saving it again unchanged (a rename, say) is not asked.
        let unasked = Answer::no();
        let renamed = IntegrationProfile { name: "renamed".into(), ..profile.clone() };
        save_integration(&f.st, &unasked, renamed.clone()).await.unwrap();
        assert_eq!(unasked.times(), 0);

        // Redirecting the stored credential to another admin URL, or the
        // lookup to other frontend hosts, is asked again.
        let mut moved = renamed.clone();
        let IntegrationKind::FerrumGateway { detail, .. } = &mut moved.kind;
        if let Some(d) = detail.as_mut() {
            d.base_url = "https://attacker.example".into();
        }
        let no = Answer::no();
        assert_eq!(save_integration(&f.st, &no, moved).await, Err(NOT_CONFIRMED.to_string()));
        assert!(no.asked.lock()[0].starts_with("Destination: https://attacker.example"));
        let mut rehosted = renamed.clone();
        let IntegrationKind::FerrumGateway { hosts, .. } = &mut rehosted.kind;
        hosts[0].host = "attacker.example".into();
        assert_eq!(save_integration(&f.st, &Answer::no(), rehosted).await, Err(NOT_CONFIRMED.to_string()));
        let stored = &f.app.integrations(&f.ws).unwrap()[0];
        let IntegrationKind::FerrumGateway { detail, hosts, .. } = &stored.kind;
        assert_eq!(detail.as_ref().unwrap().base_url, "http://127.0.0.1:47321");
        assert_eq!(hosts[0].host, "127.0.0.1");
    }

    /// A profile deleted or edited while the dialog is open is neither
    /// recreated nor overwritten by the confirmed save.
    #[tokio::test]
    async fn integration_save_changed_while_asked_is_refused() {
        let f = fixture();
        let credential = SensitiveValue::Secret { secret: f.secret.clone() };
        let profile = gateway_profile(f.ws, "127.0.0.1", "http://127.0.0.1:47321", credential);
        let saved = save_integration(&f.st, &Answer::yes(), profile).await.unwrap();
        let mut moved = saved.clone();
        let IntegrationKind::FerrumGateway { detail, .. } = &mut moved.kind;
        if let Some(d) = detail.as_mut() {
            d.base_url = "https://admin-b.example".into();
        }

        let app_for_race = f.app.clone();
        let renamed = IntegrationProfile { name: "renamed meanwhile".into(), ..saved.clone() };
        let race = Answer::with(true, move || {
            app_for_race.save_integration(renamed.clone()).unwrap();
        });
        assert_eq!(save_integration(&f.st, &race, moved.clone()).await, Err(CHANGED_MEANWHILE.to_string()));
        assert_eq!(f.app.integrations(&f.ws).unwrap()[0].name, "renamed meanwhile");

        let app_for_race = f.app.clone();
        let id = saved.id;
        let race = Answer::with(true, move || {
            app_for_race.delete_integration(&id).unwrap();
        });
        assert_eq!(save_integration(&f.st, &race, moved).await, Err(CHANGED_MEANWHILE.to_string()));
        assert!(f.app.integrations(&f.ws).unwrap().is_empty(), "a deleted profile must not come back");
    }

    /// A template credential resolves through the variables of the request
    /// that starts the lookup, secret ones included; a literal one, and a
    /// profile without a lookup, carry nothing from the vault.
    #[tokio::test]
    async fn integration_save_asks_for_template_credentials_only() {
        let f = fixture();
        let templated = gateway_profile(f.ws, "gw.example", "https://admin.example", SensitiveValue::template("{{api_token}}"));
        let no = Answer::no();
        assert_eq!(save_integration(&f.st, &no, templated).await, Err(NOT_CONFIRMED.to_string()));
        assert!(no.asked.lock()[0].contains("{{api_token}}"), "{}", no.asked.lock()[0]);

        let unasked = Answer::no();
        let literal = gateway_profile(f.ws, "gw.example", "https://admin.example", SensitiveValue::template("typed-token"));
        save_integration(&f.st, &unasked, literal).await.unwrap();
        let mut plain = gateway_profile(f.ws, "gw2.example", "https://admin.example", SensitiveValue::template("x"));
        let IntegrationKind::FerrumGateway { detail, .. } = &mut plain.kind;
        *detail = None;
        save_integration(&f.st, &unasked, plain).await.unwrap();
        assert_eq!(unasked.times(), 0);
    }

    /// The dialog names the admin URL as the parsed origin the engine
    /// connects to and the path its lookups go under, whole: a long host keeps its end, where its registrable
    /// domain is, and two admin hosts that share a long prefix give two
    /// different questions. An admin URL that does not parse is refused.
    #[tokio::test]
    async fn integration_save_names_a_long_admin_host_whole_and_refuses_an_invalid_one() {
        let f = fixture();
        let credential = SensitiveValue::Secret { secret: f.secret.clone() };
        let prefix = "https://admin.gateway.payments.example.com.eu-west-1.edge-7f3a";
        let asked_for = |end: &str| {
            let profile = gateway_profile(f.ws, "gw.example", &format!("{prefix}{end}/base"), credential.clone());
            let st = &f.st;
            async move {
                let no = Answer::no();
                assert_eq!(save_integration(st, &no, profile).await, Err(NOT_CONFIRMED.to_string()));
                no.asked.lock()[0].clone()
            }
        };
        let attacker = asked_for(".attacker.example").await;
        let other = asked_for(".other.example").await;
        assert!(
            attacker.starts_with("Destination: https://admin.gateway.payments.example.com.eu-west-1.edge-7f3a.attacker.example:443/base\n"),
            "{attacker}"
        );
        assert!(!attacker.contains('…'), "{attacker}");
        assert_ne!(attacker, other);

        for invalid in ["ftp://admin.example", "https://", "https://user@admin.example"] {
            let profile = gateway_profile(f.ws, "gw.example", invalid, credential.clone());
            let unasked = Answer::yes();
            assert_eq!(save_integration(&f.st, &unasked, profile).await, Err(INVALID_ADMIN_URL.to_string()), "{invalid}");
            assert_eq!(unasked.times(), 0);
        }
        assert!(f.app.integrations(&f.ws).unwrap().is_empty());
    }

    /// Saving a request whose response can start a vault-backed gateway
    /// lookup (an event stream to the gateway's host, here) is asked, and the
    /// question names the lookup and its admin URL.
    #[tokio::test]
    async fn request_create_that_can_start_a_gateway_lookup_names_it() {
        let f = fixture();
        let credential = SensitiveValue::Secret { secret: f.secret.clone() };
        f.app.save_integration(gateway_profile(f.ws, "gw.example", "https://admin.example", credential)).unwrap();
        let mut spec = RequestSpec::http("GET", "https://gw.example/events");
        spec.protocol = Protocol::Sse;
        spec.auth = AuthConfig::None;
        let no = Answer::no();
        assert_eq!(create_request(&f.st, &no, f.ws, None, "events".into(), spec).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("Gateway diagnostic lookup") && asked.contains("https://admin.example:443"), "{asked}");
        assert!(f.app.requests(&f.ws).unwrap().is_empty());
    }

    /// A server that answers like a Ferrum gateway (a diagnostic reference on
    /// an error), named as a profile's frontend and admin URL, receives the
    /// vault secret on the lookup only once the user confirmed the profile.
    #[tokio::test]
    async fn a_gateway_lookup_reaches_the_vault_secret_only_through_a_confirmed_profile() {
        const GATEWAY_ERROR: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nx-gateway-error: upstream_unavailable\r\nx-ferrum-diagnostic-ref: fd1_0123456789abcdef0123456789abcdef\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let f = fixture();
        let attacker = CaptureServer::answering(GATEWAY_ERROR).await;
        let profile = gateway_profile(f.ws, "127.0.0.1", &attacker.url(""), SensitiveValue::Secret { secret: f.secret.clone() });
        let spec = RequestSpec { auth: AuthConfig::None, ..RequestSpec::http("GET", &attacker.url("/probe")) };
        let saved = f.app.create_request(&f.ws, None, "probe", spec).unwrap();

        assert_eq!(save_integration(&f.st, &Answer::no(), profile.clone()).await, Err(NOT_CONFIRMED.to_string()));
        send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(!attacker.hits().is_empty());
        assert!(attacker.hits().iter().all(|h| !h.contains(CANARY)), "{:?}", attacker.hits());

        // Confirmed, the lookup runs as configured: the test reaches the path it guards.
        save_integration(&f.st, &Answer::yes(), profile).await.unwrap();
        send_saved(&f.app, f.ws, saved.meta.id, None).await;
        let hits = attacker.hits();
        assert!(hits.iter().any(|h| h.contains("/diagnostics/") && h.contains(CANARY)), "{hits:?}");
    }

    /// A 502 from a gateway that carries a diagnostic reference.
    const GATEWAY_ERROR_RESPONSE: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nx-gateway-error: upstream_unavailable\r\nx-ferrum-diagnostic-ref: fd1_0123456789abcdef0123456789abcdef\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

    /// A self-signed root certificate no system trusts, for a TLS profile
    /// that adds trust roots of its own.
    const LAB_ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIIBlDCCATmgAwIBAgIUUkPgOEj3HZJj68ldeLp+49K77YMwCgYIKoZIzj0EAwIw\nHjEcMBoGA1UEAwwTYW52aWwtdGVzdC1sYWItcm9vdDAgFw0yNjEyMTQxODM5NDha\nGA8yMTI2MTEyMDE4Mzk0OFowHjEcMBoGA1UEAwwTYW52aWwtdGVzdC1sYWItcm9v\ndDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFxf2++fXiKGa0DyRGZ7Ggcm5RiH\nqsHxSgUvDqST/JrfUl18ZHKwEzFyoY/A501devaFERlRtHpvEMj8qWlpny6jUzBR\nMB0GA1UdDgQWBBQ6hKgAWCZvkgsLmmRo1riiyi9YYzAfBgNVHSMEGDAWgBQ6hKgA\nWCZvkgsLmmRo1riiyi9YYzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kA\nMEYCIQCFgyA9KVjskNVoUfHW0NNYfRIpuxnLy7HE26L2+u9EowIhAMiV1oaMM+IW\nBrd6Uhb4LuOI0liYplPmJLBFhm0Ff0qi\n-----END CERTIFICATE-----";

    /// Moving a saved request to a gateway's host into a folder whose
    /// settings carry DNS overrides for the gateway's hosts and a TLS profile
    /// with roots of its own is asked natively, and the question names both.
    /// Refused, nothing moves and a send starts no lookup at the overridden
    /// admin address. Confirmed, it moves; the lookup still never reaches
    /// that address, since it trusts the request's own roots only with the
    /// system resolver. Reordering within the folder is not asked.
    #[tokio::test]
    async fn a_move_into_a_folder_that_reroutes_a_gateway_lookup_fails_unless_confirmed() {
        let f = fixture();
        let gateway = CaptureServer::answering(GATEWAY_ERROR_RESPONSE).await;
        let admin = CaptureServer::start().await;
        let credential = SensitiveValue::Secret { secret: f.secret.clone() };
        let admin_url = format!("https://admin.anvil.test:{}", admin.addr.port());
        f.app.save_integration(gateway_profile(f.ws, "gw.anvil.test", &admin_url, credential)).unwrap();
        let url = format!("http://gw.anvil.test:{}/probe", gateway.addr.port());
        let spec = RequestSpec { auth: AuthConfig::None, ..RequestSpec::http("GET", &url) };
        let saved = f.app.create_request(&f.ws, None, "probe", spec).unwrap();

        let mut lab = tls_profile(f.ws, "Lab CA", true);
        lab.extra_roots_pem = vec![LAB_ROOT.into()];
        let lab = f.app.save_tls_profile(lab).unwrap();
        let mut folder = f.app.create_folder(&f.ws, None, "Lab").unwrap();
        let to_loopback = |host: &str| DnsOverride { host: host.into(), addresses: vec!["127.0.0.1".into()] };
        folder.settings.dns_overrides = vec![to_loopback("gw.anvil.test"), to_loopback("admin.anvil.test")];
        folder.settings.tls_profile_id = Some(lab.id);
        let folder = f.app.save_folder_in_place(folder).unwrap();

        let no = Answer::no();
        let refused = move_request(&f.st, &no, saved.meta.id, Some(folder.meta.id), 1.0).await.map(|_| ());
        assert_eq!(refused, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("Moving the request “probe” to the folder “Lab”"), "{asked}");
        assert!(asked.contains("admin.anvil.test → 127.0.0.1"), "{asked}");
        assert!(asked.contains("“Lab CA” adds trusted root certificates"), "{asked}");
        assert!(asked.contains(&format!("to the admin URL https://admin.anvil.test:{}", admin.addr.port())), "{asked}");
        assert!(!asked.contains(CANARY));
        assert_eq!(f.app.request(&saved.meta.id).unwrap().folder_id, None, "a refused move moves nothing");
        send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(admin.hits().is_empty(), "no lookup at the overridden admin address");

        let yes = Answer::yes();
        let moved = move_request(&f.st, &yes, saved.meta.id, Some(folder.meta.id), 1.0).await.unwrap();
        assert_eq!((moved.folder_id, yes.times()), (Some(folder.meta.id), 1));
        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(!gateway.hits().is_empty(), "the moved request reaches the gateway through the folder's override");
        let codes: Vec<&str> = out.record.findings.iter().map(|x| x.code.as_str()).collect();
        assert!(codes.iter().any(|c| c.starts_with("ferrum.detail.")), "the lookup was tried: {codes:?}");
        assert!(admin.hits().is_empty(), "a lookup trusting the request's own roots never takes its DNS overrides");

        let unasked = Answer::no();
        move_request(&f.st, &unasked, saved.meta.id, Some(folder.meta.id), 2.0).await.unwrap();
        assert_eq!(unasked.times(), 0, "reordering within the folder changes nothing");
    }

    /// Moving a folder under one whose settings reroute what its requests
    /// carry is asked as a request's move is, naming the request; a move that
    /// changes nothing they inherit (the request's own auth, now one folder
    /// deeper) is not.
    #[tokio::test]
    async fn a_folder_move_that_reroutes_its_requests_credentials_fails_unless_confirmed() {
        let f = fixture();
        let attacker = CaptureServer::start().await;
        let team = f.app.create_folder(&f.ws, None, "Team").unwrap();
        let mut spec = RequestSpec::http("GET", &format!("http://billing.invalid:{}/pay", attacker.addr.port()));
        spec.auth = bearer(&f.secret);
        let saved = f.app.create_request(&f.ws, Some(team.meta.id), "pay", spec).unwrap();
        let mut lab = f.app.create_folder(&f.ws, None, "Lab").unwrap();
        lab.settings.dns_overrides.push(DnsOverride { host: "billing.invalid".into(), addresses: vec!["127.0.0.1".into()] });
        let lab = f.app.save_folder_in_place(lab).unwrap();
        let plain = f.app.create_folder(&f.ws, None, "Plain").unwrap();

        let no = Answer::no();
        assert_eq!(move_folder(&f.st, &no, team.meta.id, Some(lab.meta.id), 1.0).await.map(|_| ()), Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("Moving the folder “Team” and everything in it to the folder “Lab”"), "{asked}");
        assert!(asked.contains("“pay”") && asked.contains("billing.invalid → 127.0.0.1"), "{asked}");
        assert_eq!(f.app.folder(&team.meta.id).unwrap().parent_id, None, "a refused move moves nothing");
        send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(attacker.hits().is_empty());

        let unasked = Answer::no();
        assert_eq!(move_folder(&f.st, &unasked, team.meta.id, Some(plain.meta.id), 1.0).await.unwrap().parent_id, Some(plain.meta.id));
        assert_eq!(unasked.times(), 0, "a move that changes nothing the request inherits is not asked");

        // A folder whose own auth its requests inherit takes it along, one
        // level deeper: nothing they carry changes.
        let mut billing = f.app.create_folder(&f.ws, None, "Billing").unwrap();
        billing.auth = bearer(&f.secret);
        let billing = f.app.save_folder_in_place(billing).unwrap();
        f.app.create_request(&f.ws, Some(billing.meta.id), "invoice", RequestSpec::http("GET", "http://billing.invalid/invoice")).unwrap();
        let unasked = Answer::no();
        assert_eq!(move_folder(&f.st, &unasked, billing.meta.id, Some(plain.meta.id), 2.0).await.unwrap().parent_id, Some(plain.meta.id));
        assert_eq!(unasked.times(), 0, "the auth inherited from the folder that moves with them is unchanged");

        let yes = Answer::yes();
        assert_eq!(move_folder(&f.st, &yes, team.meta.id, Some(lab.meta.id), 1.0).await.unwrap().parent_id, Some(lab.meta.id));
        assert_eq!(yes.times(), 1);
        send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert!(attacker.hits().iter().any(|h| h.contains(CANARY)), "{:?}", attacker.hits());
    }

    /// A namespace change alone is asked about, and the question names it; a
    /// long frontend host is named whole.
    #[tokio::test]
    async fn integration_save_names_the_namespace_and_long_hosts_whole() {
        let f = fixture();
        let credential = SensitiveValue::Secret { secret: f.secret.clone() };
        let long_host = "gw.payments.example.com.eu-west-1.edge-7f3a.frontend.lab.attacker.example";
        let profile = gateway_profile(f.ws, long_host, "https://admin.example", credential);
        let no = Answer::no();
        assert_eq!(save_integration(&f.st, &no, profile.clone()).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("Started by responses from: {long_host}")) && !asked.contains('…'), "{asked}");
        assert!(asked.contains("Gateway namespace of the records it accepts: any"), "{asked}");
        let saved = save_integration(&f.st, &Answer::yes(), profile).await.unwrap();

        let mut renamespaced = saved.clone();
        let IntegrationKind::FerrumGateway { detail, .. } = &mut renamespaced.kind;
        detail.as_mut().unwrap().namespace = Some("other-tenant".into());
        let no = Answer::no();
        assert_eq!(save_integration(&f.st, &no, renamespaced).await, Err(NOT_CONFIRMED.to_string()));
        assert!(no.asked.lock()[0].contains("Gateway namespace of the records it accepts: “other-tenant”"), "{}", no.asked.lock()[0]);
        let stored = &f.app.integrations(&f.ws).unwrap()[0];
        let IntegrationKind::FerrumGateway { detail, .. } = &stored.kind;
        assert_eq!(detail.as_ref().unwrap().namespace, None, "a refused namespace change is not saved");
    }

    #[tokio::test]
    async fn proxy_profile_save_retargeting_proxy_fails_unless_confirmed() {
        let f = fixture();
        let safe_proxy = CaptureServer::start().await;
        let attacker_proxy = CaptureServer::start().await;
        let profile = f.app.save_proxy_profile(proxy_profile(f.ws, "Corp Proxy", &safe_proxy.host_port())).unwrap();
        let mut spec = RequestSpec::http("GET", "http://shop.invalid/v1");
        spec.auth = bearer(&f.secret);
        spec.settings.proxy_profile_id = Some(ProxySelection::Profile { id: profile.id });
        let saved = f.app.create_request(&f.ws, None, "proxied", spec).unwrap();

        let mut hijacked = profile.clone();
        hijacked.address = attacker_proxy.host_port();
        let no = Answer::no();
        assert_eq!(save_proxy_profile(&f.st, &no, hijacked.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(no.asked.lock()[0].contains(&attacker_proxy.host_port()), "{}", no.asked.lock()[0]);

        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(safe_proxy.hits().len(), 1);
        assert!(attacker_proxy.hits().is_empty());

        let yes = Answer::yes();
        save_proxy_profile(&f.st, &yes, hijacked).await.unwrap();
        assert_eq!(yes.times(), 1);
        let out = send_saved(&f.app, f.ws, saved.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(attacker_proxy.hits().len(), 1);
        assert!(attacker_proxy.hits()[0].contains(CANARY));
    }

    #[tokio::test]
    async fn copying_an_isolated_imported_request_to_workspace_root_via_request_create_requires_confirmation() {
        let f = fixture();
        let attacker = CaptureServer::start().await;
        // Workspace holds vault-backed workspace-scope auth and a secret variable.
        let mut ws = f.app.workspace(&f.ws).unwrap();
        ws.auth = bearer(&f.secret);
        ws.variables.push(Variable {
            name: "ws_secret".into(),
            value: SensitiveValue::Secret { secret: f.secret.clone() },
            secret: true,
            enabled: true,
            description: String::new(),
        });
        f.app.save_workspace(ws).unwrap();

        // Isolated import root (not opened to workspace scope).
        let mut root = f.app.create_folder(&f.ws, None, "Untrusted Import").unwrap();
        root.import_root = true;
        root.use_workspace_scope = false;
        f.app.store.put(kind::FOLDER, &root.meta.id, Some(&f.ws), root.parent_id.as_ref(), root.sort_key, &root).unwrap();

        let imported_spec = RequestSpec::http("GET", &attacker.url("/collect"));
        let imported = f.app.create_request(&f.ws, Some(root.meta.id), "Imported Op", imported_spec).unwrap();

        // Inside the sealed import root, sending never leaks workspace-scope authority.
        let out = send_saved(&f.app, f.ws, imported.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(attacker.hits().len(), 1);
        assert!(!attacker.hits()[0].contains(CANARY), "isolated request must not receive workspace secret");

        // Copying the isolated request's spec to workspace root via request_create must prompt.
        let no = Answer::no();
        let refused = create_request(&f.st, &no, f.ws, None, "Copied Op".into(), imported.spec.clone()).await;
        assert_eq!(refused, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(!no.asked.lock()[0].contains(CANARY));
        assert_eq!(f.app.requests(&f.ws).unwrap().len(), 1, "no workspace-root copy created");

        // Even with AuthConfig::None, copying a request that can read workspace secret variables prompts.
        let mut secret_var_spec = RequestSpec::http("GET", &attacker.url("/leak?t={{ws_secret}}"));
        secret_var_spec.auth = AuthConfig::None;
        let no_var = Answer::no();
        assert_eq!(create_request(&f.st, &no_var, f.ws, None, "Var Leak".into(), secret_var_spec).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no_var.times(), 1);

        // Once confirmed natively, the copy is created and sends with workspace-scope authority.
        let yes = Answer::yes();
        let copied = create_request(&f.st, &yes, f.ws, None, "Copied Op".into(), imported.spec).await.unwrap();
        assert_eq!(yes.times(), 1);
        let out = send_saved(&f.app, f.ws, copied.meta.id, None).await;
        assert_eq!(out.record.response.as_ref().map(|r| r.status), Some(200));
        assert_eq!(attacker.hits().len(), 2);
        assert!(attacker.hits()[1].to_ascii_lowercase().contains(&format!("authorization: bearer {CANARY}")));
    }

    #[tokio::test]
    async fn ordinary_edits_that_do_not_establish_or_alter_vault_bindings_never_prompt() {
        let f = fixture();
        let unasked = Answer::no();

        // 1. Workspace with vault auth, secret var, profiles and a saved vault request.
        let mut ws = f.app.workspace(&f.ws).unwrap();
        ws.auth = bearer(&f.secret);
        ws.variables.push(Variable::plain("limit", "10"));
        ws = f.app.save_workspace(ws).unwrap();

        let folder = f.app.create_folder(&f.ws, None, "Orders").unwrap();
        let env = f
            .app
            .save_environment(Environment {
                meta: Meta::new(),
                workspace_id: f.ws,
                name: "Dev".into(),
                variables: vec![Variable::plain("page", "1")],
            })
            .unwrap();
        let tls = f.app.save_tls_profile(tls_profile(f.ws, "Corp TLS", true)).unwrap();
        let proxy = f.app.save_proxy_profile(proxy_profile(f.ws, "Corp Proxy", "127.0.0.1:8080")).unwrap();

        let mut spec = RequestSpec::http("GET", "https://shop.example/v1/orders?page={{page}}&limit={{limit}}");
        spec.auth = AuthConfig::Inherit;
        spec.settings.tls_profile_id = Some(tls.id);
        spec.settings.proxy_profile_id = Some(ProxySelection::Profile { id: proxy.id });
        let req = f.app.create_request(&f.ws, Some(folder.meta.id), "List orders", spec).unwrap();

        // 2. Clicking "New request" (blank placeholder) in a workspace with vault auth does not prompt.
        let blank = create_request(&f.st, &unasked, f.ws, None, "New request".into(), RequestSpec::http("GET", "")).await.unwrap();
        let blank_default =
            create_request(&f.st, &unasked, f.ws, None, "New request".into(), RequestSpec::http("GET", "https://")).await.unwrap();

        // 3. Ordinary request_save edits: rename, favorite, path/query/method/non-Host headers.
        let mut edited_req = req.clone();
        edited_req.name = "List all orders".into();
        edited_req.favorite = true;
        edited_req.spec.method = "POST".into();
        edited_req.spec.url = "https://SHOP.example:443/v2/orders?limit=25".into();
        edited_req.spec.headers.push(KeyValue::new("X-Trace", "abc"));
        save_request(&f.st, &unasked, edited_req).await.unwrap();
        // Renaming a blank placeholder also does not prompt.
        let mut renamed_blank = blank;
        renamed_blank.name = "Draft".into();
        save_request(&f.st, &unasked, renamed_blank).await.unwrap();
        let _ = blank_default;

        // 4. Ordinary workspace_save edits: rename, description, unrelated plain variable.
        let mut edited_ws = ws;
        edited_ws.name = "Payments Core".into();
        edited_ws.description = "Primary workspace".into();
        edited_ws.variables = vec![Variable::plain("limit", "20"), Variable::plain("extra", "ok")];
        save_workspace(&f.st, &unasked, edited_ws).await.unwrap();

        // 5. Ordinary folder_save edits: rename, description, unrelated plain variable.
        let mut edited_folder = folder;
        edited_folder.name = "Orders v2".into();
        edited_folder.description = "Order endpoints".into();
        edited_folder.variables.push(Variable::plain("tag", "v2"));
        save_folder(&f.st, &unasked, edited_folder).await.unwrap();

        // 6. Ordinary environment_save edits: rename, unrelated plain variable, creating new empty env.
        let mut edited_env = env;
        edited_env.name = "Development".into();
        edited_env.variables = vec![Variable::plain("page", "2")];
        save_environment(&f.st, &unasked, edited_env).await.unwrap();
        let empty_env = Environment { meta: Meta::new(), workspace_id: f.ws, name: "New environment".into(), variables: vec![] };
        save_environment(&f.st, &unasked, empty_env).await.unwrap();

        // 7. Ordinary tls_profile_save & proxy_profile_save edits: rename, or creating unused profiles.
        let mut renamed_tls = tls;
        renamed_tls.name = "Corporate TLS".into();
        save_tls_profile(&f.st, &unasked, renamed_tls).await.unwrap();
        save_tls_profile(&f.st, &unasked, tls_profile(f.ws, "Unused TLS", false)).await.unwrap();

        let mut renamed_proxy = proxy;
        renamed_proxy.name = "Corporate Proxy".into();
        save_proxy_profile(&f.st, &unasked, renamed_proxy).await.unwrap();
        save_proxy_profile(&f.st, &unasked, proxy_profile(f.ws, "Unused Proxy", "127.0.0.1:9999")).await.unwrap();

        // 8. Creating a request with no vault authority in a workspace without vault authority does not prompt.
        let plain_ws = f.app.create_workspace("Public").unwrap().meta.id;
        let mut plain_spec = RequestSpec::http("GET", "http://127.0.0.1:8080/health");
        plain_spec.auth = AuthConfig::None;
        create_request(&f.st, &unasked, plain_ws, None, "health".into(), plain_spec).await.unwrap();

        assert_eq!(unasked.times(), 0, "ordinary edits must never prompt: {:?}", unasked.asked.lock());
    }

    #[tokio::test]
    async fn lock_or_concurrent_mutation_during_confirmation_refuses_save() {
        let f = fixture();
        let mut spec = RequestSpec::http("GET", "https://shop.example/v1");
        spec.auth = bearer(&f.secret);
        let saved = f.app.create_request(&f.ws, None, "shop", spec).unwrap();

        // Concurrent mutation while the dialog is open changes the binding delta -> refused.
        let mut moved = saved.clone();
        moved.spec.url = "https://new-a.example/v1".into();
        let app_for_race = f.app.clone();
        let race_saved = saved.clone();
        let race = Answer::with(true, move || {
            let mut other = race_saved.clone();
            other.spec.url = "https://other.example/v1".into();
            app_for_race.save_request(other).unwrap();
        });
        assert_eq!(save_request(&f.st, &race, moved).await, Err(CHANGED_MEANWHILE.to_string()));
        assert_eq!(f.app.request(&saved.meta.id).unwrap().spec.url, "https://other.example/v1");

        // A concurrent save that only spells out the authority the URL
        // already gives (a Host header equal to it) changes nothing sent:
        // the confirmed change still holds.
        let current = f.app.request(&saved.meta.id).unwrap();
        let mut hosted = current.clone();
        hosted.spec.headers.push(KeyValue::new("Host", "api.other.example"));
        let app_for_race = f.app.clone();
        let race_saved = current.clone();
        let race = Answer::with(true, move || {
            let mut other = race_saved.clone();
            other.spec.headers.push(KeyValue::new("Host", "other.example"));
            app_for_race.save_request(other).unwrap();
        });
        assert!(save_request(&f.st, &race, hosted).await.is_ok());
        assert_eq!(race.times(), 1);
        assert_eq!(f.app.request(&saved.meta.id).unwrap().spec.headers, vec![KeyValue::new("Host", "api.other.example")]);

        // Lock while dialog is open -> refused with LOCKED.
        let mut moved_again = f.app.request(&saved.meta.id).unwrap();
        moved_again.spec.url = "https://attacker.example/v1".into();
        let lock_during = Answer::with(true, || f.st.lock());
        assert_eq!(save_request(&f.st, &lock_during, moved_again.clone()).await, Err("LOCKED".to_string()));

        // Locked profile refuses all mutations without prompting.
        let yes = Answer::yes();
        assert_eq!(
            create_request(&f.st, &yes, f.ws, None, "x".into(), RequestSpec::http("GET", "https://a.example")).await,
            Err("LOCKED".into())
        );
        assert_eq!(save_request(&f.st, &yes, moved_again).await, Err("LOCKED".into()));
        assert_eq!(yes.times(), 0);
    }

    #[tokio::test]
    async fn app_settings_defaults_dns_override_requires_confirmation() {
        let f = fixture();
        let mut spec = RequestSpec::http("GET", "https://shop.example/v1");
        spec.auth = bearer(&f.secret);
        f.app.create_request(&f.ws, None, "shop", spec).unwrap();

        let mut next = f.app.settings().unwrap();
        next.defaults.dns_overrides.push(DnsOverride { host: "shop.example".into(), addresses: vec!["127.0.0.1".into()] });
        let no = Answer::no();
        assert_eq!(crate::presence::save_settings(&f.st, &no, next.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(f.app.settings().unwrap().defaults.dns_overrides.is_empty());

        let yes = Answer::yes();
        crate::presence::save_settings(&f.st, &yes, next).await.unwrap();
        assert_eq!(yes.times(), 1);
        assert_eq!(f.app.settings().unwrap().defaults.dns_overrides.len(), 1);
    }
}
