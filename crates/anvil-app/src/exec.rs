//! Build frozen execution contexts from storage and run them through the
//! shared engine, recording redacted history.

use crate::device_identity::{selected_tls_profiles, uses_device_identity};
use crate::file_grants::FilePurpose;
use crate::linked_files::{LinkedFileReferrer, read_bound_file};
use crate::{App, AppError, Result};
use anvil_domain::Id;
use anvil_domain::auth::AuthConfig;
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::request::{AttachmentRef, RequestSpec};
use anvil_domain::secret::{SecretRef, SensitiveValue};
use anvil_domain::settings::AppSettings;
use anvil_domain::settings::SettingsOverrides;
use anvil_domain::workspace::Variable;
use anvil_domain::workspace::{Environment, Folder, RequestDefinition, Workspace};
use anvil_engine::ExecutionOutput;
use anvil_engine::context::{AttachmentResolver, ExecutionContext, SecretResolver};
use anvil_engine::oauth_http::require_token_endpoint_route;
use anvil_engine::vars::{DEFERRED_SECRET_VALUE, VarEntry, VarLayer};
use anvil_storage::{ContextAuthority, ContextRead, Store, kind};
use anvil_transport::recorder::EventCtx;
use bytes::Bytes;
use parking_lot::Mutex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Vault-backed secret resolution for one workspace (fails closed while
/// locked). Only secrets that workspace owns resolve: a reference to any
/// other secret, whoever owns it, fails as if the secret were not stored.
pub struct StoreSecrets {
    pub store: Arc<Store>,
    pub workspace: Id,
}

impl SecretResolver for StoreSecrets {
    fn validate_context(&self) -> std::result::Result<(), String> {
        Ok(())
    }
    fn variable_secret(&self, _layer: usize, _variable: usize) -> Option<SecretRef> {
        None
    }
    fn resolve(&self, r: &SecretRef) -> std::result::Result<Zeroizing<String>, String> {
        match self.store.get_workspace_secret(&r.id, &self.workspace) {
            Ok(Some((_, v))) => Ok(v),
            Ok(None) => {
                Err("the secret is not in this workspace's vault (it may belong to another workspace or not have been imported)".into())
            }
            Err(anvil_storage::StoreError::Locked) => Err("Anvil is locked".into()),
            Err(_) => Err("could not read the workspace vault".into()),
        }
    }
}

/// The vault secrets an execution context names, looked up through
/// [`StoreSecrets`] when the context is built, which [`App::send`] and the
/// other async paths do on a blocking thread. OAuth credentials are only
/// prefetched after a fixed token endpoint passes its policy check. OAuth
/// vault variables retain their layer/entry references here; templated endpoints
/// defer all credential aliases until the expanded endpoint is validated.
/// Each prefetched lookup keeps its outcome, so a secret
/// that is missing, owned by another workspace or unreadable still fails where
/// it is used. Fails closed once the store is locked.
pub struct ResolvedSecrets {
    resolved: Mutex<HashMap<SecretRef, std::result::Result<Zeroizing<String>, String>>>,
    variables: HashMap<(usize, usize), SecretRef>,
    /// The workspace whose vault a reference not prefetched (a deferred OAuth
    /// credential among them) is resolved in, through `authority`.
    workspace: Id,
    authority: AppContextAuthority,
}

/// Captures App state alongside the authenticated storage capability.
#[derive(Clone)]
pub struct AppContextAuthority {
    store: Arc<Store>,
    scope: ContextAuthority,
    confinement: Arc<AtomicBool>,
    confined: bool,
}
impl AppContextAuthority {
    pub fn check(&self) -> anvil_storage::store::Result<()> {
        self.store.check_context(&self.scope)?;
        if self.confinement.load(Ordering::SeqCst) != self.confined {
            return Err(anvil_storage::StoreError::StaleAuthority);
        }
        Ok(())
    }
    fn resolve(&self, ws: &Id, r: &SecretRef) -> std::result::Result<Zeroizing<String>, String> {
        if self.confinement.load(Ordering::SeqCst) != self.confined {
            self.check().map_err(|e| e.to_string())?;
        }
        // Validate AND read in the same snapshot. A deferred resolver must not
        // repair an old context with a credential from a later configuration.
        self.store
            .read_context(|read| {
                read.check(&self.scope)?;
                Ok(resolve_secret(read, ws, r))
            })
            .map_err(|e| e.to_string())?
    }
}
fn resolve_secret(read: &ContextRead<'_, '_>, ws: &Id, r: &SecretRef) -> std::result::Result<Zeroizing<String>, String> {
    match read.get_workspace_secret(&r.id, ws) {
        Ok(Some((_, value))) => Ok(value),
        Ok(None) => {
            Err("the secret is not in this workspace's vault (it may belong to another workspace or not have been imported)".into())
        }
        Err(anvil_storage::StoreError::Locked) => Err("Anvil is locked".into()),
        Err(_) => Err("could not read the workspace vault".into()),
    }
}
impl ResolvedSecrets {
    fn lookup(
        workspace: Id,
        read: &ContextRead<'_, '_>,
        refs: HashSet<SecretRef>,
        variables: HashMap<(usize, usize), SecretRef>,
        authority: AppContextAuthority,
    ) -> ResolvedSecrets {
        let resolved = refs
            .into_iter()
            .map(|r| {
                let v = resolve_secret(read, &workspace, &r);
                (r, v)
            })
            .collect();
        ResolvedSecrets { resolved: Mutex::new(resolved), variables, workspace, authority }
    }
}

impl SecretResolver for ResolvedSecrets {
    fn validate_context(&self) -> std::result::Result<(), String> {
        crate::blocking_in_place(|| self.authority.check()).map_err(|e| e.to_string())
    }
    fn variable_secret(&self, layer: usize, variable: usize) -> Option<SecretRef> {
        self.variables.get(&(layer, variable)).cloned()
    }

    fn resolve(&self, r: &SecretRef) -> std::result::Result<Zeroizing<String>, String> {
        self.validate_context()?;
        if !self.authority.scope.includes_secret(&r.id) {
            return Err("the credential is not part of this execution context".into());
        }
        let mut resolved = self.resolved.lock();
        match resolved.get(r) {
            Some(v) => v.clone(),
            None => {
                // Freeze the first deferred outcome too: producer validation
                // and subsequent wire materialization must see the same vault
                // value, even if the stored issuer changes between them.
                let value = crate::blocking_in_place(|| self.authority.resolve(&self.workspace, r));
                resolved.insert(r.clone(), value.clone());
                value
            }
        }
    }
}

/// The vault references a context for `ctx` looks up when it is built: those
/// in [`secret_parts`], and its retained `variables` unless an OAuth endpoint
/// must pass its policy check first. Any other reference resolves when used.
fn prefetch_refs(ctx: &ExecutionContext, variables: &HashMap<(usize, usize), SecretRef>) -> Result<HashSet<SecretRef>> {
    let mut refs = HashSet::new();
    secret_parts(ctx)?.iter().for_each(|p| collect_secret_refs(p, &mut refs));
    if !oauth_needs_deferral(ctx, &ctx.effective_auth().1) {
        refs.extend(variables.values().cloned());
    }
    Ok(refs)
}

/// Where the engine reads the secrets of `ctx` from when it executes it: the
/// spec, the effective auth, and the TLS, proxy and integration profiles its
/// settings select (with the selected proxy's own TLS profile), as JSON.
/// Any other profile's secrets are looked up only if they are used.
fn secret_parts(ctx: &ExecutionContext) -> Result<Vec<serde_json::Value>> {
    // A credential can also occur in a header, another auth profile or a
    // selected TLS/proxy profile. None of those aliases may prefetch it before
    // the effective OAuth endpoint is eligible.
    if oauth_needs_deferral(ctx, &ctx.effective_auth().1) {
        return Ok(Vec::new());
    }
    let settings = anvil_engine::settings::resolve(&ctx.settings_layers);
    let proxy = settings.proxy_profile_id.and_then(|id| ctx.proxy_profiles.iter().find(|p| p.id == id));
    let tls: Vec<_> = selected_tls_profiles(ctx).collect();
    let integration = &ctx.integrations;
    let mut spec = ctx.spec.clone();
    // Only effective auth is used. Inactive request auth must not cause an
    // OAuth credential to be fetched through the spec's duplicate reference.
    spec.auth = AuthConfig::None;
    let mut auth = ctx.effective_auth().1;
    let conflicting = auth.oauth_profile().is_err();
    defer_unvalidated_oauth_secrets(ctx, &mut auth, conflicting);
    Ok(vec![
        serde_json::to_value(spec)?,
        serde_json::to_value(auth)?,
        serde_json::to_value(tls)?,
        serde_json::to_value(proxy)?,
        serde_json::to_value(integration)?,
    ])
}

fn oauth_needs_deferral(ctx: &ExecutionContext, auth: &AuthConfig) -> bool {
    match auth.oauth_profile() {
        Err(_) => true,
        Ok(Some(config)) => !fixed_endpoint_eligible(ctx, &config.token_url),
        Ok(None) => false,
    }
}

/// A fixed token endpoint the acquisition sink accepts, including its
/// direct-route rule for literal-loopback cleartext.
fn fixed_endpoint_eligible(ctx: &ExecutionContext, token_url: &str) -> bool {
    let settings = anvil_engine::settings::resolve(&ctx.settings_layers);
    !token_url.contains("{{") && require_token_endpoint_route(token_url, ctx, &settings, false).is_ok()
}

/// A fixed endpoint can be checked before freezing its vault credential.
/// Templated endpoints may depend on a later dataset row or dynamic helper:
/// their credentials resolve on demand, after the acquisition sink checks
/// the actual expanded endpoint. No unvalidated OAuth credential is prefetched.
fn defer_unvalidated_oauth_secrets(ctx: &ExecutionContext, auth: &mut AuthConfig, conflicting: bool) {
    match auth {
        AuthConfig::OAuth2 { config } => {
            if conflicting || !fixed_endpoint_eligible(ctx, &config.token_url) {
                config.client_secret = SensitiveValue::default();
            }
        }
        AuthConfig::Multi { profiles } => {
            for profile in profiles {
                defer_unvalidated_oauth_secrets(ctx, profile, conflicting);
            }
        }
        _ => {}
    }
}

/// Every vault reference (`SensitiveValue::Secret`) in `v`.
fn collect_secret_refs(v: &serde_json::Value, out: &mut HashSet<SecretRef>) {
    match v {
        serde_json::Value::Object(o) => {
            if o.get("kind").and_then(|k| k.as_str()) == Some("secret")
                && let Some(r) = o.get("secret").and_then(|s| SecretRef::deserialize(s).ok())
            {
                out.insert(r);
            }
            o.values().for_each(|x| collect_secret_refs(x, out));
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_secret_refs(x, out)),
        _ => {}
    }
}

pub struct StoreAttachments {
    pub index: std::collections::HashMap<String, Bytes>,
    /// Linked files chosen on this device (see `anvil_app::linked_files`);
    /// any other linked file is refused, never read.
    pub linked: Vec<String>,
    pub authority: AppContextAuthority,
}

impl AttachmentResolver for StoreAttachments {
    fn load(&self, a: &AttachmentRef) -> std::result::Result<Bytes, String> {
        crate::blocking_in_place(|| self.authority.check()).map_err(|e| e.to_string())?;
        match a {
            AttachmentRef::Stored { sha256, file_name, .. } => {
                self.index.get(sha256).cloned().ok_or_else(|| format!("attachment '{file_name}' is missing from this workspace"))
            }
            AttachmentRef::LinkedFile { path } if self.linked.contains(path) => {
                read_bound_file(path, FilePurpose::Attachment.max_read_bytes(), "file").map(Bytes::from).map_err(|e| e.to_string())
            }
            AttachmentRef::LinkedFile { path } => Err(format!("the linked local file '{path}' was not chosen on this device")),
        }
    }
}

fn layer(
    label: String,
    vars: &[Variable],
    secrets: &impl Fn(&SecretRef) -> std::result::Result<Zeroizing<String>, String>,
    defer: bool,
) -> Result<(VarLayer, Vec<(usize, SecretRef)>)> {
    let mut out = Vec::new();
    let mut deferred = Vec::new();
    for v in vars.iter().filter(|v| v.enabled) {
        let value = match &v.value {
            SensitiveValue::Template { value } => value.clone(),
            SensitiveValue::Secret { secret } => {
                if defer {
                    // The resolver retains this reference and materializes its
                    // value on use; the entry still supplies precedence and
                    // sensitivity metadata without freezing credential bytes.
                    deferred.push((out.len(), secret.clone()));
                    DEFERRED_SECRET_VALUE.to_string()
                } else {
                    secrets(secret).map(|z| z.to_string()).map_err(|_| {
                        AppError::Invalid(
                            "could not resolve a secret variable; it may be missing or not in this workspace's vault; check the vault and active variables"
                                .into(),
                        )
                    })?
                }
            }
        };
        out.push(VarEntry {
            name: v.name.clone(),
            value,
            secret: v.secret || matches!(v.value, SensitiveValue::Secret { .. }),
            literal: false,
        });
    }
    Ok((VarLayer { label, vars: out }, deferred))
}

/// The saved request an execution context is built for.
pub(crate) enum SavedRequest {
    Id(Id),
    /// Its definition, already read by the caller with the same
    /// [`ContextRead`]: the same snapshot, and already one of its
    /// dependencies.
    Read(Box<RequestDefinition>),
}

#[cfg(test)]
thread_local! {
    /// Request definitions read on this thread, through [`read_request`] and
    /// `App::request`.
    pub(crate) static REQUESTS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The saved request `id` as this snapshot has it.
pub(crate) fn read_request(read: &ContextRead<'_, '_>, id: &Id) -> Result<Option<RequestDefinition>> {
    #[cfg(test)]
    REQUESTS_READ.with(|n| n.set(n.get() + 1));
    Ok(read.get(kind::REQUEST, id)?)
}

/// Options for one send.
#[derive(Default, Clone)]
pub struct SendOptions {
    pub environment: Option<Id>,
    pub run_override: Option<SettingsOverrides>,
    pub send_anyway: bool,
    pub record_history: bool,
    pub seed: Option<u64>,
    /// Ferrum gateway profiles trusted for this send only (`anvil send
    /// --trust-ferrum`). They are never saved, and come after the
    /// workspace's saved profiles, which match first. Only those of the
    /// send's workspace are used, and without a diagnostic reference lookup
    /// (`detail`), so they never bring a credential.
    pub trusted_gateways: Vec<IntegrationProfile>,
}

impl App {
    /// Build the frozen context for a saved request (optionally with an
    /// unsaved draft spec) — settings, auth and variable layers resolved
    /// from workspace → folders → request. A draft never names a linked
    /// local file, a saved request only ones chosen for it in the native
    /// dialog on this device, and (when confined) a JWT-SVID token file is
    /// read only if it was bound in the native dialog. In a workspace a
    /// bundle import or backup restore wrote into, this device's workload
    /// identity is refused until the user allows it on this device
    /// (`crate::device_identity`): a JWT-SVID from its Workload API or a
    /// token file, and a TLS profile, the request's own or its proxy's, that
    /// presents its X.509-SVID.
    ///
    /// Under an import root (`Folder::import_root`) only the imported
    /// collection's own scope resolves: the root and the folders under it,
    /// and an environment the import brought. The workspace's variables and
    /// auth, outer folders and any other environment are left out, and a
    /// JWT-SVID from this device's Workload API or a token file is refused,
    /// until the user opens the root to the workspace on this device
    /// (`use_workspace_scope`). Settings still apply from the workspace
    /// down, but an unbound client identity in the request's own TLS
    /// profile or its proxy's is refused. The context is tagged with the
    /// sealed root (`ExecutionContext::scope`) so a run or load chain keeps
    /// values extracted outside it, and its dataset, away from it.
    ///
    /// The context carries the engine's execution epoch for the workspace,
    /// taken when the build starts (`ExecutionContext::epoch`): an execution
    /// of it keeps nothing for the workspace (cookies, OAuth tokens,
    /// prepared TLS configurations, pooled connections, session tickets)
    /// once the workspace is deleted, even when it starts after the delete.
    pub fn build_context(
        &self,
        request_id: Option<Id>,
        ws_id: &Id,
        draft: Option<RequestSpec>,
        opts: &SendOptions,
    ) -> Result<ExecutionContext> {
        let ctx = self.read_context(|read| self.build_context_in(read, request_id.map(SavedRequest::Id), ws_id, draft, opts))?;
        ctx.secrets.validate_context().map_err(AppError::Invalid)?;
        Ok(ctx)
    }

    pub(crate) fn read_context<T>(&self, f: impl FnOnce(&ContextRead<'_, '_>) -> Result<T>) -> Result<T> {
        let result = self.store.read_context(|read| Ok(f(read)))?;
        if matches!(&result, Err(AppError::Store(anvil_storage::StoreError::Integrity))) {
            self.store.lock();
        }
        result
    }

    pub(crate) fn build_context_in(
        &self,
        read: &ContextRead<'_, '_>,
        request: Option<SavedRequest>,
        ws_id: &Id,
        draft: Option<RequestSpec>,
        opts: &SendOptions,
    ) -> Result<ExecutionContext> {
        self.build_context_in_with_vault_mode(read, request, ws_id, draft, opts, false)
    }

    /// Build an execution context inside an existing snapshot transaction. When
    /// `defer_vault` is `true` (used by JMeter export so vault secrets are
    /// never read when `include_secrets` is false and unused/shadowed vault
    /// entries are never decrypted), all vault-backed variables stay deferred
    /// and no vault entries are eagerly prefetched, while dependency tracking
    /// and authority checks remain identical.
    pub(crate) fn build_context_in_with_vault_mode(
        &self,
        read: &ContextRead<'_, '_>,
        request: Option<SavedRequest>,
        ws_id: &Id,
        draft: Option<RequestSpec>,
        opts: &SendOptions,
        defer_vault: bool,
    ) -> Result<ExecutionContext> {
        // Taken before anything is read for the workspace: a delete of it
        // from here on (or a lock) fences an execution of this context, even
        // one that starts after it, while a delete before this point leaves
        // nothing to read. A workspace restored with the same id afterwards
        // is not affected: its contexts are built after the delete.
        crate::profiles::ProfileManager::require_enrolled_policy(&self.header)?;
        let confined = self.confined_token_files.load(Ordering::SeqCst);
        let epoch = self.engine.context_epoch(&ws_id.to_string());
        if let Some(d) = &draft {
            refuse_linked_files(d)?;
        }
        let ws = read.get::<Workspace>(kind::WORKSPACE, ws_id)?.ok_or_else(|| AppError::NotFound("workspace".into()))?;
        let req = match request {
            Some(SavedRequest::Id(id)) => Some(read_request(read, &id)?.ok_or_else(|| AppError::NotFound("request".into()))?),
            Some(SavedRequest::Read(r)) => Some(*r),
            None => None,
        };
        let spec = match (draft, &req) {
            (Some(d), _) => d,
            (None, Some(r)) => r.spec.clone(),
            (None, None) => return Err(AppError::Invalid("nothing to send".into())),
        };
        // Secrets, variables and profiles below all come from `ws_id`, so a
        // saved request resolves only in its own workspace.
        if let Some(r) = &req
            && r.workspace_id != *ws_id
        {
            return Err(AppError::Invalid(format!("request '{}' is not in this workspace", r.name)));
        }
        let referrer = req.as_ref().map(|r| LinkedFileReferrer::Request { id: r.meta.id });
        let linked = linked_for(read, referrer, &spec)?;
        let chain = folders_for(read, ws_id, req.as_ref().and_then(|r| r.folder_id))?;
        // The innermost import root; unless the user opened it to the
        // workspace, nothing outside it resolves under it.
        let root = chain.iter().rposition(|f| f.import_root);
        let sealed = root.filter(|&i| !chain[i].use_workspace_scope);
        let inner = &chain[sealed.unwrap_or(0)..];
        let settings: AppSettings = read.get(kind::APP_SETTINGS, &crate::settings_id())?.unwrap_or_default();
        let secrets = |r: &SecretRef| resolve_secret(read, ws_id, r);
        let mut settings_layers = vec![("app".to_string(), settings.defaults.clone()), ("workspace".to_string(), ws.settings.clone())];
        for f in &chain {
            settings_layers.push((format!("folder:{}", f.name), f.settings.clone()));
        }
        settings_layers.push(("request".into(), spec.settings.clone()));
        if let Some(o) = &opts.run_override {
            settings_layers.push(("run".into(), o.clone()));
        }
        // Each OAuth profile caches its token under the id of the workspace,
        // folder or request that defines it (unless it names its own).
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
        auth_layers.push(("request".into(), owned(&spec.auth, req.as_ref().map(|r| r.meta.id))));
        let mut var_layers = Vec::new();
        let mut deferred_variables = HashMap::new();
        let effective_auth = auth_layers.iter().rev().find(|(_, auth)| !matches!(auth, AuthConfig::Inherit));
        let defer = defer_vault || effective_auth.is_some_and(|(_, auth)| !matches!(auth.oauth_profile(), Ok(None)));
        let mut add_layer = |label: String, vars: &[Variable]| -> Result<()> {
            let (layer, deferred) = layer(label, vars, &secrets, defer)?;
            for (variable, reference) in deferred {
                deferred_variables.insert((var_layers.len(), variable), reference);
            }
            var_layers.push(layer);
            Ok(())
        };
        if sealed.is_none() {
            add_layer("workspace".into(), &ws.variables)?;
        }
        // An import root's variables were the source's workspace variables,
        // so they rank where those would in a workspace of its own: below
        // the environment.
        let (base, nested) = inner.split_at(root.map_or(0, |i| i + 1) - sealed.unwrap_or(0));
        for f in base {
            add_layer(format!("folder:{}", f.name), &f.variables)?;
        }
        let selected_env = opts.environment.or(ws.active_environment_id);
        let environments: Vec<Environment> = match selected_env {
            Some(eid) => read.get::<Environment>(kind::ENVIRONMENT, &eid)?.filter(|e| e.workspace_id == *ws_id).into_iter().collect(),
            None => vec![],
        };
        let env_id = match selected_env {
            Some(eid) if environments.iter().any(|env| env.meta.id == eid) => Some(eid),
            Some(eid) if opts.environment == Some(eid) => {
                return Err(AppError::NotFound("environment".into()));
            }
            // A deleted workspace default can remain in older profiles. Treat
            // it as unset; an explicit selection above remains an error.
            Some(_) => None,
            None => None,
        };
        let env_id = env_id.filter(|eid| sealed.is_none_or(|i| chain[i].import_environment_ids.contains(eid)));
        if let Some(eid) = env_id {
            let env = environments.into_iter().find(|e| e.meta.id == eid).ok_or_else(|| AppError::NotFound("environment".into()))?;
            add_layer(format!("environment:{}", env.name), &env.variables)?;
        }
        for f in nested {
            add_layer(format!("folder:{}", f.name), &f.variables)?;
        }
        // Attachments referenced by the spec. One that is not stored is
        // reported as missing when it is used; one that is stored but does
        // not open fails the context (and an integrity failure locks).
        let mut index = std::collections::HashMap::new();
        let mut unreadable = None;
        let spec_json = serde_json::to_value(&spec)?;
        collect_attachments(&spec_json, &mut |sha| {
            if unreadable.is_some() {
                return;
            }
            match attachment_for(read, sha) {
                Ok(Some(b)) => {
                    index.insert(sha.to_string(), Bytes::from(b));
                }
                Ok(None) => {}
                Err(e) => unreadable = Some(e),
            }
        });
        if let Some(e) = unreadable {
            return Err(e);
        }
        let settings_app = &settings;
        let mut ctx = ExecutionContext {
            workspace_id: Some(*ws_id),
            request_id: req.as_ref().map(|r| r.meta.id),
            revision_id: req.as_ref().and_then(|r| r.revision_id),
            environment_id: env_id,
            spec,
            settings_layers,
            auth_layers,
            var_layers,
            tls_profiles: read.candidates(kind::TLS_PROFILE, Some(ws_id))?,
            proxy_profiles: read.candidates(kind::PROXY_PROFILE, Some(ws_id))?,
            integrations: {
                let mut saved: Vec<IntegrationProfile> = read.query(kind::INTEGRATION, Some(ws_id), &[])?;
                saved.extend(opts.trusted_gateways.iter().filter(|p| p.workspace_id == *ws_id).cloned().map(|mut p| {
                    let IntegrationKind::FerrumGateway { detail, .. } = &mut p.kind;
                    *detail = None;
                    p
                }));
                saved
            },
            // Replaced below, once the context has passed its checks.
            secrets: Arc::new(StoreSecrets { store: self.store.clone(), workspace: *ws_id }),
            attachments: Arc::new(anvil_engine::context::MemoryAttachments::default()),
            isolation: ws_id.to_string(),
            send_anyway: opts.send_anyway,
            seed: opts.seed,
            redaction_names: settings_app.redaction_names.clone(),
            scope: sealed.map(|i| chain[i].meta.id),
            epoch: Some(epoch),
            notes: vec![],
        };
        // A gateway profile's diagnostic reference lookup in a workspace a
        // bundle import or backup restore wrote into would send this device's
        // token where the import or restore said: a passphrase proves nothing
        // about who made a backup. It is paused under the same seal as this
        // device's workload identity, until the user allows the workspace.
        let device_sealed = read.get::<crate::device_identity::DeviceIdentitySeal>(kind::DEVICE_IDENTITY_SEAL, ws_id)?.is_some();
        if device_sealed {
            let mut paused = false;
            for i in &mut ctx.integrations {
                let IntegrationKind::FerrumGateway { detail, .. } = &mut i.kind;
                paused |= detail.take().is_some();
            }
            if paused {
                ctx.notes.push(crate::device_identity::LOOKUP_PAUSED_NOTE.to_string());
            }
        }
        if sealed.is_some() {
            refuse_device_identity(&ctx.effective_auth().1)?;
            refuse_unbound_client_identity(&ctx)?;
        }
        crate::device_identity::check_sealed_device_identity(&ws, &ctx, device_sealed)?;
        token_files_for(read, &ctx.effective_auth().1, confined)?;
        // Retain point absence for every selected profile, including missing
        // TLS/proxy ids. Unused candidate rows are not dependencies.
        let selected = anvil_engine::settings::resolve(&ctx.settings_layers);
        if let Some(id) = selected.proxy_profile_id {
            read.depend_object(kind::PROXY_PROFILE, &id);
        }
        if let Some(id) = selected.tls_profile_id {
            read.depend_object(kind::TLS_PROFILE, &id);
        }
        if let Some(proxy) = selected.proxy_profile_id.and_then(|id| ctx.proxy_profiles.iter().find(|p| p.id == id))
            && let Some(id) = proxy.tls_profile_id
        {
            read.depend_object(kind::TLS_PROFILE, &id);
        }
        let mut dependency_refs = HashSet::new();
        let mut active_spec = ctx.spec.clone();
        active_spec.auth = AuthConfig::None;
        for part in [
            serde_json::to_value(active_spec)?,
            serde_json::to_value(ctx.effective_auth().1)?,
            serde_json::to_value(selected_tls_profiles(&ctx).collect::<Vec<_>>())?,
            serde_json::to_value(selected.proxy_profile_id.and_then(|id| ctx.proxy_profiles.iter().find(|p| p.id == id)))?,
            serde_json::to_value(&ctx.integrations)?,
        ] {
            collect_secret_refs(&part, &mut dependency_refs);
        }
        dependency_refs.extend(deferred_variables.values().cloned());
        for r in dependency_refs {
            read.depend_secret(&r.id);
        }
        let refs = if defer_vault { HashSet::new() } else { prefetch_refs(&ctx, &deferred_variables)? };
        let authority = AppContextAuthority {
            store: self.store.clone(),
            scope: read.finish(),
            confinement: self.confined_token_files.clone(),
            confined,
        };
        ctx.secrets = Arc::new(ResolvedSecrets::lookup(*ws_id, read, refs, deferred_variables, authority.clone()));
        ctx.attachments = Arc::new(StoreAttachments { index, linked, authority });
        Ok(ctx)
    }

    /// Execute and (optionally) record history per the retention policy.
    /// The context is built, and the execution recorded, on a blocking
    /// thread (see [`crate::off_runtime`]). A cancel while the context is
    /// being built returns `Canceled` at once: nothing is sent or recorded.
    pub async fn send(
        &self,
        request_id: Option<Id>,
        ws: &Id,
        draft: Option<RequestSpec>,
        opts: SendOptions,
        events: EventCtx,
        cancel: CancellationToken,
    ) -> Result<ExecutionOutput> {
        if self.is_locked() {
            return Err(AppError::Locked);
        }
        let record_history = opts.record_history;
        let ctx = self.build_context_off_runtime(request_id, *ws, draft, opts, &cancel).await?;
        let out = self.engine.execute(&ctx, events, cancel).await;
        if !record_history {
            return Ok(out);
        }
        let (out, recorded) = self.record_off_runtime(out).await;
        recorded?;
        Ok(out)
    }

    /// [`App::build_context`] on a blocking thread (see
    /// [`crate::off_runtime`]). A cancel returns `Canceled` at once; the
    /// context still being built is dropped when it is done.
    pub async fn build_context_off_runtime(
        &self,
        request_id: Option<Id>,
        ws: Id,
        draft: Option<RequestSpec>,
        opts: SendOptions,
        cancel: &CancellationToken,
    ) -> Result<ExecutionContext> {
        let app = self.shared();
        let built = crate::off_runtime(move || app.build_context(request_id, &ws, draft, &opts));
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(AppError::Canceled),
            ctx = built => ctx,
        }
    }

    /// [`App::record`] on a blocking thread (see [`crate::off_runtime`]),
    /// handing `out` back with the outcome.
    pub async fn record_off_runtime(&self, out: ExecutionOutput) -> (ExecutionOutput, Result<()>) {
        let (app, out) = (self.shared(), Arc::new(out));
        let recording = out.clone();
        let recorded = crate::off_runtime(move || app.record(&recording)).await;
        // The blocking closure, and its handle on `out`, has ended by now;
        // should it not have, `out` is copied.
        (Arc::unwrap_or_clone(out), recorded)
    }

    pub fn record(&self, out: &ExecutionOutput) -> Result<()> {
        let policy = self.settings()?.history;
        if !policy.enabled {
            return Ok(());
        }
        let scrubbed_body;
        let body = if policy.keep_response_bodies {
            let sensitive: Vec<String> = out
                .extracted
                .iter()
                .filter(|(_, v, s)| *s && v.len() >= anvil_engine::redact::MIN_SECRET_LEN)
                .map(|(_, v, _)| v.clone())
                .collect();
            if sensitive.is_empty() || out.body.is_empty() {
                Some(out.body.as_ref())
            } else {
                let matcher = anvil_engine::redact::BodyMatcher::new(&sensitive);
                scrubbed_body = matcher.scrub_retained_body(out);
                scrubbed_body.as_deref()
            }
        } else {
            None
        };
        self.store.add_history(
            &out.record.id,
            out.record.workspace_id.as_ref(),
            out.record.request_id.as_ref(),
            out.record.started_at.unix_millis(),
            &out.record,
            body,
        )?;
        self.store.prune_history(policy.max_age_days, policy.max_total_bytes)?;
        Ok(())
    }
}

/// Refuse auth that would present this device's own workload identity (a
/// JWT-SVID from the Workload API or a token file) for a request under an
/// import root that the user has not opened to the workspace.
fn refuse_device_identity(auth: &AuthConfig) -> Result<()> {
    if uses_device_identity(auth) {
        return Err(AppError::Invalid(
            "an imported collection does not use this device's workload identity or token files until opened to the workspace".into(),
        ));
    }
    Ok(())
}

/// Refuse a TLS profile with a client identity (a certificate or this
/// device's X.509-SVID) and no host bindings, which would present it to any
/// destination, for a request under an import root that the user has not
/// opened to the workspace. Both selected profiles count: the request's own
/// and its proxy's. A bound profile presents it only to the hosts it names.
fn refuse_unbound_client_identity(ctx: &ExecutionContext) -> Result<()> {
    let settings = anvil_engine::settings::resolve(&ctx.settings_layers);
    let proxy = settings.proxy_profile_id.and_then(|id| ctx.proxy_profiles.iter().find(|p| p.id == id));
    if let Some(p) = selected_tls_profiles(ctx).find(|p| p.client_identity.is_some() && p.bindings.is_empty()) {
        if settings.tls_profile_id != Some(p.id)
            && let Some(proxy) = proxy.filter(|proxy| proxy.tls_profile_id == Some(p.id))
        {
            return Err(AppError::Invalid(format!(
                "an imported collection does not use TLS profile '{}' of proxy '{}' (a client identity bound to no host) until opened to the workspace",
                p.name, proxy.name
            )));
        }
        return Err(AppError::Invalid(format!(
            "an imported collection does not use TLS profile '{}' (a client identity bound to no host) until opened to the workspace",
            p.name
        )));
    }
    Ok(())
}

/// Refuse a spec that names a linked local file (`AttachmentRef::LinkedFile`,
/// an arbitrary path). Unsaved drafts and every spec the desktop webview
/// supplies may reference only attachments stored in Anvil.
pub fn refuse_linked_files(spec: &RequestSpec) -> Result<()> {
    if has_linked_file(&serde_json::to_value(spec)?) {
        return Err(AppError::Invalid("this request names a linked local file; attach the file instead (Anvil stores a copy)".into()));
    }
    Ok(())
}

fn has_linked_file(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(o) => o.get("kind").and_then(|k| k.as_str()) == Some("linked_file") || o.values().any(has_linked_file),
        serde_json::Value::Array(a) => a.iter().any(has_linked_file),
        _ => false,
    }
}

pub(crate) fn collect_attachments(v: &serde_json::Value, f: &mut dyn FnMut(&str)) {
    match v {
        serde_json::Value::Object(o) => {
            if o.get("kind").and_then(|k| k.as_str()) == Some("stored")
                && let Some(s) = o.get("sha256").and_then(|s| s.as_str())
            {
                f(s);
            }
            o.values().for_each(|x| collect_attachments(x, f));
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_attachments(x, f)),
        _ => {}
    }
}

pub(crate) fn folders_for(read: &ContextRead<'_, '_>, ws: &Id, mut id: Option<Id>) -> Result<Vec<Folder>> {
    let mut chain = vec![];
    while let Some(current) = id {
        let folder: Folder = read.get(kind::FOLDER, &current)?.ok_or_else(|| AppError::NotFound("folder".into()))?;
        if folder.workspace_id != *ws {
            return Err(AppError::Invalid(format!("folder '{}' is not in this workspace", folder.name)));
        }
        id = folder.parent_id;
        chain.push(folder);
        if chain.len() > 256 {
            return Err(AppError::Invalid("folder ancestry is too deep or cyclic".into()));
        }
    }
    chain.reverse();
    Ok(chain)
}
fn linked_for(read: &ContextRead<'_, '_>, referrer: Option<LinkedFileReferrer>, spec: &RequestSpec) -> Result<Vec<String>> {
    let mut paths = vec![];
    crate::linked_files::linked_paths(&serde_json::to_value(spec)?, &mut paths);
    for path in &paths {
        let Some(referrer) = referrer else {
            refuse_linked_files(spec)?;
            unreachable!("linked file draft refused");
        };
        linked_permission(read, referrer, path)?;
    }
    Ok(paths)
}
pub(crate) fn linked_permission(read: &ContextRead<'_, '_>, referrer: LinkedFileReferrer, path: &str) -> Result<()> {
    let bindings =
        read.query(kind::LINKED_FILE, None, &[("/referrer".into(), serde_json::to_value(referrer)?), ("/path".into(), path.into())])?;
    crate::linked_files::refuse_unbound(&bindings, referrer, path)
}
fn token_files_for(read: &ContextRead<'_, '_>, auth: &AuthConfig, confined: bool) -> Result<()> {
    if !confined {
        return Ok(());
    }
    let mut paths = vec![];
    crate::token_files::jwt_svid_files(auth, &mut paths);
    for path in paths {
        let bound: Vec<crate::token_files::TokenFileBinding> =
            read.query(kind::TOKEN_FILE, None, &[("/path".into(), path.trim().into())])?;
        if bound.is_empty() {
            return Err(AppError::Invalid(
                "the JWT-SVID token file was not chosen with Choose… on this device; choose it in the auth settings".into(),
            ));
        }
    }
    Ok(())
}
pub(crate) fn attachment_for(read: &ContextRead<'_, '_>, sha: &str) -> Result<Option<Vec<u8>>> {
    let index: Option<serde_json::Value> = read.get(kind::IMPORT_SOURCE, &crate::workspace::attachment_index_id(sha))?;
    let Some(key) = index.as_ref().and_then(|index| index.get("blob")).and_then(|value| value.as_str()) else {
        return Ok(None);
    };
    Ok(read.get_blob(key)?.map(|bytes| bytes.to_vec()))
}

impl App {
    pub(crate) fn context_authority(&self, read: &ContextRead<'_, '_>) -> AppContextAuthority {
        AppContextAuthority {
            store: self.store.clone(),
            scope: read.finish(),
            confinement: self.confined_token_files.clone(),
            confined: self.confined_token_files.load(Ordering::SeqCst),
        }
    }
}
/// Additional producer dependencies (plan/dataset) survive context clones and
/// the engine's retained/ephemeral resolver wrappers.
pub(crate) fn guard_context(ctx: &mut ExecutionContext, authority: &AppContextAuthority) {
    ctx.secrets = Arc::new(GuardedSecrets { inner: ctx.secrets.clone(), authority: authority.clone() });
    ctx.attachments = Arc::new(GuardedAttachments { inner: ctx.attachments.clone(), authority: authority.clone() });
}
struct GuardedSecrets {
    inner: Arc<dyn SecretResolver>,
    authority: AppContextAuthority,
}
impl SecretResolver for GuardedSecrets {
    fn validate_context(&self) -> std::result::Result<(), String> {
        crate::blocking_in_place(|| self.authority.check()).map_err(|e| e.to_string())?;
        self.inner.validate_context()
    }
    fn resolve(&self, r: &SecretRef) -> std::result::Result<Zeroizing<String>, String> {
        crate::blocking_in_place(|| self.authority.check()).map_err(|e| e.to_string())?;
        // Every storage-backed resolver validates its own context when it
        // resolves (wrappers delegate to theirs), so validating `inner` here
        // as well would only check the same context twice per lookup.
        self.inner.resolve(r)
    }
    fn variable_secret(&self, layer: usize, variable: usize) -> Option<SecretRef> {
        self.inner.variable_secret(layer, variable)
    }
}
struct GuardedAttachments {
    inner: Arc<dyn AttachmentResolver>,
    authority: AppContextAuthority,
}
impl AttachmentResolver for GuardedAttachments {
    fn load(&self, attachment: &AttachmentRef) -> std::result::Result<Bytes, String> {
        crate::blocking_in_place(|| self.authority.check()).map_err(|e| e.to_string())?;
        self.inner.load(attachment)
    }
}

#[cfg(test)]
mod prefetch_tests {
    //! Which vault secrets a context looks up when it is built. Any protected
    //! edit stales the whole context, so deleting a secret no longer tells a
    //! prefetched reference from one resolved on use: the set is read here.
    use super::*;
    use crate::profiles::ProfileManager;
    use anvil_domain::auth::{OAuth2Config, OAuthClientAuth, OAuthGrant};
    use anvil_domain::settings::ProxySelection;
    use anvil_domain::tls::{ProxyKind, ProxyProfile};
    use anvil_storage::KdfParams;

    fn open_app(root: &std::path::Path) -> App {
        let pm = ProfileManager::new(root);
        let (s, dek, _recovery) = pm.create_passphrase("t", "correct horse battery", KdfParams::testing()).unwrap();
        let h = anvil_storage::vault::read_header(&s.dir).unwrap();
        App::open(s.dir, h, dek).unwrap()
    }

    /// An HTTP proxy profile whose password is `password`.
    fn proxy(app: &App, ws: &Id, password: &SecretRef) -> Id {
        let now = anvil_domain::Timestamp::now();
        let p = ProxyProfile {
            id: Id::new(),
            workspace_id: *ws,
            name: password.label.clone(),
            kind: ProxyKind::Http,
            address: "proxy.example.invalid:3128".into(),
            username: Some("user".into()),
            password: Some(SensitiveValue::Secret { secret: password.clone() }),
            no_proxy: String::new(),
            tls_profile_id: None,
            hbone: None,
            created_at: now,
            updated_at: now,
        };
        app.save_proxy_profile(p).unwrap().id
    }

    /// The secrets a context for `spec` looks up when it is built, with
    /// `variables` as its retained vault variables.
    fn prefetched(app: &App, ws: &Id, spec: RequestSpec, variables: &HashMap<(usize, usize), SecretRef>) -> HashSet<Id> {
        let ctx = app.build_context(None, ws, Some(spec), &SendOptions::default()).unwrap();
        prefetch_refs(&ctx, variables).unwrap().into_iter().map(|r| r.id).collect()
    }

    #[test]
    fn only_the_selected_proxy_profiles_password_is_looked_up_when_the_context_is_built() {
        let root = tempfile::tempdir().unwrap();
        let app = open_app(root.path());
        let ws = app.create_workspace("w").unwrap();
        let used = app.set_secret(&ws.meta.id, "used", "tok-SENSITIVE-used").unwrap();
        let unused = app.set_secret(&ws.meta.id, "unused", "tok-SENSITIVE-unused").unwrap();
        let selected = proxy(&app, &ws.meta.id, &used);
        proxy(&app, &ws.meta.id, &unused);
        let mut spec = RequestSpec::http("GET", "http://127.0.0.1:9/");
        spec.settings.proxy_profile_id = Some(ProxySelection::Profile { id: selected });
        assert_eq!(prefetched(&app, &ws.meta.id, spec, &HashMap::new()), HashSet::from([used.id]));
    }

    #[test]
    fn an_oauth_credential_is_looked_up_early_only_for_a_fixed_endpoint_that_passes_its_policy() {
        let root = tempfile::tempdir().unwrap();
        let app = open_app(root.path());
        let mut ws = app.create_workspace("w").unwrap();
        ws.variables.push(Variable::plain("issuer", "http://127.0.0.1:8080/token"));
        let ws = app.save_workspace(ws).unwrap();
        for (endpoint, early) in [
            ("https://issuer.example.test/token", true),
            ("http://127.0.0.1:8080/token", true),
            // Cleartext to a name, and a templated endpoint checked only once expanded.
            ("http://issuer.example.test/token", false),
            ("{{issuer}}", false),
        ] {
            let client_secret = app.set_secret(&ws.meta.id, "client secret", "tok-SENSITIVE-client").unwrap();
            let variable = app.set_secret(&ws.meta.id, "vault variable", "tok-SENSITIVE-variable").unwrap();
            let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/api");
            spec.auth = AuthConfig::OAuth2 {
                config: OAuth2Config {
                    grant: OAuthGrant::ClientCredentials,
                    token_url: endpoint.into(),
                    authorization_url: String::new(),
                    client_id: "client".into(),
                    client_secret: SensitiveValue::Secret { secret: client_secret.clone() },
                    scope: String::new(),
                    audience: String::new(),
                    client_auth: OAuthClientAuth::RequestBody,
                    token_cache_id: None,
                    refresh_skew_secs: 30,
                },
            };
            let got = prefetched(&app, &ws.meta.id, spec, &HashMap::from([((0, 0), variable.clone())]));
            assert_eq!(got.contains(&client_secret.id), early, "client secret, {endpoint}");
            assert_eq!(got.contains(&variable.id), early, "vault variable, {endpoint}");
        }
    }
}
