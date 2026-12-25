//! Ferrum Edge diagnostic reference lookups (G01; Ferrum Edge v0.9.9 and
//! later): `GET <admin base URL>/diagnostics/v1/refs/<ref>` with the trusted
//! gateway profile's lookup credential, through the engine transport (the
//! request's DNS settings and trust roots, never a separate client). A
//! request whose TLS profile adds trust roots of its own lends the lookup
//! those roots only: the lookup then resolves the admin host with the
//! system resolver and connects without the request's proxy, so settings
//! that chose a certificate authority cannot also choose who answers for the
//! admin host.
//!
//! A lookup runs only for a destination the user declared as a Ferrum gateway
//! with a lookup configured, and only for a well-formed reference on its
//! final response. It is refused before anything is sent unless the admin
//! listener is reached over verified TLS (`https`, whatever the request's own
//! TLS profile bypasses or overrides), or over plain HTTP straight to a
//! loopback address literal. It is bounded on its own: connect within
//! [`CONNECT_MS`], everything within [`TOTAL_MS`] (or the request's shorter
//! timeouts).
//!
//! The credential is a sensitive value (a vault secret or a template)
//! resolved for the lookup alone: it is sent only to the configured admin
//! listener, added to the execution's redactor, and never logged or recorded.
//! The record is checked and bound to the response before the rules see it
//! ([`anvil_diagnostics::gateway_detail`]).

use crate::context::{ExecutionContext, resolve_sensitive};
use crate::prepare::{self, Target};
use crate::redact::Redactor;
use crate::vars::{Resolver, VarLayer};
use crate::{Engine, SensitiveEpoch};
use anvil_diagnostics::gateway_detail::{self as gd, Binding, GatewayDetail, LookupOutcome, ResponseRef};
use anvil_domain::Id;
use anvil_domain::execution::{AttemptObservation, AttemptReason, ResponseRecord, TlsVerification};
use anvil_domain::integration::{DiagnosticDetailAccess, IntegrationKind};
use anvil_domain::request::Protocol;
use anvil_domain::settings::{DnsOverride, EffectiveSettings, HttpVersionPolicy, Limits, ResolverMode, Timeouts};
use anvil_transport::dns::DnsConfig;
use anvil_transport::http::HttpPlan;
use anvil_transport::recorder::EventCtx;
use anvil_transport::tls::{PreparedTls, TlsSettings};
use bytes::Bytes;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Connect bound of a lookup (or the request's connect timeout, if shorter).
pub const CONNECT_MS: u64 = 2_000;
/// Bound of a whole lookup, a retry included (or the request's timeouts, if shorter).
pub const TOTAL_MS: u64 = 5_000;
/// Wait before asking once more for a record whose detail is not recorded yet.
pub const DETAIL_RETRY_MS: u64 = 250;

/// One execution's lookup context.
pub(crate) struct Lookup<'a> {
    pub engine: &'a Engine,
    pub epoch: SensitiveEpoch,
    pub ctx: &'a ExecutionContext,
    pub settings: &'a EffectiveSettings,
    pub resolver: &'a Resolver,
}

/// One lookup request: where it goes, with which credential, for which response.
struct AdminRequest<'a> {
    target: &'a Target,
    endpoint: &'a str,
    authorization: &'a http::HeaderValue,
    binding: &'a Binding,
}

/// Whether the admin listener may be asked at all: over `https` (always
/// verified), or over plain HTTP straight to a loopback address literal
/// (127.0.0.0/8 or ::1). Decided from the URL alone, before anything is sent.
fn admin_channel_allowed(t: &Target) -> Result<(), String> {
    if t.scheme == "https" || t.host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
        return Ok(());
    }
    Err(format!(
        "refused before sending: a plain-HTTP admin URL is allowed only to a loopback address (127.0.0.0/8 or ::1), not {}; use https",
        t.host
    ))
}

/// The request's timeouts, each bounded for a lookup: connect by
/// [`CONNECT_MS`], every other phase and the whole attempt by `total_ms`. A
/// timeout the request leaves off is the bound itself.
fn bounded(t: Timeouts, total_ms: u64) -> Timeouts {
    let cap = |v: Option<u64>, max: u64| Some(v.filter(|v| *v > 0).map_or(max, |v| v.min(max)));
    Timeouts {
        dns_ms: cap(t.dns_ms, total_ms),
        connect_ms: cap(t.connect_ms, CONNECT_MS.min(total_ms)),
        tls_handshake_ms: cap(t.tls_handshake_ms, total_ms),
        request_write_ms: cap(t.request_write_ms, total_ms),
        response_headers_ms: cap(t.response_headers_ms, total_ms),
        body_idle_ms: cap(t.body_idle_ms, total_ms),
        total_ms: cap(t.total_ms, total_ms),
    }
}

impl Lookup<'_> {
    /// Look up the reference `response` carries. `attempt` is the recorded
    /// attempt that produced it (its start and end bound the record's
    /// creation time); `redactor` learns the credential. A malformed
    /// reference is kept as received: the rule quotes it with the
    /// execution's final redactor, which knows every secret this one does.
    pub(crate) async fn run(
        &self,
        access: &DiagnosticDetailAccess,
        response: &ResponseRecord,
        attempt: &AttemptObservation,
        redactor: &mut Redactor,
        cancel: &CancellationToken,
    ) -> GatewayDetail {
        let reference = match gd::response_ref(response) {
            ResponseRef::Absent => return GatewayDetail::NoReference,
            ResponseRef::Invalid(value) => return GatewayDetail::InvalidReference { value },
            ResponseRef::Present(r) => r,
        };
        let took = anvil_domain::TimeDelta::microseconds(i64::try_from(attempt.duration_us).unwrap_or(i64::MAX));
        let completed = attempt.started_at.checked_add(took).unwrap_or(attempt.started_at);
        let binding = Binding::new(response, reference.clone(), access.namespace.as_deref(), attempt.started_at, completed);
        let (endpoint, channel_authenticated, outcome) = self.ask(access, &binding, redactor, cancel).await;
        GatewayDetail::Looked { reference: reference.value, endpoint, channel_authenticated, outcome }
    }

    /// The lookup credential, without a `Bearer ` prefix the user may have pasted.
    fn credential(&self, access: &DiagnosticDetailAccess) -> Result<Zeroizing<String>, String> {
        let fail = || "the lookup credential could not be resolved; check the vault and active variables".to_string();
        let (raw, _) = resolve_sensitive(&access.credential, self.ctx.secrets.as_ref()).map_err(|_| fail())?;
        let resolved = Zeroizing::new(self.resolver.resolve(&raw, "integration.detail.credential").map_err(|_| fail())?);
        let token = resolved.trim();
        let token = token.strip_prefix("Bearer ").or_else(|| token.strip_prefix("bearer ")).unwrap_or(token).trim();
        if token.is_empty() {
            return Err("the profile's lookup has no credential".into());
        }
        Ok(Zeroizing::new(token.to_string()))
    }

    /// Ask the admin listener: (endpoint origin, channel authenticated, outcome).
    async fn ask(
        &self,
        access: &DiagnosticDetailAccess,
        binding: &Binding,
        redactor: &mut Redactor,
        cancel: &CancellationToken,
    ) -> (String, bool, LookupOutcome) {
        let failed = |reason: String| LookupOutcome::Failed { reason };
        let mut inferred = vec![];
        let base = match prepare::parse_target(&access.base_url, &["https", "http"], &mut inferred) {
            Ok(t) => t,
            Err(e) => return ("the profile's admin URL".into(), false, failed(format!("the admin URL is not valid: {}", e.message))),
        };
        let endpoint = format!("{}://{}", base.scheme, base.authority);
        if !base.query.is_empty() {
            return (endpoint, false, failed("the admin URL must not have a query".into()));
        }
        if let Err(reason) = admin_channel_allowed(&base) {
            return (endpoint, false, failed(reason));
        }
        // Recorded lookups enter here without HTTP/session preparation. Apply
        // the same issuer and complete-scope gate before any credential alias.
        if crate::oauth_http::validate_oauth_endpoint(self.ctx, self.resolver).is_err() {
            return (
                endpoint,
                false,
                failed("the lookup could not be prepared; check OAuth settings, the vault and active variables".into()),
            );
        }
        let token = match self.credential(access) {
            Ok(t) => t,
            Err(reason) => return (endpoint, false, failed(reason)),
        };
        redactor.add_secret(&token);
        let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let Ok(mut authorization) = http::HeaderValue::from_bytes(bearer.as_bytes()) else {
            return (endpoint, false, failed("the lookup credential is not a valid header value".into()));
        };
        authorization.set_sensitive(true);
        let path = format!("{}{}{}", base.path.trim_end_matches('/'), gd::LOOKUP_PATH, binding.reference.value);
        let target = Target { path, query: String::new(), ..base };
        let request = AdminRequest { target: &target, endpoint: &endpoint, authorization: &authorization, binding };
        let started = Instant::now();
        let first = self.once(&request, TOTAL_MS, redactor, cancel).await;
        // Ferrum Edge records the detail when the request's transaction ends
        // (a streamed response when its body ends): a record without it is
        // asked for once more, shortly, within the same overall bound.
        let pending = matches!(&first.1, LookupOutcome::Resolved(view) if view.detail.is_none());
        let spent = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX).saturating_add(DETAIL_RETRY_MS);
        let budget = TOTAL_MS.saturating_sub(spent);
        if !pending || budget == 0 || cancel.is_cancelled() {
            return (endpoint, first.0, first.1);
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(DETAIL_RETRY_MS)) => {}
            _ = cancel.cancelled() => return (endpoint, first.0, first.1),
        }
        let again = self.once(&request, budget, redactor, cancel).await;
        // Only a bound record replaces the first one.
        let (channel_authenticated, outcome) = if matches!(again.1, LookupOutcome::Resolved(_)) { again } else { first };
        (endpoint, channel_authenticated, outcome)
    }

    /// One lookup request within `budget_ms`: (channel authenticated, outcome).
    async fn once(
        &self,
        request: &AdminRequest<'_>,
        budget_ms: u64,
        redactor: &Redactor,
        cancel: &CancellationToken,
    ) -> (bool, LookupOutcome) {
        let failed = |reason: String| LookupOutcome::Failed { reason };
        let plan = match self.plan(request, budget_ms) {
            Ok(p) => p,
            Err(reason) => return (false, failed(reason)),
        };
        let mut outs = self.engine.http.execute(&plan, 0, AttemptReason::Initial, &EventCtx::none(), cancel).await;
        let Some(out) = outs.pop() else { return (false, failed("the lookup made no attempt".into())) };
        // Only verified TLS, or a direct loopback connection, authenticates
        // who answered the lookup.
        let channel_authenticated =
            out.observation.connection.as_ref().is_some_and(|c| {
                c.tls.as_ref().is_some_and(|t| matches!(t.verification, TlsVerification::Verified)) || gd::direct_loopback(c)
            });
        let outcome = match (out.response, out.observation.failure) {
            (_, Some(f)) => failed(format!("the lookup failed ({:?}): {}", f.kind, redactor.text(&f.message))),
            (None, None) => failed("the lookup returned no response".into()),
            (Some(r), None) => match r.status {
                200 => match gd::parse_view(&out.body) {
                    Ok(view) => match gd::check_binding(&view, request.binding) {
                        Ok(()) => LookupOutcome::Resolved(Box::new(view)),
                        Err(m) => LookupOutcome::Mismatch(m),
                    },
                    Err(e) => failed(format!("the gateway answered a record Anvil does not accept: {e}")),
                },
                401 | 403 => LookupOutcome::Refused { status: r.status },
                404 => {
                    let owner = r.header_values(gd::OWNER_REPLICA_HEADER).first().copied().and_then(gd::parse_replica);
                    LookupOutcome::NotFound { owner_replica: owner }
                }
                429 => LookupOutcome::RateLimited,
                // Redirects are never followed: the credential goes to the configured listener only.
                s => failed(format!("the lookup answered HTTP {s}")),
            },
        };
        (channel_authenticated, outcome)
    }

    /// The TLS profile the request selects, whose trust roots the lookup uses.
    fn request_tls_profile(&self) -> Option<&anvil_domain::tls::TlsProfile> {
        self.settings.tls_profile_id.and_then(|id| self.ctx.tls_profiles.iter().find(|p| p.id == id))
    }

    /// Whether the request's TLS profile adds trust roots of its own. Then
    /// the request's settings chose who may answer for the admin host, and
    /// the lookup takes nothing else from them that decides where it
    /// connects: no DNS overrides, no custom resolver, no proxy.
    fn adds_roots(&self) -> bool {
        self.request_tls_profile().is_some_and(|p| !p.extra_roots_pem.is_empty())
    }

    /// TLS for the admin listener: always verified, with the trust roots of the
    /// request's TLS profile (if it selects one), but never its verification
    /// bypass, SNI override, SPIFFE expectation or client identity.
    fn admin_tls(&self) -> Result<Arc<PreparedTls>, String> {
        let (key, s) = match self.request_tls_profile() {
            Some(p) => (
                format!("diagnostics|{}|{}", p.id, p.updated_at.unix_millis()),
                TlsSettings {
                    verify: true,
                    use_system_roots: p.use_system_roots,
                    extra_roots_pem: p.extra_roots_pem.clone(),
                    min_version: p.min_version,
                    ..Default::default()
                },
            ),
            None => ("default-strict".to_string(), TlsSettings::strict_system()),
        };
        self.engine
            .prepared_tls(self.epoch, &self.ctx.isolation, &key, &s)
            .map_err(|e| format!("TLS for the lookup could not be prepared: {}", e.message))
    }

    fn plan(&self, request: &AdminRequest<'_>, budget_ms: u64) -> Result<HttpPlan, String> {
        let target = request.target;
        let https = target.scheme == "https";
        let tls = if https { Some(self.admin_tls()?) } else { None };
        // An https lookup may cross the request's forward proxy: its TLS is
        // verified end to end, unless the request's TLS profile adds trust
        // roots (see [`Lookup::adds_roots`]). Plain HTTP goes straight to
        // loopback, never through a proxy.
        let own_roots = self.adds_roots();
        let proxy = if https && !own_roots {
            let mut inferred = vec![];
            crate::http_exec::proxy_for(self.engine, self.epoch, self.ctx, self.settings, target, &mut inferred)
                .map_err(|e| format!("the proxy for the lookup could not be prepared: {}", e.message))?
        } else {
            None
        };
        let bound = gd::MAX_LOOKUP_BODY_BYTES as u64;
        let accept = http::HeaderValue::from_static("application/json");
        Ok(HttpPlan {
            method: http::Method::GET,
            https,
            host: target.host.clone(),
            port: target.port,
            authority: target.authority.clone(),
            request_target: target.request_target(),
            headers: vec![(http::header::AUTHORIZATION, request.authorization.clone()), (http::header::ACCEPT, accept)],
            body: Bytes::new(),
            version: HttpVersionPolicy::Auto,
            timeouts: bounded(self.settings.timeouts, budget_ms),
            limits: Limits { max_response_bytes: bound, capture_bytes: bound, ..self.settings.limits },
            // A fresh connection per lookup: a resend on a reused connection
            // found closed would get a fresh deadline past the lookup's bound.
            keepalive: false,
            dns: if own_roots {
                DnsConfig { resolver: ResolverMode::System, overrides: Vec::new(), ip_preference: self.settings.ip_preference }
            } else {
                DnsConfig {
                    resolver: self.settings.resolver.clone(),
                    overrides: self.settings.dns_overrides.clone(),
                    ip_preference: self.settings.ip_preference,
                }
            },
            proxy,
            tls,
            isolation: format!("{}|diagnostics", self.ctx.isolation),
            display_url: format!("{}{}", request.endpoint, gd::LOOKUP_PATH),
            // The admin listener is another listener: never the request's PROXY header.
            proxy_header: None,
            proxy_header_withheld: None,
            early_data: anvil_transport::http::EarlyDataIntent::Off,
            fence: Some(self.epoch.transport()),
            body_stop: None,
        })
    }
}

/// What the record says when a gateway's response carried a diagnostic
/// reference, but the request reached that gateway through a redirect from
/// an origin that is not a host of the same gateway profile, so no lookup ran.
pub const REDIRECT_LOOKUP_NOTE: &str =
    "diagnostic lookup not run: the response came through a redirect from an origin that is not a host of the same Ferrum gateway profile";

/// What the record of a run step says when [`limit_run_step_lookups`] took
/// its diagnostic lookups out.
pub const RUN_STEP_LOOKUP_NOTE: &str = "diagnostic lookup not run: values from this run (extracted, dataset or load-plan variables) change where this step connects from what its saved request uses";

/// What the record of a run step says when [`limit_run_step_lookups`] took
/// its diagnostic lookups out because where its saved request connects is
/// not known before sending (its origin needs a vault value, or does not
/// resolve), whatever this run's values are.
pub const RUN_STEP_UNKNOWN_ORIGIN_LOOKUP_NOTE: &str = "diagnostic lookup not run: where this step's saved request connects is not known before sending (its URL needs a secret value or does not resolve), so a run step starts no lookup";

/// What the report of a run (a scenario run or a load run) says once when
/// [`limit_run_step_lookups`] took the lookups out of any of its steps. A run
/// may keep no record per step (a load run, or a scenario run without
/// history), so the note gives the reasons itself.
pub const RUN_LOOKUPS_LIMITED_NOTE: &str = "Diagnostic reference lookups were not run for some steps: values from this run (extracted, dataset or load-plan variables) changed where they connect from what their saved request uses, or where their saved request connects is not known before sending.";

/// Take every diagnostic lookup out of `step`, a run step's context made by
/// layering run values (extracted, dataset or load-plan variables) over
/// `saved`, its saved request's own context, when those values change where
/// the step connects: the origin of its URL (or of a UDP request's MASQUE
/// proxy), or its DNS, resolver, TLS-profile or proxy settings. Whether a
/// saved request may start a lookup is judged by its saved context (the
/// desktop asks before a save that lets it start one), never by the values
/// of a run. A step whose origin does not resolve the same way on both sides
/// is taken to differ. Adds [`RUN_STEP_LOOKUP_NOTE`] (or, when the saved
/// origin is not known before sending, [`RUN_STEP_UNKNOWN_ORIGIN_LOOKUP_NOTE`])
/// to the step's notes when it took a lookup out, and returns whether it did;
/// the caller adds [`RUN_LOOKUPS_LIMITED_NOTE`] to the run's report then.
pub fn limit_run_step_lookups(saved: &ExecutionContext, step: &mut ExecutionContext) -> bool {
    has_lookup(step) && limit_run_step_lookups_from(&SavedRoute(StepRoute::of(saved)), step)
}

/// Where a run step's saved request connects, for
/// [`limit_run_step_lookups_from`]: what is kept of the saved context when
/// the run's values are layered over that same context. Not known when the
/// origin does not resolve, or (as nothing reads it then) when the context
/// configures no lookup.
pub struct SavedRoute(Option<StepRoute>);

impl SavedRoute {
    pub fn of(saved: &ExecutionContext) -> SavedRoute {
        SavedRoute(if has_lookup(saved) { StepRoute::of(saved) } else { None })
    }
}

fn has_lookup(ctx: &ExecutionContext) -> bool {
    ctx.integrations.iter().any(|i| {
        let IntegrationKind::FerrumGateway { detail, .. } = &i.kind;
        detail.is_some()
    })
}

/// [`limit_run_step_lookups`] for a step whose saved context was turned into
/// the step's own, with the route taken from it before.
pub fn limit_run_step_lookups_from(saved: &SavedRoute, step: &mut ExecutionContext) -> bool {
    if !has_lookup(step) {
        return false;
    }
    let before = &saved.0;
    if before.is_some() && *before == StepRoute::of(step) {
        return false;
    }
    for i in &mut step.integrations {
        let IntegrationKind::FerrumGateway { detail, .. } = &mut i.kind;
        *detail = None;
    }
    let note = if before.is_some() { RUN_STEP_LOOKUP_NOTE } else { RUN_STEP_UNKNOWN_ORIGIN_LOOKUP_NOTE };
    step.notes.push(note.to_string());
    true
}

/// Stand-in for a per-send value (`{{$uuid}}` and the like) when a run step's
/// route is compared: both sides draw it again on every send.
const PER_SEND: &str = "anvil-per-send-value";

/// Where a context connects, as far as a gateway lookup it may start is concerned.
#[derive(PartialEq)]
struct StepRoute {
    origin: String,
    masque: Option<String>,
    dns_overrides: Vec<DnsOverride>,
    resolver: ResolverMode,
    tls_profile_id: Option<Id>,
    proxy_profile_id: Option<Id>,
}

impl StepRoute {
    /// `None` when the origin of the URL (or of the MASQUE proxy) does not
    /// resolve or parse. Vault values are never read here: an origin that
    /// needs one does not resolve.
    fn of(ctx: &ExecutionContext) -> Option<StepRoute> {
        let mut layers = ctx.var_layers.clone();
        for v in layers.iter_mut().flat_map(|l| l.vars.iter_mut()) {
            v.value = crate::vars::mask_dynamic(&v.value, PER_SEND);
        }
        let r = Resolver::new(layers.clone(), None);
        let schemes: &[&str] = match ctx.spec.protocol {
            Protocol::Http | Protocol::Sse | Protocol::Mcp => &["https", "http"],
            Protocol::WebSocket => &["wss", "ws"],
            Protocol::Grpc => &["grpcs", "grpc", "https", "http"],
            Protocol::Tcp => &["tcp", "tls"],
            Protocol::Udp => &["udp", "dtls"],
        };
        let origin = template_origin(&r, &layers, &ctx.spec.url, "url", schemes)?;
        let masque = match ctx.spec.udp.as_ref().and_then(|u| u.masque.as_ref()).filter(|_| ctx.spec.protocol == Protocol::Udp) {
            Some(m) => Some(template_origin(&r, &layers, &m.proxy_url, "udp.masque.proxy_url", &["https", "http"])?),
            None => None,
        };
        let s = crate::settings::resolve(&ctx.settings_layers);
        Some(StepRoute {
            origin,
            masque,
            dns_overrides: s.dns_overrides,
            resolver: s.resolver,
            tls_profile_id: s.tls_profile_id,
            proxy_profile_id: s.proxy_profile_id,
        })
    }
}

/// `scheme://host:port` of the URL `template` resolves to through `r`, with
/// per-send values masked; only what decides the origin has to resolve.
fn template_origin(r: &Resolver, layers: &[VarLayer], template: &str, field: &str, schemes: &[&str]) -> Option<String> {
    let url = origin_prefix(r, layers, template, field, 0)?;
    match prepare::parse_target(&url, schemes, &mut Vec::new()) {
        Ok(t) => Some(format!("{}://{}:{}", t.scheme, t.host.to_ascii_lowercase(), t.port)),
        // A per-send value where it does not parse (a port): the origin as
        // written, which both sides draw again on every send.
        Err(_) if url.contains(PER_SEND) => {
            let split = prepare::split_origin(&url);
            Some(format!("{}://{}", split.scheme.to_ascii_lowercase(), split.authority.to_ascii_lowercase()))
        }
        Err(_) => None,
    }
}

/// Whether the resolved prefix `acc` already fixes the scheme and authority
/// [`prepare::parse_target`] extracts, whatever follows it.
fn origin_complete(acc: &str) -> bool {
    let s = acc.trim_start();
    if s.is_empty() {
        return false;
    }
    let split = prepare::split_origin(s);
    if !split.scheme.is_empty() {
        split.scheme.len() + 3 + split.authority.len() < s.len()
    } else {
        split.authority.len() < s.len() && !s.ends_with(":/")
    }
}

/// How many levels of variables whose values are templates in turn
/// [`origin_prefix`] follows.
const MAX_NESTED_ORIGIN: usize = 8;

/// Enough of `template` resolved (per-send values masked) to fix its scheme
/// and authority: a variable only in the path, query or fragment after the
/// origin is fixed need not resolve; any other one must. A variable of
/// `layers` (those `r` resolves) whose value is a template in turn, as
/// `{{endpoint}}` for `https://api.example/orders/{{id}}`, need only resolve
/// as far as it fixes the origin; a secret or literal one must resolve whole.
fn origin_prefix(r: &Resolver, layers: &[VarLayer], template: &str, field: &str, depth: usize) -> Option<String> {
    let masked = crate::vars::mask_dynamic(template, PER_SEND);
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
            // Unterminated braces are literal text, as `Resolver::resolve` reads them.
            acc.push_str(&rest[open..]);
            break;
        };
        let token = &rest[open..open + 2 + close + 2];
        match r.resolve(token, field) {
            Ok(value) => acc.push_str(&value),
            Err(_) if depth < MAX_NESTED_ORIGIN => {
                // The variable as `Resolver::resolve` finds it: the last of
                // that name in the last layer that has one.
                let name = after[..close].trim();
                let entry = layers.iter().rev().find_map(|l| l.vars.iter().rev().find(|v| v.name == name))?;
                if entry.secret || entry.literal || !entry.value.contains("{{") {
                    return None;
                }
                acc.push_str(&origin_prefix(r, layers, &entry.value, field, depth + 1)?);
                // Only a part of its value that fixes the origin stands for the whole.
                return origin_complete(&acc).then_some(acc);
            }
            Err(_) => return None,
        }
        rest = &after[close + 2..];
        if origin_complete(&acc) {
            return Some(acc);
        }
    }
    Some(acc)
}

/// Look up the reference of a recorded response again, exactly as an
/// execution's own lookup does (for example after the gateway's retention
/// ended). `attempt` is the recorded attempt that produced `response`.
///
/// Callers must take `access` from an [`ExecutionContext`] built by
/// `App::build_context`, never from a stored profile directly: that is where a
/// restored workspace's lookups are paused until device identity is allowed
/// again, and passing stored access here would skip that seal.
///
/// A malformed reference comes back as received: quote it only through the
/// rules, with a redactor ([`anvil_diagnostics::DiagnosticInput::redact`]).
pub async fn lookup_recorded(
    engine: &Engine,
    ctx: &ExecutionContext,
    access: &DiagnosticDetailAccess,
    response: &ResponseRecord,
    attempt: &AttemptObservation,
    cancel: &CancellationToken,
) -> GatewayDetail {
    let resolver = Resolver::new(ctx.var_layers.clone(), ctx.seed).with_secrets(ctx.secrets.clone());
    let settings = crate::settings::resolve(&ctx.settings_layers);
    let mut redactor = Redactor::for_execution(&resolver, &ctx.redaction_names);
    let lookup = Lookup { engine, epoch: engine.epoch_for(ctx), ctx, settings: &settings, resolver: &resolver };
    lookup.run(access, response, attempt, &mut redactor, cancel).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(url: &str) -> Target {
        prepare::parse_target(url, &["https", "http"], &mut vec![]).unwrap()
    }

    #[test]
    fn plain_http_is_allowed_only_to_a_loopback_literal() {
        let allowed =
            ["https://gateway.example:9443", "https://192.0.2.10", "http://127.0.0.1:18090", "http://127.8.9.10", "http://[::1]:9000"];
        for ok in allowed {
            assert!(admin_channel_allowed(&target(ok)).is_ok(), "{ok}");
        }
        for refused in ["http://localhost:18090", "http://192.0.2.10:9000", "http://gateway.example", "http://[::ffff:127.0.0.1]:9000"] {
            let e = admin_channel_allowed(&target(refused)).unwrap_err();
            assert!(e.contains("refused before sending"), "{refused}: {e}");
        }
    }

    #[test]
    fn the_admin_channel_is_stricter_than_the_shared_literal_loopback_predicate() {
        // OAuth token and sign-in endpoints accept IPv4-mapped loopback over plain HTTP
        // (`anvil_transport::dns::is_literal_loopback`); the admin channel deliberately does not.
        let mapped = "http://[::ffff:127.0.0.1]:9000";
        assert!(anvil_transport::dns::is_literal_loopback(&url::Url::parse(mapped).unwrap()));
        assert!(admin_channel_allowed(&target(mapped)).is_err());
        // Where both accept: the canonical forms.
        for both in ["http://127.0.0.1:18090", "http://[::1]:9000"] {
            assert!(anvil_transport::dns::is_literal_loopback(&url::Url::parse(both).unwrap()), "{both}");
            assert!(admin_channel_allowed(&target(both)).is_ok(), "{both}");
        }
    }

    /// A plain-HTTP lookup goes straight to loopback even when the request
    /// selects a forward proxy; only an https lookup, verified end to end,
    /// may cross it. Each lookup uses a fresh connection.
    #[tokio::test]
    async fn a_plain_http_lookup_never_takes_the_requests_proxy() {
        use anvil_domain::settings::{ProxySelection, SettingsOverrides};
        use anvil_domain::tls::{ProxyKind, ProxyProfile};
        let engine = Engine::new();
        let proxy = ProxyProfile {
            id: anvil_domain::Id::new(),
            workspace_id: anvil_domain::Id::new(),
            name: "corporate proxy".into(),
            kind: ProxyKind::Http,
            address: "192.0.2.1:3128".into(),
            username: None,
            password: None,
            no_proxy: String::new(),
            tls_profile_id: None,
            hbone: None,
            created_at: anvil_domain::Timestamp::now(),
            updated_at: anvil_domain::Timestamp::now(),
        };
        let selection = SettingsOverrides { proxy_profile_id: Some(ProxySelection::Profile { id: proxy.id }), ..Default::default() };
        let mut ctx = ExecutionContext::standalone(anvil_domain::request::RequestSpec::http("GET", "http://gateway.example/"));
        ctx.proxy_profiles.push(proxy);
        ctx.settings_layers.push(("run".into(), selection));
        let settings = crate::settings::resolve(&ctx.settings_layers);
        let resolver = Resolver::new(vec![], None);
        let lookup = Lookup { engine: &engine, epoch: engine.sensitive_epoch(), ctx: &ctx, settings: &settings, resolver: &resolver };
        let now = anvil_domain::Timestamp::now();
        let binding = Binding {
            reference: gd::parse_ref("fd1_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f").unwrap(),
            status: 502,
            gateway_error: None,
            gateway_error_shown: None,
            protocol: Some("http1"),
            namespace: None,
            not_before: now,
            not_after: now,
        };
        let authorization = http::HeaderValue::from_static("Bearer lab");
        let plan = |url: &str| {
            let target = target(url);
            let request = AdminRequest { target: &target, endpoint: "", authorization: &authorization, binding: &binding };
            lookup.plan(&request, TOTAL_MS).unwrap()
        };
        let loopback = plan("http://127.0.0.1:18090/diagnostics/v1/refs/x");
        assert!(loopback.proxy.is_none(), "a plain-HTTP lookup never takes the request's proxy");
        assert!(!loopback.keepalive && loopback.tls.is_none());
        let verified = plan("https://admin.example:9443/diagnostics/v1/refs/x");
        assert!(verified.proxy.is_some(), "an https lookup may cross the proxy");
        assert!(verified.tls.is_some() && !verified.keepalive);
    }

    /// A request whose TLS profile adds trust roots lends the lookup those
    /// roots only: the lookup then resolves the admin host with the system
    /// resolver and takes neither the request's DNS overrides nor its proxy.
    /// Without such roots it takes both, as before.
    #[tokio::test]
    async fn a_lookup_trusting_the_requests_own_roots_takes_neither_its_dns_settings_nor_its_proxy() {
        use anvil_domain::settings::{ProxySelection, SettingsOverrides};
        use anvil_domain::tls::{ProxyKind, ProxyProfile, TlsProfile};
        let engine = Engine::new();
        let now = anvil_domain::Timestamp::now();
        let proxy = ProxyProfile {
            id: anvil_domain::Id::new(),
            workspace_id: anvil_domain::Id::new(),
            name: "corporate proxy".into(),
            kind: ProxyKind::Http,
            address: "192.0.2.1:3128".into(),
            username: None,
            password: None,
            no_proxy: String::new(),
            tls_profile_id: None,
            hbone: None,
            created_at: now,
            updated_at: now,
        };
        let admin_override = DnsOverride { host: "admin.example".into(), addresses: vec!["192.0.2.7".into()] };
        let custom = ResolverMode::Custom { nameservers: vec!["192.0.2.53:53".into()] };
        let binding = Binding {
            reference: gd::parse_ref("fd1_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f").unwrap(),
            status: 502,
            gateway_error: None,
            gateway_error_shown: None,
            protocol: Some("http1"),
            namespace: None,
            not_before: now,
            not_after: now,
        };
        let authorization = http::HeaderValue::from_static("Bearer lab");
        let admin = target("https://admin.example:9443/diagnostics/v1/refs/x");
        let lab_root = anvil_fixtures::pki::LabPki::generate().ca.cert.clone();
        for (extra_roots_pem, own) in [(vec![], false), (vec![lab_root], true)] {
            let profile = TlsProfile {
                id: anvil_domain::Id::new(),
                workspace_id: anvil_domain::Id::new(),
                name: "lab".into(),
                verify: true,
                use_system_roots: true,
                extra_roots_pem,
                client_identity: None,
                bindings: vec![],
                min_version: Default::default(),
                server_name_override: None,
                server_spiffe: None,
                created_at: now,
                updated_at: now,
            };
            let selection = SettingsOverrides {
                proxy_profile_id: Some(ProxySelection::Profile { id: proxy.id }),
                tls_profile_id: Some(profile.id),
                dns_overrides: vec![admin_override.clone()],
                resolver: Some(custom.clone()),
                ..Default::default()
            };
            let mut ctx = ExecutionContext::standalone(anvil_domain::request::RequestSpec::http("GET", "https://gateway.example/"));
            ctx.proxy_profiles.push(proxy.clone());
            ctx.tls_profiles.push(profile);
            ctx.settings_layers.push(("run".into(), selection));
            let settings = crate::settings::resolve(&ctx.settings_layers);
            let resolver = Resolver::new(vec![], None);
            let lookup = Lookup { engine: &engine, epoch: engine.sensitive_epoch(), ctx: &ctx, settings: &settings, resolver: &resolver };
            let request = AdminRequest { target: &admin, endpoint: "", authorization: &authorization, binding: &binding };
            let plan = lookup.plan(&request, TOTAL_MS).unwrap();
            assert!(plan.tls.is_some(), "own roots: {own}");
            if own {
                assert!(plan.proxy.is_none(), "no proxy with the request's own roots");
                assert!(plan.dns.overrides.is_empty(), "no DNS override with the request's own roots");
                assert_eq!(plan.dns.resolver, ResolverMode::System);
            } else {
                assert!(plan.proxy.is_some());
                assert_eq!(plan.dns.overrides, vec![admin_override.clone()]);
                assert_eq!(plan.dns.resolver, custom);
            }
        }
    }

    /// A run step's lookups stay only while run values leave its origin, and
    /// its connection settings, as its saved request has them; a value used
    /// only in the path changes nothing.
    #[test]
    fn a_run_step_sent_elsewhere_by_run_values_starts_no_lookup() {
        use crate::vars::{VarEntry, VarLayer};
        let var = |name: &str, value: &str| VarLayer {
            label: "test".into(),
            vars: vec![VarEntry { name: name.into(), value: value.into(), secret: false, literal: false }],
        };
        let mut saved = ExecutionContext::standalone(anvil_domain::request::RequestSpec::http("GET", "https://{{h}}/orders/{{id}}"));
        saved.var_layers.push(var("h", "api.example"));
        saved.integrations.push(anvil_domain::integration::IntegrationProfile {
            id: anvil_domain::Id::new(),
            workspace_id: anvil_domain::Id::new(),
            name: "gateway".into(),
            kind: IntegrationKind::FerrumGateway {
                hosts: vec![anvil_domain::tls::HostBinding { host: "gw.example".into(), port: None }],
                compatibility_id: "ferrum-edge-1.0.1".into(),
                require_verified_tls: false,
                detail: Some(DiagnosticDetailAccess {
                    base_url: "https://admin.example".into(),
                    credential: anvil_domain::secret::SensitiveValue::template("t"),
                    namespace: None,
                }),
                console_url: None,
            },
            created_at: anvil_domain::Timestamp::now(),
            updated_at: anvil_domain::Timestamp::now(),
        });
        let looks_up = |c: &ExecutionContext| {
            let IntegrationKind::FerrumGateway { detail, .. } = &c.integrations[0].kind;
            detail.is_some()
        };

        let mut path_only = saved.clone();
        path_only.var_layers.push(var("id", "42"));
        assert!(!limit_run_step_lookups(&saved, &mut path_only));
        assert!(looks_up(&path_only) && path_only.notes.is_empty());

        let mut same_host = saved.clone();
        same_host.var_layers.push(var("h", "API.example"));
        assert!(!limit_run_step_lookups(&saved, &mut same_host), "the same origin, however it is written");

        let mut elsewhere = saved.clone();
        elsewhere.var_layers.push(var("h", "gw.example"));
        assert!(limit_run_step_lookups(&saved, &mut elsewhere));
        assert!(!looks_up(&elsewhere));
        assert_eq!(elsewhere.notes, vec![RUN_STEP_LOOKUP_NOTE.to_string()]);

        // The same answers from the route alone, taken before the run's
        // values were layered over the one context.
        let route = SavedRoute::of(&saved);
        let mut step = saved.clone();
        step.var_layers.push(var("id", "42"));
        assert!(!limit_run_step_lookups_from(&route, &mut step), "an unchanged route");
        assert!(looks_up(&step) && step.notes.is_empty());
        step.var_layers.push(var("h", "gw.example"));
        assert!(limit_run_step_lookups_from(&route, &mut step), "a changed route");
        assert_eq!((looks_up(&step), step.notes), (false, elsewhere.notes.clone()));
        let mut unknown = saved.clone();
        unknown.var_layers.clear();
        let route = SavedRoute::of(&unknown);
        unknown.var_layers.push(var("h", "api.example"));
        assert!(limit_run_step_lookups_from(&route, &mut unknown), "a saved route that is not known");
        assert_eq!((looks_up(&unknown), unknown.notes), (false, vec![RUN_STEP_UNKNOWN_ORIGIN_LOOKUP_NOTE.to_string()]));
        let mut off = elsewhere.clone();
        off.notes.clear();
        let route = SavedRoute::of(&off);
        off.var_layers.push(var("h", "other.example"));
        assert!(!limit_run_step_lookups_from(&route, &mut off) && off.notes.is_empty(), "no lookup configured, no note");

        let mut unresolved = saved.clone();
        unresolved.var_layers.clear();
        unresolved.var_layers.push(var("h", "gw.example"));
        let mut planted = ExecutionContext::standalone(anvil_domain::request::RequestSpec::http("GET", "https://{{h}}/"));
        planted.integrations = saved.integrations.clone();
        assert!(limit_run_step_lookups(&planted, &mut unresolved), "a saved origin that does not resolve is not the step's");
        assert_eq!(
            unresolved.notes,
            vec![RUN_STEP_UNKNOWN_ORIGIN_LOOKUP_NOTE.to_string()],
            "the note blames the saved origin, not run values"
        );

        let mut rerouted = saved.clone();
        let dns = DnsOverride { host: "admin.example".into(), addresses: vec!["192.0.2.7".into()] };
        rerouted
            .settings_layers
            .push(("run".into(), anvil_domain::settings::SettingsOverrides { dns_overrides: vec![dns], ..Default::default() }));
        assert!(limit_run_step_lookups(&saved, &mut rerouted), "other DNS overrides");

        // A saved URL whose origin comes from a variable that is a template in
        // turn, with a run value only in its path.
        let mut nested = saved.clone();
        nested.spec.url = "{{endpoint}}".into();
        nested.var_layers.push(var("endpoint", "https://{{h}}/orders/{{id}}"));
        let mut nested_step = nested.clone();
        nested_step.var_layers.push(var("id", "42"));
        assert!(!limit_run_step_lookups(&nested, &mut nested_step), "the run value is only in the nested path");
        assert!(looks_up(&nested_step));
        let mut random_port = saved.clone();
        random_port.spec.url = "https://{{h}}:{{$randomFrom 8443|9443}}/orders/{{id}}".into();
        let mut random_port_step = random_port.clone();
        random_port_step.var_layers.push(var("id", "42"));
        assert!(!limit_run_step_lookups(&random_port, &mut random_port_step), "a per-send port both sides draw alike");
        let mut nested_elsewhere = nested.clone();
        nested_elsewhere.var_layers.push(var("h", "gw.example"));
        assert!(limit_run_step_lookups(&nested, &mut nested_elsewhere), "a run value in the nested origin");
    }

    #[test]
    fn lookups_are_bounded_whatever_the_request_allows() {
        let off = Timeouts {
            dns_ms: None,
            connect_ms: None,
            tls_handshake_ms: None,
            request_write_ms: None,
            response_headers_ms: None,
            body_idle_ms: None,
            total_ms: None,
        };
        let b = bounded(off, TOTAL_MS);
        assert_eq!((b.connect_ms, b.total_ms, b.response_headers_ms), (Some(CONNECT_MS), Some(TOTAL_MS), Some(TOTAL_MS)));
        let b = bounded(Timeouts::default(), TOTAL_MS);
        assert_eq!((b.connect_ms, b.total_ms, b.dns_ms), (Some(CONNECT_MS), Some(TOTAL_MS), Some(TOTAL_MS)));
        let short = Timeouts { connect_ms: Some(500), total_ms: Some(1_000), ..Timeouts::default() };
        let b = bounded(short, TOTAL_MS);
        assert_eq!((b.connect_ms, b.total_ms), (Some(500), Some(1_000)), "the request's shorter timeouts apply");
        // A retry gets only what is left of the overall bound.
        assert_eq!(bounded(Timeouts::default(), 1_200).connect_ms, Some(1_200));
    }

    /// A malformed reference is kept as received: the lookup's redactor, which
    /// knows only the secrets resolved so far, never rewrites it. The record
    /// quotes it with the execution's final redactor, so a secret learned
    /// after the lookup is redacted whole, also one that contains a secret
    /// known before it (an early pass would split it around that secret's
    /// marker, and its other parts would no longer match).
    #[tokio::test]
    async fn an_invalid_reference_is_quoted_with_the_final_redactor() {
        use crate::record::{Assembly, assemble};
        use anvil_diagnostics::FerrumTrust;
        use anvil_domain::execution::{BodyCapture, BodyCompleteness, HeaderEntry};
        use anvil_domain::secret::{REDACTED, SensitiveValue};
        use anvil_transport::http::AttemptOutput;
        const EARLY: &str = "LEAKME-early-0123";
        const LATE: &str = "sk-live-LEAKME-early-0123-late";
        // The quote's cut falls 4 characters into the later secret.
        let padding = "p".repeat(gd::MAX_QUOTE_CHARS - 4);
        let value = format!("{padding}{LATE}");
        let url = "http://127.0.0.1:18080/";
        let engine = Engine::new();
        let ctx = ExecutionContext::standalone(anvil_domain::request::RequestSpec::http("GET", url));
        let settings = crate::settings::resolve(&ctx.settings_layers);
        let resolver = Resolver::new(vec![], None);
        let lookup = Lookup { engine: &engine, epoch: engine.sensitive_epoch(), ctx: &ctx, settings: &settings, resolver: &resolver };
        let credential = SensitiveValue::template("unused");
        let access = DiagnosticDetailAccess { base_url: "http://127.0.0.1:18090".into(), credential, namespace: None };
        let response = ResponseRecord {
            status: 502,
            reason: None,
            http_version: "HTTP/1.1".into(),
            headers: vec![HeaderEntry { name: gd::REF_HEADER.into(), value: value.clone() }],
            trailers: vec![],
            trailers_received: false,
            body: BodyCapture {
                completeness: BodyCompleteness::NoBody,
                wire_bytes: 0,
                declared_length: None,
                captured_bytes: 0,
                display_truncated: false,
                content_type: None,
                content_encoding: None,
                decoded_bytes: None,
                decoding: None,
                decoding_detail: None,
                blob_sha256: None,
            },
        };
        let attempt = anvil_transport::session::new_attempt(0, AttemptReason::Initial, "GET", url);
        let mut redactor = Redactor::new(vec![EARLY.into()], vec![]);
        let detail = lookup.run(&access, &response, &attempt, &mut redactor, &CancellationToken::new()).await;
        assert_eq!(detail, GatewayDetail::InvalidReference { value: value.clone() }, "kept as received");
        // Learned after the lookup, as the resolver's secrets are.
        redactor.add_secret(LATE);
        let output = assemble(Assembly {
            ctx: &ctx,
            started_at: attempt.started_at,
            prepared_method: "GET".into(),
            prepared_url: url.into(),
            prepared_headers: vec![],
            prepared_body: Bytes::new(),
            content_type: None,
            auth_label: "none".into(),
            auth_facts: vec![],
            settings: EffectiveSettings::default(),
            tls_profile: None,
            proxy: None,
            tls_verification_enabled: true,
            inferred: vec![],
            lint_bypassed: None,
            attempts: vec![],
            last: AttemptOutput { observation: attempt, response: Some(response), body: Bytes::new(), answer_captured_len: None },
            trust: FerrumTrust::Trusted {
                profile_name: "lab gateway".into(),
                compatibility_id: "ferrum-edge-1.0.1".into(),
                channel_authenticated: false,
            },
            credentials_stripped: false,
            redirect_not_followed: None,
            protocol_fallback_from: None,
            redactor: &redactor,
            extra_findings: vec![],
            stream: None,
            protocol_status_override: None,
            workload_api: None,
            body_view: None,
            gateway_detail: Some(detail),
            rules: None,
        });
        let finding = output.record.findings.iter().find(|f| f.code == "ferrum.detail.invalid_reference").expect("the finding");
        let quoted = finding.evidence.iter().find(|e| e.key == "header.x-ferrum-diagnostic-ref").expect("the quoted reference");
        assert_eq!(quoted.value, format!("{padding}{REDACTED}"));
        let record = serde_json::to_string(&output.record).unwrap();
        assert!(!record.contains(&format!("{padding}{}", &LATE[..4])), "a prefix of the later secret reached the record");
    }
}
