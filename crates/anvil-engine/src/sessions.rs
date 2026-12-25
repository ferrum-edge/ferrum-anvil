//! Session protocols — WebSocket, gRPC, SSE, raw TCP/TLS and UDP/DTLS.
//!
//! Automation ([`execute`]) and interactive sessions ([`Engine::open_session`])
//! share one preparation path with HTTP: variables, settings layers, auth
//! (applied as headers for WebSocket / gRPC / SSE), TLS profiles and trust,
//! proxies and redaction behave identically. Unsupported combinations
//! (e.g. a proxy with UDP, WebSocket over HTTP/3) fail before any traffic.
//! Every run ends in a full [`ExecutionOutput`] assembled by
//! [`record::assemble`] with the session transcript and the typed protocol
//! status, so diagnostics and assertions (`MessageCount`, `GrpcStatus`, ...)
//! work exactly as for HTTP.

use crate::context::{ExecutionContext, resolve_sensitive};
use crate::http_exec::{self, Prepared};
use crate::prepare::{self, Target};
use crate::record::{self, Assembly};
use crate::redact::Redactor;
use crate::vars::Resolver;
use crate::{Engine, ExecutionOutput, SensitiveEpoch};
use anvil_auth::ResolvedAuth;
use anvil_diagnostics::{Draft, FerrumTrust};
use anvil_domain::Id;
use anvil_domain::Timestamp;
use anvil_domain::diagnostics::{Confidence, EvidenceSource, Owner, Severity, SourceScope};
use anvil_domain::events::SessionCommand;
use anvil_domain::execution::*;
use anvil_domain::integration::DiagnosticDetailAccess;
use anvil_domain::outcome::{GrpcStatusSource, ProtocolStatus};
use anvil_domain::request::*;
use anvil_domain::settings::{EffectiveSettings, HttpVersionPolicy};
use anvil_domain::workload::WorkloadApiEvidence;
use anvil_transport::dns::DnsConfig;
use anvil_transport::recorder::EventCtx;
use anvil_transport::session::{CommandRx, RedactFn, SessionFacts, SessionOutput, TranscriptLimits};
use anvil_transport::tls::{ClientIdentityMaterial, PreparedTls};
use anvil_transport::{dtls, grpc, hbone_udp, masque, rawtcp, sse, udp, ws, ws_deflate};
use bytes::Bytes;
use http::{HeaderName, HeaderValue};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Bound of the interactive command queue (the UI never blocks a session).
const COMMAND_QUEUE: usize = 256;
/// How long a canceled session has to end on its own before its owner
/// aborts the task. The WebSocket, raw TCP, DTLS, HBONE and MASQUE adapters
/// race their writes against cancellation; a gRPC stream's writes are not
/// raced, so for a stalled gRPC send (or a defect) this grace is the bound.
const CANCEL_GRACE: std::time::Duration = std::time::Duration::from_secs(5);
/// Reconnections allowed for an SSE stream with `reconnect` enabled.
const SSE_MAX_RECONNECTS: u32 = 5;
/// Per-message receive ceiling for gRPC (local policy; lowered by limits).
const GRPC_MAX_MESSAGE: u64 = 64 * 1024 * 1024;

enum Plan {
    Ws(ws::WsPlan),
    Grpc(grpc::GrpcPlan),
    Sse(sse::SsePlan),
    Tcp(rawtcp::TcpPlan),
    Udp(udp::UdpPlan),
    Dtls(Box<dtls::DtlsPlan>),
    Masque(masque::MasquePlan),
    HboneUdp(hbone_udp::HboneUdpPlan),
}

/// Everything a session run needs, frozen before any traffic.
struct SessionPrep {
    plan: Plan,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Bytes,
    content_type: Option<String>,
    auth_label: String,
    auth_facts: Vec<(String, String)>,
    settings: EffectiveSettings,
    tls_profile: Option<String>,
    proxy: Option<String>,
    tls_verification_enabled: bool,
    inferred: Vec<String>,
    lint_bypassed: Option<String>,
    trust: FerrumTrust,
    require_verified_tls: bool,
    /// The diagnostic-reference lookup of the gateway profile the session's
    /// HTTP peer matches (G01), if one is configured.
    detail_access: Option<DiagnosticDetailAccess>,
    redactor: Redactor,
    extra_findings: Vec<Draft>,
    /// Where the handshake responses' cookies are kept (WebSocket, SSE and
    /// gRPC with the cookies setting on).
    cookies: Option<SessionCookies>,
    /// What a gRPC call whose schema comes from server reflection was signed
    /// for and sent with, once the transport encoded its message, or the last
    /// send of an event stream (each send is signed in the transport).
    resigned: Option<ResignedSlot>,
    /// The secrets of every request signed in the transport (a gRPC call and
    /// each server reflection request, each send of an event stream), for the
    /// record's redactor.
    signed_secrets: Option<SignedSecrets>,
}

/// A gRPC call signed over the framed message it sent, once server
/// reflection resolved its schema, or the last send of an event stream,
/// signed afresh for it: the record's prepared request, in place of the one
/// prepared (and signed) before anything was sent.
struct Resigned {
    headers: Vec<(String, String)>,
    body: Bytes,
    facts: Vec<(String, String)>,
}

type ResignedSlot = Arc<parking_lot::Mutex<Option<Resigned>>>;

/// The secrets requests signed in the transport were signed with (a token
/// minted for each signature), whether or not the record keeps the request:
/// a server can echo a reflection request's credential in its refusal.
/// Generic cookie omission reasons share this per-session state too.
type SignedSecrets = Arc<parking_lot::Mutex<TransportSigning>>;

#[derive(Default)]
struct TransportSigning {
    secrets: Vec<String>,
    notes: Vec<String>,
}

/// The redactor of a live transcript that can learn secrets once the session
/// is planned: those a gRPC call signed once server reflection resolved its
/// schema (before the call's first message is recorded), or an event stream
/// signed for each send (before its events are recorded).
type SharedRedactor = Arc<parking_lot::RwLock<Redactor>>;

/// The workspace jar a session handshake keeps its `Set-Cookie` in: the
/// execution's isolation, the URL the handshake stands for in the jar, and
/// the engine's epoch (with the jar's generation) when the execution
/// started, so the cookies of a session that spans a lock or the deletion of
/// its workspace are not kept.
struct SessionCookies {
    jars: crate::CookieJars,
    epoch: SensitiveEpoch,
    isolation: String,
    target: Target,
}

fn local(kind: FailureKind, msg: impl Into<String>, field: &str) -> TransportFailure {
    TransportFailure::new(Phase::Prepare, kind, msg).with_field(field)
}

/// A binary or ping message's hex, resolved and checked. The message is sent,
/// and shown in the transcript, as the bytes it decodes to: its secrets are
/// redacted in that form too.
fn ws_hex(r: &Resolver, raw: &str, field: &str) -> Result<String, TransportFailure> {
    let since = r.used_secrets.lock().len();
    let hex = r.resolve(raw, field)?;
    let bytes = anvil_transport::session::decode_hex(&hex).map_err(|e| local(FailureKind::BodySerialization, e, field))?;
    crate::redact::note_decoded_secrets(r, since, PayloadEncoding::Hex, &bytes);
    Ok(hex)
}

fn unsupported(msg: impl Into<String>, field: &str) -> TransportFailure {
    local(FailureKind::UnsupportedCombination, msg, field)
}

/// The handshake's final headers for the wire; a header that is not valid
/// there fails the session before anything is sent (see
/// [`http_exec::wire_headers`]).
fn header_pairs(headers: &[(String, String)]) -> Result<Vec<(HeaderName, HeaderValue)>, TransportFailure> {
    http_exec::wire_headers(headers)
}

/// The HTTP URL a handshake or call stands for: a WebSocket or gRPC URL as
/// its HTTP counterpart (`ws` and `grpc` as `http`, `wss` and `grpcs` as
/// `https`; RFC 6455 §4.1, and gRPC is carried over HTTP). In the cookie jar,
/// `Secure` and `HttpOnly` cookies then apply as for HTTP requests to the
/// origin, and a DPoP proof's `htu` is the HTTP URL the request is sent to.
pub(crate) fn http_target(t: &Target) -> Target {
    let scheme = match t.scheme.as_str() {
        "wss" | "grpcs" => "https",
        "ws" | "grpc" => "http",
        other => other,
    };
    Target { scheme: scheme.to_string(), ..t.clone() }
}

/// Cookies for an HTTP-based handshake (WebSocket, SSE) or gRPC call, as for
/// an HTTP request when the cookies setting is on: the workspace jar's
/// cookies for the target join `headers` (the request's own cookies win),
/// and the `Set-Cookie` of the handshake (or of the call's response headers)
/// is kept when the session ends.
fn jar_cookies(
    engine: &Engine,
    ctx: &ExecutionContext,
    b: &mut Base,
    target: &Target,
    headers: &mut Vec<(String, String)>,
) -> Option<SessionCookies> {
    if !b.prep.settings.cookies {
        for n in http_exec::cookie_header_budget(headers).0 {
            if !b.inferred.contains(&n) {
                b.inferred.push(n);
            }
        }
        return None;
    }
    let target = http_target(target);
    for n in http_exec::add_jar_cookies(engine, &ctx.isolation, &target, headers) {
        if !b.inferred.contains(&n) {
            b.inferred.push(n);
        }
    }
    Some(SessionCookies { jars: engine.cookie_jars(), epoch: b.prep.epoch, isolation: ctx.isolation.clone(), target })
}

fn dns_config(s: &EffectiveSettings) -> DnsConfig {
    DnsConfig { resolver: s.resolver.clone(), overrides: s.dns_overrides.clone(), ip_preference: s.ip_preference }
}

pub(crate) fn has_explicit_header(spec: &RequestSpec, name: &str) -> bool {
    spec.headers.iter().any(|h| h.enabled && h.name.trim().eq_ignore_ascii_case(name))
}

/// Noted for a session when the early-data setting is on.
pub(crate) const EARLY_DATA_NOTE: &str =
    "0-RTT early data is not used for sessions (WebSocket, gRPC, SSE, TCP, UDP): the early-data setting applies to HTTP requests only";

/// Stands in for the `Sec-WebSocket-Key` generated for each handshake.
const WS_KEY_PER_HANDSHAKE: &str = "<generated per handshake>";

/// What an extended CONNECT (HTTP/2 or HTTP/3) leaves out besides the
/// connection-specific fields: the `Host` (sent as `:authority`) and the
/// WebSocket key, which only the HTTP/1.1 upgrade has (RFC 8441 §4).
const WS_NOT_ON_EXTENDED_CONNECT: &[&str] = &["host", "sec-websocket-key"];

/// The fields a gRPC call over HTTP/2 or HTTP/3 does not take from the
/// request's headers besides the connection-specific ones (the transport
/// frames the body and sets the authority itself).
const GRPC_NOT_SENT: &[&str] = &["host", "content-length"];

/// The fields a gRPC-Web call over HTTP/1.1 does not take from the request's
/// headers (the transport frames the body, sets the `Host` and owns the
/// connection's own fields).
const GRPC_NOT_SENT_OVER_H1: &[&str] = &["host", "connection", "transfer-encoding", "upgrade", "content-length", "keep-alive"];

/// What an event stream over HTTP/2 or HTTP/3 leaves out besides the
/// connection-specific fields: the `Host` (sent as `:authority`).
const SSE_NOT_SENT_OVER_H2_H3: &[&str] = &["host"];

/// The HTTP request a session opens with (a WebSocket or SSE handshake, a
/// gRPC call, a MASQUE `CONNECT`), before auth and cookies. The session and
/// the effective-request preview build it with the same code; only the
/// session applies auth and plans the transport.
#[derive(Clone)]
pub(crate) struct SessionRequest {
    pub(crate) method: String,
    /// Where the request is sent. Auth signs for its HTTP counterpart
    /// ([`http_target`]).
    pub(crate) target: Target,
    /// The request's headers, before auth.
    pub(crate) headers: Vec<(String, String)>,
    /// The exact bytes sent (and signed).
    pub(crate) body: Bytes,
    pub(crate) content_type: Option<String>,
    /// Headers the transport sets after auth: `(name, value, replace)`. One
    /// that does not replace is added only when the request has none.
    pub(crate) transport: Vec<(String, String, bool)>,
    /// Lowercase names of the headers the transport leaves out.
    pub(crate) not_sent: &'static [&'static str],
    /// Whether the transport also leaves out the connection-specific fields
    /// (the rule of [`anvil_transport::connection_fields::ConnectionSpecific`]).
    pub(crate) connection_fields: ConnectionFields,
    /// Whether the transport sends the authority as `Host` (gRPC-Web over
    /// HTTP/1.1).
    pub(crate) host_from_authority: bool,
    /// Whether the request-target is the path alone (a gRPC call's method
    /// path): no query is sent and an auth profile may add none.
    pub(crate) path_only: bool,
}

/// Whether a session request leaves out the connection-specific fields
/// (RFC 9113 §8.2.2, RFC 9114 §4.2) beyond its `not_sent` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectionFields {
    /// Sent as given (HTTP/1.1).
    Sent,
    /// Left out: the request goes over HTTP/2 or HTTP/3.
    LeftOut,
    /// Left out over HTTP/2 and HTTP/3 and sent over HTTP/1.1, which ALPN or
    /// an HTTP/3 fallback decides when the request is sent: the preview
    /// shows them and says so.
    Negotiated,
}

/// Why a session refuses what an auth profile applied, before anything is
/// sent: a handshake or call cannot carry a rewritten body, and a gRPC
/// call's path takes no query.
pub(crate) fn auth_refusal(applied: &anvil_auth::Applied, path_only: bool) -> Option<String> {
    if applied.body.is_some() {
        return Some(format!("the auth profile '{}' rewrites the message body, which this protocol cannot carry", applied.label));
    }
    if path_only && !applied.append_query.is_empty() {
        return Some("an auth profile that adds query parameters cannot be used with gRPC (the path is fixed)".into());
    }
    None
}

/// A session request's headers and query once auth is applied.
struct Authorized {
    headers: Vec<(String, String)>,
    query: String,
    facts: Vec<(String, String)>,
    /// The fields auth set, as it set them.
    set: Vec<(String, String)>,
    /// The query parameters auth appended, as it appended them.
    appended: Vec<(String, String)>,
}

/// Per-send auth for `req`, refused before anything is sent when a header
/// it produced is not valid on the wire or the session cannot carry it.
/// `hidden`: the auth's displayed parameters that came from a secret
/// ([`Prepared::auth_hidden`]), hidden in the refusals.
fn sign_request(auth: &ResolvedAuth, hidden: &[String], req: &SessionRequest) -> Result<anvil_auth::Applied, TransportFailure> {
    let signable = http_exec::signable_request(&req.method, &http_target(&req.target), &req.headers, &req.body);
    let applied = anvil_auth::apply_hiding(auth, &signable, Timestamp::now(), hidden)
        .map_err(|e| local(FailureKind::AuthPreparationFailed, e.to_string(), "auth"))?;
    http_exec::check_auth_headers(&applied)?;
    if let Some(why) = auth_refusal(&applied, req.path_only) {
        return Err(unsupported(why, "auth"));
    }
    Ok(applied)
}

/// Set each field in `set` on `headers`, replacing any of the same name.
fn set_headers(headers: &mut Vec<(String, String)>, set: Vec<(String, String)>) {
    for (n, v) in set {
        headers.retain(|(h, _)| !h.eq_ignore_ascii_case(&n));
        headers.push((n, v));
    }
}

/// OAuth acquisition (same transport and trust as HTTP) and per-send auth.
/// Returns the final headers and query and the auth facts, and scrubs every
/// secret used through the redactor.
async fn apply_auth(
    engine: &Engine,
    ctx: &ExecutionContext,
    prep: &mut Prepared,
    redactor: &mut Redactor,
    req: &SessionRequest,
    cancel: &CancellationToken,
) -> Result<Authorized, TransportFailure> {
    if let Some((key, cfg)) = &prep.oauth_key {
        match crate::oauth_http::acquire(engine, prep.epoch, ctx, &prep.settings, key, cfg, cancel).await {
            Ok(t) => http_exec::replace_oauth(&mut prep.auth, &t),
            Err(e) => return Err(crate::oauth_http::acquisition_failure(cfg, e, "Nothing was sent.")),
        }
    }
    if matches!(prep.auth, ResolvedAuth::None) {
        return Ok(Authorized {
            headers: req.headers.clone(),
            query: req.target.query.clone(),
            facts: vec![],
            set: vec![],
            appended: vec![],
        });
    }
    let applied = sign_request(&prep.auth, &prep.auth_hidden, req)?;
    for s in &applied.secrets {
        redactor.add_secret(s);
    }
    let mut headers = req.headers.clone();
    set_headers(&mut headers, applied.set_headers.clone());
    let mut query = req.target.query.clone();
    for (k, v) in &applied.append_query {
        let pair = format!("{}={}", prepare::encode_component(k), prepare::encode_component(v));
        query = if query.is_empty() { pair } else { format!("{query}&{pair}") };
    }
    Ok(Authorized { headers, query, facts: applied.facts, set: applied.set_headers, appended: applied.append_query })
}

/// Signs a gRPC request in the transport, once its path and body are known:
/// a unary or server-streaming call whose schema comes from server
/// reflection, over the framed message it sends (a call with a local schema
/// is signed so when it is prepared), and each server reflection request,
/// for its own path and framed message, so neither is sent with a signature
/// or DPoP proof made for another request. The fields auth sets otherwise
/// than it set them when the call was prepared (`first`, over an empty
/// body) replace those in `sent`, the call's prepared headers. What a call
/// is sent with is kept in `slot` for the record (a reflection request has
/// none), and the secrets it is signed with (a freshly minted token) join
/// the `live` transcript redactor and `signed`, for the record's redactor.
/// An event stream signs each send with it too (see [`prepare_sse`]).
///
/// Only headers are signed again: the URL, with the query parameters auth
/// appended when the call was prepared (`appended`), is fixed then. A
/// signature that appends others is refused, and nothing is sent, rather
/// than sent with a query it was not made for.
#[allow(clippy::too_many_arguments)]
fn sign_in_transport(
    auth: ResolvedAuth,
    hidden: Vec<String>,
    request: &SessionRequest,
    first: &[(String, String)],
    appended: &[(String, String)],
    sent: &[(String, String)],
    slot: Option<ResignedSlot>,
    live: SharedRedactor,
    signed: SignedSecrets,
) -> grpc::SignFn {
    let (request, first, appended, sent) = (request.clone(), first.to_vec(), appended.to_vec(), sent.to_vec());
    Arc::new(move |path: &str, body: &Bytes| -> Result<Vec<(HeaderName, HeaderValue)>, TransportFailure> {
        let target = Target { path: path.to_string(), ..request.target.clone() };
        let applied = sign_request(&auth, &hidden, &SessionRequest { target, body: body.clone(), ..request.clone() })?;
        if applied.append_query != appended {
            return Err(unsupported(
                format!(
                    "the auth profile '{}' would send other query parameters than it did when the request was prepared, but only headers are signed again for each send (the URL is fixed); the request was not sent",
                    applied.label
                ),
                "auth",
            ));
        }
        {
            let mut live = live.write();
            for s in &applied.secrets {
                live.add_secret(s);
            }
        }
        let mut headers = sent.clone();
        set_headers(&mut headers, applied.set_headers.into_iter().filter(|h| !first.contains(h)).collect());
        // A changed token can restore a Cookie field withheld during preparation.
        // Recheck the aggregate after every signing, including reflection sends.
        let notes = http_exec::cookie_header_budget(&mut headers).0;
        {
            let mut signed = signed.lock();
            signed.secrets.extend(applied.secrets);
            for note in notes {
                if !signed.notes.contains(&note) {
                    signed.notes.push(note);
                }
            }
        }
        let wire = header_pairs(&headers)?;
        if let Some(slot) = &slot {
            *slot.lock() = Some(Resigned { headers, body: body.clone(), facts: applied.facts });
        }
        Ok(wire)
    })
}

/// Client identity material (PEM) for DTLS, following the TLS profile's
/// host bindings exactly as TLS does.
fn identity_material(
    ctx: &ExecutionContext,
    settings: &EffectiveSettings,
    target: &Target,
) -> Result<Option<ClientIdentityMaterial>, TransportFailure> {
    let Some(p) = settings.tls_profile_id.and_then(|id| ctx.tls_profiles.iter().find(|p| p.id == id)) else { return Ok(None) };
    let Some(id) = &p.client_identity else { return Ok(None) };
    if !http_exec::binding_matches(&p.bindings, target) {
        return Ok(None);
    }
    Ok(Some(match id {
        anvil_domain::tls::ClientIdentity::Pem { cert_chain_pem, private_key_pem } => {
            let (key, _) = resolve_sensitive(private_key_pem, ctx.secrets.as_ref())
                .map_err(|e| local(FailureKind::ClientIdentityInvalid, e, "tls.client_identity.private_key"))?;
            ClientIdentityMaterial { cert_chain_pem: cert_chain_pem.clone(), private_key_pem: key }
        }
        anvil_domain::tls::ClientIdentity::Pkcs12 { bundle_b64, password } => {
            let (b, _) = resolve_sensitive(bundle_b64, ctx.secrets.as_ref())
                .map_err(|e| local(FailureKind::ClientIdentityInvalid, e, "tls.client_identity"))?;
            let (pw, _) = resolve_sensitive(password, ctx.secrets.as_ref())
                .map_err(|e| local(FailureKind::ClientIdentityInvalid, e, "tls.client_identity"))?;
            crate::pkcs12::to_pem(&b, &pw)?
        }
        // Materialized before preparation for DTLS URLs (crate::workload).
        anvil_domain::tls::ClientIdentity::WorkloadApi { .. } => return Ok(None),
    }))
}

fn decode_payloads(r: &Resolver, payloads: &[StreamPayload], field: &str) -> Result<Vec<Bytes>, TransportFailure> {
    payloads
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let since = r.used_secrets.lock().len();
            let data = r.resolve(&p.data, &format!("{field}[{i}].data"))?;
            let bytes = anvil_transport::session::decode_payload(&StreamPayload { data, encoding: p.encoding })
                .map_err(|e| local(FailureKind::BodySerialization, e, &format!("{field}[{i}]")))?;
            // Sent, and shown in the transcript, decoded.
            crate::redact::note_decoded_secrets(r, since, p.encoding, &bytes);
            Ok(bytes)
        })
        .collect()
}

fn concat(parts: &[Bytes]) -> Bytes {
    let mut v = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        v.extend_from_slice(p);
    }
    Bytes::from(v)
}

struct Base {
    prep: Prepared,
    redactor: Redactor,
    inferred: Vec<String>,
    /// [`SessionPrep::detail_access`]: follows the HTTP peer trust is taken from.
    detail_access: Option<DiagnosticDetailAccess>,
}

fn base(engine: &Engine, epoch: SensitiveEpoch, ctx: &ExecutionContext, r: &Resolver, schemes: &[&str]) -> Result<Base, TransportFailure> {
    let prep = http_exec::prepare_all_at(engine, epoch, ctx, r, schemes)?;
    let redactor = Redactor::for_execution(r, &ctx.redaction_names);
    let mut inferred = prep.inferred.clone();
    if prep.settings.early_data.enabled {
        // The opt-in covers HTTP requests only; say so instead of ignoring it.
        inferred.push(EARLY_DATA_NOTE.into());
    }
    let detail_access = http_exec::detail_access_for(ctx, &prep.http.target).cloned();
    Ok(Base { prep, redactor, inferred, detail_access })
}

fn finish_prep(
    b: Base,
    plan: Plan,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Bytes,
    auth_facts: Vec<(String, String)>,
) -> SessionPrep {
    let Base { prep, redactor, inferred, detail_access } = b;
    SessionPrep {
        plan,
        method,
        url,
        headers,
        body,
        content_type: prep.http.content_type.clone(),
        auth_label: prep.auth_label.clone(),
        auth_facts,
        tls_profile: prep.tls_profile_name.clone(),
        proxy: prep.proxy.as_ref().map(|p| p.label.clone()),
        tls_verification_enabled: prep.tls.as_ref().map(|t| t.verify).unwrap_or(true),
        lint_bypassed: prep.http.lint_bypassed.clone(),
        trust: prep.trust.clone(),
        require_verified_tls: prep.require_verified_tls,
        detail_access,
        settings: prep.settings,
        inferred,
        redactor,
        extra_findings: vec![],
        cookies: None,
        resigned: None,
        signed_secrets: None,
    }
}

fn redact_fn(r: &Redactor) -> RedactFn {
    let r = r.clone();
    Arc::new(move |s: &str| r.text(s))
}

fn shared_redact_fn(r: &SharedRedactor) -> RedactFn {
    let r = r.clone();
    Arc::new(move |s: &str| r.read().text(s))
}

/// `cancel` ends a wait for an OAuth token (nothing is sent). `epoch` is the
/// engine's when the execution started.
async fn prepare_session(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    r: &Resolver,
    interactive: bool,
    cancel: &CancellationToken,
) -> Result<SessionPrep, TransportFailure> {
    match ctx.spec.protocol {
        Protocol::WebSocket => prepare_ws(engine, epoch, ctx, r, cancel).await,
        Protocol::Grpc => prepare_grpc(engine, epoch, ctx, r, interactive, cancel).await,
        Protocol::Sse => prepare_sse(engine, epoch, ctx, r, cancel).await,
        Protocol::Tcp => prepare_tcp(engine, epoch, ctx, r),
        Protocol::Udp => prepare_udp(engine, epoch, ctx, r, cancel).await,
        Protocol::Http => Err(unsupported("HTTP is request/response; use execute() rather than a session", "protocol")),
        Protocol::Mcp => Err(unsupported("MCP is request/response over HTTP POST; use execute() rather than a session", "protocol")),
    }
}

/// The validated `permessage-deflate` offer, refused before any traffic when
/// it cannot be sent as configured.
pub(crate) fn ws_deflate_offer(spec: &RequestSpec, o: &WsDeflateOffer) -> Result<Option<ws_deflate::DeflateOffer>, TransportFailure> {
    if !o.enabled {
        return Ok(None);
    }
    if has_explicit_header(spec, "sec-websocket-extensions") {
        return Err(unsupported(
            "permessage-deflate is enabled and the request also sets Sec-WebSocket-Extensions; remove the header or turn permessage-deflate off (Anvil must know exactly what it offered to check the server's answer)",
            "websocket.permessage_deflate",
        ));
    }
    for (name, bits) in [("server_max_window_bits", o.server_max_window_bits), ("client_max_window_bits", o.client_max_window_bits)] {
        if let Some(b) = bits
            && !(8..=15).contains(&b)
        {
            return Err(unsupported(
                format!("{name} must be from 8 to 15 (RFC 7692 §7.1.2), not {b}"),
                &format!("websocket.permessage_deflate.{name}"),
            ));
        }
    }
    Ok(Some(ws_deflate::DeflateOffer {
        server_no_context_takeover: o.server_no_context_takeover,
        client_no_context_takeover: o.client_no_context_takeover,
        server_max_window_bits: o.server_max_window_bits,
        client_max_window_bits: o.client_max_window_bits,
    }))
}

/// A WebSocket request's settings (the defaults when it has none) and its
/// `permessage-deflate` offer, refused before the request is prepared when
/// it cannot be sent as configured.
pub(crate) struct WsOffer {
    spec: WsSpec,
    deflate: Option<ws_deflate::DeflateOffer>,
}

pub(crate) fn ws_offer(ctx: &ExecutionContext) -> Result<WsOffer, TransportFailure> {
    let spec = ctx.spec.websocket.clone().unwrap_or(WsSpec {
        bootstrap: WsBootstrap::Http1Upgrade,
        subprotocols: vec![],
        messages: vec![],
        expect_messages: 0,
        max_message_bytes: 16 * 1024 * 1024,
        idle_close_ms: 5_000,
        permessage_deflate: Default::default(),
    });
    let deflate = ws_deflate_offer(&ctx.spec, &spec.permessage_deflate)?;
    Ok(WsOffer { spec, deflate })
}

/// A WebSocket bootstrap the effective HTTP version policy, or the URL,
/// forbids (#688), refused before auth or any traffic: a forced policy is
/// never silently changed. The HTTP/1.1 Upgrade is refused under
/// HTTP/2-only, h2c and HTTP/3-only; the HTTP/2 extended CONNECT under
/// HTTP/1.1-only and HTTP/3-only, under HTTP/2-only (TLS) with `ws://` and
/// under h2c (cleartext) with `wss://`; the HTTP/3 one under HTTP/1.1-only,
/// HTTP/2-only and h2c, and with `ws://` or a proxy (QUIC is always
/// encrypted and is never proxied; the transport refuses those too). The
/// automatic policy and HTTP/3 with fallback leave the choice to the
/// bootstrap.
fn ws_version_conflict(bootstrap: WsBootstrap, version: HttpVersionPolicy, secure: bool, proxied: bool) -> Option<TransportFailure> {
    use HttpVersionPolicy as V;
    let refuse = |message: String, field: &str| {
        Some(TransportFailure::new(Phase::Prepare, FailureKind::UnsupportedCombination, message).with_field(field))
    };
    if bootstrap == WsBootstrap::Http3ExtendedConnect {
        if !secure {
            return refuse(
                "WebSocket over HTTP/3 needs TLS (QUIC is always encrypted): use a wss:// URL, or the HTTP/1.1 or HTTP/2 bootstrap for ws://"
                    .into(),
                "websocket.bootstrap",
            );
        }
        if proxied {
            return refuse("WebSocket over HTTP/3 cannot be sent through the configured HTTP/SOCKS proxy".into(), "settings.proxy");
        }
    }
    let (runs_over, conflicts) = match bootstrap {
        WsBootstrap::Http1Upgrade => ("an HTTP/1.1 Upgrade over TCP", matches!(version, V::Http2Only | V::H2c | V::Http3Only)),
        WsBootstrap::Http2ExtendedConnect if secure => {
            ("an HTTP/2 extended CONNECT over TLS", matches!(version, V::Http1Only | V::H2c | V::Http3Only))
        }
        WsBootstrap::Http2ExtendedConnect => {
            ("a cleartext HTTP/2 extended CONNECT (h2c)", matches!(version, V::Http1Only | V::Http2Only | V::Http3Only))
        }
        WsBootstrap::Http3ExtendedConnect => {
            ("an HTTP/3 extended CONNECT over QUIC", matches!(version, V::Http1Only | V::Http2Only | V::H2c))
        }
    };
    let forced = match version {
        V::Http1Only => "HTTP/1.1-only",
        V::Http2Only => "HTTP/2-only (TLS)",
        V::H2c => "HTTP/2 cleartext (h2c)",
        V::Http3Only => "forced HTTP/3",
        V::Auto | V::Http3WithFallback => return None,
    };
    if !conflicts {
        return None;
    }
    refuse(
        format!(
            "the WebSocket bootstrap runs as {runs_over}, which the {forced} version policy (settings.http_version) does not allow; \
             choose the bootstrap and URL scheme that match the policy, or another policy"
        ),
        "websocket.bootstrap",
    )
}

/// [`ws_version_conflict`] from the request as written, before any
/// credential is prepared (a Workload API JWT-SVID, an OAuth token) (#688):
/// the effective version policy, the bootstrap and the URL scheme as
/// written. A templated scheme, and a proxy, are checked once the request is
/// prepared ([`WsOffer::handshake`]), still before auth signs anything.
fn ws_precheck(ctx: &ExecutionContext) -> Result<(), TransportFailure> {
    if ctx.spec.protocol != Protocol::WebSocket {
        return Ok(());
    }
    let url = ctx.spec.url.trim_start();
    let bootstrap = ctx.spec.websocket.as_ref().map(|w| w.bootstrap).unwrap_or_default();
    let version = crate::settings::resolve(&ctx.settings_layers).http_version;
    let conflict = |secure| ws_version_conflict(bootstrap, version, secure, false);
    let refused = if url.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("wss://")) {
        conflict(true)
    } else if url.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("ws://")) {
        conflict(false)
    } else {
        // A templated or missing scheme: refused here only when the
        // combination is refused with either scheme.
        conflict(true).filter(|_| conflict(false).is_some())
    };
    refused.map_or(Ok(()), Err)
}

/// A WebSocket handshake and the messages the session sends once it is open.
pub(crate) struct WsHandshake {
    pub(crate) request: SessionRequest,
    pub(crate) spec: WsSpec,
    pub(crate) deflate: Option<ws_deflate::DeflateOffer>,
    script: Vec<WsMessage>,
    subprotocols: Vec<String>,
}

/// The note for a `permessage-deflate` offer.
pub(crate) fn deflate_note(d: &ws_deflate::DeflateOffer) -> String {
    format!("Sec-WebSocket-Extensions: {} (permessage-deflate offered, RFC 7692)", d.header_value())
}

impl WsOffer {
    /// The handshake: `GET` with an HTTP/1.1 upgrade, `CONNECT` with
    /// `:protocol = websocket` over HTTP/2 and HTTP/3 (RFC 8441, RFC 9220).
    pub(crate) fn handshake(
        self,
        ctx: &ExecutionContext,
        r: &Resolver,
        prep: &Prepared,
        inferred: &mut Vec<String>,
    ) -> Result<WsHandshake, TransportFailure> {
        let WsOffer { spec, deflate } = self;
        let secure = prep.http.target.scheme == "wss";
        if let Some(f) = ws_version_conflict(spec.bootstrap, prep.settings.http_version, secure, prep.proxy.is_some()) {
            return Err(f);
        }
        let mut headers = prep.http.headers.clone();
        if !has_explicit_header(&ctx.spec, "accept-encoding") {
            headers.retain(|(n, _)| !n.eq_ignore_ascii_case("accept-encoding"));
            inferred.retain(|i| !i.starts_with("Accept-Encoding"));
        }
        let mut script = Vec::with_capacity(spec.messages.len());
        for (i, m) in spec.messages.iter().enumerate() {
            let field = format!("websocket.messages[{i}]");
            script.push(match m {
                WsMessage::Text { text } => WsMessage::Text { text: r.resolve(text, &field)? },
                WsMessage::Binary { hex } => WsMessage::Binary { hex: ws_hex(r, hex, &field)? },
                WsMessage::Ping { hex } => WsMessage::Ping { hex: ws_hex(r, hex, &field)? },
                WsMessage::Close { code, reason } => WsMessage::Close { code: *code, reason: r.resolve(reason, &field)? },
            });
        }
        let subprotocols = spec
            .subprotocols
            .iter()
            .enumerate()
            .map(|(i, s)| r.resolve(s, &format!("websocket.subprotocols[{i}]")))
            .collect::<Result<Vec<_>, _>>()?;
        let mut transport = vec![("Sec-WebSocket-Version".to_string(), "13".to_string(), false)];
        if !subprotocols.is_empty() {
            transport.push(("Sec-WebSocket-Protocol".into(), subprotocols.join(", "), false));
        }
        if let Some(d) = &deflate {
            transport.push(("Sec-WebSocket-Extensions".into(), d.header_value(), false));
        }
        // Extended CONNECT (RFC 8441, RFC 9220) is sent, and so signed, as CONNECT.
        let (method, not_sent): (&str, &'static [&'static str]) = match spec.bootstrap {
            WsBootstrap::Http1Upgrade => {
                transport.push(("Connection".into(), "Upgrade".into(), false));
                transport.push(("Upgrade".into(), "websocket".into(), false));
                transport.push(("Sec-WebSocket-Key".into(), WS_KEY_PER_HANDSHAKE.into(), false));
                ("GET", &[])
            }
            WsBootstrap::Http2ExtendedConnect | WsBootstrap::Http3ExtendedConnect => {
                transport.push(("User-Agent".into(), concat!("Ferrum-Anvil/", env!("CARGO_PKG_VERSION")).into(), false));
                ("CONNECT", WS_NOT_ON_EXTENDED_CONNECT)
            }
        };
        let connection_fields =
            if matches!(spec.bootstrap, WsBootstrap::Http1Upgrade) { ConnectionFields::Sent } else { ConnectionFields::LeftOut };
        let request = SessionRequest {
            method: method.into(),
            target: prep.http.target.clone(),
            headers,
            body: Bytes::new(),
            content_type: None,
            transport,
            not_sent,
            connection_fields,
            host_from_authority: false,
            path_only: false,
        };
        Ok(WsHandshake { request, spec, deflate, script, subprotocols })
    }
}

async fn prepare_ws(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    r: &Resolver,
    cancel: &CancellationToken,
) -> Result<SessionPrep, TransportFailure> {
    let offer = ws_offer(ctx)?;
    let mut b = base(engine, epoch, ctx, r, &["wss", "ws"])?;
    let WsHandshake { request, spec, deflate, script, subprotocols } = offer.handshake(ctx, r, &b.prep, &mut b.inferred)?;
    // The messages and subprotocols were resolved after the redactor was
    // built: every redaction below (transcript, URL, PROXY header) covers
    // their secrets.
    b.redactor.refresh_used_secrets(r);
    let Authorized { mut headers, query, facts, .. } = apply_auth(engine, ctx, &mut b.prep, &mut b.redactor, &request, cancel).await?;
    for (k, v) in &facts {
        b.inferred.push(format!("auth {k}: {v}"));
    }
    if let Some(d) = &deflate {
        b.inferred.push(deflate_note(d));
    }
    let t = Target { query, ..request.target.clone() };
    let cookies = jar_cookies(engine, ctx, &mut b, &t, &mut headers);
    let plan = ws::WsPlan {
        bootstrap: spec.bootstrap,
        secure: t.scheme == "wss",
        host: t.host.clone(),
        port: t.port,
        // HTTP/1.1 `Host`, or `:authority` over HTTP/2 and HTTP/3: what auth signed.
        authority: http_exec::request_authority(&headers, &t),
        request_target: t.request_target(),
        headers: header_pairs(&headers)?,
        subprotocols,
        deflate,
        script,
        expect_messages: spec.expect_messages,
        idle_close_ms: spec.idle_close_ms,
        max_message_bytes: spec.max_message_bytes,
        timeouts: b.prep.settings.timeouts,
        limits: b.prep.settings.limits,
        dns: dns_config(&b.prep.settings),
        proxy: b.prep.proxy.clone(),
        tls: b.prep.tls.clone(),
        display_url: b.redactor.url(&t.url()),
        transcript: TranscriptLimits::default(),
        redact: Some(redact_fn(&b.redactor)),
        proxy_header: b
            .prep
            .proxy_header
            .clone()
            .map(|plan| anvil_transport::proxy_protocol::ConnectionHeader { plan, redact: Some(redact_fn(&b.redactor)) }),
    };
    let url = t.url();
    let mut p = finish_prep(b, Plan::Ws(plan), request.method, url, headers, Bytes::new(), vec![]);
    p.cookies = cookies;
    Ok(p)
}

/// An event stream's request and the stream settings the session keeps.
pub(crate) struct SseRequest {
    pub(crate) request: SessionRequest,
    spec: SseSpec,
    last_event_id: Option<String>,
}

/// The request that opens an event stream: the request's method and body,
/// asking for `text/event-stream` without content coding.
pub(crate) fn sse_request(
    ctx: &ExecutionContext,
    r: &Resolver,
    prep: &Prepared,
    inferred: &mut Vec<String>,
) -> Result<SseRequest, TransportFailure> {
    let spec = ctx.spec.sse.clone().unwrap_or(SseSpec { max_events: 0, idle_timeout_ms: 30_000, last_event_id: None, reconnect: false });
    if let Some(f) = sse::version_unsupported(prep.settings.http_version, prep.http.target.scheme == "https", prep.proxy.is_some()) {
        return Err(f);
    }
    let mut headers = prep.http.headers.clone();
    if !has_explicit_header(&ctx.spec, "accept") {
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case("accept"));
    }
    if !has_explicit_header(&ctx.spec, "accept-encoding") {
        // Events are parsed incrementally; ask for an unencoded stream.
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case("accept-encoding"));
        headers.push(("Accept-Encoding".into(), "identity".into()));
        inferred.retain(|i| !i.starts_with("Accept-Encoding"));
        inferred.push("Accept-Encoding: identity (events are parsed as they arrive)".into());
    }
    let last_event_id = spec.last_event_id.as_ref().map(|v| r.resolve(v, "sse.last_event_id")).transpose()?;
    // Refused rather than left out of the handshake (the message never holds
    // the value, which may come from a secret).
    if last_event_id.as_deref().is_some_and(|id| HeaderValue::from_bytes(id.as_bytes()).is_err()) {
        return Err(local(
            FailureKind::InvalidHeader,
            "sse.last_event_id resolves to a value that is not a valid Last-Event-ID header value (it holds a line break or control character); the request was not sent",
            "sse.last_event_id",
        ));
    }
    let mut transport =
        vec![("Accept".to_string(), "text/event-stream".to_string(), true), ("Cache-Control".to_string(), "no-cache".to_string(), false)];
    if let Some(id) = &last_event_id {
        transport.push(("Last-Event-ID".into(), id.clone(), true));
    }
    // Where the version policy leaves no choice of HTTP/2 or HTTP/3.
    let h2_or_h3 =
        matches!(prep.settings.http_version, HttpVersionPolicy::H2c | HttpVersionPolicy::Http2Only | HttpVersionPolicy::Http3Only);
    // Over TLS, automatic HTTP/3 or ALPN decides when the stream is opened.
    let negotiated = prep.http.target.scheme == "https"
        && matches!(prep.settings.http_version, HttpVersionPolicy::Auto | HttpVersionPolicy::Http3WithFallback);
    let connection_fields = if h2_or_h3 {
        ConnectionFields::LeftOut
    } else if negotiated {
        ConnectionFields::Negotiated
    } else {
        ConnectionFields::Sent
    };
    let request = SessionRequest {
        method: prep.http.method.clone(),
        target: prep.http.target.clone(),
        headers,
        body: prep.http.body.clone(),
        content_type: prep.http.content_type.clone(),
        transport,
        not_sent: if h2_or_h3 { SSE_NOT_SENT_OVER_H2_H3 } else { &[] },
        connection_fields,
        host_from_authority: false,
        path_only: false,
    };
    Ok(SseRequest { request, spec, last_event_id })
}

async fn prepare_sse(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    r: &Resolver,
    cancel: &CancellationToken,
) -> Result<SessionPrep, TransportFailure> {
    let mut b = base(engine, epoch, ctx, r, &["https", "http"])?;
    let SseRequest { request, spec, last_event_id } = sse_request(ctx, r, &b.prep, &mut b.inferred)?;
    // Covers a secret in the Last-Event-ID, resolved after the redactor was built.
    b.redactor.refresh_used_secrets(r);
    let Authorized { mut headers, query, facts, set, appended } =
        apply_auth(engine, ctx, &mut b.prep, &mut b.redactor, &request, cancel).await?;
    let t = Target { query, ..request.target.clone() };
    let cookies = jar_cookies(engine, ctx, &mut b, &t, &mut headers);
    // Signed above to refuse, before any traffic, what auth cannot sign.
    // Each send (the initial one, the TCP fallback, each reconnection) is
    // signed again in the transport, with the same code: a new HMAC nonce,
    // DPoP proof and JWT time claims, never an earlier send's, which a
    // server that checks for replays refuses. The record keeps the last send.
    let per_send = !matches!(b.prep.auth, ResolvedAuth::None);
    let resigned: Option<ResignedSlot> = per_send.then(Default::default);
    let live: SharedRedactor = Arc::new(parking_lot::RwLock::new(b.redactor.clone()));
    let signed = SignedSecrets::default();
    let sign = resigned.clone().map(|slot| -> sse::SignFn {
        let sign = sign_in_transport(
            b.prep.auth.clone(),
            b.prep.auth_hidden.clone(),
            &request,
            &set,
            &appended,
            &headers,
            Some(slot),
            live.clone(),
            signed.clone(),
        );
        let (path, body) = (request.target.path.clone(), request.body.clone());
        Arc::new(move || sign(&path, &body))
    });
    let plan = sse::SsePlan {
        method: http::Method::from_bytes(request.method.as_bytes()).unwrap_or(http::Method::GET),
        https: t.scheme == "https",
        host: t.host.clone(),
        port: t.port,
        // HTTP/1.1 `Host`, or `:authority` over HTTP/2 and HTTP/3: what auth signed.
        authority: http_exec::request_authority(&headers, &t),
        request_target: t.request_target(),
        headers: header_pairs(&headers)?,
        sign,
        body: request.body.clone(),
        version: b.prep.settings.http_version,
        timeouts: b.prep.settings.timeouts,
        limits: b.prep.settings.limits,
        dns: dns_config(&b.prep.settings),
        proxy: b.prep.proxy.clone(),
        tls: b.prep.tls.clone(),
        display_url: b.redactor.url(&t.url()),
        max_events: spec.max_events,
        idle_timeout_ms: spec.idle_timeout_ms,
        last_event_id,
        reconnect: spec.reconnect,
        max_reconnects: if spec.reconnect { SSE_MAX_RECONNECTS } else { 0 },
        transcript: TranscriptLimits::default(),
        redact: Some(shared_redact_fn(&live)),
        proxy_header: b
            .prep
            .proxy_header
            .clone()
            .map(|plan| anvil_transport::proxy_protocol::ConnectionHeader { plan, redact: Some(redact_fn(&b.redactor)) }),
    };
    let url = t.url();
    let mut p = finish_prep(b, Plan::Sse(plan), request.method, url, headers, request.body, facts);
    p.cookies = cookies;
    p.resigned = resigned;
    p.signed_secrets = per_send.then_some(signed);
    Ok(p)
}

fn load_schema(ctx: &ExecutionContext, spec: &GrpcSpec) -> Result<grpc::Schema, TransportFailure> {
    match &spec.schema {
        GrpcSchemaSource::Reflection => Ok(grpc::Schema::Reflection),
        GrpcSchemaSource::DescriptorSet { attachment } => {
            let bytes = ctx.attachments.load(attachment).map_err(|e| local(FailureKind::MissingAttachment, e, "grpc.schema.attachment"))?;
            grpc::pool_from_descriptor_set(&bytes)
                .map(grpc::Schema::Pool)
                .map_err(|e| local(FailureKind::BodySerialization, e, "grpc.schema"))
        }
        GrpcSchemaSource::ProtoFiles { files } => {
            let mut sources = Vec::with_capacity(files.len());
            for (i, a) in files.iter().enumerate() {
                let field = format!("grpc.schema.files[{i}]");
                let bytes = ctx.attachments.load(a).map_err(|e| local(FailureKind::MissingAttachment, e, &field))?;
                let name = match a {
                    AttachmentRef::Stored { file_name, .. } => file_name.clone(),
                    AttachmentRef::LinkedFile { path } => {
                        std::path::Path::new(path).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_else(|| path.clone())
                    }
                };
                let src = String::from_utf8(bytes.to_vec())
                    .map_err(|_| local(FailureKind::BodySerialization, "the .proto file is not UTF-8", &field))?;
                sources.push((name, src));
            }
            grpc::pool_from_proto_sources(&sources)
                .map(grpc::Schema::Pool)
                .map_err(|e| local(FailureKind::BodySerialization, format!("the .proto files could not be compiled: {e}"), "grpc.schema"))
        }
    }
}

/// A gRPC request's settings, refused before the request is prepared when it
/// has none.
pub(crate) fn grpc_spec(ctx: &ExecutionContext) -> Result<GrpcSpec, TransportFailure> {
    ctx.spec.grpc.clone().ok_or_else(|| local(FailureKind::BodySerialization, "a gRPC request needs a service, method and schema", "grpc"))
}

/// A gRPC call and what the session needs to make it.
pub(crate) struct GrpcCall {
    pub(crate) request: SessionRequest,
    pub(crate) spec: GrpcSpec,
    pub(crate) schema: grpc::Schema,
    /// The request messages (JSON), before they are encoded.
    pub(crate) messages: Vec<String>,
    service: String,
    method: String,
    /// The URL's path, under which the method's path is sent.
    prefix: String,
    tls_url: bool,
}

/// A gRPC or gRPC-Web call: `POST` to the method's path under the URL's
/// path, with the framed request message of a unary or server-streaming
/// call as its body. A local schema validates the method, call mode and
/// every message before traffic. An `interactive` session refuses a call
/// that does not stream requests, and every call a URL with a query.
pub(crate) fn grpc_call(
    ctx: &ExecutionContext,
    r: &Resolver,
    prep: &Prepared,
    inferred: &mut Vec<String>,
    spec: GrpcSpec,
    interactive: bool,
) -> Result<GrpcCall, TransportFailure> {
    let version = prep.settings.http_version;
    let target = &prep.http.target;
    // The call is sent to the method's path alone: a query would be signed
    // and never sent.
    if !target.query.is_empty() {
        return Err(unsupported(
            "a gRPC URL cannot have a query or query parameters: the call is sent to /<service>/<method> under the URL's path, with no query, so the query would be signed but never sent; remove it",
            "url",
        ));
    }
    let tls_url = matches!(target.scheme.as_str(), "grpcs" | "https");
    let reflection = matches!(spec.schema, GrpcSchemaSource::Reflection);
    if let Some((msg, field)) = grpc::unsupported_combination(spec.wire, spec.mode, reflection, version, tls_url, prep.proxy.is_some()) {
        return Err(unsupported(msg, field));
    }
    if interactive && !matches!(spec.mode, GrpcMode::ClientStreaming | GrpcMode::Bidirectional) {
        return Err(unsupported(
            format!("interactive sessions need a client-streaming or bidirectional method; run this {:?} call with execute()", spec.mode),
            "grpc.mode",
        ));
    }
    if spec.plaintext && tls_url {
        return Err(unsupported("plaintext (h2c) was selected for a TLS URL; use grpc:// or http:// for h2c", "grpc.plaintext"));
    }
    // Whether the call is known to go over HTTP/1.1 (gRPC-Web only), which
    // sends the authority as `Host`.
    let mut http1 = false;
    if spec.wire.is_web() {
        inferred.push(format!(
            "gRPC-Web ({}): unary and server streaming only; the status is read from the trailer frame at the end of the response body",
            if spec.wire == GrpcWire::GrpcWebText { "text, base64 in both directions" } else { "binary" }
        ));
        let h2_or_h3 = matches!(version, HttpVersionPolicy::H2c | HttpVersionPolicy::Http3Only | HttpVersionPolicy::Http3WithFallback);
        http1 = version == HttpVersionPolicy::Http1Only || (!tls_url && !h2_or_h3);
        inferred.push(
            match (version, tls_url) {
                (HttpVersionPolicy::Http1Only, _) => "gRPC-Web over HTTP/1.1",
                (HttpVersionPolicy::Http2Only, _) => "gRPC-Web over HTTP/2 (ALPN h2 only)",
                (HttpVersionPolicy::H2c, _) => "gRPC-Web over cleartext HTTP/2 with prior knowledge (h2c)",
                (HttpVersionPolicy::Http3Only | HttpVersionPolicy::Http3WithFallback, _) => "gRPC-Web over HTTP/3",
                (_, true) => "gRPC-Web over TLS: ALPN offers h2 and http/1.1; the negotiated protocol is used",
                (_, false) => "cleartext gRPC-Web uses HTTP/1.1",
            }
            .into(),
        );
    } else if !tls_url {
        inferred.push("cleartext gRPC uses HTTP/2 with prior knowledge (h2c)".into());
    }
    if version == HttpVersionPolicy::Http3Only {
        inferred.push("HTTP/3 (QUIC) only: the call never falls back to TCP".into());
    } else if version == HttpVersionPolicy::Http3WithFallback {
        inferred
            .push("HTTP/3 first; if it fails before the call is sent, the call is made over TCP as a separate, recorded attempt".into());
    }
    let service = r.resolve(&spec.service, "grpc.service")?;
    let method = r.resolve(&spec.method, "grpc.method")?;
    let mut messages =
        spec.messages.iter().enumerate().map(|(i, m)| r.resolve(m, &format!("grpc.messages[{i}]"))).collect::<Result<Vec<_>, _>>()?;
    // A unary or server-streaming call with no message sends the empty
    // message, as the transport encodes it: auth signs that frame, and the
    // prepared body is it.
    if messages.is_empty() && matches!(spec.mode, GrpcMode::Unary | GrpcMode::ServerStreaming) {
        messages.push("{}".into());
    }
    let schema = load_schema(ctx, &spec)?;
    // Local schema: the method, call mode and every message are validated before traffic.
    let mut unary_body = Bytes::new();
    if let grpc::Schema::Pool(pool) = &schema {
        let m = grpc::resolve_method(pool, &service, &method, spec.mode)?;
        for (i, j) in messages.iter().enumerate() {
            let enc = grpc::encode_json(&m.input(), j).map_err(|e| {
                // The parser quotes values as it decoded them, where a secret
                // that decoding changed would not be recognised.
                let e = if crate::redact::json_changes_secret(r, j) {
                    format!(
                        "not a valid {} JSON message; the detail is left out because it can quote a secret value",
                        m.input().full_name()
                    )
                } else {
                    e
                };
                local(FailureKind::BodySerialization, e, &format!("grpc.messages[{i}]"))
            })?;
            if matches!(spec.mode, GrpcMode::Unary | GrpcMode::ServerStreaming) {
                // The exact bytes sent (auth signing, prepared-body evidence).
                unary_body = match spec.wire {
                    GrpcWire::GrpcWebText => anvil_transport::grpc_web::encode_text(&grpc::frame(&enc)),
                    _ => grpc::frame(&enc),
                };
            }
        }
        if matches!(spec.mode, GrpcMode::Unary | GrpcMode::ServerStreaming) && messages.len() > 1 {
            return Err(local(
                FailureKind::BodySerialization,
                format!("a {:?} call sends exactly one request message", spec.mode),
                "grpc.messages",
            ));
        }
    }
    // Metadata: request headers + gRPC metadata entries; HTTP content negotiation headers do not apply.
    let mut headers: Vec<(String, String)> = prep
        .http
        .headers
        .iter()
        .filter(|(n, _)| !matches!(n.to_ascii_lowercase().as_str(), "accept" | "accept-encoding" | "content-type" | "user-agent"))
        .cloned()
        .collect();
    if has_explicit_header(&ctx.spec, "user-agent")
        && let Some(ua) = prep.http.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(ua.clone());
    }
    inferred.retain(|i| !i.starts_with("Accept-Encoding") && !i.starts_with("User-Agent") && !i.starts_with("Content-Type"));
    for (i, kv) in spec.metadata.iter().enumerate().filter(|(_, kv)| kv.enabled) {
        let n = r.resolve(kv.name.trim(), &format!("grpc.metadata[{i}].name"))?.to_ascii_lowercase();
        let v = r.resolve(&kv.value, &format!("grpc.metadata[{i}].value"))?;
        // Metadata marked sensitive is redacted by name and by value, as a
        // request header marked sensitive is: registered before anything
        // (the preview, the session's redactor, the record) is redacted.
        if kv.sensitive {
            r.mark_sensitive(&n, &v);
        }
        if HeaderName::from_bytes(n.as_bytes()).is_err() || n.starts_with(':') || n.starts_with("grpc-") {
            return Err(local(
                FailureKind::InvalidHeader,
                format!("'{n}' is not a valid custom gRPC metadata key"),
                &format!("grpc.metadata[{i}].name"),
            ));
        }
        if HeaderValue::from_bytes(v.as_bytes()).is_err() {
            return Err(local(
                FailureKind::InvalidHeader,
                format!("the value of '{n}' is not a valid metadata value"),
                &format!("grpc.metadata[{i}].value"),
            ));
        }
        headers.push((n, v));
    }
    let content_type = match spec.wire {
        GrpcWire::Grpc => "application/grpc",
        GrpcWire::GrpcWeb => anvil_transport::grpc_web::CT_BINARY,
        GrpcWire::GrpcWebText => anvil_transport::grpc_web::CT_TEXT,
    };
    let mut transport = vec![("content-type".to_string(), content_type.to_string(), true)];
    if spec.wire.is_web() {
        // PROTOCOL-WEB: the response mode follows Accept; ask for the request's own.
        transport.push(("accept".into(), content_type.into(), true));
        transport.push(("x-grpc-web".into(), "1".into(), true));
    } else {
        transport.push(("te".into(), "trailers".into(), true));
    }
    transport.push(("user-agent".into(), concat!("grpc-anvil/", env!("CARGO_PKG_VERSION")).into(), false));
    if let Some(ms) = spec.deadline_ms {
        transport.push(("grpc-timeout".into(), grpc::grpc_timeout(ms), true));
    }
    // Native gRPC is always HTTP/2 or HTTP/3; gRPC-Web is only when the
    // policy rules out HTTP/1.1 (an HTTP/3 fallback or ALPN may choose it).
    let left_out =
        !spec.wire.is_web() || matches!(version, HttpVersionPolicy::Http2Only | HttpVersionPolicy::H2c | HttpVersionPolicy::Http3Only);
    let prefix = target.path.trim_end_matches('/').to_string();
    let request = SessionRequest {
        method: "POST".into(),
        target: Target { path: format!("{prefix}/{service}/{method}"), ..target.clone() },
        headers,
        body: unary_body,
        content_type: Some(content_type.into()),
        transport,
        not_sent: if left_out { GRPC_NOT_SENT } else { GRPC_NOT_SENT_OVER_H1 },
        connection_fields: if left_out {
            ConnectionFields::LeftOut
        } else if http1 {
            ConnectionFields::Sent
        } else {
            ConnectionFields::Negotiated
        },
        host_from_authority: http1,
        path_only: true,
    };
    Ok(GrpcCall { request, spec, schema, messages, service, method, prefix, tls_url })
}

async fn prepare_grpc(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    r: &Resolver,
    interactive: bool,
    cancel: &CancellationToken,
) -> Result<SessionPrep, TransportFailure> {
    let spec = grpc_spec(ctx)?;
    let mut b = base(engine, epoch, ctx, r, &["grpcs", "grpc", "https", "http"])?;
    let GrpcCall { request, spec, schema, messages, service, method, prefix, tls_url } =
        grpc_call(ctx, r, &b.prep, &mut b.inferred, spec, interactive)?;
    // Covers the secrets of the service, method, messages and metadata,
    // resolved after the redactor was built.
    b.redactor.refresh_used_secrets(r);
    // An auth profile that adds query parameters is refused (the path is fixed).
    let Authorized { mut headers, facts, set, appended, .. } =
        apply_auth(engine, ctx, &mut b.prep, &mut b.redactor, &request, cancel).await?;
    let call_target = &request.target;
    let cookies = jar_cookies(engine, ctx, &mut b, call_target, &mut headers);
    // With server reflection the message is encoded once the schema is
    // resolved: the call is signed then, over the framed message it sends.
    let reflection = matches!(schema, grpc::Schema::Reflection) && !matches!(b.prep.auth, ResolvedAuth::None);
    let reflected = reflection && matches!(spec.mode, GrpcMode::Unary | GrpcMode::ServerStreaming);
    let resigned: Option<ResignedSlot> = reflected.then(Default::default);
    let live: SharedRedactor = Arc::new(parking_lot::RwLock::new(b.redactor.clone()));
    let signed = SignedSecrets::default();
    let signer = |slot| {
        sign_in_transport(
            b.prep.auth.clone(),
            b.prep.auth_hidden.clone(),
            &request,
            &set,
            &appended,
            &headers,
            slot,
            live.clone(),
            signed.clone(),
        )
    };
    let sign = resigned.clone().map(|slot| signer(Some(slot)));
    // Each reflection request is signed for its own path and body.
    let sign_reflection = reflection.then(|| signer(None));
    let display = format!("{}://{}{}", call_target.scheme, call_target.authority, call_target.path);
    let plan = grpc::GrpcPlan {
        tls: if tls_url { b.prep.tls.clone() } else { None },
        host: call_target.host.clone(),
        port: call_target.port,
        // `:authority` (HTTP/2, HTTP/3) or the gRPC-Web `Host` over HTTP/1.1:
        // what auth signed.
        authority: http_exec::request_authority(&headers, call_target),
        path_prefix: prefix,
        service,
        method,
        mode: spec.mode,
        schema,
        messages,
        headers: header_pairs(&headers)?,
        sign,
        sign_reflection,
        deadline_ms: spec.deadline_ms,
        timeouts: b.prep.settings.timeouts,
        limits: b.prep.settings.limits,
        dns: dns_config(&b.prep.settings),
        proxy: b.prep.proxy.clone(),
        display_url: b.redactor.url(&display),
        max_message_bytes: b.prep.settings.limits.max_response_bytes.min(GRPC_MAX_MESSAGE) as usize,
        transcript: TranscriptLimits::default(),
        redact: Some(shared_redact_fn(&live)),
        wire: spec.wire,
        version: b.prep.settings.http_version,
        proxy_header: b
            .prep
            .proxy_header
            .clone()
            .map(|plan| anvil_transport::proxy_protocol::ConnectionHeader { plan, redact: Some(redact_fn(&b.redactor)) }),
        // Channel reuse only where the engine enables it (load runs) and
        // keep-alive is on; interactive calls always own their connection.
        channels: if !interactive && b.prep.settings.keepalive { engine.grpc_channels_for(b.prep.epoch, &ctx.isolation) } else { None },
    };
    let mut p = finish_prep(b, Plan::Grpc(plan), request.method, display, headers, request.body, facts);
    p.cookies = cookies;
    p.content_type = request.content_type;
    p.resigned = resigned;
    p.signed_secrets = reflection.then_some(signed);
    Ok(p)
}

fn no_auth(prep: &Prepared, protocol: &str) -> Result<(), TransportFailure> {
    if matches!(prep.auth, ResolvedAuth::None) {
        Ok(())
    } else {
        Err(unsupported(
            format!(
                "auth '{}' cannot be applied to raw {protocol}: payloads are sent verbatim. Set the request's auth to none (client certificates come from the TLS profile)",
                prep.auth_label
            ),
            "auth",
        ))
    }
}

fn prepare_tcp(engine: &Engine, epoch: SensitiveEpoch, ctx: &ExecutionContext, r: &Resolver) -> Result<SessionPrep, TransportFailure> {
    let spec = ctx.spec.tcp.clone().unwrap_or(TcpSpec {
        tls: false,
        framing: TcpFraming::None,
        payloads: vec![],
        half_close_after_send: false,
        read_idle_ms: 2_000,
        max_read_bytes: 1024 * 1024,
        expect_frames: 0,
        proxy_protocol: None,
    });
    let mut b = base(engine, epoch, ctx, r, &["tcp", "tls"])?;
    no_auth(&b.prep, "TCP")?;
    let target = b.prep.http.target.clone();
    let use_tls = target.scheme == "tls" || spec.tls;
    let mut tls: Option<Arc<PreparedTls>> = None;
    if use_tls {
        let (t, name, _) = http_exec::tls_for(engine, b.prep.epoch, ctx, &b.prep.settings, &target, &mut b.inferred)?;
        tls = Some(t);
        b.prep.tls_profile_name = name;
        b.prep.tls = tls.clone();
    }
    let payloads = decode_payloads(r, &spec.payloads, "tcp.payloads")?;
    for (i, p) in payloads.iter().enumerate() {
        rawtcp::encode_frame(spec.framing, p).map_err(|e| local(FailureKind::BodySerialization, e, &format!("tcp.payloads[{i}]")))?;
    }
    let proxy_header = spec
        .proxy_protocol
        .as_ref()
        .map(|p| crate::proxy_protocol::header_plan(p, r, b.prep.proxy.is_some(), "tcp.proxy_protocol"))
        .transpose()?;
    // Covers the secrets of the payloads and PROXY header, resolved after the redactor was built.
    b.redactor.refresh_used_secrets(r);
    b.inferred.retain(|i| i.starts_with("no scheme given") || i.contains("TLS profile") || i.contains("NO_PROXY") || i == EARLY_DATA_NOTE);
    if let Some(p) = &spec.proxy_protocol {
        b.inferred.push(crate::proxy_protocol::header_note(p));
    }
    let scheme = if use_tls { "tls" } else { "tcp" };
    let url = format!("{scheme}://{}", target.authority);
    let plan = rawtcp::TcpPlan {
        host: target.host.clone(),
        port: target.port,
        tls,
        alpn: vec![],
        proxy: b.prep.proxy.clone(),
        dns: dns_config(&b.prep.settings),
        timeouts: b.prep.settings.timeouts,
        framing: spec.framing,
        payloads: payloads.clone(),
        half_close_after_send: spec.half_close_after_send,
        read_idle_ms: spec.read_idle_ms,
        max_read_bytes: spec.max_read_bytes,
        expect_frames: spec.expect_frames,
        display_url: b.redactor.url(&url),
        transcript: TranscriptLimits::default(),
        redact: Some(redact_fn(&b.redactor)),
        proxy_header,
    };
    let body = concat(&payloads);
    let mut p = finish_prep(b, Plan::Tcp(plan), scheme.to_ascii_uppercase(), url, vec![], body, vec![]);
    p.content_type = None;
    Ok(p)
}

async fn prepare_udp(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    r: &Resolver,
    cancel: &CancellationToken,
) -> Result<SessionPrep, TransportFailure> {
    let spec = ctx.spec.udp.clone().unwrap_or(UdpSpec {
        dtls: false,
        datagrams: vec![],
        response_window_ms: 1_000,
        max_datagrams: 1_000,
        masque: None,
        proxy_protocol: None,
    });
    let mut b = base(engine, epoch, ctx, r, &["udp", "dtls"])?;
    if spec.masque.is_none() {
        no_auth(&b.prep, "UDP")?;
    }
    // An HBONE proxy carries UDP as a datagram tunnel (§3.9); HTTP CONNECT
    // and SOCKS5 tunnels carry TCP only, and no tunnel carries the QUIC
    // connection a MASQUE proxy needs.
    let hbone = b.prep.proxy.clone().filter(|p| p.kind == anvil_domain::tls::ProxyKind::Hbone && spec.masque.is_none());
    if let Some(p) = b.prep.proxy.as_ref().filter(|_| hbone.is_none()) {
        let why = if spec.masque.is_some() {
            "the MASQUE proxy is reached over QUIC, which HTTP CONNECT, SOCKS5 and HBONE tunnels do not carry"
        } else {
            "HTTP CONNECT and SOCKS5 tunnels carry TCP only; UDP goes through an HBONE proxy profile or a MASQUE proxy"
        };
        return Err(unsupported(format!("UDP/DTLS cannot be sent through the proxy '{}' ({why})", p.label), "settings.proxy"));
    }
    let target = b.prep.http.target.clone();
    let use_dtls = target.scheme == "dtls" || spec.dtls;
    let datagrams = decode_payloads(r, &spec.datagrams, "udp.datagrams")?;
    let envelope =
        spec.proxy_protocol.as_ref().map(|p| crate::proxy_protocol::envelope_plan(p, ctx, r, &mut b.redactor, use_dtls)).transpose()?;
    // Covers the secrets of the datagrams and envelope, resolved after the redactor was built.
    b.redactor.refresh_used_secrets(r);
    b.inferred.retain(|i| i.starts_with("no scheme given") || i.contains("TLS profile") || i.contains("NO_PROXY") || i == EARLY_DATA_NOTE);
    if let Some(m) = &spec.masque {
        if envelope.is_some() {
            return Err(unsupported(
                "a PROXY protocol datagram envelope cannot be combined with a CONNECT-UDP (MASQUE) tunnel: the envelope is for a UDP listener behind a load balancer, and the proxy would relay it to the target as payload",
                "udp.proxy_protocol",
            ));
        }
        return prepare_masque(engine, ctx, r, b, &spec, m, &target, datagrams, use_dtls, cancel).await;
    }
    if let Some(p) = hbone {
        if envelope.is_some() {
            return Err(unsupported(
                "a PROXY protocol datagram envelope cannot be sent through an HBONE tunnel: mesh relays carry the peer's identity instead and never read the envelope, so it would reach the destination as payload",
                "udp.proxy_protocol",
            ));
        }
        return prepare_hbone_udp(engine, ctx, b, &spec, p, &target, datagrams, use_dtls);
    }
    if let Some(e) = &envelope {
        b.inferred.push(crate::proxy_protocol::envelope_note(e));
    }
    let scheme = if use_dtls { "dtls" } else { "udp" };
    let url = format!("{scheme}://{}", target.authority);
    let display_url = b.redactor.url(&url);
    let settings = b.prep.settings.clone();
    let plan = if use_dtls {
        Plan::Dtls(Box::new(dtls_plan(engine, ctx, &mut b, &spec, &target, datagrams.clone(), display_url, envelope, DtlsPath::Direct)?))
    } else {
        Plan::Udp(udp::UdpPlan {
            host: target.host.clone(),
            port: target.port,
            dns: dns_config(&settings),
            timeouts: settings.timeouts,
            datagrams: datagrams.clone(),
            response_window_ms: spec.response_window_ms,
            max_datagrams: spec.max_datagrams,
            display_url,
            transcript: TranscriptLimits::default(),
            redact: Some(redact_fn(&b.redactor)),
            envelope,
        })
    };
    let body = concat(&datagrams);
    let mut p = finish_prep(b, plan, scheme.to_ascii_uppercase(), url, vec![], body, vec![]);
    p.content_type = None;
    Ok(p)
}

/// UDP or DTLS through an HBONE proxy profile: a datagram tunnel (`CONNECT`
/// with the `udp` marker, `[u16 length][payload]` records). The endpoint's
/// mTLS and identity come from the proxy profile, exactly as for TCP through
/// HBONE; the request URL stays the UDP destination. With DTLS every DTLS
/// record is one record in the tunnel, and the TLS profile applies to the
/// DTLS peer.
#[allow(clippy::too_many_arguments)]
fn prepare_hbone_udp(
    engine: &Engine,
    ctx: &ExecutionContext,
    mut b: Base,
    spec: &UdpSpec,
    mut proxy: anvil_transport::connector::ProxyPlan,
    target: &Target,
    datagrams: Vec<Bytes>,
    use_dtls: bool,
) -> Result<SessionPrep, TransportFailure> {
    for (i, d) in datagrams.iter().enumerate() {
        if d.len() > hbone_udp::MAX_RECORD_PAYLOAD {
            return Err(local(
                FailureKind::RequestTooLargeLocal,
                format!(
                    "a {}-byte datagram exceeds the {} bytes one HBONE datagram record can carry ([u16 length][payload])",
                    d.len(),
                    hbone_udp::MAX_RECORD_PAYLOAD
                ),
                &format!("udp.datagrams[{i}]"),
            ));
        }
    }
    let settings = b.prep.settings.clone();
    proxy.connect_headers = http_exec::hbone_datagram_connect_headers(ctx, &settings)?;
    let marker = proxy
        .connect_headers
        .first()
        .map(|(n, v)| format!("{}: {}", n.as_str(), String::from_utf8_lossy(v.as_bytes())))
        .unwrap_or_default();
    b.inferred.push(format!(
        "sent through the HBONE proxy {} as a datagram tunnel: CONNECT {} with {marker}; each datagram is one [u16 length][payload] record on the CONNECT stream (Ferrum Mesh datagram-over-HBONE)",
        proxy.label, target.authority
    ));
    let scheme = if use_dtls { "dtls" } else { "udp" };
    let url = format!("{scheme}://{}", target.authority);
    let label = proxy.label.clone();
    let display_url = b.redactor.url(&url);
    let plan = if use_dtls {
        b.inferred.push("DTLS runs inside the HBONE datagram tunnel: every DTLS record (handshake flights included) is one [u16 length][payload] record; the TLS profile's trust and client identity apply to the DTLS peer, the proxy profile's to the HBONE endpoint".into());
        Plan::Dtls(Box::new(dtls_plan(engine, ctx, &mut b, spec, target, datagrams.clone(), display_url, None, DtlsPath::Hbone(proxy))?))
    } else {
        Plan::HboneUdp(hbone_udp::HboneUdpPlan {
            host: target.host.clone(),
            port: target.port,
            proxy,
            dns: dns_config(&settings),
            timeouts: settings.timeouts,
            datagrams: datagrams.clone(),
            response_window_ms: spec.response_window_ms,
            max_datagrams: spec.max_datagrams,
            display_url,
            transcript: TranscriptLimits::default(),
            redact: Some(redact_fn(&b.redactor)),
        })
    };
    let body = concat(&datagrams);
    let mut p = finish_prep(b, plan, scheme.to_ascii_uppercase(), url, vec![], body, vec![]);
    p.content_type = None;
    p.proxy = Some(label);
    Ok(p)
}

/// The path a DTLS session runs over.
enum DtlsPath {
    /// A UDP socket connected to the target (optionally with a PROXY envelope).
    Direct,
    /// An RFC 9298 CONNECT-UDP tunnel through a MASQUE proxy.
    Masque(Box<masque::MasqueTunnelPlan>),
    /// A Ferrum Mesh HBONE datagram tunnel through this endpoint.
    Hbone(anvil_transport::connector::ProxyPlan),
}

/// A DTLS plan for `target`: the TLS profile's trust and client identity
/// apply to the DTLS peer, directly or inside a CONNECT-UDP or HBONE tunnel.
#[allow(clippy::too_many_arguments)]
fn dtls_plan(
    engine: &Engine,
    ctx: &ExecutionContext,
    b: &mut Base,
    spec: &UdpSpec,
    target: &Target,
    datagrams: Vec<Bytes>,
    display_url: String,
    envelope: Option<anvil_transport::proxy_protocol::EnvelopePlan>,
    path: DtlsPath,
) -> Result<dtls::DtlsPlan, TransportFailure> {
    let settings = b.prep.settings.clone();
    let (t, name, _) = http_exec::tls_for(engine, b.prep.epoch, ctx, &settings, target, &mut b.inferred)?;
    b.prep.tls_profile_name = name;
    b.prep.tls = Some(t.clone());
    let identity = match identity_material(ctx, &settings, target)? {
        Some(m) => Some(dtls::identity_from_pem(&m.cert_chain_pem, &m.private_key_pem)?),
        None => None,
    };
    let (masque, hbone) = match path {
        DtlsPath::Direct => (None, None),
        DtlsPath::Masque(m) => (Some(*m), None),
        DtlsPath::Hbone(p) => (None, Some(p)),
    };
    Ok(dtls::DtlsPlan {
        host: target.host.clone(),
        port: target.port,
        dns: dns_config(&settings),
        timeouts: settings.timeouts,
        tls: t,
        identity,
        datagrams,
        response_window_ms: spec.response_window_ms,
        max_datagrams: spec.max_datagrams,
        display_url,
        transcript: TranscriptLimits::default(),
        redact: Some(redact_fn(&b.redactor)),
        envelope,
        masque,
        hbone,
    })
}

/// RFC 6570 simple-string expansion of one value: everything except the
/// unreserved characters is percent-encoded (so IPv6 colons become `%3A`,
/// as RFC 9298 §2 requires).
fn template_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Expand an RFC 9298 §2 URI Template path with `{target_host}` and
/// `{target_port}` (simple expansion) and the form-style query expressions
/// `{?…}` / `{&…}` over the same two variables. The template must be a path
/// (`/…`) and must use both variables.
fn expand_masque_template(template: &str, host: &str, port: u16) -> Result<String, String> {
    if !template.starts_with('/') {
        return Err(format!("the URI template '{template}' must be a path on the proxy (starting with /)"));
    }
    let value = |name: &str| match name {
        "target_host" => Ok(template_value(host)),
        "target_port" => Ok(port.to_string()),
        other => Err(format!("the URI template uses '{other}'; only target_host and target_port are defined for CONNECT-UDP")),
    };
    let mut out = String::with_capacity(template.len() + host.len());
    let mut used = (false, false);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let close = rest[open..].find('}').ok_or_else(|| "the URI template has an unclosed '{'".to_string())? + open;
        let expr = &rest[open + 1..close];
        let (op, names) = match expr.chars().next() {
            Some(c @ ('?' | '&')) => (Some(c), &expr[1..]),
            _ => (None, expr),
        };
        for (i, name) in names.split(',').enumerate() {
            let v = value(name)?;
            used.0 |= name == "target_host";
            used.1 |= name == "target_port";
            match op {
                None => out.push_str(&v),
                Some(o) => {
                    out.push(if i == 0 { o } else { '&' });
                    out.push_str(&format!("{name}={v}"));
                }
            }
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    if !(used.0 && used.1) {
        return Err("the URI template must contain both {target_host} and {target_port} (RFC 9298 §2)".into());
    }
    Ok(out)
}

/// UDP or DTLS through an RFC 9298 CONNECT-UDP proxy: the proxy's origin and
/// the expanded URI Template become the HTTP/3 extended CONNECT; trust, the
/// TLS profile and auth apply to the proxy (the only HTTP peer). The UDP
/// target stays the request URL; with DTLS the TLS profile also applies to
/// the DTLS handshake with the target inside the tunnel.
#[allow(clippy::too_many_arguments)]
async fn prepare_masque(
    engine: &Engine,
    ctx: &ExecutionContext,
    r: &Resolver,
    mut b: Base,
    spec: &UdpSpec,
    m: &MasqueSpec,
    target: &Target,
    datagrams: Vec<Bytes>,
    use_dtls: bool,
    cancel: &CancellationToken,
) -> Result<SessionPrep, TransportFailure> {
    for (i, d) in datagrams.iter().enumerate() {
        if d.len() > masque::MAX_UDP_PAYLOAD {
            return Err(local(
                FailureKind::RequestTooLargeLocal,
                format!(
                    "a {}-byte datagram exceeds the {} bytes an HTTP Datagram may carry (RFC 9298 §5)",
                    d.len(),
                    masque::MAX_UDP_PAYLOAD
                ),
                &format!("udp.datagrams[{i}]"),
            ));
        }
    }
    let secrets_before_url = r.used_secrets.lock().len();
    let proxy_url = r.resolve(&m.proxy_url, "udp.masque.proxy_url")?;
    let mut notes = Vec::new();
    let pt = prepare::parse_target(&proxy_url, &["https", "http"], &mut notes).map_err(|mut f| {
        f.field = Some("udp.masque.proxy_url".into());
        f
    })?;
    crate::redact::note_secret_origin(r, secrets_before_url, &proxy_url, &pt);
    if pt.scheme != "https" {
        return Err(unsupported(
            "the MASQUE proxy URL must be https:// — CONNECT-UDP runs over HTTP/3, and QUIC is always encrypted",
            "udp.masque.proxy_url",
        ));
    }
    if pt.path != "/" || !pt.query.is_empty() {
        return Err(local(
            FailureKind::InvalidUrl,
            "the MASQUE proxy URL is the proxy's origin (https://host:port); put the path in the URI template",
            "udp.masque.proxy_url",
        ));
    }
    let template = r.resolve(&m.uri_template, "udp.masque.uri_template")?;
    let expanded = expand_masque_template(&template, &target.host, target.port)
        .map_err(|e| local(FailureKind::InvalidUrl, e, "udp.masque.uri_template"))?;
    let (path, query) = match expanded.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (expanded.clone(), String::new()),
    };
    let proxy_target = Target { path, query, ..pt };
    // Covers the secrets of the proxy URL and URI template, resolved after the redactor was built.
    b.redactor.refresh_used_secrets(r);
    b.inferred.extend(notes);
    let settings = b.prep.settings.clone();
    let (tls, name, _) = http_exec::tls_for(engine, b.prep.epoch, ctx, &settings, &proxy_target, &mut b.inferred)?;
    b.prep.tls_profile_name = name;
    b.prep.tls = Some(tls.clone());
    // The proxy is the only HTTP peer, so gateway trust follows the proxy.
    let (trust, require_verified_tls) = http_exec::trust_for(ctx, &proxy_target);
    b.prep.trust = trust;
    b.prep.require_verified_tls = require_verified_tls;
    b.detail_access = http_exec::detail_access_for(ctx, &proxy_target).cloned();
    // The request's own headers and a User-Agent; none of the HTTP body defaults.
    let headers: Vec<(String, String)> = b
        .prep
        .http
        .headers
        .iter()
        .filter(|(n, _)| has_explicit_header(&ctx.spec, n) || n.eq_ignore_ascii_case("user-agent"))
        .cloned()
        .collect();
    let connect = SessionRequest {
        method: "CONNECT".into(),
        target: proxy_target,
        headers,
        body: Bytes::new(),
        content_type: None,
        transport: vec![],
        not_sent: &[],
        connection_fields: ConnectionFields::Sent,
        host_from_authority: false,
        path_only: false,
    };
    let Authorized { mut headers, query, facts, .. } = apply_auth(engine, ctx, &mut b.prep, &mut b.redactor, &connect, cancel).await?;
    b.inferred.extend(http_exec::cookie_header_budget(&mut headers).0);
    let t = Target { query, ..connect.target };
    let connect_url = t.url();
    let display_url = b.redactor.url(&connect_url);
    b.inferred.push(format!(
        "sent through the MASQUE proxy {display_url} (RFC 9298 CONNECT-UDP over HTTP/3; datagrams: {})",
        match m.datagrams {
            MasqueDatagramMode::Auto => "QUIC DATAGRAM frames when offered, otherwise capsules",
            MasqueDatagramMode::QuicDatagrams => "QUIC DATAGRAM frames required",
            MasqueDatagramMode::Capsules => "DATAGRAM capsules",
        }
    ));
    let tunnel = masque::MasqueTunnelPlan {
        proxy_host: t.host.clone(),
        proxy_port: t.port,
        proxy_authority: t.authority.clone(),
        request_target: t.request_target(),
        target: target.authority.clone(),
        headers: header_pairs(&headers)?,
        mode: m.datagrams,
        tls,
        dns: dns_config(&settings),
        timeouts: settings.timeouts,
        limits: settings.limits,
        display_url,
    };
    let scheme = if use_dtls { "dtls" } else { "udp" };
    let url = format!("{scheme}://{}", target.authority);
    let plan = if use_dtls {
        b.inferred.push("DTLS runs inside the tunnel: every DTLS record is one HTTP Datagram, and the TLS profile's trust and client identity apply to the DTLS peer as well as to the proxy".into());
        let display = b.redactor.url(&url);
        Plan::Dtls(Box::new(dtls_plan(
            engine,
            ctx,
            &mut b,
            spec,
            target,
            datagrams.clone(),
            display,
            None,
            DtlsPath::Masque(Box::new(tunnel)),
        )?))
    } else {
        Plan::Masque(masque::MasquePlan {
            tunnel,
            datagrams: datagrams.clone(),
            response_window_ms: spec.response_window_ms,
            max_datagrams: spec.max_datagrams,
            transcript: TranscriptLimits::default(),
            redact: Some(redact_fn(&b.redactor)),
        })
    };
    let body = concat(&datagrams);
    let mut p = finish_prep(b, plan, scheme.to_ascii_uppercase(), url, headers, body, facts);
    p.content_type = None;
    p.proxy = Some(format!("MASQUE CONNECT-UDP proxy {}", t.authority));
    Ok(p)
}

/// Findings the engine derives from session facts: adapter observations,
/// not generic rules. All are worded in the diagnostics catalog.
fn fact_findings(facts: &SessionFacts, protocol: Protocol, status: &ProtocolStatus) -> Vec<Draft> {
    let mut out = Vec::new();
    if let Some(problem) = &facts.grpc_framing_error
        && let ProtocolStatus::Grpc { http_status, grpc_status, source, .. } = status
    {
        // The body was readable, but its gRPC(-Web) framing was not valid.
        out.push(
            Draft::new("grpc.framing_invalid", "protocol.grpc", Confidence::Confirmed, SourceScope::ResponseDelivery, Owner::Unknown, Severity::Error)
                .ev(EvidenceSource::NativeTransport, "grpc.framing", problem.clone())
                .ev(EvidenceSource::GrpcStatus, "status.source", format!("{source:?}"))
                .var("http_status", http_status.map(|s| s.to_string()).unwrap_or_else(|| "no".into()))
                .var("wire", if facts.grpc_web.is_some() { "gRPC-Web" } else { "gRPC" })
                .var("problem", problem.clone())
                .var(
                    "status_note",
                    match grpc_status {
                        Some(code) => format!(
                            "grpc-status {code} was read before the problem; it is reported, but the response as a whole is malformed, so the call is not a complete success."
                        ),
                        None => "No grpc-status was read, so the RPC result is unknown: it is not a success.".into(),
                    },
                ),
        );
    }
    if let Some(w) = &facts.grpc_web
        && !w.trailer_frame
        && w.body_complete
        && let ProtocolStatus::Grpc { http_status, grpc_status, source, .. } = status
        && matches!(source, GrpcStatusSource::Missing | GrpcStatusSource::Trailers)
    {
        // A gRPC-Web body that ended cleanly without the trailer frame (and no
        // trailers-only status): the RPC result is unknown to a gRPC-Web client.
        let in_trailers = *source == GrpcStatusSource::Trailers;
        let ct = w.response_content_type.clone().unwrap_or_else(|| "none".into());
        out.push(
            Draft::new(
                "grpc_web.no_trailer_frame",
                "protocol.grpc",
                Confidence::Confirmed,
                SourceScope::ResponseDelivery,
                Owner::Unknown,
                if in_trailers { Severity::Warning } else { Severity::Error },
            )
            .ev(EvidenceSource::BodyCompletion, "grpc_web.trailer_frame", "absent")
            .ev(EvidenceSource::HttpHeader, "content-type", ct.clone())
            .ev(EvidenceSource::GrpcStatus, "status.source", format!("{source:?}"))
            .var("http_status", http_status.map(|s| s.to_string()).unwrap_or_else(|| "no".into()))
            .var("content_type", ct)
            .var(
                "status_note",
                match grpc_status {
                    Some(code) if in_trailers => format!(
                        "grpc-status {code} arrived in HTTP trailers instead. A browser gRPC-Web client cannot read HTTP trailers, so it would not see this status."
                    ),
                    _ => "No grpc-status arrived in the response headers either, so the RPC result is unknown: it is not a success.".into(),
                },
            ),
        );
    }
    if let Some(r) = &facts.grpc_reflection
        && !r.succeeded
    {
        let d = Draft::new(
            "grpc.reflection_unavailable",
            "protocol.grpc",
            Confidence::Confirmed,
            SourceScope::ClientToPeer,
            Owner::Caller,
            Severity::Error,
        )
        .ev(EvidenceSource::GrpcStatus, "reflection.service", r.service.clone())
        .ev(EvidenceSource::GrpcStatus, "reflection.grpc_status", r.grpc_status.map(|s| s.to_string()).unwrap_or_else(|| "missing".into()))
        .var("problem", r.problem.clone().unwrap_or_else(|| "Server reflection failed.".into()));
        // A reflection request auth could not sign was never sent: the server
        // did not refuse reflection, so allowing it would change nothing.
        let fix = if r.auth_failed {
            "Fix the request's auth profile so it can sign the reflection request, or import the service's .proto files or a descriptor set and call it without reflection."
        } else {
            "Import the service's .proto files or a descriptor set and call it without reflection, or ask the operator to allow reflection for this caller."
        };
        out.push(d.var("fix", fix));
    }
    if facts.icmp_port_unreachable && protocol == Protocol::Udp {
        let d = Draft::new(
            "udp.icmp_port_unreachable",
            "protocol.streams",
            Confidence::Likely,
            SourceScope::ClientToPeer,
            Owner::Unknown,
            Severity::Warning,
        )
        .ev(EvidenceSource::NativeTransport, "icmp", "port unreachable reported to the socket");
        out.push(d);
    }
    if facts.repeated_datagrams > 0 {
        let d = Draft::new(
            "udp.repeated_payloads",
            "protocol.streams",
            Confidence::Confirmed,
            SourceScope::Unknown,
            Owner::Unknown,
            Severity::Info,
        )
        .ev(EvidenceSource::NativeTransport, "udp.repeated_payloads", facts.repeated_datagrams.to_string())
        .var("count", facts.repeated_datagrams.to_string());
        out.push(d);
    }
    out
}

/// The transcript as it is stored: every preview and event field redacted
/// again with the record's redactor, which holds every secret the execution
/// used (the transcript was redacted as it was emitted).
fn redact_transcript(mut t: StreamTranscript, r: &Redactor) -> StreamTranscript {
    for m in &mut t.messages {
        m.preview = r.text(&m.preview);
        m.event_id = m.event_id.as_deref().map(|v| r.text(v));
        m.event_type = m.event_type.as_deref().map(|v| r.text(v));
    }
    t
}

async fn run_plan(plan: &Plan, events: &EventCtx, cancel: &CancellationToken, commands: Option<CommandRx>) -> SessionOutput {
    match plan {
        Plan::Ws(p) => ws::run(p, events, cancel, commands).await,
        Plan::Grpc(p) => grpc::run(p, events, cancel, commands).await,
        Plan::Sse(p) => sse::run(p, events, cancel, commands).await,
        Plan::Tcp(p) => rawtcp::run(p, events, cancel, commands).await,
        Plan::Udp(p) => udp::run(p, events, cancel, commands).await,
        Plan::Dtls(p) => dtls::run(p, events, cancel, commands).await,
        Plan::Masque(p) => masque::run(p, events, cancel, commands).await,
        Plan::HboneUdp(p) => hbone_udp::run(p, events, cancel, commands).await,
    }
}

/// `lookup` is the engine and epoch a diagnostic-reference lookup (G01) runs
/// with: an automation execution has them; an interactive session's task
/// does not (it outlives the engine borrow), so it looks nothing up.
#[allow(clippy::too_many_arguments)]
async fn run_prepared(
    prep: SessionPrep,
    ctx: &ExecutionContext,
    resolver: &Resolver,
    started_at: Timestamp,
    events: EventCtx,
    cancel: CancellationToken,
    commands: Option<CommandRx>,
    workload: Option<WorkloadApiEvidence>,
    lookup: Option<(&Engine, SensitiveEpoch)>,
) -> ExecutionOutput {
    let out = run_plan(&prep.plan, &events, &cancel, commands).await;
    let SessionPrep { method, url, headers, body, content_type, auth_label, auth_facts, settings, tls_profile, proxy, .. } = prep;
    let mut redactor = prep.redactor;
    redactor.refresh_used_secrets(resolver);
    // The secrets of the requests signed in the transport (a gRPC call and
    // each reflection request, each send of an event stream): any of them
    // can be echoed in the response, notes or findings.
    if let Some(signed) = &prep.signed_secrets {
        for s in &signed.lock().secrets {
            redactor.add_secret(s);
        }
    }
    let mut skipped_secret_cookie_name = false;
    if let Some(c) = &prep.cookies {
        for r in out.attempts.iter().filter_map(|a| a.response.as_ref()) {
            skipped_secret_cookie_name |= c.jars.store(c.epoch, &c.isolation, &c.target, r, &redactor);
        }
    }
    // A call signed once server reflection resolved its schema, or the last
    // send of an event stream: the request as it was signed and sent.
    let (headers, body, auth_facts) = match prep.resigned.as_ref().and_then(|s| s.lock().take()) {
        Some(r) => (r.headers, r.body, r.facts),
        None => (headers, body, auth_facts),
    };
    let mut attempts = out.attempts;
    let Some(last) = attempts.pop() else {
        let f = TransportFailure::new(Phase::Session, FailureKind::Internal, "the session adapter returned no attempt");
        return record::local_failure(ctx, resolver, started_at, f);
    };
    let mut observations: Vec<AttemptObservation> = attempts.into_iter().map(|a| a.observation).collect();
    observations.push(last.observation.clone());
    let mut trust = prep.trust;
    if let FerrumTrust::Trusted { channel_authenticated, .. } = &mut trust {
        let verified = last
            .observation
            .connection
            .as_ref()
            .and_then(|c| c.tls.as_ref())
            .map(|t| matches!(t.verification, TlsVerification::Verified))
            .unwrap_or(false);
        *channel_authenticated = verified;
        if prep.require_verified_tls && !verified {
            trust = FerrumTrust::NotConfigured;
        }
    }
    // Only a send that may look a reference up carries the context
    // builder's notes about lookups (as an HTTP record does); an interactive
    // session never looks one up.
    let lookup_notes = lookup.is_some();
    // G01: the gateway's own record of the final response (a gRPC or
    // gRPC-Web call's HTTP head, a WebSocket handshake refusal), exactly as
    // for an HTTP request: only for a trusted gateway profile that configures
    // a lookup, only for a well-formed reference on that response, and never
    // after a cancellation.
    let gateway_detail = match (&trust, lookup, prep.detail_access.as_ref(), last.response.as_ref()) {
        (FerrumTrust::Trusted { .. }, Some((engine, epoch)), Some(access), Some(response)) if !cancel.is_cancelled() => {
            let lookup = crate::gateway_detail::Lookup { engine, epoch, ctx, settings: &settings, resolver };
            Some(lookup.run(access, response, &last.observation, &mut redactor, &cancel).await)
        }
        _ => None,
    };
    let mut inferred = prep.inferred;
    if let Some(signed) = &prep.signed_secrets {
        for note in &signed.lock().notes {
            if !inferred.contains(note) {
                inferred.push(note.clone());
            }
        }
    }
    if skipped_secret_cookie_name && !inferred.iter().any(|note| note == crate::SECRET_COOKIE_NAME_NOTE) {
        inferred.push(crate::SECRET_COOKIE_NAME_NOTE.into());
    }
    inferred.extend(out.facts.notes.iter().cloned());
    if lookup_notes {
        for note in &ctx.notes {
            if !inferred.contains(note) {
                inferred.push(note.clone());
            }
        }
    }
    if let Some(d) = &out.facts.grpc_status_details {
        inferred.push(format!("grpc-status-details-bin: {d}"));
    }
    let mut extra = prep.extra_findings;
    extra.extend(fact_findings(&out.facts, ctx.spec.protocol, &out.status));
    // An automatic HTTP/3 → TCP fallback (gRPC, SSE) is reported, never hidden.
    let fallback_from = observations.iter().find_map(|a| match &a.reason {
        AttemptReason::ProtocolFallback { from } => Some(from.clone()),
        _ => None,
    });
    let assembly = Assembly {
        ctx,
        started_at,
        prepared_method: method,
        prepared_url: url,
        prepared_headers: headers,
        prepared_body: body,
        content_type,
        auth_label,
        auth_facts,
        settings,
        tls_profile,
        proxy,
        tls_verification_enabled: prep.tls_verification_enabled,
        inferred,
        lint_bypassed: prep.lint_bypassed,
        attempts: observations,
        last,
        trust,
        credentials_stripped: false,
        redirect_not_followed: None,
        protocol_fallback_from: fallback_from,
        redactor: &redactor,
        extra_findings: extra,
        stream: out.transcript.map(|t| redact_transcript(t, &redactor)),
        protocol_status_override: Some(out.status),
        workload_api: workload,
        body_view: None,
        gateway_detail,
        rules: lookup.and_then(|(engine, _)| engine.rules.as_deref()),
    };
    let mut output = record::assemble(assembly);
    output.session_facts = Some(out.facts);
    output
}

/// Automation execution for WebSocket, gRPC, SSE, TCP/TLS and UDP/DTLS.
pub(crate) async fn execute(engine: &Engine, ctx: &ExecutionContext, events: EventCtx, cancel: CancellationToken) -> ExecutionOutput {
    let started_at = Timestamp::now();
    // Taken first, or when the context was built (`ExecutionContext::epoch`):
    // TLS material prepared after a lock or a workspace delete is not cached,
    // and handshake cookies received after either are not kept.
    let epoch = engine.epoch_for(ctx);
    let resolver = Resolver::new(ctx.var_layers.clone(), ctx.seed).with_secrets(ctx.secrets.clone());
    if let Err(failure) = crate::oauth_http::validate_oauth_endpoint(ctx, &resolver).and_then(|()| ws_precheck(ctx)) {
        return record::local_failure_with(ctx, &resolver, started_at, failure, None);
    }
    // Canceling the execution abandons a Workload API call in flight.
    let (materialized, workload) = crate::workload::prepare(engine, ctx, &resolver, &cancel).await;
    let materialized = match materialized {
        Ok(m) => m,
        Err(f) => return record::local_failure_with(ctx, &resolver, started_at, f, Some(workload)),
    };
    let workload = (!workload.is_empty()).then_some(workload);
    let ctx = materialized.as_ref().unwrap_or(ctx);
    // Preparation can wait on the network (an OAuth token request): a
    // cancellation abandons it and nothing is sent.
    let prepared = tokio::select! {
        biased;
        p = prepare_session(engine, epoch, ctx, &resolver, false, &cancel) => p,
        _ = cancel.cancelled() => {
            Err(TransportFailure::new(Phase::Prepare, FailureKind::Canceled, "the execution was canceled before anything was sent"))
        }
    };
    match prepared {
        Ok(prep) => run_prepared(prep, ctx, &resolver, started_at, events, cancel, None, workload, Some((engine, epoch))).await,
        Err(f) => record::local_failure_with(ctx, &resolver, started_at, f, workload),
    }
}

// ------------------------------------------------------------ interactive ---

/// Why a command was not accepted by an interactive session.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    #[error("the session has ended")]
    Closed,
    #[error("{0}")]
    Unsupported(String),
}

/// Handle to a live interactive session. Live messages arrive through the
/// [`EventCtx`] given to [`Engine::open_session`]; the authoritative record
/// is returned by [`SessionHandle::finish`].
///
/// The handle owns the session: dropping it cancels the session and aborts
/// its task. The task is dropped at its next await point, and with it the
/// connection (code that blocks without awaiting cannot be stopped this way).
/// After [`cancel`](Self::cancel) the task has [`CANCEL_GRACE`] to end on its
/// own before it is aborted, so [`finish`](Self::finish) and
/// [`is_finished`](Self::is_finished) are bounded once a session is canceled.
pub struct SessionHandle {
    pub execution_id: Id,
    pub protocol: Protocol,
    commands: Option<mpsc::Sender<SessionCommand>>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<ExecutionOutput>,
    fallback: Box<ExecutionContext>,
    /// How long a canceled task may take to end before it is aborted.
    grace: std::time::Duration,
    /// The abort after [`cancel`](Self::cancel) is armed (once).
    abort_armed: std::sync::atomic::AtomicBool,
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        // Owner-side abort: a session nobody can finish or cancel any more
        // must not keep running (or keep its connection open).
        self.cancel.cancel();
        self.task.abort();
    }
}

fn command_unsupported(protocol: Protocol, cmd: &SessionCommand) -> Option<String> {
    use SessionCommand as C;
    match (protocol, cmd) {
        (Protocol::WebSocket, C::HalfClose) => Some("WebSocket has no half-close; send Close instead".into()),
        (Protocol::Tcp, C::Ping) => Some("raw TCP has no ping; send a payload".into()),
        (Protocol::Udp, C::Ping | C::HalfClose) => Some("UDP/DTLS has no ping or half-close".into()),
        (Protocol::Grpc, C::Ping) => Some("gRPC calls have no ping command".into()),
        (Protocol::Sse, C::Close { .. }) => None,
        (Protocol::Sse, _) => Some("an event stream is receive-only; only Close/cancel apply".into()),
        _ => None,
    }
}

impl SessionHandle {
    fn new(
        execution_id: Id,
        protocol: Protocol,
        commands: Option<mpsc::Sender<SessionCommand>>,
        cancel: CancellationToken,
        task: tokio::task::JoinHandle<ExecutionOutput>,
        fallback: Box<ExecutionContext>,
    ) -> Self {
        let abort_armed = std::sync::atomic::AtomicBool::new(false);
        SessionHandle { execution_id, protocol, commands, cancel, task, fallback, grace: CANCEL_GRACE, abort_armed }
    }

    /// Queue a command. Commands a protocol cannot express are rejected here
    /// rather than silently ignored.
    pub async fn send(&self, cmd: SessionCommand) -> Result<(), SessionError> {
        if let Some(why) = command_unsupported(self.protocol, &cmd) {
            return Err(SessionError::Unsupported(why));
        }
        match &self.commands {
            Some(tx) => tx.send(cmd).await.map_err(|_| SessionError::Closed),
            None => Err(SessionError::Closed),
        }
    }

    /// Graceful close: WebSocket Close 1000, gRPC half-close, TCP/UDP/SSE end.
    pub async fn close(&self) -> Result<(), SessionError> {
        self.send(SessionCommand::Close { code: 1000, reason: String::new() }).await
    }

    /// Abort the session now (no graceful close handshake is awaited). The
    /// session ends on its own at once; a task that has not ended
    /// [`CANCEL_GRACE`] later is aborted.
    pub fn cancel(&self) {
        self.cancel.cancel();
        // Outside a runtime nothing can be armed (a later cancel inside one
        // still can); `finish` bounds its own wait either way.
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        if self.abort_armed.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let (abort, grace) = (self.task.abort_handle(), self.grace);
        rt.spawn(async move {
            tokio::time::sleep(grace).await;
            abort.abort();
        });
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Wait for the session to end (peer close, [`close`](Self::close),
    /// [`cancel`](Self::cancel) or a stop condition) and return its record.
    /// Once the session is canceled the wait is bounded: a task that has not
    /// ended [`CANCEL_GRACE`] after the cancel is aborted, and the record
    /// says so (its transcript is lost with it).
    pub async fn finish(mut self) -> ExecutionOutput {
        // The command sender stays open until the task ends: a closed queue
        // is read as a Close command.
        let (cancel, grace) = (self.cancel.clone(), self.grace);
        let out = tokio::select! {
            out = &mut self.task => out,
            _ = async {
                cancel.cancelled().await;
                tokio::time::sleep(grace).await;
            } => {
                self.task.abort();
                (&mut self.task).await
            }
        };
        let f = match out {
            Ok(o) => return o,
            Err(e) if e.is_cancelled() => {
                let message = format!(
                    "the session did not end within {} ms of being canceled and was aborted; its transcript is not available",
                    grace.as_millis()
                );
                TransportFailure::new(Phase::Session, FailureKind::Canceled, message)
            }
            Err(e) => TransportFailure::new(Phase::Session, FailureKind::Internal, format!("the session task ended unexpectedly: {e}")),
        };
        record::local_failure(&self.fallback, &Resolver::new(vec![], None), Timestamp::now(), f)
    }
}

impl Engine {
    /// Open an interactive session (WebSocket, TCP/TLS, UDP/DTLS,
    /// client-streaming/bidirectional gRPC, or a receive-only SSE stream).
    /// Preparation happens now; a preparation failure yields a handle whose
    /// [`SessionHandle::finish`] returns the local-failure record at once.
    /// Scripted messages in the spec are sent first; the total deadline and
    /// idle auto-close do not apply to interactive sessions.
    pub async fn open_session(&self, ctx: ExecutionContext, events: EventCtx) -> SessionHandle {
        let started_at = Timestamp::now();
        // Taken first, or when the context was built
        // (`ExecutionContext::epoch`): TLS material prepared after a lock or
        // a workspace delete is not cached, and handshake cookies received
        // after either are not kept.
        let epoch = self.epoch_for(&ctx);
        let protocol = ctx.spec.protocol;
        let execution_id = events.execution_id;
        let resolver = Resolver::new(ctx.var_layers.clone(), ctx.seed).with_secrets(ctx.secrets.clone());
        let cancel = CancellationToken::new();
        let fallback = Box::new(ctx.clone());
        let (materialized, workload) =
            if let Err(failure) = crate::oauth_http::validate_oauth_endpoint(&ctx, &resolver).and_then(|()| ws_precheck(&ctx)) {
                (Err(failure), Default::default())
            } else {
                crate::workload::prepare(self, &ctx, &resolver, &cancel).await
            };
        let (ctx, prepared, workload) = match materialized {
            Ok(m) => {
                let ctx = m.unwrap_or(ctx);
                let workload = (!workload.is_empty()).then_some(workload);
                let prepared = prepare_session(self, epoch, &ctx, &resolver, true, &cancel).await;
                (ctx, prepared, workload)
            }
            Err(f) => (ctx, Err(f), Some(workload)),
        };
        match prepared {
            Ok(prep) => {
                let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
                let c2 = cancel.clone();
                let task =
                    tokio::spawn(
                        async move { run_prepared(prep, &ctx, &resolver, started_at, events, c2, Some(rx), workload, None).await },
                    );
                SessionHandle::new(execution_id, protocol, Some(tx), cancel, task, fallback)
            }
            Err(f) => {
                let out = record::local_failure_with(&ctx, &resolver, started_at, f, workload);
                let task = tokio::spawn(async move { out });
                SessionHandle::new(execution_id, protocol, None, cancel, task, fallback)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_domain::auth::KeyLocation;

    #[test]
    fn masque_uri_templates_expand_rfc_9298_variables() {
        let t = anvil_domain::request::MASQUE_DEFAULT_TEMPLATE;
        assert_eq!(expand_masque_template(t, "192.0.2.6", 443).unwrap(), "/.well-known/masque/udp/192.0.2.6/443/");
        // IPv6 literals are not bracketed; their colons are percent-encoded (RFC 9298 §2).
        assert_eq!(expand_masque_template(t, "2001:db8::42", 53).unwrap(), "/.well-known/masque/udp/2001%3Adb8%3A%3A42/53/");
        assert_eq!(
            expand_masque_template("/masque{?target_host,target_port}", "example.com", 8443).unwrap(),
            "/masque?target_host=example.com&target_port=8443"
        );
        assert_eq!(expand_masque_template("/m?x=1{&target_host}&p={target_port}", "h", 1).unwrap(), "/m?x=1&target_host=h&p=1");
        assert!(expand_masque_template("/udp/{target_host}/", "h", 1).is_err(), "both variables are required");
        assert!(expand_masque_template("udp/{target_host}/{target_port}/", "h", 1).is_err(), "a path is required");
        assert!(expand_masque_template("/udp/{target_host}/{target_port", "h", 1).is_err());
        assert!(expand_masque_template("/{x}/{target_host}/{target_port}/", "h", 1).is_err());
    }

    /// Only headers are signed again for each send; a signature that would
    /// send other query parameters than prepared is refused, and nothing of
    /// it is kept for the record.
    #[test]
    fn a_send_signed_with_another_query_is_refused() {
        let request = SessionRequest {
            method: "GET".into(),
            target: Target {
                scheme: "https".into(),
                host: "example.com".into(),
                port: 443,
                authority: "example.com".into(),
                path: "/events".into(),
                query: "a=1".into(),
            },
            headers: vec![],
            body: Bytes::new(),
            content_type: None,
            transport: vec![],
            not_sent: &[],
            connection_fields: ConnectionFields::Sent,
            host_from_authority: false,
            path_only: false,
        };
        let auth = ResolvedAuth::ApiKey { name: "key".into(), value: zeroize::Zeroizing::new("k2".into()), location: KeyLocation::Query };
        let prepared = [("key".to_string(), "k1".to_string())];
        let (slot, signed) = (ResignedSlot::default(), SignedSecrets::default());
        let sign =
            sign_in_transport(auth.clone(), vec![], &request, &[], &prepared, &[], Some(slot.clone()), Default::default(), signed.clone());
        let e = sign("/events", &Bytes::new()).unwrap_err();
        assert_eq!(e.kind, FailureKind::UnsupportedCombination);
        assert!(e.message.contains("other query parameters"), "{}", e.message);
        assert!(!e.message.contains("k2"), "the message never holds the value: {}", e.message);
        assert!(slot.lock().is_none(), "a refused send is not recorded");
        assert!(signed.lock().secrets.is_empty());

        // The query it was prepared with is signed again as before.
        let prepared = [("key".to_string(), "k2".to_string())];
        let sign = sign_in_transport(auth, vec![], &request, &[], &prepared, &[], Some(slot.clone()), Default::default(), signed);
        assert!(sign("/events", &Bytes::new()).is_ok());
        assert!(slot.lock().is_some());
    }

    fn context() -> ExecutionContext {
        ExecutionContext::standalone(RequestSpec::http("GET", "ws://127.0.0.1:9/"))
    }

    fn handle(task: tokio::task::JoinHandle<ExecutionOutput>, cancel: CancellationToken, grace: std::time::Duration) -> SessionHandle {
        let mut h = SessionHandle::new(Id::new(), Protocol::WebSocket, None, cancel, task, Box::new(context()));
        h.grace = grace;
        h
    }

    fn failure(o: &ExecutionOutput) -> &TransportFailure {
        o.record.attempts.last().and_then(|a| a.failure.as_ref()).expect("a failure")
    }

    const SHORT: std::time::Duration = std::time::Duration::from_millis(100);
    const BOUND: std::time::Duration = std::time::Duration::from_secs(10);

    /// A session task that ignores its cancellation (a defect, but one that
    /// must not hang its owner) is aborted once the grace has passed.
    #[tokio::test]
    async fn finish_is_bounded_once_the_session_is_canceled() {
        let h = handle(tokio::spawn(std::future::pending::<ExecutionOutput>()), CancellationToken::new(), SHORT);
        h.cancel();
        let o = tokio::time::timeout(BOUND, h.finish()).await.expect("finish must not wait on a task that ignores the cancel");
        assert_eq!(failure(&o).kind, FailureKind::Canceled);
        assert!(failure(&o).message.contains("was aborted"), "{}", failure(&o).message);
    }

    /// The desktop waits for `is_finished` before it calls `finish`: a
    /// cancel alone ends the task within the grace.
    #[tokio::test]
    async fn a_cancel_alone_ends_a_task_that_ignores_it() {
        let h = handle(tokio::spawn(std::future::pending::<ExecutionOutput>()), CancellationToken::new(), SHORT);
        h.cancel();
        h.cancel();
        let started = std::time::Instant::now();
        while !h.is_finished() {
            assert!(started.elapsed() < BOUND, "the task was not aborted after the grace");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn dropping_the_handle_cancels_the_session_and_aborts_its_task() {
        let (held, dropped) = tokio::sync::oneshot::channel::<()>();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(async move {
            let _held = held;
            std::future::pending::<ExecutionOutput>().await
        });
        drop(handle(task, cancel.clone(), CANCEL_GRACE));
        assert!(cancel.is_cancelled(), "the session is told to stop");
        let r = tokio::time::timeout(BOUND, dropped).await.expect("the task must be aborted, not left running");
        assert!(r.is_err(), "the task ended without completing");
    }

    /// Positive control: a session that honours the cancel returns its own record.
    #[tokio::test]
    async fn a_session_that_ends_on_cancel_keeps_its_own_record() {
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let task = tokio::spawn(async move {
            c2.cancelled().await;
            let f = TransportFailure::new(Phase::Session, FailureKind::Canceled, "ended by the session itself");
            record::local_failure(&context(), &Resolver::new(vec![], None), Timestamp::now(), f)
        });
        let h = handle(task, cancel, CANCEL_GRACE);
        h.cancel();
        let o = tokio::time::timeout(BOUND, h.finish()).await.expect("the session ends at once");
        assert_eq!(failure(&o).message, "ended by the session itself");
    }
}
