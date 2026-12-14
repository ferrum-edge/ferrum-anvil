//! Scenarios for the `streams` gateway profile: every protocol Anvil
//! advertises, exercised *through the real Ferrum Edge gateway* (HTTP/1.1,
//! HTTP/2 over TLS and h2c, HTTP/3 over the gateway's QUIC listener,
//! WebSocket bootstraps, gRPC call modes and failures, SSE, TCP, TCP+TLS,
//! UDP and DTLS stream proxies).
//!
//! Public-evidence mode: Anvil sees only what a client sees. Fixture logs and
//! the gateway's operator log are independent ground truth and are never
//! given to the engine. A graceful WebSocket close is not a failure; UDP
//! silence is "no response observed"; an HTTP 200 can carry a failed or
//! missing gRPC status.

use crate::fixtures_streams::StreamsFixtures;
use crate::gateway::Gateway;
use crate::harness::{self, LabEnv, Outcome, RunCtx};
use crate::profiles::{BoxFut, Profile, RunArgs};
use crate::scenario::{CheckKind, Checks, ScenarioResult};
use anvil_domain::Id;
use anvil_domain::diagnostics::{Confidence, Severity, SourceScope};
use anvil_domain::execution::{
    AttemptObservation, AttemptReason, Direction, DispatchState, FailureKind, Phase, PhaseStatus, TlsVerification,
};
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::outcome::{
    ApplicationState, ClosedBy, GrpcStatusSource, ProtocolStatus, TransportState, WarningCode, WsExtensions, WsNegotiation,
};
use anvil_domain::request::*;
use anvil_domain::settings::{HttpVersionPolicy, SettingsOverrides, TimeoutOverrides};
use anvil_domain::tls::{HostBinding, TlsMinVersion, TlsProfile};
use anvil_engine::{Engine, ExecutionContext, ExecutionOutput};
use anvil_fixtures::GroundTruth;
use anvil_load::{Dataset, DatasetFormat};
use anvil_transport::recorder::EventCtx;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const HTTP: &str = "127.0.0.1:18480";
pub const HTTPS: &str = "127.0.0.1:18443";
const ADMIN_PORT: u16 = 18490;
/// TCP-only relay to 18443 (no QUIC listener behind it).
const UDP_BLOCKED: &str = "127.0.0.1:19420";
/// Every listener of this gateway (HTTP, HTTPS/QUIC, stream proxies).
const GATEWAY_PORTS: &[u16] = &[18480, 18443, 18401, 18402, 18403, 18404, 18405, 18406, 18407, 18408, 18409];

pub struct Env {
    pub engine: Engine,
    pub fx: StreamsFixtures,
    pub gateway: Gateway,
    pub trusted: bool,
}

impl LabEnv for Env {
    fn set_trusted(&mut self, trusted: bool) {
        self.trusted = trusted;
    }
    fn operator_logs(&self) -> Vec<std::path::PathBuf> {
        vec![self.gateway.log_path.clone()]
    }
}

type Def = harness::Def<Env>;
type Fut<'a> = Pin<Box<dyn Future<Output = Outcome> + 'a>>;

// ------------------------------------------------------------ contexts ---

fn ferrum_profile() -> IntegrationProfile {
    IntegrationProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "lab streams gateway".into(),
        kind: IntegrationKind::FerrumGateway {
            hosts: GATEWAY_PORTS.iter().map(|p| HostBinding { host: "127.0.0.1".into(), port: Some(*p) }).collect(),
            compatibility_id: crate::gateway::compatibility_id(),
            require_verified_tls: false,
            detail: None,
            console_url: None,
        },
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    }
}

fn tls_profile(root_pem: &str) -> TlsProfile {
    TlsProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "lab streams trust".into(),
        verify: true,
        use_system_roots: false,
        extra_roots_pem: vec![root_pem.to_string()],
        client_identity: None,
        bindings: vec![],
        min_version: TlsMinVersion::Tls12,
        server_name_override: None,
        server_spiffe: None,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    }
}

fn fast() -> TimeoutOverrides {
    TimeoutOverrides {
        connect_ms: Some(Some(3_000)),
        tls_handshake_ms: Some(Some(3_000)),
        response_headers_ms: Some(Some(8_000)),
        total_ms: Some(Some(20_000)),
        ..Default::default()
    }
}

/// A request context. TLS URLs trust only the per-run lab root (verification on).
fn ctx_with(env: &Env, spec: RequestSpec, root_pem: Option<&str>, version: Option<HttpVersionPolicy>) -> ExecutionContext {
    let mut c = ExecutionContext::standalone(spec);
    c.isolation = "lab-streams".into();
    if env.trusted {
        c.integrations.push(ferrum_profile());
    }
    let mut run = SettingsOverrides { timeouts: Some(fast()), http_version: version, ..Default::default() };
    if let Some(root) = root_pem {
        let p = tls_profile(root);
        run.tls_profile_id = Some(p.id);
        c.tls_profiles.push(p);
    }
    c.settings_layers.push(("run".into(), run));
    c
}

fn lab_root(env: &Env) -> Option<&str> {
    Some(env.fx.pki.ca.cert.as_str())
}

fn http_ctx(env: &Env, method: &str, url: &str, version: Option<HttpVersionPolicy>) -> ExecutionContext {
    let tls = url.starts_with("https://");
    ctx_with(env, RequestSpec::http(method, url), if tls { lab_root(env) } else { None }, version)
}

fn spec(protocol: Protocol, url: &str) -> RequestSpec {
    let mut s = RequestSpec::http("GET", url);
    s.protocol = protocol;
    s
}

fn ws_ctx(env: &Env, url: &str, bootstrap: WsBootstrap, messages: &[&str], idle_close_ms: u64) -> ExecutionContext {
    let mut s = spec(Protocol::WebSocket, url);
    s.websocket = Some(WsSpec {
        bootstrap,
        subprotocols: vec![],
        messages: messages.iter().map(|m| WsMessage::Text { text: m.to_string() }).collect(),
        expect_messages: 0,
        max_message_bytes: 1024 * 1024,
        idle_close_ms,
        permessage_deflate: Default::default(),
    });
    let tls = url.starts_with("wss://");
    ctx_with(env, s, if tls { lab_root(env) } else { None }, None)
}

fn echo_proto() -> AttachmentRef {
    AttachmentRef::LinkedFile { path: crate::gateway::repo_root().join("lab/proto/echo.proto").display().to_string() }
}

fn grpc_ctx(env: &Env, url: &str, method: &str, mode: GrpcMode, messages: &[&str], deadline_ms: Option<u64>) -> ExecutionContext {
    let mut c = grpc_wire_ctx(env, url, method, mode, messages, GrpcWire::Grpc, None);
    if let Some(g) = c.spec.grpc.as_mut() {
        g.deadline_ms = deadline_ms;
    }
    c
}

/// A gRPC call with a wire format (native, gRPC-Web binary/text) and an HTTP version policy.
fn grpc_wire_ctx(
    env: &Env,
    url: &str,
    method: &str,
    mode: GrpcMode,
    messages: &[&str],
    wire: GrpcWire,
    version: Option<HttpVersionPolicy>,
) -> ExecutionContext {
    let mut s = spec(Protocol::Grpc, url);
    s.method = "POST".into();
    s.grpc = Some(GrpcSpec {
        service: "anvil.lab.v1.Echo".into(),
        method: method.into(),
        mode,
        schema: GrpcSchemaSource::ProtoFiles { files: vec![echo_proto()] },
        messages: messages.iter().map(|m| m.to_string()).collect(),
        metadata: vec![],
        deadline_ms: None,
        plaintext: false,
        wire,
    });
    let tls = url.starts_with("grpcs://") || url.starts_with("https://");
    ctx_with(env, s, if tls { lab_root(env) } else { None }, version)
}

fn sse_ctx(env: &Env, url: &str, max_events: u32, idle_timeout_ms: u64, last_event_id: Option<&str>) -> ExecutionContext {
    let mut s = spec(Protocol::Sse, url);
    s.sse = Some(SseSpec { max_events, idle_timeout_ms, last_event_id: last_event_id.map(|s| s.to_string()), reconnect: false });
    ctx_with(env, s, None, None)
}

fn tcp_ctx(env: &Env, url: &str, framing: TcpFraming, payloads: &[&str], half_close: bool, expect_frames: u32) -> ExecutionContext {
    let tls = url.starts_with("tls://");
    let mut s = spec(Protocol::Tcp, url);
    s.tcp = Some(TcpSpec {
        tls,
        framing,
        payloads: payloads.iter().map(|p| StreamPayload { data: p.to_string(), encoding: PayloadEncoding::Text }).collect(),
        half_close_after_send: half_close,
        read_idle_ms: 2_000,
        max_read_bytes: 64 * 1024,
        expect_frames,
        proxy_protocol: None,
    });
    ctx_with(env, s, if tls { lab_root(env) } else { None }, None)
}

fn udp_ctx(env: &Env, url: &str, datagrams: &[&str], window_ms: u64, root_pem: Option<&str>) -> ExecutionContext {
    let mut s = spec(Protocol::Udp, url);
    s.udp = Some(UdpSpec {
        dtls: url.starts_with("dtls://"),
        datagrams: datagrams.iter().map(|d| StreamPayload { data: d.to_string(), encoding: PayloadEncoding::Text }).collect(),
        response_window_ms: window_ms,
        max_datagrams: 100,
        masque: None,
        proxy_protocol: None,
    });
    ctx_with(env, s, root_pem, None)
}

/// Drop pooled HTTP/1.1, HTTP/2 and HTTP/3 connections so a scenario measures
/// fresh handshakes (the untrusted pass would otherwise reuse the trusted
/// pass's connections).
fn fresh_connections(env: &Env) {
    env.engine.http.pool.clear();
    env.engine.h3.clear();
}

async fn send(env: &Env, c: &ExecutionContext) -> ExecutionOutput {
    env.engine.execute(c, EventCtx::none(), CancellationToken::new()).await
}

// ------------------------------------------------------ observation helpers ---

fn codes(o: &ExecutionOutput) -> Vec<String> {
    o.record.findings.iter().map(|f| f.code.clone()).collect()
}

fn last(o: &ExecutionOutput) -> Option<&AttemptObservation> {
    o.record.attempts.last()
}

fn failure_kind(o: &ExecutionOutput) -> Option<FailureKind> {
    last(o).and_then(|a| a.failure.as_ref()).map(|f| f.kind)
}

fn previews(o: &ExecutionOutput, dir: Direction, kind: &str) -> Vec<String> {
    o.record
        .stream
        .as_ref()
        .map(|s| s.messages.iter().filter(|m| m.direction == dir && m.kind == kind).map(|m| m.preview.clone()).collect())
        .unwrap_or_default()
}

fn grpc_status(o: &ExecutionOutput) -> (Option<u16>, Option<i32>, Option<GrpcStatusSource>, String) {
    match &o.record.outcome.protocol_status {
        ProtocolStatus::Grpc { http_status, grpc_status, grpc_message, source } => {
            (*http_status, *grpc_status, Some(*source), grpc_message.clone().unwrap_or_default())
        }
        _ => (o.record.response.as_ref().map(|r| r.status), None, None, String::new()),
    }
}

fn ws_status(o: &ExecutionOutput) -> (Option<u16>, Option<u16>, Option<ClosedBy>) {
    match &o.record.outcome.protocol_status {
        ProtocolStatus::WebSocket { handshake_status, close_code, closed_by, .. } => (*handshake_status, *close_code, Some(*closed_by)),
        _ => (None, None, None),
    }
}

fn tls_verified(o: &ExecutionOutput) -> bool {
    last(o)
        .and_then(|a| a.connection.as_ref())
        .and_then(|c| c.tls.as_ref())
        .map(|t| matches!(t.verification, TlsVerification::Verified))
        .unwrap_or(false)
}

fn header(o: &ExecutionOutput, name: &str) -> Vec<String> {
    o.record.response.as_ref().map(|r| r.header_values(name).iter().map(|s| s.to_string()).collect()).unwrap_or_default()
}

fn outcome_line(o: &ExecutionOutput) -> String {
    format!(
        "transport={:?} application={:?} status={:?} failure={:?} findings={:?}",
        o.record.outcome.transport,
        o.record.outcome.application,
        o.record.outcome.protocol_status,
        failure_kind(o),
        codes(o)
    )
}

fn is_success(o: &ExecutionOutput) -> bool {
    o.record.outcome.transport == TransportState::Completed && o.record.outcome.application == ApplicationState::Success
}

/// New operator-log lines for `proxy_id` since line `from`.
fn transaction_lines(env: &Env, from: usize, proxy_id: &str) -> Vec<String> {
    env.gateway.log_lines().into_iter().skip(from).filter(|l| l.contains(&format!("\"proxy_id\":\"{proxy_id}\""))).take(10).collect()
}

async fn op_log(env: &Env, from: usize, proxy_id: &str) -> Vec<String> {
    crate::fixtures_policy::wait_for_op_log(|| transaction_lines(env, from, proxy_id)).await
}

/// Like [`op_log`], but waits for the gateway's `error_class` line (the
/// ground-truth check's expected record) before returning.
async fn op_log_class(env: &Env, from: usize, proxy_id: &str, allowed: &[&str]) -> Vec<String> {
    crate::fixtures_policy::op_log_class(&env.gateway, from, proxy_id, allowed).await
}

fn op_from(env: &Env) -> usize {
    env.gateway.log_lines().len()
}

/// Like [`op_log`], but waits (up to 3 s) for at least `n` lines: streamed
/// gRPC-Web responses are logged when the body ends, after the client read it,
/// and stream-proxy (TCP/TLS) sessions when the gateway tears the session down,
/// which can land just after the client has observed the close.
async fn op_log_settled(env: &Env, from: usize, proxy_id: &str, n: usize) -> Vec<String> {
    for _ in 0..60 {
        let lines = transaction_lines(env, from, proxy_id);
        if lines.len() >= n {
            return lines;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    transaction_lines(env, from, proxy_id)
}

/// Operator-side ground truth: the gateway's transaction log recorded `status`.
fn operator_status(c: &mut Checks, lines: &[String], status: u16) {
    let seen: Vec<u64> = lines
        .iter()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v.get("response_status_code").and_then(|s| s.as_u64()))
        .collect();
    c.add(
        CheckKind::GroundTruth,
        format!("gateway operator log records status {status}"),
        seen.contains(&u64::from(status)),
        format!("{seen:?}"),
    );
}

/// A finding (other than generic HTTP status meanings) that attributes the
/// failure to the client's own TLS leg.
fn no_client_tls_claim(c: &mut Checks, o: &ExecutionOutput) {
    c.absent_prefix(o, "client.tls");
    c.absent_prefix(o, "client.connect");
}

fn datagrams(log: &anvil_fixtures::GroundTruthLog) -> usize {
    log.entries().iter().filter(|e| matches!(e.event, GroundTruth::DatagramReceived { .. })).count()
}

fn bytes_received(log: &anvil_fixtures::GroundTruthLog) -> u64 {
    log.entries()
        .iter()
        .filter_map(|e| match e.event {
            GroundTruth::MessageReceived { bytes } => Some(bytes),
            _ => None,
        })
        .sum()
}

/// Whether the fixture applied `fault` after entry `from` of its log. The
/// log outlives a scenario (and the untrusted pass reruns it on the same
/// fixtures), so an earlier entry never proves this run reached the fault.
fn fault_applied(log: &anvil_fixtures::GroundTruthLog, from: usize, fault: &str) -> bool {
    log.entries().iter().skip(from).any(|e| e.event == GroundTruth::FaultApplied { fault: fault.into() })
}

fn connections(log: &anvil_fixtures::GroundTruthLog) -> usize {
    log.entries().iter().filter(|e| matches!(e.event, GroundTruth::ConnectionAccepted { .. })).count()
}

// ------------------------------------------- Ferrum Edge v0.9.21 refusals ---

const E21_ASSERT_MSG: &str = "gRPC-Web must be translated on a route with gateway-asserted headers";
const E21_ADMISSION_MSG: &str = "Request protocol not permitted on this route";
const E21_BREAKER_MSG: &str = "Service temporarily unavailable (circuit breaker open)";
/// request_deduplication's refusal of a request without its required key,
/// as the gRPC-Web trailer frame carries it.
const E21_DEDUP_MSG: &str = "Missing required idempotency header: idempotency-key";

/// Trusted: the response matched exactly `outcome` in the release's catalog,
/// at most `likely`. Untrusted: the harness asserts no `ferrum.outcome*`.
fn e21_catalog(c: &mut Checks, env: &Env, o: &ExecutionOutput, outcome: &str) {
    if !env.trusted {
        // The harness checks the scenario's main output; every other leg gets
        // the same checks here.
        c.absent_prefix(o, "ferrum.token");
        c.absent_prefix(o, "ferrum.outcome");
    }
    if env.trusted {
        let got = crate::fixtures_policy::catalog_outcome(o);
        c.add(
            CheckKind::Diagnosis,
            format!("catalog outcome {outcome}"),
            got.as_deref() == Some(outcome),
            format!("{got:?} {:?}", codes(o)),
        );
        c.max_confidence(o, "ferrum.outcome", Confidence::Likely);
    }
}

/// EXT-E21-GRPCWEB-ASSERT: an untranslated gRPC-Web call on a route whose
/// OPA instance owns a decision request header. v0.9.21 refuses it before
/// any before_proxy hook (#7064) and renders the plugin's 415 in gRPC-Web
/// framing: HTTP 200, grpc-status 13 and the refusal as grpc-message.
fn e21_grpcweb_assert(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let before = env.fx.grpc.log.entries().len();
        let url = format!("grpc://{HTTP}/e21-grpcweb-assert");
        let o = send(env, &web_ctx(env, &url, "Unary", GrpcMode::Unary, r#"{"message":"a"}"#, GrpcWire::GrpcWeb, HttpVersionPolicy::Auto))
            .await;
        e21_trailer_only_body(&mut c, &o);
        let (http, st, src, msg) = grpc_status(&o);
        c.add(
            CheckKind::GroundTruth,
            "HTTP 200 trailer frame with grpc-status 13 and the assertion-route message",
            http == Some(200) && src == Some(GrpcStatusSource::TrailerFrame) && st == Some(13) && msg == E21_ASSERT_MSG,
            format!("{http:?} {st:?} {src:?} {msg}"),
        );
        c.add(CheckKind::GroundTruth, "the backend received nothing", requests_since(&env.fx.grpc.log, before).is_empty(), "");
        e21_catalog(&mut c, env, &o, "gateway.routing.grpc_web_untranslated_on_assertion_route");
        let ops = op_log(env, from, "e21-grpcweb-assert").await;
        let r = grpc_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

/// EXT-E21-GRPCWEB-RELABEL: a plain HTTP request that a request_transformer
/// labels with a content-type listing a gRPC-Web type, on a route whose OPA
/// instance owns a decision header. The client is not gRPC-Web, so v0.9.21
/// answers the JSON 415 at the end of the before_proxy pass (#7064).
fn e21_grpcweb_relabel(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = env.fx.echo.log.entries().len();
        let o = send(env, &http_ctx(env, "GET", &format!("http://{HTTP}/e21-grpcweb-relabel/echo"), None)).await;
        let body = crate::fixtures_policy::body_text(&o);
        c.status_in(&o, &[415]);
        let error = serde_json::from_str::<serde_json::Value>(body.trim())
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from));
        let media = header(&o, "content-type");
        c.add(
            CheckKind::GroundTruth,
            "the gateway's JSON relabel refusal: application/json, error = the assertion-route message",
            error.as_deref() == Some(E21_ASSERT_MSG) && media.iter().any(|m| m.starts_with("application/json")),
            format!("{media:?} {body}"),
        );
        c.add(CheckKind::GroundTruth, "the backend received nothing", requests_since(&env.fx.echo.log, before).is_empty(), "");
        e21_catalog(&mut c, env, &o, "gateway.routing.grpc_web_relabelled_on_assertion_route");
        let ops = op_log(env, from, "e21-grpcweb-relabel").await;
        let r = send(env, &http_ctx(env, "GET", &format!("http://{HTTP}/proto/http/echo"), None)).await;
        c.success(CheckKind::Recovery, &r);
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

/// A gRPC refusal in the rendering its wire gets: native gRPC as HTTP 200
/// Trailers-Only, gRPC-Web (HTTP/1.1 here) as HTTP 200 with one body trailer
/// frame (#7155), each carrying `code` and `message`.
fn e21_grpc_refusal(c: &mut Checks, o: &ExecutionOutput, web: bool, code: i32, message: &str) {
    if web {
        e21_trailer_only_body(c, o);
    } else {
        e21_native_trailers_only(c, o);
    }
    let (http, st, src, msg) = grpc_status(o);
    let (want, what) = if web {
        (GrpcStatusSource::TrailerFrame, "gRPC-Web: HTTP 200 with a body trailer frame")
    } else {
        (GrpcStatusSource::TrailersOnly, "native gRPC: HTTP 200 Trailers-Only")
    };
    c.add(
        CheckKind::GroundTruth,
        format!("{what}, grpc-status {code} and the gateway's message"),
        http == Some(200) && src == Some(want) && st == Some(code) && msg == message,
        format!("{http:?} {st:?} {src:?} {msg}"),
    );
}

/// A native gRPC Trailers-Only refusal completes cleanly with no DATA frames,
/// no separate HTTP trailers, and no framing or transport failure.
fn e21_native_trailers_only(c: &mut Checks, o: &ExecutionOutput) {
    let messages = o.record.stream.as_ref().map_or(0, |t| t.received_count);
    let transport = o.record.outcome.transport;
    let no_separate_trailers = o.record.response.as_ref().is_some_and(|r| r.trailers.is_empty() && !r.trailers_received);
    let empty_body = o.body.is_empty();
    let no_framing_error = o.session_facts.as_ref().is_none_or(|f| f.grpc_framing_error.is_none());
    c.add(
        CheckKind::GroundTruth,
        "the native gRPC Trailers-Only refusal completed cleanly with an empty body and no separate trailers",
        transport == TransportState::Completed && messages == 0 && empty_body && no_separate_trailers && no_framing_error,
        format!("messages={messages} empty_body={empty_body} no_separate_trailers={no_separate_trailers} transport={transport:?}"),
    );
}

/// A gRPC-Web refusal's body is exactly one trailer frame: it ended cleanly
/// at that frame, with no message before it and no transport failure.
fn e21_trailer_only_body(c: &mut Checks, o: &ExecutionOutput) {
    let web = o.session_facts.as_ref().and_then(|f| f.grpc_web.as_ref());
    let complete = web.is_some_and(|w| w.trailer_frame && w.body_complete);
    let messages = o.record.stream.as_ref().map_or(0, |t| t.received_count);
    let transport = o.record.outcome.transport;
    c.add(
        CheckKind::GroundTruth,
        "the gRPC-Web body is one complete trailer frame (no message, no framing or transport failure)",
        complete
            && messages == 0
            && transport == TransportState::Completed
            && o.session_facts.as_ref().is_none_or(|f| f.grpc_framing_error.is_none()),
        format!("{web:?} messages {messages} transport {transport:?}"),
    );
}

/// The same unary call as native gRPC or as gRPC-Web.
fn e21_call(env: &Env, url: &str, web: bool) -> ExecutionContext {
    if web {
        web_ctx(env, url, "Unary", GrpcMode::Unary, r#"{"message":"a"}"#, GrpcWire::GrpcWeb, HttpVersionPolicy::Auto)
    } else {
        grpc_ctx(env, url, "Unary", GrpcMode::Unary, &[r#"{"message":"a"}"#], None)
    }
}

/// EXT-E21-GRPC-ADMISSION: a native gRPC call on a route whose HTTP-only
/// admission policy (request_deduplication enforce_required) its gRPC view
/// omits: refused before any plugin runs, as HTTP 200 Trailers-Only
/// grpc-status 7 with the route-admission message. A gRPC-Web call is not
/// refused this way: its view keeps every HTTP plugin, and route admission
/// refuses gRPC-Web only for a gRPC-only gating plugin other than the exempt
/// grpc_method_router and grpc_deadline (no other built-in exists). The HTTP
/// plugin itself refuses it, in the gRPC-Web body trailer frame (#7155):
/// grpc-status 3 with request_deduplication's message. A trusted diagnosis
/// must not call that a route-admission refusal.
fn e21_grpc_admission(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = env.fx.grpc.log.entries().len();
        let url = format!("grpc://{HTTP}/e21-grpc-admission");
        let o = send(env, &e21_call(env, &url, false)).await;
        e21_grpc_refusal(&mut c, &o, false, 7, E21_ADMISSION_MSG);
        e21_catalog(&mut c, env, &o, "gateway.routing.protocol_not_permitted.grpc");
        let web = send(env, &e21_call(env, &url, true)).await;
        e21_grpc_refusal(&mut c, &web, true, 3, E21_DEDUP_MSG);
        if !env.trusted {
            c.absent_prefix(&web, "ferrum.token");
            c.absent_prefix(&web, "ferrum.outcome");
        }
        if env.trusted {
            let matched = crate::fixtures_policy::catalog_ids(&web);
            c.add(
                CheckKind::Diagnosis,
                "the gRPC-Web plugin refusal is not explained as a route-admission refusal",
                !matched.iter().any(|m| m.starts_with("gateway.routing.protocol_not_permitted")),
                format!("{matched:?}"),
            );
        }
        c.add(CheckKind::GroundTruth, "the backend received nothing", requests_since(&env.fx.grpc.log, before).is_empty(), "");
        let ops = op_log(env, from, "e21-grpc-admission").await;
        let r = grpc_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

/// EXT-E21-GRPC-BREAKER: native gRPC calls to an unbound backend behind a
/// breaker that opens on one connection failure. The breaker's refusal is
/// grpc-status 14 with the breaker message and `X-Gateway-Error:
/// circuit_breaker_open`: HTTP 200 Trailers-Only for native gRPC, then, while
/// the breaker is still open, a body trailer frame for gRPC-Web (#7155).
fn e21_grpc_breaker(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let url = format!("grpc://{HTTP}/e21-grpc-breaker");
        let mut last = None;
        let mut opened = false;
        for _ in 0..4 {
            let o = send(env, &e21_call(env, &url, false)).await;
            if !env.trusted {
                c.absent_prefix(&o, "ferrum.token");
                c.absent_prefix(&o, "ferrum.outcome");
            }
            let (_, st, _, msg) = grpc_status(&o);
            opened = st == Some(14) && msg == E21_BREAKER_MSG;
            last = Some(o);
            if opened {
                break;
            }
        }
        let o = last.expect("at least one call");
        c.add(CheckKind::GroundTruth, "the breaker opened within four calls", opened, outcome_line(&o));
        e21_grpc_refusal(&mut c, &o, false, 14, E21_BREAKER_MSG);
        let marker = header(&o, "x-gateway-error");
        c.add(
            CheckKind::GroundTruth,
            "native: X-Gateway-Error circuit_breaker_open",
            marker.iter().any(|m| m == "circuit_breaker_open"),
            format!("{marker:?}"),
        );
        e21_catalog(&mut c, env, &o, "gateway.admission.circuit_open.grpc");
        // The breaker stays open for 2 s: the gRPC-Web call meets it too.
        let web = send(env, &e21_call(env, &url, true)).await;
        e21_grpc_refusal(&mut c, &web, true, 14, E21_BREAKER_MSG);
        let marker = header(&web, "x-gateway-error");
        c.add(
            CheckKind::GroundTruth,
            "gRPC-Web: X-Gateway-Error circuit_breaker_open",
            marker.iter().any(|m| m == "circuit_breaker_open"),
            format!("{marker:?}"),
        );
        e21_catalog(&mut c, env, &web, "gateway.admission.circuit_open.grpc");
        // The connection failure that opened the breaker writes its own line
        // first; wait for the rejection's.
        let (ops, logged) = crate::fixtures_policy::op_log_field(
            &env.gateway,
            from,
            "e21-grpc-breaker",
            "/metadata/rejection_phase",
            &["circuit_breaker_open"],
        )
        .await;
        c.add(
            CheckKind::GroundTruth,
            "the operator log records the circuit_breaker_open rejection",
            logged,
            format!("{} lines", ops.len()),
        );
        let r = grpc_recovery(env, &mut c).await;
        Outcome { main: Some(web), recovery: Some(r), checks: c, operator_log: ops }
    })
}

/// EXT-E21-WS-RELAY: a WebSocket upgrade that the backend itself answers with
/// 503 and the body of the gateway's own WebSocket connection-ceiling
/// refusal. v0.9.21 relays it unchanged without X-Gateway-Error (#7414), so
/// a trusted diagnosis may not attribute it to the gateway: the catalog
/// outcome stays at unknown confidence with the relayed-backend alternative.
fn e21_ws_relay(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let body = r#"{"error":"Backend connection limit exceeded"}"#;
        let before = env.fx.echo.log.entries().len();
        let url = format!("ws://{HTTP}/e21-ws-relay/status/503?body={}", crate::fixtures_policy::enc(body));
        let o = send(env, &ws_ctx(env, &url, WsBootstrap::Http1Upgrade, &["x"], 1_000)).await;
        let (handshake, _, _) = ws_status(&o);
        c.add(
            CheckKind::GroundTruth,
            "the backend's 503 reached the client without X-Gateway-Error",
            handshake == Some(503) && header(&o, "x-gateway-error").is_empty(),
            format!("{handshake:?} {:?}", header(&o, "x-gateway-error")),
        );
        let reqs = requests_since(&env.fx.echo.log, before);
        let is_valid_ws_key = |raw: &str| {
            let b = raw.trim().as_bytes();
            b.len() == 24
                && &b[22..] == b"=="
                && b[..22].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
                && matches!(b[21], b'A' | b'Q' | b'g' | b'w')
        };
        let upgraded = reqs.iter().any(|(path, headers)| {
            let get_hdr = |name: &str| headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
            let route_path = path.split_once('?').map_or(path.as_str(), |(p, _)| p);
            route_path == "/status/503"
                && get_hdr("upgrade").is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
                && get_hdr("connection").is_some_and(|v| v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")))
                && get_hdr("sec-websocket-key").is_some_and(is_valid_ws_key)
        });
        c.add(CheckKind::GroundTruth, "the backend received the WebSocket upgrade on /status/503", upgraded, format!("{reqs:?}"));
        let raw = o.decoded_body.as_ref().unwrap_or(&o.body);
        c.add(
            CheckKind::GroundTruth,
            "the backend's body was relayed byte for byte",
            raw.as_ref() == body.as_bytes(),
            String::from_utf8_lossy(raw).into_owned(),
        );
        if env.trusted {
            // The relayed body is the gateway's own connection-ceiling text: the
            // catalog outcome is matched, but only as a candidate.
            let f = o.record.findings.iter().find(|f| f.code == "ferrum.outcome");
            let candidate = f.is_some_and(|f| {
                f.confidence == Confidence::Unknown && f.alternatives.iter().any(|a| a.contains("relayed its answer unchanged"))
            });
            let matched = crate::fixtures_policy::catalog_outcome(&o);
            c.add(
                CheckKind::Diagnosis,
                "protocol.ws.backend_connection_limit is only a candidate (unknown, relayed-backend alternative)",
                candidate && matched.as_deref() == Some("protocol.ws.backend_connection_limit"),
                format!("{matched:?} {:?}", codes(&o)),
            );
        }
        let r = send(env, &ws_ctx(env, &format!("ws://{HTTP}/ws?close_after=1"), WsBootstrap::Http1Upgrade, &["recover"], 3_000)).await;
        c.success(CheckKind::Recovery, &r);
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: vec![] }
    })
}

// ------------------------------------------------------------ recoveries ---

async fn grpc_recovery(env: &Env, c: &mut Checks) -> ExecutionOutput {
    let r = send(env, &grpc_ctx(env, &format!("grpc://{HTTP}"), "Unary", GrpcMode::Unary, &[r#"{"message":"recovered"}"#], None)).await;
    let (_, st, _, _) = grpc_status(&r);
    c.add(CheckKind::Recovery, "healthy gRPC route returns grpc-status 0", st == Some(0) && is_success(&r), outcome_line(&r));
    r
}

async fn udp_recovery(env: &Env, c: &mut Checks) -> ExecutionOutput {
    let r = send(env, &udp_ctx(env, "udp://127.0.0.1:18404", &["r0", "r1"], 600, None)).await;
    c.add(
        CheckKind::Recovery,
        "UDP echo through the gateway answers every datagram",
        previews(&r, Direction::Received, "datagram") == vec!["r0", "r1"],
        outcome_line(&r),
    );
    r
}

async fn tcp_recovery(env: &Env, c: &mut Checks) -> ExecutionOutput {
    let r = send(env, &tcp_ctx(env, "tcp://127.0.0.1:18408", TcpFraming::NewlineDelimited, &["ok"], false, 1)).await;
    c.add(CheckKind::Recovery, "TCP echo through the gateway", previews(&r, Direction::Received, "frame") == vec!["ok"], outcome_line(&r));
    r
}

// ----------------------------------------------------------- HTTP family ---

fn ctrl(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = env.fx.echo.log.count_requests();
        let o = send(env, &http_ctx(env, "GET", &format!("http://{HTTP}/proto/http/echo"), None)).await;
        c.success(CheckKind::Diagnosis, &o);
        c.absent_prefix(&o, "ferrum.token");
        c.add(CheckKind::GroundTruth, "backend received the request", env.fx.echo.log.count_requests() > before, "");
        let alt = header(&o, "alt-svc");
        c.add(
            CheckKind::GroundTruth,
            "gateway advertises its HTTP/3 listener (Alt-Svc h3=\":18443\")",
            alt.iter().any(|v| v.contains("h3=\":18443\"")),
            format!("{alt:?}"),
        );
        operator_status(&mut c, &op_log(env, from, "proto-http-echo").await, 200);
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: op_log(env, from, "proto-http-echo").await }
    })
}

fn proto001(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let url = format!("http://{HTTP}/proto/http/echo?keepalive=1");
        let first = send(env, &http_ctx(env, "GET", &url, Some(HttpVersionPolicy::Http1Only))).await;
        let o = send(env, &http_ctx(env, "GET", &url, Some(HttpVersionPolicy::Http1Only))).await;
        c.success(CheckKind::Diagnosis, &first);
        c.success(CheckKind::Diagnosis, &o);
        let conn = last(&o).and_then(|a| a.connection.clone());
        let first_conn = last(&first).and_then(|a| a.connection.clone());
        c.add(
            CheckKind::Diagnosis,
            "second request is recorded on a reused connection",
            conn.as_ref().map(|x| x.reused && x.prior_requests >= 1).unwrap_or(false),
            format!("{conn:?}"),
        );
        let connect = last(&o).and_then(|a| a.phase(Phase::Connect)).map(|p| p.status);
        let dns = last(&o).and_then(|a| a.phase(Phase::Dns)).map(|p| p.status);
        c.add(
            CheckKind::Diagnosis,
            "no fresh DNS/TCP timing is invented for the reused connection",
            !matches!(connect, Some(PhaseStatus::Completed)) && !matches!(dns, Some(PhaseStatus::Completed)),
            format!("connect={connect:?} dns={dns:?}"),
        );
        c.add(
            CheckKind::GroundTruth,
            "both requests used the same client socket (local address)",
            conn.as_ref().and_then(|x| x.local_address.clone()).is_some()
                && conn.as_ref().and_then(|x| x.local_address.clone()) == first_conn.as_ref().and_then(|x| x.local_address.clone()),
            format!("{:?} vs {:?}", first_conn.and_then(|x| x.local_address), conn.as_ref().and_then(|x| x.local_address.clone())),
        );
        let lines = op_log(env, from, "proto-http-echo").await;
        c.add(CheckKind::GroundTruth, "gateway logged both requests", lines.len() >= 2, format!("{} lines", lines.len()));
        Outcome { main: Some(o), recovery: Some(first), checks: c, operator_log: lines }
    })
}

fn proto002(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let trailers_of = |o: &ExecutionOutput| -> Vec<(String, String)> {
            o.record.response.as_ref().map(|r| r.trailers.iter().map(|h| (h.name.clone(), h.value.clone())).collect()).unwrap_or_default()
        };
        let h2_from = env.fx.h2_tls.log.entries().len();
        // Through the gateway: h2 over TLS on the client leg and on the upstream leg.
        let mut x = http_ctx(env, "GET", &format!("https://{HTTPS}/proto/h2/trailers"), Some(HttpVersionPolicy::Http2Only));
        x.spec.headers.push(KeyValue::new("te", "trailers"));
        let o = send(env, &x).await;
        c.success(CheckKind::Diagnosis, &o);
        let r = o.record.response.as_ref();
        c.add(
            CheckKind::Diagnosis,
            "response recorded as HTTP/2 over verified TLS (ALPN h2)",
            r.map(|r| r.http_version == "HTTP/2").unwrap_or(false)
                && tls_verified(&o)
                && last(&o).and_then(|a| a.connection.as_ref()).and_then(|x| x.tls.as_ref()).and_then(|t| t.alpn_negotiated.clone())
                    == Some("h2".into()),
            format!("{:?}", r.map(|r| &r.http_version)),
        );
        let got = trailers_of(&o);
        c.add(
            CheckKind::Diagnosis,
            "Anvil reports exactly the trailers that arrived (none are invented)",
            r.map(|r| r.trailers_received == !got.is_empty()).unwrap_or(false)
                && got.iter().all(|(n, v)| (n == "x-checksum" && v == "abc123") || (n == "x-fixture-complete" && v == "true")),
            format!("received={:?} trailers={got:?}", r.map(|r| r.trailers_received)),
        );
        c.add(
            CheckKind::GroundTruth,
            "the h2 backend produced the body and its trailers",
            requests_since(&env.fx.h2_tls.log, h2_from).iter().any(|(p, _)| p == "/trailers"),
            "",
        );
        let echo = send(env, &http_ctx(env, "GET", &format!("https://{HTTPS}/proto/h2/echo"), Some(HttpVersionPolicy::Http2Only))).await;
        let body = String::from_utf8_lossy(&echo.body).to_string();
        c.add(
            CheckKind::GroundTruth,
            "the gateway's upstream leg was HTTP/2 as well",
            body.contains(r#""version":"HTTP/2.0""#),
            body.chars().take(120).collect::<String>(),
        );
        operator_status(&mut c, &op_log(env, from, "proto002-h2-trailers").await, 200);
        // Positive control: directly against the backend, Anvil preserves both trailers.
        let d = send(env, &http_ctx(env, "GET", "https://127.0.0.1:19417/trailers", Some(HttpVersionPolicy::Http2Only))).await;
        let dt = trailers_of(&d);
        c.add(
            CheckKind::Recovery,
            "direct to the backend: trailers preserved after a complete body",
            is_success(&d)
                && d.record.response.as_ref().map(|r| r.trailers_received).unwrap_or(false)
                && dt.contains(&("x-checksum".into(), "abc123".into())),
            format!("{dt:?}"),
        );
        // Recorded observation (not a pass/fail criterion): does 0.9.5 relay plain-HTTP/2 trailers?
        c.add(
            CheckKind::GroundTruth,
            if got.is_empty() {
                "observed: this gateway did not relay the backend's plain-HTTP/2 response trailers"
            } else {
                "observed: this gateway relayed the backend's plain-HTTP/2 response trailers"
            },
            true,
            format!("through gateway: {got:?}; direct: {dt:?}"),
        );
        Outcome { main: Some(o), recovery: Some(d), checks: c, operator_log: op_log(env, from, "proto002-h2-trailers").await }
    })
}

fn proto005(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        // Stimulus: cleartext HTTP/2 (prior knowledge) against the gateway's TLS-only port.
        let o = send(env, &http_ctx(env, "GET", &format!("http://{HTTPS}/proto/http/echo"), Some(HttpVersionPolicy::H2c))).await;
        c.add(CheckKind::Diagnosis, "h2c against a TLS listener is not a response", o.record.response.is_none(), outcome_line(&o));
        c.not_success(&o);
        let tls_phase = last(&o).and_then(|a| a.phase(Phase::TlsHandshake)).map(|p| p.status);
        c.add(
            CheckKind::Diagnosis,
            "no TLS handshake is claimed for a cleartext attempt",
            matches!(tls_phase, None | Some(PhaseStatus::NotApplicable))
                && last(&o).and_then(|a| a.connection.as_ref()).map(|x| x.tls.is_none()).unwrap_or(true)
                && !codes(&o).iter().any(|x| x.starts_with("client.tls") || x.starts_with("tls.")),
            format!("tls phase {tls_phase:?}; {:?}", codes(&o)),
        );
        // The TLS listener answers the preface with a TLS alert and/or closes. Anvil's own h2
        // library rejecting those bytes is a protocol mismatch, not the server sending GOAWAY.
        c.has_any(
            &o,
            &[
                "exchange.protocol_error",
                "exchange.closed_before_response",
                "exchange.reset_before_response",
                "exchange.closed_before_request",
                "exchange.reset_before_request",
                "exchange.write_failed",
            ],
        );
        c.absent_prefix(&o, "exchange.h2_goaway");
        c.absent_prefix(&o, "ferrum.");
        // Recovery: h2c against the gateway's cleartext listener (which speaks h2c).
        let r = send(env, &http_ctx(env, "GET", &format!("http://{HTTP}/proto/http/echo"), Some(HttpVersionPolicy::H2c))).await;
        c.success(CheckKind::Recovery, &r);
        c.add(
            CheckKind::Recovery,
            "h2c exchange recorded as HTTP/2",
            r.record.response.as_ref().map(|x| x.http_version == "HTTP/2").unwrap_or(false),
            format!("{:?}", r.record.response.as_ref().map(|x| &x.http_version)),
        );
        let body = String::from_utf8_lossy(&r.body).to_string();
        c.add(
            CheckKind::GroundTruth,
            "the gateway's upstream leg stayed HTTP/1.1 (per-leg protocols differ)",
            body.contains("\"version\":\"HTTP/1.1\""),
            body.chars().take(200).collect::<String>(),
        );
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: vec![] }
    })
}

fn quic_phases_ok(c: &mut Checks, o: &ExecutionOutput) {
    let a = last(o);
    let conn = a.and_then(|a| a.connection.as_ref());
    c.add(
        CheckKind::Diagnosis,
        "negotiated h3 over QUIC (ALPN h3, verified)",
        conn.and_then(|x| x.protocol.clone()) == Some("h3".into())
            && conn.and_then(|x| x.tls.as_ref()).and_then(|t| t.alpn_negotiated.clone()) == Some("h3".into())
            && tls_verified(o),
        format!("{:?}", conn.map(|x| (&x.protocol, x.tls.as_ref().map(|t| &t.alpn_negotiated)))),
    );
    c.add(
        CheckKind::Diagnosis,
        "QUIC handshake measured; no TCP connect or TCP-TLS phase claimed",
        a.and_then(|a| a.phase(Phase::QuicHandshake)).map(|p| p.status) == Some(PhaseStatus::Completed)
            && a.and_then(|a| a.phase(Phase::Connect)).map(|p| p.status) == Some(PhaseStatus::NotApplicable)
            && a.and_then(|a| a.phase(Phase::TlsHandshake)).is_none(),
        format!("{:?}", a.map(|a| a.phases.iter().map(|p| (p.phase, p.status)).collect::<Vec<_>>())),
    );
}

fn proto006(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let before = env.fx.echo.log.count_requests();
        let o = send(env, &http_ctx(env, "GET", &format!("https://{HTTPS}/proto/h3/echo"), Some(HttpVersionPolicy::Http3Only))).await;
        c.success(CheckKind::Diagnosis, &o);
        c.add(CheckKind::Diagnosis, "single attempt (forced H3 never adds TCP)", o.record.attempts.len() == 1, "");
        quic_phases_ok(&mut c, &o);
        c.add(
            CheckKind::Diagnosis,
            "response recorded as HTTP/3",
            o.record.response.as_ref().map(|r| r.http_version == "HTTP/3").unwrap_or(false),
            "",
        );
        c.add(CheckKind::GroundTruth, "backend received the request relayed from QUIC", env.fx.echo.log.count_requests() > before, "");
        operator_status(&mut c, &op_log(env, from, "proto006-h3-echo").await, 200);
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: op_log(env, from, "proto006-h3-echo").await }
    })
}

fn h3_blocked_ctx(env: &Env, policy: HttpVersionPolicy) -> ExecutionContext {
    let mut x = http_ctx(env, "GET", &format!("https://{UDP_BLOCKED}/proto/h3/echo"), Some(policy));
    let mut t = fast();
    t.tls_handshake_ms = Some(Some(800));
    x.settings_layers.push(("scenario".into(), SettingsOverrides { timeouts: Some(t), ..Default::default() }));
    x
}

fn proto007(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let relay_before = env.fx.udp_blocked_path.connections();
        let o = send(env, &h3_blocked_ctx(env, HttpVersionPolicy::Http3Only)).await;
        c.add(
            CheckKind::Diagnosis,
            "forced H3 over a UDP-blocked path fails as a QUIC handshake timeout",
            failure_kind(&o) == Some(FailureKind::QuicHandshakeTimeout) && o.record.attempts.len() == 1,
            outcome_line(&o),
        );
        c.has(&o, "client.quic.handshake_timeout");
        c.add(CheckKind::Diagnosis, "no response is claimed", o.record.response.is_none(), "");
        c.absent_prefix(&o, "ferrum.");
        c.add(
            CheckKind::GroundTruth,
            "no silent TCP fallback: the TCP path to the gateway saw no connection",
            env.fx.udp_blocked_path.connections() == relay_before,
            format!("{} → {}", relay_before, env.fx.udp_blocked_path.connections()),
        );
        // Recovery: forced H3 on the path where UDP reaches the gateway.
        let r = send(env, &http_ctx(env, "GET", &format!("https://{HTTPS}/proto/h3/echo"), Some(HttpVersionPolicy::Http3Only))).await;
        c.success(CheckKind::Recovery, &r);
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: vec![] }
    })
}

fn proto008(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let relay_before = env.fx.udp_blocked_path.connections();
        let o = send(env, &h3_blocked_ctx(env, HttpVersionPolicy::Http3WithFallback)).await;
        c.success(CheckKind::Diagnosis, &o);
        let atts = &o.record.attempts;
        c.add(
            CheckKind::Diagnosis,
            "both attempts recorded: failed H3, then a protocol fallback",
            atts.len() == 2
                && atts[0].failure.as_ref().map(|f| f.kind) == Some(FailureKind::QuicHandshakeTimeout)
                && atts[1].reason == AttemptReason::ProtocolFallback { from: "h3".into() },
            format!("{:?}", atts.iter().map(|a| (&a.reason, a.failure.as_ref().map(|f| f.kind))).collect::<Vec<_>>()),
        );
        c.add(
            CheckKind::Diagnosis,
            "H3 is not claimed for the final response",
            o.record.response.as_ref().map(|r| r.http_version != "HTTP/3").unwrap_or(false),
            format!("{:?}", o.record.response.as_ref().map(|r| &r.http_version)),
        );
        c.has(&o, "client.h3.fallback_used");
        c.add(
            CheckKind::Diagnosis,
            "protocol_fallback warning",
            o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::ProtocolFallback),
            "",
        );
        c.add(
            CheckKind::GroundTruth,
            "the fallback travelled the TCP path to the gateway",
            env.fx.udp_blocked_path.connections() > relay_before,
            "",
        );
        operator_status(&mut c, &op_log(env, from, "proto006-h3-echo").await, 200);
        // Recovery / contrast: the same policy where UDP reaches the gateway uses H3 with no fallback.
        let r =
            send(env, &http_ctx(env, "GET", &format!("https://{HTTPS}/proto/h3/echo"), Some(HttpVersionPolicy::Http3WithFallback))).await;
        c.success(CheckKind::Recovery, &r);
        c.add(
            CheckKind::Recovery,
            "automatic policy uses H3 when the QUIC listener is reachable",
            r.record.attempts.len() == 1 && r.record.response.as_ref().map(|x| x.http_version == "HTTP/3").unwrap_or(false),
            format!("{} attempts", r.record.attempts.len()),
        );
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto006-h3-echo").await }
    })
}

// ------------------------------------------------------------- WebSocket ---

async fn ws_recovery(env: &Env, c: &mut Checks) -> ExecutionOutput {
    let r = send(env, &ws_ctx(env, &format!("ws://{HTTP}/ws?close_after=1"), WsBootstrap::Http1Upgrade, &["recover"], 3_000)).await;
    c.add(CheckKind::Recovery, "WebSocket echo through the gateway", is_success(&r), outcome_line(&r));
    r
}

fn proto009(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = bytes_received(&env.fx.ws.log);
        let o =
            send(env, &ws_ctx(env, &format!("ws://{HTTP}/ws?close_after=2"), WsBootstrap::Http1Upgrade, &["alpha", "beta"], 3_000)).await;
        let (hs, code, by) = ws_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "101 handshake, backend's Close 1000 relayed, closed by the peer",
            hs == Some(101) && code == Some(1000) && by == Some(ClosedBy::Peer),
            format!("{hs:?} {code:?} {by:?}"),
        );
        c.success(CheckKind::Diagnosis, &o);
        c.has(&o, "ws.closed_normally");
        c.add(
            CheckKind::Diagnosis,
            "a graceful close is not reported as a fault",
            !codes(&o).iter().any(|x| x.starts_with("exchange.") || x == "ws.closed_abnormally") && failure_kind(&o).is_none(),
            format!("{:?}", codes(&o)),
        );
        c.add(
            CheckKind::Diagnosis,
            "echoed messages kept in order",
            previews(&o, Direction::Received, "text") == vec!["alpha", "beta"],
            format!("{:?}", previews(&o, Direction::Received, "text")),
        );
        c.add(CheckKind::GroundTruth, "backend received both messages", bytes_received(&env.fx.ws.log) >= before + 9, "");
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: op_log(env, from, "proto012-ws-echo").await }
    })
}

fn proto009_client_close(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        // No close_after: the backend never closes; Anvil ends the session after its idle period.
        let o = send(env, &ws_ctx(env, &format!("ws://{HTTP}/ws"), WsBootstrap::Http1Upgrade, &["only"], 800)).await;
        let (_, code, by) = ws_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "Anvil closed the session (1000, closed_by client)",
            code == Some(1000) && by == Some(ClosedBy::Client),
            format!("{code:?} {by:?}"),
        );
        c.success(CheckKind::Diagnosis, &o);
        let f = o.record.findings.iter().find(|f| f.code == "ws.closed_normally");
        c.add(
            CheckKind::Diagnosis,
            "the close is not attributed to the peer",
            f.map(|f| !f.explanation.to_lowercase().contains("the peer closed")).unwrap_or(false),
            f.map(|f| f.explanation.clone()).unwrap_or_else(|| format!("{:?}", codes(&o))),
        );
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: vec![] }
    })
}

fn proto010(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let faults_from = env.fx.ws.log.entries().len();
        let o = send(env, &ws_ctx(env, &format!("ws://{HTTP}/ws?abnormal_after=1"), WsBootstrap::Http1Upgrade, &["only"], 3_000)).await;
        c.add(
            CheckKind::GroundTruth,
            "backend dropped the socket without a Close frame",
            fault_applied(&env.fx.ws.log, faults_from, "ws_abnormal_drop"),
            "",
        );
        let (_, code, by) = ws_status(&o);
        c.not_success(&o);
        c.add(
            CheckKind::Diagnosis,
            "not reported as a normal close",
            !codes(&o).contains(&"ws.closed_normally".to_string()),
            format!("{:?}", codes(&o)),
        );
        match code {
            Some(1006) | None => {
                c.add(
                    CheckKind::Diagnosis,
                    "1006 is a local designation (closed_by abnormal)",
                    by == Some(ClosedBy::Abnormal),
                    format!("{by:?}"),
                );
                c.has(&o, "ws.closed_abnormally");
                c.add(
                    CheckKind::Diagnosis,
                    "transport incomplete",
                    o.record.outcome.transport == TransportState::Incomplete,
                    format!("{:?}", o.record.outcome.transport),
                );
            }
            Some(other) => {
                // The gateway converted the backend's drop into its own Close frame.
                c.add(
                    CheckKind::Diagnosis,
                    format!("gateway-authored close {other} is recorded as a peer close, not a normal one"),
                    by == Some(ClosedBy::Peer) && other != 1000,
                    format!("{by:?}"),
                );
                c.has_any(&o, &["ws.closed_other", "ws.closed_policy"]);
                let f = o.record.findings.iter().find(|f| f.code == "ws.closed_other" || f.code == "ws.closed_policy");
                c.add(
                    CheckKind::Diagnosis,
                    "the close is not pinned on the backend application (the gateway may have authored it)",
                    f.map(|f| {
                        f.does_not_prove.iter().any(|d| d.contains("Which hop")) || f.alternatives.iter().any(|a| a.contains("gateway"))
                    })
                    .unwrap_or(false),
                    format!("{:?}", f.map(|f| (&f.alternatives, &f.does_not_prove))),
                );
            }
        }
        c.add(
            CheckKind::Diagnosis,
            "the message before the drop is kept",
            previews(&o, Direction::Received, "text") == vec!["only"],
            format!("{:?}", previews(&o, Direction::Received, "text")),
        );
        let r = ws_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto012-ws-echo").await }
    })
}

fn ws_h2_checks(c: &mut Checks, o: &ExecutionOutput, label: &str) {
    let a = last(o);
    let (hs, code, _) = ws_status(o);
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: extended CONNECT over h2, 200 bootstrap, normal close"),
        a.map(|a| a.method == "CONNECT").unwrap_or(false)
            && a.and_then(|a| a.connection.as_ref()).and_then(|x| x.protocol.clone()) == Some("h2".into())
            && hs == Some(200)
            && code == Some(1000),
        format!("{:?} {hs:?} {code:?}", a.map(|a| &a.method)),
    );
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: echo received"),
        previews(o, Direction::Received, "text") == vec!["over-h2"],
        format!("{:?}", previews(o, Direction::Received, "text")),
    );
    c.add(CheckKind::Diagnosis, format!("{label}: complete success"), is_success(o), outcome_line(o));
}

fn proto012(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = env.fx.ws.log.requests().len();
        let o = send(env, &ws_ctx(env, &format!("wss://{HTTPS}/ws?close_after=1"), WsBootstrap::Http2ExtendedConnect, &["over-h2"], 3_000))
            .await;
        ws_h2_checks(&mut c, &o, "h2 over TLS");
        c.add(CheckKind::Diagnosis, "TLS to the gateway verified", tls_verified(&o), "");
        let h2c =
            send(env, &ws_ctx(env, &format!("ws://{HTTP}/ws?close_after=1"), WsBootstrap::Http2ExtendedConnect, &["over-h2"], 3_000)).await;
        ws_h2_checks(&mut c, &h2c, "h2c");
        let reqs: Vec<(String, String)> = env.fx.ws.log.requests().into_iter().skip(before).collect();
        c.add(
            CheckKind::GroundTruth,
            "the gateway re-originated both sessions as HTTP/1.1 Upgrade (GET) to the backend",
            reqs.iter().filter(|(m, p)| m == "GET" && p.starts_with("/ws")).count() >= 2 && !reqs.iter().any(|(m, _)| m == "CONNECT"),
            format!("{reqs:?}"),
        );
        Outcome { main: Some(o), recovery: Some(h2c), checks: c, operator_log: op_log(env, from, "proto012-ws-echo").await }
    })
}

/// PROTO-013: WebSocket over HTTP/3 (RFC 9220) to the gateway's QUIC
/// listener. Anvil waits for the gateway's SETTINGS_ENABLE_CONNECT_PROTOCOL
/// before sending `:protocol = websocket`; the gateway bridges the session to
/// the backend as an HTTP/1.1 Upgrade.
fn proto013(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = env.fx.ws.log.requests().len();
        let o = send(env, &ws_ctx(env, &format!("wss://{HTTPS}/ws?close_after=1"), WsBootstrap::Http3ExtendedConnect, &["over-h3"], 3_000))
            .await;
        quic_phases_ok(&mut c, &o);
        let a = last(&o);
        let (hs, code, by) = ws_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "extended CONNECT over h3, 200 bootstrap, normal close relayed from the backend",
            a.map(|a| a.method == "CONNECT").unwrap_or(false) && hs == Some(200) && code == Some(1000) && by == Some(ClosedBy::Peer),
            format!("{:?} {hs:?} {code:?} {by:?}", a.map(|a| &a.method)),
        );
        c.add(
            CheckKind::Diagnosis,
            "the gateway's SETTINGS enabled extended CONNECT before anything was sent (RFC 9220 §3)",
            a.map(|a| a.phases.iter().any(|p| p.detail.as_deref().map(|d| d.contains("RFC 9220")).unwrap_or(false))).unwrap_or(false),
            "",
        );
        c.add(
            CheckKind::Diagnosis,
            "echo received",
            previews(&o, Direction::Received, "text") == vec!["over-h3"],
            format!("{:?}", previews(&o, Direction::Received, "text")),
        );
        c.add(CheckKind::Diagnosis, "complete success", is_success(&o), outcome_line(&o));
        c.absent_prefix(&o, "ferrum.token");
        let reqs: Vec<(String, String)> = env.fx.ws.log.requests().into_iter().skip(before).collect();
        c.add(
            CheckKind::GroundTruth,
            "the gateway re-originated the session to the backend as an HTTP/1.1 Upgrade (GET /ws)",
            reqs.iter().filter(|(m, p)| m == "GET" && p.starts_with("/ws")).count() == 1 && !reqs.iter().any(|(m, _)| m == "CONNECT"),
            format!("{reqs:?}"),
        );
        let ops = op_log(env, from, "proto012-ws-echo").await;
        c.add(
            CheckKind::GroundTruth,
            "the gateway's operator log records an RFC 9220 (HTTP/3) WebSocket upgrade",
            ops.iter().any(|l| l.contains("H3 WebSocket (RFC 9220)")),
            format!("{} lines", ops.len()),
        );
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: ops }
    })
}

/// PROTO-013 lookalike: the same session to a path that carries TCP but not
/// UDP. It must fail at the QUIC handshake and never fall back to another
/// bootstrap over TCP.
fn proto013_blocked(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let relay_before = env.fx.udp_blocked_path.connections();
        let backend_before = env.fx.ws.log.requests().len();
        let mut x =
            ws_ctx(env, &format!("wss://{UDP_BLOCKED}/ws?close_after=1"), WsBootstrap::Http3ExtendedConnect, &["never sent"], 3_000);
        let mut t = fast();
        t.tls_handshake_ms = Some(Some(800));
        x.settings_layers.push(("scenario".into(), SettingsOverrides { timeouts: Some(t), ..Default::default() }));
        let o = send(env, &x).await;
        c.add(
            CheckKind::Diagnosis,
            "fails as a QUIC handshake timeout in a single attempt, nothing dispatched",
            failure_kind(&o) == Some(FailureKind::QuicHandshakeTimeout)
                && o.record.attempts.len() == 1
                && o.record.outcome.dispatch == DispatchState::NotDispatched,
            outcome_line(&o),
        );
        c.has(&o, "client.quic.handshake_timeout");
        c.add(CheckKind::Diagnosis, "no session or response is claimed", o.record.stream.is_none() && o.record.response.is_none(), "");
        c.absent_prefix(&o, "ferrum.");
        c.add(
            CheckKind::GroundTruth,
            "no fallback: the TCP path saw no connection and the backend no session",
            env.fx.udp_blocked_path.connections() == relay_before && env.fx.ws.log.requests().len() == backend_before,
            format!("relay {} → {}", relay_before, env.fx.udp_blocked_path.connections()),
        );
        let r = send(env, &ws_ctx(env, &format!("wss://{HTTPS}/ws?close_after=1"), WsBootstrap::Http3ExtendedConnect, &["over-h3"], 3_000))
            .await;
        c.success(CheckKind::Recovery, &r);
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: vec![] }
    })
}

// --------------------------------------------- WebSocket permessage-deflate ---

/// The WebSocket echo backend, reached directly (the control).
const WS_BACKEND: &str = "127.0.0.1:19401";
const DEFLATE_OFFER: &str = "permessage-deflate; client_max_window_bits";

/// A WebSocket session that offers permessage-deflate (default parameters).
fn ws_deflate_ctx(env: &Env, url: &str, bootstrap: WsBootstrap, messages: &[&str]) -> ExecutionContext {
    let mut x = ws_ctx(env, url, bootstrap, messages, 3_000);
    if let Some(w) = x.spec.websocket.as_mut() {
        w.permessage_deflate = WsDeflateOffer { enabled: true, ..Default::default() };
    }
    x
}

fn ws_extensions(o: &ExecutionOutput) -> Option<&WsExtensions> {
    match &o.record.outcome.protocol_status {
        ProtocolStatus::WebSocket { extensions, .. } => extensions.as_ref(),
        _ => None,
    }
}

/// A backend negotiation record: `(offer received, answer given)`.
type Negotiation = (Option<String>, Option<String>);

/// What the deflate-capable backend saw since entry `from`: its negotiation
/// records, and each message's RSV1 flag.
fn backend_deflate_since(log: &anvil_fixtures::GroundTruthLog, from: usize) -> (Vec<Negotiation>, Vec<bool>) {
    let (mut negotiations, mut compressed) = (vec![], vec![]);
    for e in log.entries().into_iter().skip(from) {
        match e.event {
            GroundTruth::WsExtensions { offer, answer } => negotiations.push((offer, answer)),
            GroundTruth::WsMessage { compressed: c, .. } => compressed.push(c),
            _ => {}
        }
    }
    (negotiations, compressed)
}

/// A long, repetitive message: compressible if anything compressed it.
fn deflate_msg() -> String {
    "anvil offers permessage-deflate; ".repeat(40)
}

/// Anvil's side of an offer the gateway never answers: recorded as
/// "offered, not negotiated", an info finding, and an uncompressed session
/// that otherwise succeeds.
fn deflate_not_negotiated_checks(c: &mut Checks, o: &ExecutionOutput, label: &str, handshake: u16, messages: u64) {
    let (hs, code, by) = ws_status(o);
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: {handshake} bootstrap, backend's Close 1000 relayed, complete success"),
        hs == Some(handshake) && code == Some(1000) && by == Some(ClosedBy::Peer) && is_success(o),
        format!("{hs:?} {code:?} {by:?} {}", outcome_line(o)),
    );
    let e = ws_extensions(o);
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: the offer is recorded as offered, not negotiated (the answer named no extension)"),
        e.map(|e| e.negotiation == WsNegotiation::NotNegotiated && e.offered.as_deref() == Some(DEFLATE_OFFER) && e.answered.is_none())
            .unwrap_or(false),
        format!("{:?}", e.map(|e| (&e.negotiation, &e.offered, &e.answered))),
    );
    let t = e.and_then(|e| e.traffic.as_ref());
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: the session ran uncompressed both ways ({messages} message(s) each way, none with RSV1)"),
        t.map(|t| {
            t.sent.messages == messages
                && t.received.messages == messages
                && t.sent.compressed_messages == 0
                && t.received.compressed_messages == 0
                && t.sent.wire_bytes == t.sent.payload_bytes
        })
        .unwrap_or(false),
        format!("{t:?}"),
    );
    let f = o.record.findings.iter().find(|f| f.code == "ws.deflate_not_negotiated");
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: ws.deflate_not_negotiated is information that names no hop"),
        f.map(|f| f.severity == Severity::Info && f.scope == SourceScope::Unknown && f.confidence == Confidence::Confirmed)
            .unwrap_or(false),
        format!("{:?}", codes(o)),
    );
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: no refusal or compression-violation finding"),
        !codes(o)
            .iter()
            .any(|x| x == "ws.extension_answer_refused" || x == "ws.compressed_without_negotiation" || x == "ws.decompression_failed"),
        format!("{:?}", codes(o)),
    );
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: echoes intact"),
        previews(o, Direction::Received, "text").len() as u64 == messages
            && previews(o, Direction::Received, "text").iter().all(|p| deflate_msg().starts_with(p.as_str())),
        format!("{} previews", previews(o, Direction::Received, "text").len()),
    );
    c.absent_prefix(o, "ferrum.token");
}

/// Ground truth: the gateway's backend handshake carried no
/// `Sec-WebSocket-Extensions`, so the deflate-capable backend answered none
/// and received only uncompressed messages.
fn backend_saw_no_offer(c: &mut Checks, env: &Env, from: usize, label: &str, messages: usize) {
    let (negotiations, compressed) = backend_deflate_since(&env.fx.ws.log, from);
    c.add(
        CheckKind::GroundTruth,
        format!("{label}: no Sec-WebSocket-Extensions reached the (deflate-capable) backend, which answered none"),
        negotiations.len() == 1 && negotiations.iter().all(|(o, a)| o.is_none() && a.is_none()),
        format!("{negotiations:?}"),
    );
    let reqs = requests_since(&env.fx.ws.log, from);
    c.add(
        CheckKind::GroundTruth,
        format!("{label}: the backend's upgrade request has no Sec-WebSocket-Extensions header"),
        reqs.len() == 1 && reqs.iter().all(|(_, h)| hdr(h, "sec-websocket-extensions").is_none()),
        format!("{:?}", reqs.iter().map(|(p, _)| p).collect::<Vec<_>>()),
    );
    c.add(
        CheckKind::GroundTruth,
        format!("{label}: the backend received {messages} uncompressed message(s)"),
        compressed.len() == messages && compressed.iter().all(|c| !c),
        format!("{compressed:?}"),
    );
}

/// Control: the same backend, reached directly, negotiates and compresses.
async fn deflate_direct_control(env: &Env, c: &mut Checks) -> ExecutionOutput {
    let msg = deflate_msg();
    let from = env.fx.ws.log.entries().len();
    let d = send(env, &ws_deflate_ctx(env, &format!("ws://{WS_BACKEND}/ws?pmd=accept&close_after=1"), WsBootstrap::Http1Upgrade, &[&msg]))
        .await;
    let e = ws_extensions(&d);
    let (negotiations, compressed) = backend_deflate_since(&env.fx.ws.log, from);
    c.add(
        CheckKind::Recovery,
        "control: the same backend, reached directly, negotiates permessage-deflate and both sides compress",
        is_success(&d)
            && e.map(|e| e.negotiation == WsNegotiation::Negotiated).unwrap_or(false)
            && e.and_then(|e| e.traffic.as_ref())
                .map(|t| t.sent.compressed_messages == 1 && t.received.compressed_messages == 1)
                .unwrap_or(false)
            && negotiations
                .first()
                .map(|(o, a)| o.as_deref() == Some(DEFLATE_OFFER) && a.as_deref() == Some("permessage-deflate"))
                .unwrap_or(false)
            && compressed == vec![true],
        format!("{} {:?} {negotiations:?} {compressed:?}", outcome_line(&d), e.map(|e| &e.negotiation)),
    );
    d
}

/// WS-DEFLATE-001: Anvil offers permessage-deflate through the gateway
/// (HTTP/1.1 Upgrade). Ferrum Edge strips the offer before its backend
/// handshake and never answers one (0.9.5/0.9.7 `src/proxy/mod.rs`
/// `is_websocket_backend_strip_header`, `WEBSOCKET_TRANSPORT_MANAGED_RESPONSE_HEADERS`).
fn ws_deflate_h1(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let msg = deflate_msg();
        let before = env.fx.ws.log.entries().len();
        let o =
            send(env, &ws_deflate_ctx(env, &format!("ws://{HTTP}/ws?pmd=accept&close_after=2"), WsBootstrap::Http1Upgrade, &[&msg, &msg]))
                .await;
        deflate_not_negotiated_checks(&mut c, &o, "HTTP/1.1", 101, 2);
        backend_saw_no_offer(&mut c, env, before, "HTTP/1.1", 2);
        let d = deflate_direct_control(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(d), checks: c, operator_log: op_log(env, from, "proto012-ws-echo").await }
    })
}

/// WS-DEFLATE-002: the same over RFC 8441 extended CONNECT, h2 over TLS
/// and h2c. The gateway re-originates the session as an HTTP/1.1 Upgrade.
fn ws_deflate_h2(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let msg = deflate_msg();
        let before = env.fx.ws.log.entries().len();
        let o = send(
            env,
            &ws_deflate_ctx(env, &format!("wss://{HTTPS}/ws?pmd=accept&close_after=1"), WsBootstrap::Http2ExtendedConnect, &[&msg]),
        )
        .await;
        deflate_not_negotiated_checks(&mut c, &o, "h2 over TLS", 200, 1);
        c.add(CheckKind::Diagnosis, "h2 over TLS: TLS to the gateway verified", tls_verified(&o), "");
        backend_saw_no_offer(&mut c, env, before, "h2 over TLS", 1);
        let before = env.fx.ws.log.entries().len();
        let h2c = send(
            env,
            &ws_deflate_ctx(env, &format!("ws://{HTTP}/ws?pmd=accept&close_after=1"), WsBootstrap::Http2ExtendedConnect, &[&msg]),
        )
        .await;
        deflate_not_negotiated_checks(&mut c, &h2c, "h2c", 200, 1);
        backend_saw_no_offer(&mut c, env, before, "h2c", 1);
        Outcome { main: Some(o), recovery: Some(h2c), checks: c, operator_log: op_log(env, from, "proto012-ws-echo").await }
    })
}

/// WS-DEFLATE-003: the same over RFC 9220 (HTTP/3) to the gateway's QUIC
/// listener (0.9.5/0.9.7 `src/http3/websocket.rs` strips the offer too).
fn ws_deflate_h3(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let msg = deflate_msg();
        let before = env.fx.ws.log.entries().len();
        let o = send(
            env,
            &ws_deflate_ctx(env, &format!("wss://{HTTPS}/ws?pmd=accept&close_after=1"), WsBootstrap::Http3ExtendedConnect, &[&msg]),
        )
        .await;
        quic_phases_ok(&mut c, &o);
        deflate_not_negotiated_checks(&mut c, &o, "HTTP/3", 200, 1);
        backend_saw_no_offer(&mut c, env, before, "HTTP/3", 1);
        let ops = op_log(env, from, "proto012-ws-echo").await;
        c.add(
            CheckKind::GroundTruth,
            "the gateway's operator log records an RFC 9220 (HTTP/3) WebSocket upgrade",
            ops.iter().any(|l| l.contains("H3 WebSocket (RFC 9220)")),
            format!("{} lines", ops.len()),
        );
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: ops }
    })
}

/// WS-DEFLATE-lookalike: a backend that compresses its reply although
/// nothing was negotiated with it. The gateway's WebSocket bridge cannot
/// decode it and ends the session itself; Anvil never receives a compressed
/// frame, so it must not report the peer's compression violation — only a
/// session the peer (the gateway) ended.
fn ws_deflate_lookalike(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = env.fx.ws.log.entries().len();
        let o = send(env, &ws_deflate_ctx(env, &format!("ws://{HTTP}/ws?pmd=unnegotiated"), WsBootstrap::Http1Upgrade, &[&deflate_msg()]))
            .await;
        c.add(
            CheckKind::GroundTruth,
            "the backend compressed its reply without any negotiation",
            env.fx
                .ws
                .log
                .entries()
                .into_iter()
                .skip(before)
                .any(|e| e.event == GroundTruth::FaultApplied { fault: "ws_compressed_without_negotiation".into() }),
            "",
        );
        let e = ws_extensions(&o);
        c.add(
            CheckKind::Diagnosis,
            "Anvil received no compressed frame and claims no compression violation",
            e.and_then(|e| e.traffic.as_ref()).map(|t| t.received.compressed_messages == 0).unwrap_or(false)
                && e.map(|e| e.violation.is_none()).unwrap_or(false)
                && !codes(&o).iter().any(|x| x == "ws.compressed_without_negotiation" || x == "ws.decompression_failed"),
            format!("{:?} {:?}", e.and_then(|e| e.traffic.as_ref()), codes(&o)),
        );
        c.not_success(&o);
        let (_, code, by) = ws_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "the session end is the peer's (the gateway's close or drop), not a fault Anvil caused",
            matches!(by, Some(ClosedBy::Peer) | Some(ClosedBy::Abnormal)),
            format!("{code:?} {by:?}"),
        );
        c.has_any(&o, &["ws.closed_other", "ws.closed_abnormally", "ws.closed_policy"]);
        c.add(
            CheckKind::Diagnosis,
            "the close is not pinned on the backend application (the gateway may have authored it)",
            o.record.findings.iter().filter(|f| f.code.starts_with("ws.closed_")).all(|f| {
                f.does_not_prove.iter().any(|d| d.contains("Which hop") || d.contains("peer chose"))
                    || f.alternatives.iter().any(|a| a.contains("gateway") || a.contains("intermediary"))
            }),
            format!("{:?}", codes(&o)),
        );
        let r = ws_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto012-ws-echo").await }
    })
}

// ------------------------------------------------------------------ gRPC ---

fn proto014(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let grpc_from = env.fx.grpc.log.entries().len();
        let o = send(env, &grpc_ctx(env, &format!("grpc://{HTTP}"), "Unary", GrpcMode::Unary, &[r#"{"message":"x","failWith":5}"#], None))
            .await;
        let (http, st, src, msg) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "HTTP 200 carrying grpc-status 5 in trailers",
            http == Some(200) && st == Some(5) && src == Some(GrpcStatusSource::Trailers),
            format!("{http:?} {st:?} {src:?} {msg}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "transport completed, RPC failed (independent dimensions)",
            o.record.outcome.transport == TransportState::Completed && o.record.outcome.application == ApplicationState::Failure,
            outcome_line(&o),
        );
        c.has(&o, "app.grpc_status");
        c.absent_prefix(&o, "ferrum.token");
        c.add(
            CheckKind::GroundTruth,
            "the backend itself returned the status",
            requests_since(&env.fx.grpc.log, grpc_from).iter().any(|(p, _)| p == "/anvil.lab.v1.Echo/Unary"),
            "",
        );
        operator_status(&mut c, &op_log(env, from, "proto014-grpc").await, 200);
        let r = grpc_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto014-grpc").await }
    })
}

fn proto014_down(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let o =
            send(env, &grpc_ctx(env, &format!("grpc://{HTTP}/grpc-down"), "Unary", GrpcMode::Unary, &[r#"{"message":"x"}"#], None)).await;
        let (http, st, src, msg) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "HTTP 200 trailers-only with grpc-status 14 (UNAVAILABLE)",
            http == Some(200) && st == Some(14) && src == Some(GrpcStatusSource::TrailersOnly),
            format!("{http:?} {st:?} {src:?} {msg}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "not an RPC success despite HTTP 200",
            o.record.outcome.application == ApplicationState::Failure,
            outcome_line(&o),
        );
        c.has(&o, "app.grpc_status");
        c.absent_prefix(&o, "ferrum.token");
        c.absent_prefix(&o, "client.connect");
        c.no_confirmed_claim(&o, "refused");
        let f = o.record.findings.iter().find(|f| f.code == "app.grpc_status");
        c.add(
            CheckKind::Diagnosis,
            "the origin of a trailers-only status is left open",
            f.map(|f| f.does_not_prove.iter().any(|d| d.contains("Which component"))).unwrap_or(false),
            "",
        );
        let ops = op_log_class(env, from, "proto014-grpc-down", &["connection_refused", "connection_pool_error", "request_error"]).await;
        c.operator_class(&ops, "proto014-grpc-down", &["connection_refused", "connection_pool_error", "request_error"]);
        let r = grpc_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

fn proto015(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let faults_from = env.fx.grpc.log.entries().len();
        let msg = format!(r#"{{"message":"hi","failWith":{}}}"#, anvil_fixtures::grpc::ABORT_WITHOUT_STATUS);
        let o = send(env, &grpc_ctx(env, &format!("grpc://{HTTP}"), "Unary", GrpcMode::Unary, &[&msg], None)).await;
        c.add(
            CheckKind::GroundTruth,
            "backend reset the stream before any grpc-status",
            fault_applied(&env.fx.grpc.log, faults_from, "grpc_abort_before_status"),
            "",
        );
        let (http, st, src, _) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "no terminal status: recorded as missing",
            st.is_none() && src == Some(GrpcStatusSource::Missing),
            format!("{http:?} {st:?} {src:?}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "incomplete transport; the RPC is never a success",
            o.record.outcome.transport == TransportState::Incomplete && o.record.outcome.application != ApplicationState::Success,
            outcome_line(&o),
        );
        c.has(&o, "app.grpc_status_missing");
        c.absent_prefix(&o, "ferrum.token");
        let r = grpc_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto014-grpc").await }
    })
}

fn proto016(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let grpc_from = env.fx.grpc.log.entries().len();
        let url = format!("grpc://{HTTP}");
        let mut check = |label: &str, o: &ExecutionOutput, want: Vec<&str>| {
            let got = previews(o, Direction::Received, "grpc_message");
            c.add(
                CheckKind::Diagnosis,
                format!("{label}: grpc-status 0 and message boundaries"),
                grpc_status(o).1 == Some(0) && is_success(o) && got == want,
                format!("{got:?} / {}", outcome_line(o)),
            );
        };
        let unary = send(env, &grpc_ctx(env, &url, "Unary", GrpcMode::Unary, &[r#"{"message":"one"}"#], None)).await;
        check("unary", &unary, vec![r#"{"message":"one"}"#]);
        let server =
            send(env, &grpc_ctx(env, &url, "ServerStream", GrpcMode::ServerStreaming, &[r#"{"message":"s","count":3}"#], None)).await;
        check("server streaming", &server, vec![r#"{"message":"s"}"#, r#"{"message":"s","index":1}"#, r#"{"message":"s","index":2}"#]);
        let client = send(
            env,
            &grpc_ctx(
                env,
                &url,
                "ClientStream",
                GrpcMode::ClientStreaming,
                &[r#"{"message":"a"}"#, r#"{"message":"b"}"#, r#"{"message":"c"}"#],
                None,
            ),
        )
        .await;
        check("client streaming", &client, vec![r#"{"message":"3 messages; last=c","index":3}"#]);
        let bidi =
            send(env, &grpc_ctx(env, &url, "Bidi", GrpcMode::Bidirectional, &[r#"{"message":"x"}"#, r#"{"message":"y"}"#], None)).await;
        check("bidirectional", &bidi, vec![r#"{"message":"x"}"#, r#"{"message":"y","index":1}"#]);
        let tls = send(env, &grpc_ctx(env, &format!("grpcs://{HTTPS}"), "Unary", GrpcMode::Unary, &[r#"{"message":"tls"}"#], None)).await;
        check("unary over TLS (grpcs, ALPN h2)", &tls, vec![r#"{"message":"tls"}"#]);
        c.add(CheckKind::Diagnosis, "grpcs leg verified", tls_verified(&tls), "");
        let paths: Vec<String> = requests_since(&env.fx.grpc.log, grpc_from).into_iter().map(|(p, _)| p).collect();
        c.add(
            CheckKind::GroundTruth,
            "backend saw all four call modes",
            ["Unary", "ServerStream", "ClientStream", "Bidi"].iter().all(|m| paths.contains(&format!("/anvil.lab.v1.Echo/{m}"))),
            format!("{paths:?}"),
        );
        Outcome { main: Some(bidi), recovery: Some(server), checks: c, operator_log: op_log(env, from, "proto014-grpc").await }
    })
}

fn proto016_deadline(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let o = send(
            env,
            &grpc_ctx(
                env,
                &format!("grpc://{HTTP}"),
                "ServerStream",
                GrpcMode::ServerStreaming,
                &[r#"{"message":"slow","count":1000}"#],
                Some(300),
            ),
        )
        .await;
        // Both ends enforce the same 300 ms budget and race: either Anvil's local deadline
        // fires, or the gateway's (after DATA it resets the stream with no trailers). Neither
        // path may produce a DEADLINE_EXCEEDED that was not received.
        let f = last(&o).and_then(|a| a.failure.clone());
        let local = f.as_ref().map(|f| f.kind == FailureKind::TotalTimeout && f.deadline_ms == Some(300)).unwrap_or(false);
        let gateway_reset = f.as_ref().map(|f| f.kind == FailureKind::H2StreamReset).unwrap_or(false);
        c.add(
            CheckKind::Diagnosis,
            "the call ended at the 300 ms deadline (Anvil's local deadline, or the gateway's stream reset)",
            local || gateway_reset,
            format!("{f:?}"),
        );
        c.add(
            CheckKind::GroundTruth,
            if local {
                "observed: Anvil's local deadline fired first"
            } else {
                "observed: the gateway enforced grpc-timeout first (RST_STREAM after DATA)"
            },
            true,
            "",
        );
        let (_, st, src, _) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "no DEADLINE_EXCEEDED is invented; the status is missing",
            st.is_none() && src == Some(GrpcStatusSource::Missing),
            format!("{st:?} {src:?}"),
        );
        c.has(&o, "app.grpc_status_missing");
        let n = o.record.stream.as_ref().map(|s| s.received_count).unwrap_or(0);
        c.add(CheckKind::Diagnosis, "messages before the deadline are kept", n > 0 && n < 1000, format!("{n}"));
        c.add(CheckKind::Diagnosis, "incomplete, not success", o.record.outcome.transport == TransportState::Incomplete, outcome_line(&o));
        let hdrs = env.fx.grpc.log.last_request_headers().unwrap_or_default();
        c.add(
            CheckKind::GroundTruth,
            "the gateway forwarded the caller's grpc-timeout to the backend",
            hdrs.iter().any(|(n, _)| n == "grpc-timeout"),
            format!("{:?}", hdrs.iter().filter(|(n, _)| n.starts_with("grpc")).collect::<Vec<_>>()),
        );
        let r = grpc_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto014-grpc").await }
    })
}

fn up010_grpc(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = env.fx.grpc_slow.log.count_requests();
        let o =
            send(env, &grpc_ctx(env, &format!("grpc://{HTTP}/grpc-slow"), "Unary", GrpcMode::Unary, &[r#"{"message":"x"}"#], None)).await;
        let (http, st, src, msg) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "HTTP 200 trailers-only grpc-status 4 (DEADLINE_EXCEEDED) from the gateway's backend timeout",
            http == Some(200) && st == Some(4) && src == Some(GrpcStatusSource::TrailersOnly),
            format!("{http:?} {st:?} {src:?} {msg}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "no local deadline fired (Anvil sent none)",
            failure_kind(&o).is_none(),
            format!("{:?}", failure_kind(&o)),
        );
        c.has(&o, "app.grpc_status");
        c.add(CheckKind::Diagnosis, "RPC failure", o.record.outcome.application == ApplicationState::Failure, outcome_line(&o));
        c.absent_prefix(&o, "ferrum.token");
        c.add(
            CheckKind::GroundTruth,
            "the backend accepted the call and held its headers",
            env.fx.grpc_slow.log.count_requests() > before,
            "",
        );
        let ops = op_log_class(env, from, "proto016-grpc-slow", &["read_write_timeout"]).await;
        c.operator_class(&ops, "proto016-grpc-slow", &["read_write_timeout"]);
        let r = grpc_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

// --------------------------------------------------------- gRPC over HTTP/3 ---

fn grpc_messages(o: &ExecutionOutput) -> Vec<String> {
    previews(o, Direction::Received, "grpc_message")
}

/// Requests (path, headers) a fixture received since entry `from`.
fn requests_since(log: &anvil_fixtures::GroundTruthLog, from: usize) -> Vec<(String, Vec<(String, String)>)> {
    log.entries()
        .into_iter()
        .skip(from)
        .filter_map(|e| match e.event {
            GroundTruth::RequestReceived { path, headers, .. } => Some((path, headers)),
            _ => None,
        })
        .collect()
}

fn hdr<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn h3_grpc(env: &Env, method: &str, mode: GrpcMode, messages: &[&str], policy: HttpVersionPolicy) -> ExecutionContext {
    grpc_wire_ctx(env, &format!("grpcs://{HTTPS}"), method, mode, messages, GrpcWire::Grpc, Some(policy))
}

/// PROTO-016 over HTTP/3: native gRPC to the gateway's QUIC listener, which
/// bridges the call to the h2c gRPC backend. All four call modes.
fn proto016_h3(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let before = env.fx.grpc.log.entries().len();
        let mut check = |label: &str, o: &ExecutionOutput, want: Vec<&str>| {
            c.add(
                CheckKind::Diagnosis,
                format!("{label} over HTTP/3: grpc-status 0 from HTTP/3 trailers, exact message boundaries, one attempt"),
                grpc_status(o).1 == Some(0)
                    && grpc_status(o).2 == Some(GrpcStatusSource::Trailers)
                    && o.record.response.as_ref().map(|r| r.trailers_received && r.http_version == "HTTP/3").unwrap_or(false)
                    && is_success(o)
                    && o.record.attempts.len() == 1
                    && grpc_messages(o) == want,
                format!("{:?} / {}", grpc_messages(o), outcome_line(o)),
            );
        };
        let unary = send(env, &h3_grpc(env, "Unary", GrpcMode::Unary, &[r#"{"message":"q1"}"#], HttpVersionPolicy::Http3Only)).await;
        check("unary", &unary, vec![r#"{"message":"q1"}"#]);
        let server = send(
            env,
            &h3_grpc(env, "ServerStream", GrpcMode::ServerStreaming, &[r#"{"message":"s","count":3}"#], HttpVersionPolicy::Http3Only),
        )
        .await;
        check("server streaming", &server, vec![r#"{"message":"s"}"#, r#"{"message":"s","index":1}"#, r#"{"message":"s","index":2}"#]);
        let client = send(
            env,
            &h3_grpc(
                env,
                "ClientStream",
                GrpcMode::ClientStreaming,
                &[r#"{"message":"a"}"#, r#"{"message":"b"}"#, r#"{"message":"c"}"#],
                HttpVersionPolicy::Http3Only,
            ),
        )
        .await;
        check("client streaming", &client, vec![r#"{"message":"3 messages; last=c","index":3}"#]);
        let bidi = send(
            env,
            &h3_grpc(env, "Bidi", GrpcMode::Bidirectional, &[r#"{"message":"x"}"#, r#"{"message":"y"}"#], HttpVersionPolicy::Http3Only),
        )
        .await;
        check("bidirectional", &bidi, vec![r#"{"message":"x"}"#, r#"{"message":"y","index":1}"#]);
        quic_phases_ok(&mut c, &bidi);
        c.absent_prefix(&bidi, "ferrum.token");
        let reqs = requests_since(&env.fx.grpc.log, before);
        c.add(
            CheckKind::GroundTruth,
            "the backend received all four calls as native gRPC (the gateway bridged HTTP/3 to its h2c leg)",
            ["Unary", "ServerStream", "ClientStream", "Bidi"].iter().all(|m| {
                reqs.iter().any(|(p, h)| *p == format!("/anvil.lab.v1.Echo/{m}") && hdr(h, "content-type") == Some("application/grpc"))
            }),
            format!("{:?}", reqs.iter().map(|(p, h)| (p, hdr(h, "content-type"))).collect::<Vec<_>>()),
        );
        let ops = op_log_settled(env, from, "proto014-grpc", 4).await;
        operator_status(&mut c, &ops, 200);
        let targets: Vec<String> = ops
            .iter()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| v.get("backend_target").and_then(|t| t.as_str()).map(|s| s.to_string()))
            .collect();
        c.add(
            CheckKind::GroundTruth,
            "the gateway's operator log shows the cleartext (h2c) backend leg for the HTTP/3 calls",
            targets.len() >= 4 && targets.iter().all(|t| t.starts_with("http://127.0.0.1:19402/anvil.lab.v1.Echo/")),
            format!("{targets:?}"),
        );
        Outcome { main: Some(bidi), recovery: Some(unary), checks: c, operator_log: ops }
    })
}

/// PROTO-014 over HTTP/3: HTTP 200 with an application error status in the
/// HTTP/3 trailers is an RPC failure, not a success.
fn proto014_h3(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let o =
            send(env, &h3_grpc(env, "Unary", GrpcMode::Unary, &[r#"{"message":"x","failWith":5}"#], HttpVersionPolicy::Http3Only)).await;
        let (http, st, src, msg) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "HTTP 200 over HTTP/3 carrying grpc-status 5 in trailers",
            http == Some(200) && st == Some(5) && src == Some(GrpcStatusSource::Trailers),
            format!("{http:?} {st:?} {src:?} {msg}"),
        );
        quic_phases_ok(&mut c, &o);
        c.add(
            CheckKind::Diagnosis,
            "transport completed, RPC failed (independent dimensions)",
            o.record.outcome.transport == TransportState::Completed && o.record.outcome.application == ApplicationState::Failure,
            outcome_line(&o),
        );
        c.has(&o, "app.grpc_status");
        c.absent_prefix(&o, "ferrum.token");
        operator_status(&mut c, &op_log(env, from, "proto014-grpc").await, 200);
        let r = send(env, &h3_grpc(env, "Unary", GrpcMode::Unary, &[r#"{"message":"ok"}"#], HttpVersionPolicy::Http3Only)).await;
        c.add(
            CheckKind::Recovery,
            "the same call without failWith succeeds over HTTP/3",
            grpc_status(&r).1 == Some(0) && is_success(&r),
            outcome_line(&r),
        );
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto014-grpc").await }
    })
}

/// PROTO-014-down over HTTP/3: the gateway's own answer for a backend that is
/// down arrives as a trailers-only HTTP/3 response (status in the headers).
fn proto014_h3_down(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let o = send(
            env,
            &grpc_wire_ctx(
                env,
                &format!("grpcs://{HTTPS}/grpc-down"),
                "Unary",
                GrpcMode::Unary,
                &[r#"{"message":"x"}"#],
                GrpcWire::Grpc,
                Some(HttpVersionPolicy::Http3Only),
            ),
        )
        .await;
        let (http, st, src, msg) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "HTTP 200 over HTTP/3, trailers-only grpc-status 14 (UNAVAILABLE)",
            http == Some(200) && st == Some(14) && src == Some(GrpcStatusSource::TrailersOnly),
            format!("{http:?} {st:?} {src:?} {msg}"),
        );
        quic_phases_ok(&mut c, &o);
        c.add(
            CheckKind::Diagnosis,
            "an RPC failure, not a missing status; no HTTP/3 trailers are claimed",
            o.record.outcome.application == ApplicationState::Failure
                && o.record.response.as_ref().map(|r| !r.trailers_received).unwrap_or(false)
                && !codes(&o).contains(&"app.grpc_status_missing".to_string()),
            outcome_line(&o),
        );
        c.has(&o, "app.grpc_status");
        let f = o.record.findings.iter().find(|f| f.code == "app.grpc_status");
        c.add(
            CheckKind::Diagnosis,
            "the origin of a trailers-only status is left open; no client-leg connect claim",
            f.map(|f| f.does_not_prove.iter().any(|d| d.contains("Which component"))).unwrap_or(false)
                && !codes(&o).iter().any(|x| x.starts_with("client.connect")),
            "",
        );
        c.absent_prefix(&o, "ferrum.token");
        let ops = op_log_class(env, from, "proto014-grpc-down", &["connection_refused", "connection_pool_error", "request_error"]).await;
        c.operator_class(&ops, "proto014-grpc-down", &["connection_refused", "connection_pool_error", "request_error"]);
        let r = send(env, &h3_grpc(env, "Unary", GrpcMode::Unary, &[r#"{"message":"ok"}"#], HttpVersionPolicy::Http3Only)).await;
        c.add(
            CheckKind::Recovery,
            "the healthy route answers grpc-status 0 over HTTP/3",
            grpc_status(&r).1 == Some(0) && is_success(&r),
            outcome_line(&r),
        );
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

fn h3_grpc_blocked(env: &Env, policy: HttpVersionPolicy) -> ExecutionContext {
    let mut x = grpc_wire_ctx(
        env,
        &format!("grpcs://{UDP_BLOCKED}"),
        "Unary",
        GrpcMode::Unary,
        &[r#"{"message":"b"}"#],
        GrpcWire::Grpc,
        Some(policy),
    );
    let mut t = fast();
    t.tls_handshake_ms = Some(Some(800));
    x.settings_layers.push(("scenario".into(), SettingsOverrides { timeouts: Some(t), ..Default::default() }));
    x
}

/// Forced gRPC over HTTP/3 on a path that carries TCP but not UDP: a QUIC
/// handshake timeout, nothing sent, and never a TCP fallback.
fn proto016_h3_blocked(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let relay_before = env.fx.udp_blocked_path.connections();
        let backend_before = env.fx.grpc.log.count_requests();
        let o = send(env, &h3_grpc_blocked(env, HttpVersionPolicy::Http3Only)).await;
        c.add(
            CheckKind::Diagnosis,
            "a QUIC handshake timeout in a single attempt, nothing dispatched",
            failure_kind(&o) == Some(FailureKind::QuicHandshakeTimeout)
                && o.record.attempts.len() == 1
                && o.record.outcome.dispatch == DispatchState::NotDispatched,
            outcome_line(&o),
        );
        c.has(&o, "client.quic.handshake_timeout");
        c.add(
            CheckKind::Diagnosis,
            "no response and no gRPC status are claimed",
            o.record.response.is_none() && grpc_status(&o).1.is_none(),
            format!("{:?}", o.record.outcome.protocol_status),
        );
        c.absent_prefix(&o, "ferrum.");
        c.absent_prefix(&o, "app.grpc");
        c.add(
            CheckKind::GroundTruth,
            "no fallback: the TCP path saw no connection and the backend no call",
            env.fx.udp_blocked_path.connections() == relay_before && env.fx.grpc.log.count_requests() == backend_before,
            format!("relay {} → {}", relay_before, env.fx.udp_blocked_path.connections()),
        );
        let r = send(env, &h3_grpc(env, "Unary", GrpcMode::Unary, &[r#"{"message":"recovered"}"#], HttpVersionPolicy::Http3Only)).await;
        c.add(
            CheckKind::Recovery,
            "forced HTTP/3 on the real QUIC listener works",
            grpc_status(&r).1 == Some(0) && is_success(&r),
            outcome_line(&r),
        );
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: vec![] }
    })
}

/// HTTP/3-with-fallback on the UDP-blocked path: the failed HTTP/3 attempt
/// and the HTTP/2 call are both recorded, and the fallback is reported.
fn proto016_h3_fallback(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let relay_before = env.fx.udp_blocked_path.connections();
        let backend_before = env.fx.grpc.log.count_requests();
        let o = send(env, &h3_grpc_blocked(env, HttpVersionPolicy::Http3WithFallback)).await;
        let atts = &o.record.attempts;
        c.add(
            CheckKind::Diagnosis,
            "both attempts recorded: a failed HTTP/3 attempt (nothing sent), then protocol_fallback{from:h3}",
            atts.len() == 2
                && atts[0].failure.as_ref().map(|f| f.kind) == Some(FailureKind::QuicHandshakeTimeout)
                && atts[0].dispatch == DispatchState::NotDispatched
                && atts[1].reason == AttemptReason::ProtocolFallback { from: "h3".into() },
            format!("{:?}", atts.iter().map(|a| (&a.reason, a.failure.as_ref().map(|f| f.kind))).collect::<Vec<_>>()),
        );
        c.add(
            CheckKind::Diagnosis,
            "the call completed over HTTP/2 (TLS, ALPN h2), not HTTP/3",
            grpc_status(&o).1 == Some(0)
                && is_success(&o)
                && o.record.response.as_ref().map(|r| r.http_version == "HTTP/2").unwrap_or(false)
                && atts.last().and_then(|a| a.connection.as_ref()).and_then(|x| x.protocol.clone()) == Some("h2".into()),
            outcome_line(&o),
        );
        c.has(&o, "client.h3.fallback_used");
        c.add(
            CheckKind::Diagnosis,
            "protocol_fallback warning",
            o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::ProtocolFallback),
            "",
        );
        c.add(
            CheckKind::GroundTruth,
            "the fallback travelled the TCP path, and the backend was called exactly once",
            env.fx.udp_blocked_path.connections() > relay_before && env.fx.grpc.log.count_requests() == backend_before + 1,
            format!(
                "relay {} → {}; backend +{}",
                relay_before,
                env.fx.udp_blocked_path.connections(),
                env.fx.grpc.log.count_requests() - backend_before
            ),
        );
        operator_status(&mut c, &op_log(env, from, "proto014-grpc").await, 200);
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: op_log(env, from, "proto014-grpc").await }
    })
}

// ----------------------------------------------------------------- gRPC-Web ---

/// Anvil never claims that a gateway translated gRPC-Web: no finding and no
/// evidence note says so (the public evidence cannot show it).
fn no_translation_claim(c: &mut Checks, o: &ExecutionOutput) {
    let findings: Vec<String> = o
        .record
        .findings
        .iter()
        .filter(|f| format!("{} {}", f.title, f.explanation).to_lowercase().contains("translat"))
        .map(|f| f.code.clone())
        .collect();
    let notes: Vec<&String> = o.record.prepared.inferred.iter().filter(|i| i.to_lowercase().contains("translat")).collect();
    c.add(
        CheckKind::Diagnosis,
        "Anvil makes no gRPC-Web translation claim (findings, evidence notes)",
        findings.is_empty() && notes.is_empty(),
        format!("{findings:?} {notes:?}"),
    );
}

fn web_ctx(
    env: &Env,
    url: &str,
    method: &str,
    mode: GrpcMode,
    message: &str,
    wire: GrpcWire,
    policy: HttpVersionPolicy,
) -> ExecutionContext {
    grpc_wire_ctx(env, url, method, mode, &[message], wire, Some(policy))
}

/// Common checks for a successful gRPC-Web call: status 0 from the trailer
/// frame, the gRPC-Web content type, the HTTP version, message boundaries.
fn web_ok(c: &mut Checks, label: &str, o: &ExecutionOutput, ct: &str, http: &str, want: Vec<&str>) {
    let r = o.record.response.as_ref();
    c.add(
        CheckKind::Diagnosis,
        format!("{label}: grpc-status 0 from the trailer frame, {ct} over {http}, exact message boundaries"),
        grpc_status(o).1 == Some(0)
            && grpc_status(o).2 == Some(GrpcStatusSource::TrailerFrame)
            && is_success(o)
            && r.map(|r| {
                (http.is_empty() || r.http_version == http) && r.body.content_type.as_deref().map(|x| x.starts_with(ct)).unwrap_or(false)
            })
            .unwrap_or(false)
            && grpc_messages(o) == want,
        format!(
            "{:?} {:?} / {} / body[..96] {}",
            r.map(|r| (&r.http_version, &r.body.content_type)),
            grpc_messages(o),
            outcome_line(o),
            hex::encode(&o.body[..o.body.len().min(96)])
        ),
    );
}

/// Ground truth: what content type the backend received for a path, since `from`.
fn backend_content_types(env: &Env, from: usize, path: &str) -> Vec<String> {
    requests_since(&env.fx.grpc.log, from)
        .into_iter()
        .filter(|(p, _)| p == path)
        .map(|(_, h)| hdr(&h, "content-type").unwrap_or("none").to_string())
        .collect()
}

/// GRPCWEB-001: binary gRPC-Web through the `grpc_web` plugin, which
/// translates it to native gRPC for the h2c backend: unary and server
/// streaming over HTTP/1.1 (cleartext) and HTTP/2 (TLS).
fn grpcweb001(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let before = env.fx.grpc.log.entries().len();
        let h1 = format!("grpc://{HTTP}/grpcweb");
        let h2 = format!("grpcs://{HTTPS}/grpcweb");
        let ct = "application/grpc-web";
        let o = send(env, &web_ctx(env, &h1, "Unary", GrpcMode::Unary, r#"{"message":"w1"}"#, GrpcWire::GrpcWeb, HttpVersionPolicy::Auto))
            .await;
        web_ok(&mut c, "unary, HTTP/1.1", &o, ct, "HTTP/1.1", vec![r#"{"message":"w1"}"#]);
        let s = send(
            env,
            &web_ctx(
                env,
                &h1,
                "ServerStream",
                GrpcMode::ServerStreaming,
                r#"{"message":"s","count":3}"#,
                GrpcWire::GrpcWeb,
                HttpVersionPolicy::Auto,
            ),
        )
        .await;
        web_ok(
            &mut c,
            "server streaming, HTTP/1.1",
            &s,
            ct,
            "HTTP/1.1",
            vec![r#"{"message":"s"}"#, r#"{"message":"s","index":1}"#, r#"{"message":"s","index":2}"#],
        );
        let t =
            send(env, &web_ctx(env, &h2, "Unary", GrpcMode::Unary, r#"{"message":"w2"}"#, GrpcWire::GrpcWeb, HttpVersionPolicy::Http2Only))
                .await;
        web_ok(&mut c, "unary, HTTP/2 over TLS", &t, ct, "HTTP/2", vec![r#"{"message":"w2"}"#]);
        c.add(CheckKind::Diagnosis, "TLS to the gateway verified", tls_verified(&t), "");
        for x in [&o, &s, &t] {
            no_translation_claim(&mut c, x);
            c.absent_prefix(x, "ferrum.token");
            c.absent_prefix(x, "grpc_web.");
        }
        let unary_ct = backend_content_types(env, before, "/anvil.lab.v1.Echo/Unary");
        let stream_ct = backend_content_types(env, before, "/anvil.lab.v1.Echo/ServerStream");
        c.add(
            CheckKind::GroundTruth,
            "ground truth: the backend received native gRPC (application/grpc), i.e. the gateway translated",
            unary_ct.len() == 2 && stream_ct.len() == 1 && unary_ct.iter().chain(&stream_ct).all(|x| x == "application/grpc"),
            format!("unary {unary_ct:?}, server streaming {stream_ct:?}"),
        );
        let ops = op_log(env, from, "grpcweb-translated").await;
        operator_status(&mut c, &ops, 200);
        Outcome { main: Some(s), recovery: Some(t), checks: c, operator_log: ops }
    })
}

/// GRPCWEB-002: text gRPC-Web (base64 both ways) through the plugin: unary and
/// server streaming over HTTP/1.1, and unary over HTTP/3 (QUIC).
fn grpcweb002(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let before = env.fx.grpc.log.entries().len();
        let h1 = format!("grpc://{HTTP}/grpcweb");
        let ct = "application/grpc-web-text";
        let o =
            send(env, &web_ctx(env, &h1, "Unary", GrpcMode::Unary, r#"{"message":"t1"}"#, GrpcWire::GrpcWebText, HttpVersionPolicy::Auto))
                .await;
        web_ok(&mut c, "unary, HTTP/1.1", &o, ct, "HTTP/1.1", vec![r#"{"message":"t1"}"#]);
        let s = send(
            env,
            &web_ctx(
                env,
                &h1,
                "ServerStream",
                GrpcMode::ServerStreaming,
                r#"{"message":"s","count":3}"#,
                GrpcWire::GrpcWebText,
                HttpVersionPolicy::Auto,
            ),
        )
        .await;
        web_ok(
            &mut c,
            "server streaming, HTTP/1.1",
            &s,
            ct,
            "HTTP/1.1",
            vec![r#"{"message":"s"}"#, r#"{"message":"s","index":1}"#, r#"{"message":"s","index":2}"#],
        );
        let body = String::from_utf8_lossy(&s.body).to_string();
        c.add(
            CheckKind::Diagnosis,
            "the captured response body is base64 text (decoded incrementally into frames)",
            !body.is_empty() && body.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=\r\n".contains(&b)),
            body.chars().take(80).collect::<String>(),
        );
        let q = send(
            env,
            &web_ctx(
                env,
                &format!("grpcs://{HTTPS}/grpcweb"),
                "Unary",
                GrpcMode::Unary,
                r#"{"message":"t3"}"#,
                GrpcWire::GrpcWebText,
                HttpVersionPolicy::Http3Only,
            ),
        )
        .await;
        web_ok(&mut c, "unary, HTTP/3", &q, ct, "HTTP/3", vec![r#"{"message":"t3"}"#]);
        quic_phases_ok(&mut c, &q);
        for x in [&o, &s, &q] {
            no_translation_claim(&mut c, x);
            c.absent_prefix(x, "ferrum.token");
            c.absent_prefix(x, "grpc_web.");
        }
        let unary_ct = backend_content_types(env, before, "/anvil.lab.v1.Echo/Unary");
        c.add(
            CheckKind::GroundTruth,
            "ground truth: the backend received native gRPC for the text calls (HTTP/1.1 and HTTP/3)",
            unary_ct.len() == 2
                && unary_ct.iter().all(|x| x == "application/grpc")
                && backend_content_types(env, before, "/anvil.lab.v1.Echo/ServerStream") == vec!["application/grpc".to_string()],
            format!("{unary_ct:?}"),
        );
        let ops = op_log(env, from, "grpcweb-translated").await;
        operator_status(&mut c, &ops, 200);
        Outcome { main: Some(s), recovery: Some(q), checks: c, operator_log: ops }
    })
}

/// GRPCWEB-003: an application error through the plugin: the backend's
/// native grpc-status 5 reaches the client in the gRPC-Web terminal status.
fn grpcweb003(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let before = env.fx.grpc.log.entries().len();
        let url = format!("grpc://{HTTP}/grpcweb");
        let o = send(
            env,
            &web_ctx(env, &url, "Unary", GrpcMode::Unary, r#"{"message":"x","failWith":5}"#, GrpcWire::GrpcWeb, HttpVersionPolicy::Auto),
        )
        .await;
        let (http, st, src, msg) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "HTTP 200 with grpc-status 5 in the gRPC-Web trailer frame (the backend's native trailers, re-framed by the gateway)",
            http == Some(200) && st == Some(5) && src == Some(GrpcStatusSource::TrailerFrame),
            format!("{http:?} {st:?} {src:?} {msg}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "RPC failure, not success; no missing-status or missing-trailer-frame claim",
            o.record.outcome.application == ApplicationState::Failure
                && !codes(&o).iter().any(|x| x == "app.grpc_status_missing" || x.starts_with("grpc_web.")),
            outcome_line(&o),
        );
        c.has(&o, "app.grpc_status");
        c.absent_prefix(&o, "ferrum.token");
        no_translation_claim(&mut c, &o);
        let text = send(
            env,
            &web_ctx(
                env,
                &format!("grpcs://{HTTPS}/grpcweb"),
                "ServerStream",
                GrpcMode::ServerStreaming,
                r#"{"message":"e","count":2,"failWith":9}"#,
                GrpcWire::GrpcWebText,
                HttpVersionPolicy::Http2Only,
            ),
        )
        .await;
        let (_, tst, tsrc, _) = grpc_status(&text);
        c.add(
            CheckKind::Diagnosis,
            "text mode over HTTP/2: two messages, then grpc-status 9 in the trailer frame",
            tst == Some(9) && tsrc == Some(GrpcStatusSource::TrailerFrame) && grpc_messages(&text).len() == 2,
            format!("{:?} / {}", grpc_messages(&text), outcome_line(&text)),
        );
        c.add(
            CheckKind::GroundTruth,
            "ground truth: the backend (native gRPC) produced both statuses",
            backend_content_types(env, before, "/anvil.lab.v1.Echo/Unary") == vec!["application/grpc".to_string()]
                && backend_content_types(env, before, "/anvil.lab.v1.Echo/ServerStream") == vec!["application/grpc".to_string()],
            "",
        );
        let r = send(env, &web_ctx(env, &url, "Unary", GrpcMode::Unary, r#"{"message":"ok"}"#, GrpcWire::GrpcWeb, HttpVersionPolicy::Auto))
            .await;
        c.add(
            CheckKind::Recovery,
            "the same call without failWith succeeds",
            grpc_status(&r).1 == Some(0) && is_success(&r),
            outcome_line(&r),
        );
        Outcome { main: Some(o), recovery: Some(text), checks: c, operator_log: op_log(env, from, "grpcweb-translated").await }
    })
}

/// GRPCWEB-down: gRPC-Web through the plugin to a backend that is down. The
/// gateway authors the terminal status; Anvil reports an RPC failure of
/// unknown origin.
fn grpcweb_down(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let o = send(
            env,
            &web_ctx(
                env,
                &format!("grpc://{HTTP}/grpcweb-down"),
                "Unary",
                GrpcMode::Unary,
                r#"{"message":"x"}"#,
                GrpcWire::GrpcWeb,
                HttpVersionPolicy::Auto,
            ),
        )
        .await;
        let (http, st, src, msg) = grpc_status(&o);
        c.add(
            CheckKind::Diagnosis,
            "HTTP 200 with grpc-status 14 (UNAVAILABLE) in a gRPC-Web trailer frame",
            http == Some(200) && st == Some(14) && src == Some(GrpcStatusSource::TrailerFrame),
            format!("{http:?} {st:?} {src:?} {msg}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "the gateway-framed body is valid: one trailer frame, no framing or missing-status claim",
            !codes(&o).iter().any(|x| x.starts_with("grpc_web.") || x == "grpc.framing_invalid" || x == "app.grpc_status_missing"),
            format!("{:?}", codes(&o)),
        );
        c.add(CheckKind::Diagnosis, "an RPC failure", o.record.outcome.application == ApplicationState::Failure, outcome_line(&o));
        c.has(&o, "app.grpc_status");
        let f = o.record.findings.iter().find(|f| f.code == "app.grpc_status");
        c.add(
            CheckKind::Diagnosis,
            "the component that authored the status is not claimed",
            f.map(|f| f.does_not_prove.iter().any(|d| d.contains("Which component"))).unwrap_or(false)
                && !codes(&o).iter().any(|x| x.starts_with("client.connect")),
            "",
        );
        c.no_confirmed_claim(&o, "refused");
        no_translation_claim(&mut c, &o);
        let ops = op_log_class(env, from, "grpcweb-down", &["connection_refused", "connection_pool_error", "request_error"]).await;
        c.operator_class(&ops, "grpcweb-down", &["connection_refused", "connection_pool_error", "request_error"]);
        let r = send(
            env,
            &web_ctx(
                env,
                &format!("grpc://{HTTP}/grpcweb"),
                "Unary",
                GrpcMode::Unary,
                r#"{"message":"ok"}"#,
                GrpcWire::GrpcWeb,
                HttpVersionPolicy::Auto,
            ),
        )
        .await;
        c.add(
            CheckKind::Recovery,
            "a healthy gRPC-Web route answers grpc-status 0",
            grpc_status(&r).1 == Some(0) && is_success(&r),
            outcome_line(&r),
        );
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

/// GRPCWEB lookalike: the same gRPC-Web request to a route WITHOUT the
/// plugin. The gateway passes it through untranslated and the backend (which
/// also speaks gRPC-Web) answers it. Nothing public shows whether a gateway
/// translated, so Anvil must not claim that anything was (or was not)
/// translated; it reports the response exactly as framed.
fn grpcweb_lookalike(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        fresh_connections(env);
        let from = op_from(env);
        let before = env.fx.grpc.log.entries().len();
        let raw_url = |http: &str| format!("{http}/grpcweb-raw");
        let msg = r#"{"message":"same"}"#;
        let h1 = send(
            env,
            &web_ctx(env, &raw_url(&format!("grpc://{HTTP}")), "Unary", GrpcMode::Unary, msg, GrpcWire::GrpcWeb, HttpVersionPolicy::Auto),
        )
        .await;
        let h2 = send(
            env,
            &web_ctx(
                env,
                &raw_url(&format!("grpcs://{HTTPS}")),
                "Unary",
                GrpcMode::Unary,
                msg,
                GrpcWire::GrpcWeb,
                HttpVersionPolicy::Http2Only,
            ),
        )
        .await;
        let h3 = send(
            env,
            &web_ctx(
                env,
                &raw_url(&format!("grpcs://{HTTPS}")),
                "Unary",
                GrpcMode::Unary,
                msg,
                GrpcWire::GrpcWeb,
                HttpVersionPolicy::Http3Only,
            ),
        )
        .await;
        let translated = send(
            env,
            &web_ctx(env, &format!("grpc://{HTTP}/grpcweb"), "Unary", GrpcMode::Unary, msg, GrpcWire::GrpcWeb, HttpVersionPolicy::Auto),
        )
        .await;
        web_ok(&mut c, "translating route (control)", &translated, "application/grpc-web", "HTTP/1.1", vec![r#"{"message":"same"}"#]);
        for (label, o) in [("pass-through over HTTP/1.1", &h1), ("pass-through over HTTP/2", &h2), ("pass-through over HTTP/3", &h3)] {
            no_translation_claim(&mut c, o);
            c.absent_prefix(o, "ferrum.");
            let framing =
                last(o).and_then(|a| a.failure.as_ref()).filter(|f| f.kind == FailureKind::HttpProtocolError).map(|f| f.message.clone());
            match framing {
                // As the backend framed it: one trailer frame ends the body.
                None => web_ok(&mut c, label, o, "application/grpc-web", "", vec![r#"{"message":"same"}"#]),
                // A hop appended data after the backend's trailer frame: reported as invalid framing, never success.
                Some(m) => {
                    c.add(
                        CheckKind::Diagnosis,
                        format!("{label}: data after the trailer frame is invalid gRPC-Web framing, not a success"),
                        m.contains("trailer frame")
                            && codes(o).contains(&"grpc.framing_invalid".to_string())
                            && !codes(o).contains(&"response.body_incomplete".to_string())
                            && !is_success(o)
                            && o.record
                                .response
                                .as_ref()
                                .map(|r| r.body.completeness == anvil_domain::execution::BodyCompleteness::Complete)
                                .unwrap_or(false),
                        format!("{m} / {} / body {}", outcome_line(o), hex::encode(&o.body[..o.body.len().min(96)])),
                    );
                    c.add(CheckKind::GroundTruth, format!("observed ({label}): {m}"), true, "");
                }
            }
        }
        let seen = requests_since(&env.fx.grpc.log, before);
        let cts: Vec<Option<&str>> =
            seen.iter().filter(|(p, _)| p == "/anvil.lab.v1.Echo/Unary").map(|(_, h)| hdr(h, "content-type")).collect();
        c.add(
            CheckKind::GroundTruth,
            "ground truth: without the plugin the backend received gRPC-Web untranslated (3x); with it, native gRPC",
            cts == vec![
                Some("application/grpc-web+proto"),
                Some("application/grpc-web+proto"),
                Some("application/grpc-web+proto"),
                Some("application/grpc"),
            ],
            format!("{cts:?}"),
        );
        c.add(
            CheckKind::GroundTruth,
            "ground truth: the pass-through requests still carried x-grpc-web to the backend",
            seen.iter().take(3).all(|(_, h)| hdr(h, "x-grpc-web") == Some("1")),
            "",
        );
        let ops = op_log_settled(env, from, "grpcweb-passthrough", 3).await;
        operator_status(&mut c, &ops, 200);
        let statuses: Vec<Option<i64>> = ops
            .iter()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .map(|v| v.get("grpc_status").and_then(|s| s.as_i64()))
            .collect();
        c.add(
            CheckKind::GroundTruth,
            format!("observed: the gateway's own log records grpc_status {statuses:?} for the pass-through calls"),
            true,
            "",
        );
        Outcome { main: Some(h1), recovery: Some(translated), checks: c, operator_log: ops }
    })
}

/// gRPC-Web cannot carry client or bidirectional streaming: refused before
/// any traffic, with the reason.
fn grpcweb_refused(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = env.fx.grpc.log.count_requests();
        let o = send(
            env,
            &grpc_wire_ctx(
                env,
                &format!("grpc://{HTTP}/grpcweb"),
                "ClientStream",
                GrpcMode::ClientStreaming,
                &[r#"{"message":"a"}"#, r#"{"message":"b"}"#],
                GrpcWire::GrpcWeb,
                Some(HttpVersionPolicy::Auto),
            ),
        )
        .await;
        let f = last(&o).and_then(|a| a.failure.clone());
        c.add(
            CheckKind::Diagnosis,
            "unsupported_combination in the prepare phase, naming the gRPC-Web limitation",
            f.as_ref()
                .map(|f| {
                    f.kind == FailureKind::UnsupportedCombination
                        && f.phase == Phase::Prepare
                        && f.field.as_deref() == Some("grpc.wire")
                        && f.message.contains("unary and server-streaming")
                })
                .unwrap_or(false),
            format!("{f:?}"),
        );
        c.add(CheckKind::Diagnosis, "nothing was dispatched", o.record.outcome.dispatch == DispatchState::NotDispatched, "");
        c.has(&o, "local.unsupported_combination");
        c.add(
            CheckKind::GroundTruth,
            "neither the gateway nor the backend saw a request",
            op_log(env, from, "grpcweb-translated").await.is_empty() && env.fx.grpc.log.count_requests() == before,
            "",
        );
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: vec![] }
    })
}

// ------------------------------------------------------------------- SSE ---

async fn sse_recovery(env: &Env, c: &mut Checks) -> ExecutionOutput {
    let r = send(env, &sse_ctx(env, &format!("http://{HTTP}/sse?count=3&interval=10"), 0, 3_000, None)).await;
    c.add(
        CheckKind::Recovery,
        "complete event stream through the gateway (3 events, peer end)",
        matches!(r.record.outcome.protocol_status, ProtocolStatus::Sse { events: 3, closed_by: ClosedBy::Peer, .. }) && is_success(&r),
        outcome_line(&r),
    );
    r
}

fn proto018(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            c2.cancel();
        });
        let x = sse_ctx(env, &format!("http://{HTTP}/sse?count=500&interval=20"), 0, 5_000, Some("41"));
        let o = env.engine.execute(&x, EventCtx::none(), cancel).await;
        let events = match &o.record.outcome.protocol_status {
            ProtocolStatus::Sse { http_status: 200, events, closed_by: ClosedBy::Client } => *events,
            _ => 0,
        };
        c.add(CheckKind::Diagnosis, "events received before the explicit cancel", events >= 3, outcome_line(&o));
        c.add(CheckKind::Diagnosis, "transport canceled (not failed)", o.record.outcome.transport == TransportState::Canceled, "");
        c.has(&o, "sse.canceled");
        c.add(
            CheckKind::Diagnosis,
            "a cancel is not a backend timeout",
            !codes(&o).iter().any(|x| x.contains("timeout")),
            format!("{:?}", codes(&o)),
        );
        c.absent_prefix(&o, "ferrum.token");
        let hdrs = env.fx.sse.log.last_request_headers().unwrap_or_default();
        c.add(
            CheckKind::GroundTruth,
            "the gateway forwarded Accept: text/event-stream and Last-Event-ID",
            hdrs.iter().any(|(n, v)| n == "accept" && v == "text/event-stream")
                && hdrs.iter().any(|(n, v)| n == "last-event-id" && v == "41"),
            format!("{hdrs:?}"),
        );
        let r = sse_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto018-sse").await }
    })
}

fn proto018_idle(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let o = send(env, &sse_ctx(env, &format!("http://{HTTP}/sse?count=2&interval=4000"), 0, 800, None)).await;
        c.add(
            CheckKind::Diagnosis,
            "one event, then the idle limit ended the stream (closed_by timeout)",
            matches!(o.record.outcome.protocol_status, ProtocolStatus::Sse { events: 1, closed_by: ClosedBy::Timeout, .. }),
            outcome_line(&o),
        );
        c.has(&o, "sse.idle_timeout");
        c.add(CheckKind::Diagnosis, "not a user cancel", !codes(&o).contains(&"sse.canceled".to_string()), format!("{:?}", codes(&o)));
        c.no_confirmed_claim(&o, "fail");
        c.absent_prefix(&o, "ferrum.token");
        let r = sse_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto018-sse").await }
    })
}

fn trust007_sse(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let faults_from = env.fx.sse_abort.log.entries().len();
        let o = send(env, &sse_ctx(env, &format!("http://{HTTP}/sse-abort/?count=3&interval=20"), 0, 5_000, None)).await;
        c.add(
            CheckKind::GroundTruth,
            "backend aborted its event stream after the events",
            fault_applied(&env.fx.sse_abort.log, faults_from, "sse_abort_mid_stream"),
            "",
        );
        let (events, by) = match &o.record.outcome.protocol_status {
            ProtocolStatus::Sse { events, closed_by, .. } => (*events, Some(*closed_by)),
            _ => (0, None),
        };
        c.add(CheckKind::Diagnosis, "events before the abort are kept", events == 3, format!("{events}"));
        c.add(CheckKind::Diagnosis, "the end is abnormal, not a peer close", by == Some(ClosedBy::Abnormal), format!("{by:?}"));
        c.add(
            CheckKind::Diagnosis,
            "HTTP 200 + truncated stream is incomplete, not success",
            o.record.outcome.transport == TransportState::Incomplete && o.record.outcome.application != ApplicationState::Success,
            outcome_line(&o),
        );
        c.add(
            CheckKind::Diagnosis,
            "no retrospective gateway error is claimed (the status stays 200)",
            o.record.response.as_ref().map(|r| r.status == 200).unwrap_or(false)
                && !codes(&o).iter().any(|x| x.starts_with("ferrum.token")),
            format!("{:?}", codes(&o)),
        );
        let r = sse_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto018-sse-abort").await }
    })
}

// ------------------------------------------------------------------- TCP ---

fn tcp_state(o: &ExecutionOutput) -> Option<(u64, u64, bool, ClosedBy)> {
    match &o.record.outcome.protocol_status {
        ProtocolStatus::Tcp { bytes_sent, bytes_received, half_closed, closed_by } => {
            Some((*bytes_sent, *bytes_received, *half_closed, *closed_by))
        }
        _ => None,
    }
}

fn proto019(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = bytes_received(&env.fx.tcp_halfclose.log);
        let o = send(env, &tcp_ctx(env, "tcp://127.0.0.1:18401", TcpFraming::None, &["hello"], true, 0)).await;
        let st = tcp_state(&o);
        c.add(
            CheckKind::Diagnosis,
            "5 bytes sent, half-closed, reply received, then the peer's FIN",
            matches!(st, Some((5, n, true, ClosedBy::Peer)) if n > 0),
            format!("{st:?}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "the reply sent after the half-close is preserved",
            previews(&o, Direction::Received, "bytes").concat().contains("received 5 bytes after half-close"),
            format!("{:?}", previews(&o, Direction::Received, "bytes")),
        );
        c.has(&o, "tcp.reply_after_half_close");
        c.add(CheckKind::Diagnosis, "transport completed", o.record.outcome.transport == TransportState::Completed, outcome_line(&o));
        c.add(
            CheckKind::GroundTruth,
            "the backend read 5 bytes and then EOF through the gateway (FIN propagated)",
            bytes_received(&env.fx.tcp_halfclose.log) == before + 5,
            format!("{}", bytes_received(&env.fx.tcp_halfclose.log) - before),
        );
        let r = tcp_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: op_log(env, from, "proto019-tcp-halfclose").await }
    })
}

fn proto019_echo(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = bytes_received(&env.fx.tcp_echo.log);
        let o = send(env, &tcp_ctx(env, "tcp://127.0.0.1:18408", TcpFraming::NewlineDelimited, &["first", "second"], false, 2)).await;
        c.add(
            CheckKind::Diagnosis,
            "both newline frames echoed; Anvil stopped at expect_frames",
            previews(&o, Direction::Received, "frame") == vec!["first", "second"]
                && matches!(tcp_state(&o), Some((_, _, false, ClosedBy::Client))),
            outcome_line(&o),
        );
        c.add(CheckKind::Diagnosis, "no failure recorded", failure_kind(&o).is_none(), "");
        c.add(CheckKind::GroundTruth, "the backend echo received the frames", bytes_received(&env.fx.tcp_echo.log) >= before + 13, "");
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: op_log(env, from, "tcp-echo").await }
    })
}

fn proto019_tls(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = bytes_received(&env.fx.tcps_echo.log);
        let o = send(env, &tcp_ctx(env, "tls://127.0.0.1:18406", TcpFraming::NewlineDelimited, &["secure-1", "secure-2"], false, 2)).await;
        c.add(
            CheckKind::Diagnosis,
            "frames echoed over TLS terminated by the gateway",
            previews(&o, Direction::Received, "frame") == vec!["secure-1", "secure-2"],
            outcome_line(&o),
        );
        c.add(CheckKind::Diagnosis, "client TLS leg verified against the lab root", tls_verified(&o), "");
        c.add(CheckKind::Diagnosis, "no failure recorded", failure_kind(&o).is_none(), format!("{:?}", failure_kind(&o)));
        c.add(
            CheckKind::GroundTruth,
            "the TLS (tcps) backend received the plaintext frames re-encrypted by the gateway",
            bytes_received(&env.fx.tcps_echo.log) >= before + 18,
            format!("{}", bytes_received(&env.fx.tcps_echo.log) - before),
        );
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: op_log(env, from, "tcp-tls-echo").await }
    })
}

fn up002_tcp(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let o = send(env, &tcp_ctx(env, "tcp://127.0.0.1:18407", TcpFraming::NewlineDelimited, &["hello"], false, 1)).await;
        let st = tcp_state(&o);
        c.add(
            CheckKind::Diagnosis,
            "the gateway accepted the client, then closed without any data",
            matches!(st, Some((_, 0, _, ClosedBy::Peer | ClosedBy::Abnormal))),
            format!("{st:?} / {}", outcome_line(&o)),
        );
        no_client_tls_claim(&mut c, &o);
        c.add(
            CheckKind::Diagnosis,
            "the client leg's TCP connect is not reported as failed",
            last(&o).and_then(|a| a.phase(Phase::Connect)).map(|p| p.status) == Some(PhaseStatus::Completed),
            "",
        );
        c.not_success(&o);
        c.has(&o, "tcp.closed_without_data");
        c.max_confidence(&o, "tcp.closed_without_data", Confidence::Confirmed);
        let ops = op_log_class(env, from, "tcp-refused", &["connection_refused"]).await;
        c.operator_class(&ops, "tcp-refused", &["connection_refused"]);
        let r = tcp_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

fn up004_tcps(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let before = connections(&env.fx.tcps_untrusted.log);
        let o = send(env, &tcp_ctx(env, "tls://127.0.0.1:18409", TcpFraming::NewlineDelimited, &["hello"], false, 1)).await;
        c.add(CheckKind::Diagnosis, "the client's TLS handshake with the gateway verified", tls_verified(&o), outcome_line(&o));
        c.add(
            CheckKind::Diagnosis,
            "then the gateway closed without data",
            matches!(tcp_state(&o), Some((_, 0, _, ClosedBy::Peer | ClosedBy::Abnormal))),
            format!("{:?}", tcp_state(&o)),
        );
        no_client_tls_claim(&mut c, &o);
        c.not_success(&o);
        c.has(&o, "tcp.closed_without_data");
        c.add(
            CheckKind::GroundTruth,
            "the gateway did dial the untrusted TLS backend",
            connections(&env.fx.tcps_untrusted.log) > before,
            "",
        );
        let ops = op_log_class(env, from, "tcps-untrusted", &["tls_error"]).await;
        c.operator_class(&ops, "tcps-untrusted", &["tls_error"]);
        // Recovery: the same shape through the tcps route whose backend the gateway trusts.
        let r = send(env, &tcp_ctx(env, "tls://127.0.0.1:18406", TcpFraming::NewlineDelimited, &["ok"], false, 1)).await;
        c.add(
            CheckKind::Recovery,
            "TLS stream with a trusted tcps backend echoes",
            previews(&r, Direction::Received, "frame") == vec!["ok"],
            outcome_line(&r),
        );
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: ops }
    })
}

// ------------------------------------------------------------- UDP/DTLS ---

fn proto020(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let before = datagrams(&env.fx.udp_silent.log);
        let o = send(env, &udp_ctx(env, "udp://127.0.0.1:18402", &["are you there?"], 800, None)).await;
        c.add(
            CheckKind::Diagnosis,
            "1 sent, 0 received",
            matches!(o.record.outcome.protocol_status, ProtocolStatus::Udp { datagrams_sent: 1, datagrams_received: 0, .. }),
            outcome_line(&o),
        );
        c.has(&o, "udp.no_response");
        let f = o.record.findings.iter().find(|f| f.code == "udp.no_response");
        c.add(
            CheckKind::Diagnosis,
            "silence is not claimed as delivery or as an outage",
            f.map(|f| f.does_not_prove.iter().any(|d| d.contains("delivered")) && f.does_not_prove.iter().any(|d| d.contains("down")))
                .unwrap_or(false),
            "",
        );
        c.add(CheckKind::Diagnosis, "dispatch may_have_been_sent", o.record.outcome.dispatch == DispatchState::MayHaveBeenSent, "");
        c.add(CheckKind::Diagnosis, "not a success", o.record.outcome.application != ApplicationState::Success, "");
        c.absent_prefix(&o, "ferrum.");
        c.add(
            CheckKind::GroundTruth,
            "the silent backend did receive the relayed datagram",
            datagrams(&env.fx.udp_silent.log) > before,
            "",
        );
        let r = udp_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: vec![] }
    })
}

fn proto021(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let before = datagrams(&env.fx.udp_lossy.log);
        let o = send(env, &udp_ctx(env, "udp://127.0.0.1:18403", &["d0", "d1", "d2", "d3"], 800, None)).await;
        let got = previews(&o, Direction::Received, "datagram");
        c.add(
            CheckKind::Diagnosis,
            "4 sent, 2 received, per-datagram boundaries kept",
            matches!(o.record.outcome.protocol_status, ProtocolStatus::Udp { datagrams_sent: 4, datagrams_received: 2, .. })
                && got.len() == 2,
            format!("{got:?}"),
        );
        c.has(&o, "udp.partial_responses");
        c.absent_prefix(&o, "udp.no_response");
        c.no_confirmed_claim(&o, "lost");
        c.add(
            CheckKind::GroundTruth,
            "the backend received all 4 and answered every other one",
            datagrams(&env.fx.udp_lossy.log) >= before + 4,
            "",
        );
        let r = udp_recovery(env, &mut c).await;
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: vec![] }
    })
}

fn proto022(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let before = datagrams(&env.fx.udp_echo.log);
        let o = send(env, &udp_ctx(env, "dtls://127.0.0.1:18405", &["secure hello"], 800, lab_root(env))).await;
        let a = last(&o);
        c.add(
            CheckKind::Diagnosis,
            "DTLS handshake with the gateway completed and verified",
            a.and_then(|a| a.phase(Phase::DtlsHandshake)).map(|p| p.status) == Some(PhaseStatus::Completed) && tls_verified(&o),
            outcome_line(&o),
        );
        c.add(CheckKind::Diagnosis, "the TLS adapter was not used", a.and_then(|a| a.phase(Phase::TlsHandshake)).is_none(), "");
        c.add(
            CheckKind::Diagnosis,
            "echo received over DTLS",
            previews(&o, Direction::Received, "datagram") == vec!["secure hello"],
            format!("{:?}", previews(&o, Direction::Received, "datagram")),
        );
        c.add(
            CheckKind::GroundTruth,
            "the plain UDP backend received the decrypted datagram",
            datagrams(&env.fx.udp_echo.log) > before,
            "",
        );
        Outcome { main: Some(o), recovery: None, checks: c, operator_log: vec![] }
    })
}

fn proto022_wrong_root(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let before = datagrams(&env.fx.udp_echo.log);
        let o =
            send(env, &udp_ctx(env, "dtls://127.0.0.1:18405", &["must not arrive"], 800, Some(env.fx.pki.rogue_ca.cert.as_str()))).await;
        let f = last(&o).and_then(|a| a.failure.clone());
        c.add(
            CheckKind::Diagnosis,
            "client-side verification failure in the DTLS handshake",
            f.as_ref().map(|f| f.kind == FailureKind::TlsUntrustedIssuer && f.phase == Phase::DtlsHandshake).unwrap_or(false),
            format!("{f:?}"),
        );
        c.add(CheckKind::Diagnosis, "nothing was dispatched", o.record.outcome.dispatch == DispatchState::NotDispatched, "");
        c.absent_prefix(&o, "client.dtls.handshake_failed");
        c.add(CheckKind::GroundTruth, "no application datagram reached the backend", datagrams(&env.fx.udp_echo.log) == before, "");
        let r = send(env, &udp_ctx(env, "dtls://127.0.0.1:18405", &["recovered"], 800, lab_root(env))).await;
        c.add(
            CheckKind::Recovery,
            "with the correct root the DTLS echo works",
            previews(&r, Direction::Received, "datagram") == vec!["recovered"],
            outcome_line(&r),
        );
        Outcome { main: Some(o), recovery: Some(r), checks: c, operator_log: vec![] }
    })
}

// ------------------------------------------------------ protocol load ---

/// A short, low-rate load run (LOAD-013) of one request through the gateway,
/// on the load engine's own per-virtual-user engines — the same preparation
/// path as a manual Send. Loopback only.
async fn run_load(ctx: ExecutionContext, iterations: u64, concurrency: u64, dataset: Option<Dataset>) -> anvil_domain::load::LoadReport {
    use anvil_domain::load::{ConnectionMode, LoadPlan, Workload};
    let id = Id::new();
    let plan = LoadPlan {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "lab protocol load".into(),
        workload: Workload::Iterations { iterations, concurrency },
        chain: vec![id],
        mix: vec![],
        dataset_id: dataset.as_ref().map(|_| Id::new()),
        environment_id: None,
        connection_mode: ConnectionMode::Persistent,
        warmup_secs: 0,
        abort: None,
        seed: 1,
        trusted: true,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    };
    let job = anvil_load::LoadJob { requests: std::collections::HashMap::from([(id, ctx)]), dataset };
    let opts = anvil_load::RunOptions { acknowledged: true, ..Default::default() };
    anvil_load::LoadRun::prepare(plan, job, opts).expect("valid lab load plan").execute(CancellationToken::new(), None).await
}

/// Both ledgers and the protocol denominators balance.
fn load_balanced(c: &mut Checks, r: &anvil_domain::load::LoadReport) {
    let ok = anvil_load::report::check_balance(&r.counts)
        .and_then(|_| anvil_load::report::check_request_balance(&r.requests))
        .and_then(|_| anvil_load::report::check_protocol_balance(r));
    c.add(CheckKind::Diagnosis, "unit ledger and protocol denominators balance", ok.is_ok(), format!("{ok:?}"));
}

/// Gateway transaction-log lines of one proxy since `from` (all of them).
fn op_lines(env: &Env, from: usize, proxy_id: &str) -> Vec<serde_json::Value> {
    env.gateway
        .log_lines()
        .into_iter()
        .skip(from)
        .filter(|l| l.contains(&format!("\"proxy_id\":\"{proxy_id}\"")))
        .filter_map(|l| serde_json::from_str(&l).ok())
        .collect()
}

fn load013_grpc(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let unary = |env: &Env| env.fx.grpc.log.requests().iter().filter(|(_, p)| p == "/anvil.lab.v1.Echo/Unary").count();
        let before = unary(env);
        // Dataset rows pick the backend's answer per call: OK, OK, PERMISSION_DENIED.
        let data = Dataset::parse(DatasetFormat::Csv, b"fail\n0\n0\n7\n".to_vec()).expect("dataset");
        let ctx = grpc_ctx(env, &format!("grpc://{HTTP}"), "Unary", GrpcMode::Unary, &[r#"{"message":"load","failWith":{{fail}}}"#], None);
        let r = run_load(ctx, 30, 3, Some(data)).await;
        load_balanced(&mut c, &r);
        let g = r.protocol_metrics.as_ref().and_then(|p| p.grpc.clone()).unwrap_or_default();
        c.add(
            CheckKind::Diagnosis,
            "30 calls: 20 OK and 10 PERMISSION_DENIED by code, none successful by HTTP status alone",
            g.status_codes == vec![(0, 20), (7, 10)] && r.requests.completed == 30 && r.requests.application_failures == 10,
            format!("{:?} / {:?}", g.status_codes, r.requests),
        );
        c.add(
            CheckKind::Diagnosis,
            "percentiles cover the 20 OK calls only",
            r.latency_success.count == 20,
            format!("{:?}", r.latency_success),
        );
        c.add(
            CheckKind::Diagnosis,
            "calls reuse a pooled channel per virtual user (at most 3 connections for 3 virtual users)",
            r.requests.connections_opened <= 3 && r.requests.connections_opened + r.requests.connections_reused == 30,
            format!("opened {} reused {}", r.requests.connections_opened, r.requests.connections_reused),
        );
        c.add(
            CheckKind::GroundTruth,
            "the backend received exactly 30 unary calls",
            unary(env) - before == 30,
            format!("{}", unary(env) - before),
        );
        // The gateway writes each call's line just after its response: poll
        // (bounded) until all 30 are there, as load013_ws does for its ends.
        let unary_lines = || -> Vec<serde_json::Value> {
            op_lines(env, from, "proto014-grpc").into_iter().filter(|v| v["request_path"] == "/anvil.lab.v1.Echo/Unary").collect()
        };
        let mut lines = unary_lines();
        for _ in 0..30 {
            if lines.len() >= 30 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            lines = unary_lines();
        }
        let by_status = |code: i64| lines.iter().filter(|v| v["grpc_status"].as_i64() == Some(code)).count();
        c.add(
            CheckKind::GroundTruth,
            "the gateway's transaction log agrees: 20 × grpc_status 0, 10 × grpc_status 7",
            lines.len() == 30 && by_status(0) == 20 && by_status(7) == 10,
            format!("{} lines, 0×{} 7×{}", lines.len(), by_status(0), by_status(7)),
        );
        let operator_log = lines.iter().take(3).map(|v| v.to_string()).collect();
        Outcome { main: None, recovery: None, checks: c, operator_log }
    })
}

fn load013_ws(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let from = op_from(env);
        let received =
            |env: &Env| env.fx.ws.log.entries().iter().filter(|e| matches!(e.event, GroundTruth::MessageReceived { .. })).count();
        let before = received(env);
        let mut ctx = ws_ctx(env, &format!("ws://{HTTP}/ws"), WsBootstrap::Http1Upgrade, &["alpha", "beta"], 3_000);
        if let Some(w) = ctx.spec.websocket.as_mut() {
            w.expect_messages = 2;
        }
        let r = run_load(ctx, 10, 2, None).await;
        load_balanced(&mut c, &r);
        let w = r.protocol_metrics.as_ref().and_then(|p| p.websocket.clone()).unwrap_or_default();
        c.add(
            CheckKind::Diagnosis,
            "10 sessions opened and closed cleanly by Anvil (1000) after the 2 expected replies",
            w.opened == 10
                && w.closed_cleanly == 10
                && w.close_codes.iter().all(|x| x.closed_by == ClosedBy::Client && x.code == Some(1000)),
            format!("{w:?}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "20 messages each way, paired into 20 round trips",
            w.messages_sent == 20 && w.messages_received == 20 && w.rtt_defined && w.rtt_pairs == 20,
            format!("sent {} received {} pairs {}", w.messages_sent, w.messages_received, w.rtt_pairs),
        );
        c.add(
            CheckKind::GroundTruth,
            "the backend received exactly 20 messages",
            received(env) - before == 20,
            format!("{}", received(env) - before),
        );
        // The gateway logs a session's end when it tears the session down.
        let mut ends = 0;
        for _ in 0..30 {
            ends = op_lines(env, from, "proto012-ws-echo")
                .iter()
                .filter(|v| v["metadata"]["websocket.termination_reason"].is_string())
                .count();
            if ends >= 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let lines = op_lines(env, from, "proto012-ws-echo");
        let upgrades = lines.iter().filter(|v| v["response_status_code"] == 101 && v["request_user_agent"].is_string()).count();
        c.add(
            CheckKind::GroundTruth,
            "the gateway's transaction log shows 10 upgrades and 10 session ends",
            upgrades == 10 && ends == 10,
            format!("upgrades {upgrades} ends {ends}"),
        );
        Outcome { main: None, recovery: None, checks: c, operator_log: lines.iter().take(4).map(|v| v.to_string()).collect() }
    })
}

fn load013_udp(env: &Env) -> Fut<'_> {
    Box::pin(async move {
        let mut c = Checks::new();
        let before = datagrams(&env.fx.udp_lossy.log);
        // The backend behind 18403 answers every other datagram it receives.
        let ctx = udp_ctx(env, "udp://127.0.0.1:18403", &["d0", "d1", "d2", "d3"], 400, None);
        let r = run_load(ctx, 5, 1, None).await;
        load_balanced(&mut c, &r);
        let d = r.protocol_metrics.as_ref().and_then(|p| p.datagram.clone()).unwrap_or_default();
        let arrived = datagrams(&env.fx.udp_lossy.log) - before;
        c.add(
            CheckKind::Diagnosis,
            "20 sent and 10 received, kept as separate counts; every exchange saw a response",
            d.datagrams_sent == 20 && d.datagrams_received == 10 && d.exchanges_with_response == 5 && d.exchanges_silent == 0,
            format!("{d:?}"),
        );
        c.add(
            CheckKind::Diagnosis,
            "no delivery is inferred: the report states the ratio is an observation",
            r.notes.iter().any(|n| n.contains("never a delivery or loss rate")) && r.requests.transport_failures == 0,
            "",
        );
        c.add(
            CheckKind::GroundTruth,
            "the gateway relayed all 20 datagrams to the backend (which Anvil does not claim)",
            arrived == 20,
            format!("{arrived}"),
        );
        Outcome { main: None, recovery: None, checks: c, operator_log: vec![] }
    })
}

// ----------------------------------------------------------------- wiring ---

pub fn all() -> Vec<Def> {
    vec![
        Def { id: "CTRL-STREAMS", title: "Positive control through the streams gateway (HTTP/1.1, Alt-Svc)", run: ctrl },
        Def { id: "PROTO-001", title: "HTTP/1.1 keep-alive reuse through the gateway", run: proto001 },
        Def { id: "PROTO-002", title: "HTTP/2 over TLS end to end: trailers (direct control vs through the gateway)", run: proto002 },
        Def { id: "PROTO-005", title: "h2c against the TLS listener (+ h2c recovery on the cleartext listener)", run: proto005 },
        Def { id: "PROTO-006", title: "Forced HTTP/3 through the gateway's QUIC listener", run: proto006 },
        Def { id: "PROTO-007", title: "Forced HTTP/3 over a UDP-blocked path: no silent TCP", run: proto007 },
        Def { id: "PROTO-008", title: "HTTP/3 automatic fallback to TCP through the gateway", run: proto008 },
        Def { id: "PROTO-009", title: "WebSocket (HTTP/1.1 Upgrade) normal close relayed by the gateway", run: proto009 },
        Def { id: "PROTO-009-client-close", title: "WebSocket closed by Anvil is not attributed to the peer", run: proto009_client_close },
        Def { id: "PROTO-010", title: "WebSocket backend drop without a Close frame", run: proto010 },
        Def { id: "PROTO-012", title: "WebSocket over HTTP/2 extended CONNECT (TLS and h2c)", run: proto012 },
        Def { id: "PROTO-014", title: "gRPC HTTP 200 with an application error status in trailers", run: proto014 },
        Def { id: "PROTO-014-down", title: "gRPC backend down: HTTP 200 trailers-only grpc-status 14", run: proto014_down },
        Def { id: "PROTO-015", title: "gRPC stream reset before any terminal status", run: proto015 },
        Def { id: "PROTO-016", title: "gRPC unary/server/client/bidi (h2c) and unary over TLS", run: proto016 },
        Def { id: "PROTO-016-deadline", title: "gRPC client deadline exceeded through the gateway", run: proto016_deadline },
        Def { id: "UP-010-grpc", title: "gRPC backend header stall: gateway backend deadline", run: up010_grpc },
        Def { id: "PROTO-016-h3", title: "gRPC over HTTP/3 (four call modes), bridged to the h2c backend", run: proto016_h3 },
        Def { id: "PROTO-014-h3", title: "gRPC over HTTP/3: HTTP 200 with an error status in HTTP/3 trailers", run: proto014_h3 },
        Def {
            id: "PROTO-014-h3-down",
            title: "gRPC over HTTP/3 to a down backend: gateway trailers-only status 14",
            run: proto014_h3_down,
        },
        Def {
            id: "PROTO-016-h3-blocked",
            title: "Forced gRPC over HTTP/3 on a UDP-blocked path: no TCP fallback",
            run: proto016_h3_blocked,
        },
        Def {
            id: "PROTO-016-h3-fallback",
            title: "gRPC HTTP/3-with-fallback on a UDP-blocked path: two recorded attempts",
            run: proto016_h3_fallback,
        },
        Def { id: "GRPCWEB-001", title: "gRPC-Web binary via the grpc_web plugin (unary + server streaming, H1/H2)", run: grpcweb001 },
        Def { id: "GRPCWEB-002", title: "gRPC-Web text via the grpc_web plugin (unary + server streaming, H1/H3)", run: grpcweb002 },
        Def { id: "GRPCWEB-003", title: "gRPC-Web error status via the grpc_web plugin (binary and text)", run: grpcweb003 },
        Def { id: "GRPCWEB-down", title: "gRPC-Web to a down backend: gateway-authored terminal status", run: grpcweb_down },
        Def {
            id: "GRPCWEB-lookalike",
            title: "gRPC-Web to a route without the plugin: untranslated, no translation claim",
            run: grpcweb_lookalike,
        },
        Def { id: "GRPCWEB-refused", title: "gRPC-Web client streaming is refused before traffic", run: grpcweb_refused },
        Def { id: "PROTO-018", title: "SSE events then explicit cancel", run: proto018 },
        Def { id: "PROTO-018-idle", title: "SSE idle stream (no events within the idle limit)", run: proto018_idle },
        Def { id: "TRUST-007-sse", title: "SSE aborted mid-stream after HTTP 200", run: trust007_sse },
        Def { id: "PROTO-013", title: "WebSocket over HTTP/3 extended CONNECT (RFC 9220)", run: proto013 },
        Def { id: "PROTO-013-blocked", title: "WebSocket over HTTP/3 on a UDP-blocked path: no fallback", run: proto013_blocked },
        Def {
            id: "WS-DEFLATE-001",
            title: "WebSocket permessage-deflate offered through the gateway (HTTP/1.1): not negotiated, uncompressed",
            run: ws_deflate_h1,
        },
        Def {
            id: "WS-DEFLATE-002",
            title: "WebSocket permessage-deflate offered over HTTP/2 extended CONNECT (TLS, h2c): not negotiated",
            run: ws_deflate_h2,
        },
        Def {
            id: "WS-DEFLATE-003",
            title: "WebSocket permessage-deflate offered over HTTP/3 (RFC 9220): not negotiated",
            run: ws_deflate_h3,
        },
        Def {
            id: "WS-DEFLATE-lookalike",
            title: "A backend that compresses without negotiation: the gateway ends the session, no violation claimed",
            run: ws_deflate_lookalike,
        },
        Def { id: "PROTO-019", title: "TCP half-close through the stream proxy", run: proto019 },
        Def { id: "PROTO-019-echo", title: "TCP newline-framed echo through the stream proxy", run: proto019_echo },
        Def { id: "PROTO-019-tls", title: "TCP+TLS terminated at the gateway, tcps to the backend", run: proto019_tls },
        Def { id: "UP-002-tcp", title: "TCP stream proxy with its backend refused", run: up002_tcp },
        Def { id: "UP-004-tcps", title: "TLS stream: gateway's tcps leg rejects the backend certificate", run: up004_tcps },
        Def { id: "PROTO-020", title: "UDP silent backend: no response observed", run: proto020 },
        Def { id: "PROTO-021", title: "UDP lossy backend: partial responses", run: proto021 },
        Def { id: "PROTO-022", title: "DTLS terminated at the gateway (verified) to a UDP echo", run: proto022 },
        Def { id: "PROTO-022-wrong-root", title: "DTLS with the wrong trust root fails on the client side", run: proto022_wrong_root },
        Def { id: "LOAD-013-grpc", title: "Unary gRPC load through the gateway: status codes vs the operator log", run: load013_grpc },
        Def { id: "LOAD-013-ws", title: "WebSocket session load through the gateway: sessions and messages", run: load013_ws },
        Def { id: "LOAD-013-udp", title: "UDP load through the gateway: sent ≠ received, no delivery inferred", run: load013_udp },
        Def {
            id: "EXT-E21-GRPCWEB-ASSERT",
            title: "Untranslated gRPC-Web on an assertion route: framed refusal (v0.9.21)",
            run: e21_grpcweb_assert,
        },
        Def {
            id: "EXT-E21-GRPCWEB-RELABEL",
            title: "Request relabelled as gRPC-Web on an assertion route: JSON 415 (v0.9.21)",
            run: e21_grpcweb_relabel,
        },
        Def {
            id: "EXT-E21-GRPC-ADMISSION",
            title: "Native gRPC refused by route protocol admission: Trailers-Only 7",
            run: e21_grpc_admission,
        },
        Def { id: "EXT-E21-GRPC-BREAKER", title: "Native gRPC refused by an open breaker: Trailers-Only 14", run: e21_grpc_breaker },
        Def {
            id: "EXT-E21-WS-RELAY",
            title: "Backend's own WebSocket refusal relayed (v0.9.21): no gateway attribution",
            run: e21_ws_relay,
        },
    ]
}

pub fn profile() -> Profile {
    Profile {
        name: "streams",
        about: "Protocols through the gateway: H1/H2/h2c/H3, WebSocket, gRPC, SSE, TCP/TLS, UDP/DTLS (HTTP 18480, HTTPS+QUIC 18443)",
        scenarios: || all().into_iter().map(|d| (d.id, d.title)).collect(),
        run: |args| Box::pin(run(args)) as BoxFut<_>,
        up: || Box::pin(up()) as BoxFut<_>,
    }
}

async fn start() -> anyhow::Result<Env> {
    let certs = crate::gateway::repo_root().join("lab/.run/streams/certs");
    let fx = StreamsFixtures::start(&certs).await?;
    let gateway =
        Gateway::start("streams", "streams.conf", "streams.yaml", &[("LAB_CERTS", certs.display().to_string())], ADMIN_PORT, &[]).await?;
    // Let the gateway's own backend capability probes finish, then forget them.
    tokio::time::sleep(Duration::from_secs(2)).await;
    fx.clear_logs();
    Ok(Env { engine: Engine::new(), fx, gateway, trusted: true })
}

async fn run(args: RunArgs) -> anyhow::Result<Vec<ScenarioResult>> {
    let ctx = RunCtx::new("streams")?;
    let mut env = start().await?;
    let results = harness::run_defs(&ctx, &mut env, all(), &args.only, args.untrusted_pass).await;
    let finished = match &results {
        Ok(r) => harness::finish(&ctx, &env, r).map(|_| ()),
        Err(_) => Ok(()),
    };
    env.gateway.stop().await;
    finished?;
    results
}

async fn up() -> anyhow::Result<()> {
    let env = start().await?;
    println!(
        "streams lab running: HTTP {HTTP} (h1+h2c), HTTPS/H3 {HTTPS}, admin 127.0.0.1:{ADMIN_PORT}; lab CA {}; operator log {}",
        env.fx.certs_dir.join("ca.crt").display(),
        env.gateway.log_path.display()
    );
    println!(
        "routes: /proto/http/* /proto/h2/* /proto/h3/* /ws /anvil.lab.v1.Echo/* (gRPC over H2/h2c/H3) /grpc-down/* /grpc-slow/* \
         /grpcweb/* (grpc_web plugin) /grpcweb-raw/* (no plugin) /grpcweb-down/* /sse /sse-abort/*; \
         tcp 18401 (half-close) 18406 (tls->tcps) 18407 (refused) 18408 (echo) 18409 (tls->untrusted tcps); udp 18402 (silent) 18403 (lossy) 18404 (echo); dtls 18405"
    );
    harness::wait_for_shutdown().await?;
    env.gateway.stop().await;
    Ok(())
}
