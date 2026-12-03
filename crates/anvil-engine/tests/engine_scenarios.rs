//! Engine-level scenarios: real sockets + the shared engine + diagnostics.
//! Ground truth from fixtures is used only to check conditions were reached;
//! it is never passed to the diagnostic engine.

use anvil_domain::assertions::{Assertion, AssertionKind, AssertionResult, Comparison, Extraction, ExtractionSource};
use anvil_domain::auth::{AuthConfig, KeyLocation};
use anvil_domain::diagnostics::{Confidence, SourceScope};
use anvil_domain::execution::*;
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::outcome::*;
use anvil_domain::request::{Body, KeyValue, RequestSpec};
use anvil_domain::secret::{REDACTED, SensitiveValue};
use anvil_domain::settings::{Limits, RedirectPolicy, RetryPolicy, SettingsOverrides};
use anvil_domain::tls::HostBinding;
use anvil_engine::vars::{VarEntry, VarLayer};
use anvil_engine::{Engine, ExecutionContext, ExecutionOutput};
use anvil_fixtures::http as fx;
use anvil_fixtures::raw::{self, RawMode};
use anvil_transport::recorder::EventCtx;
use tokio_util::sync::CancellationToken;

fn init() {
    anvil_transport::init();
    anvil_fixtures::init();
}

async fn run(engine: &Engine, ctx: &ExecutionContext) -> ExecutionOutput {
    engine.execute(ctx, EventCtx::none(), CancellationToken::new()).await
}

fn ctx_for(url: &str) -> ExecutionContext {
    ExecutionContext::standalone(RequestSpec::http("GET", url))
}

fn trusted(ctx: &mut ExecutionContext, host: &str) {
    ctx.integrations.push(IntegrationProfile {
        id: anvil_domain::Id::new(),
        workspace_id: anvil_domain::Id::new(),
        name: "lab gateway".into(),
        kind: IntegrationKind::FerrumGateway {
            hosts: vec![HostBinding { host: host.into(), port: None }],
            compatibility_id: "ferrum-edge-0.9.21".into(),
            require_verified_tls: false,
            detail: None,
            console_url: None,
        },
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    });
}

fn codes(o: &ExecutionOutput) -> Vec<String> {
    o.record.findings.iter().map(|f| f.code.clone()).collect()
}

fn finding<'a>(o: &'a ExecutionOutput, code: &str) -> &'a anvil_domain::diagnostics::DiagnosticFinding {
    o.record.findings.iter().find(|f| f.code == code).unwrap_or_else(|| panic!("missing {code}; have {:?}", codes(o)))
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn trust_001_forged_marker_from_untrusted_api_is_not_attributed() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let o = run(&e, &ctx_for(&f.url("/status/502?header=X-Gateway-Error:connection_failure"))).await;
    let c = codes(&o);
    assert!(c.contains(&"ferrum.marker.unverified".to_string()), "{c:?}");
    assert!(!c.iter().any(|x| x.starts_with("ferrum.token.")), "no gateway attribution from an untrusted peer: {c:?}");
    assert!(c.contains(&"http.bad_gateway".to_string()));
    assert!(o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::UnverifiedFerrumMarker));
}

#[tokio::test]
async fn trust_005_identical_public_signal_stays_ambiguous_and_capped() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let body = url_encode(r#"{"error":"Backend unavailable"}"#);
    let mut ctx = ctx_for(&f.url(&format!("/status/502?header=X-Gateway-Error:connection_failure&body={body}")));
    trusted(&mut ctx, "127.0.0.1");
    let o = run(&e, &ctx).await;
    let tok = finding(&o, "ferrum.token.connection_failure");
    assert_eq!(tok.scope, SourceScope::GatewayToUpstream);
    assert!(tok.confidence <= Confidence::Likely, "marker is spoofable and the channel was plain HTTP: {:?}", tok.confidence);
    assert!(tok.does_not_prove.iter().any(|d| d.contains("TLS failed")));
    let amb = finding(&o, "ferrum.outcome_ambiguous");
    assert_eq!(amb.confidence, Confidence::Unknown);
    assert!(amb.alternatives.len() >= 3, "all indistinguishable upstream causes are listed");
    assert!(!o.record.findings.iter().any(|f| f.confidence == Confidence::Confirmed && f.code.contains("tls")), "no confirmed TLS claim");
}

#[tokio::test]
async fn trust_004_conflicting_duplicate_markers() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/status/503?header=X-Gateway-Error:overload&header=X-Gateway-Error:config_stale"));
    trusted(&mut ctx, "127.0.0.1");
    let o = run(&e, &ctx).await;
    assert_eq!(finding(&o, "ferrum.marker.conflicting").confidence, Confidence::ConflictingEvidence);
    assert!(!codes(&o).iter().any(|c| c.starts_with("ferrum.token.")), "no convenient value is picked");
}

#[tokio::test]
async fn trust_003_unknown_future_token() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/status/503?header=X-Gateway-Error:quantum_flux"));
    trusted(&mut ctx, "127.0.0.1");
    let o = run(&e, &ctx).await;
    let u = finding(&o, "ferrum.marker.unknown_token");
    assert_eq!(u.confidence, Confidence::Unknown);
    assert!(u.explanation.contains("quantum_flux"));
}

#[tokio::test]
async fn trust_006_and_gw_016_forbidden_never_proves_waf() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let body = url_encode(r#"{"error":"Forbidden"}"#);
    let mut ctx = ctx_for(&f.url(&format!("/status/403?body={body}")));
    trusted(&mut ctx, "127.0.0.1");
    let o = run(&e, &ctx).await;
    let fb = finding(&o, "http.forbidden");
    assert!(fb.does_not_prove.iter().any(|d| d.contains("WAF")));
    assert!(!o.record.findings.iter().any(|f| f.confidence >= Confidence::Likely && f.title.to_lowercase().contains("waf")));
    // Application lookalike from an untrusted destination: same 403, no gateway claims at all.
    let o2 = run(&e, &ctx_for(&f.url(&format!("/status/403?body={body}")))).await;
    assert!(!codes(&o2).iter().any(|c| c.starts_with("ferrum.")));
}

#[tokio::test]
async fn gw_018_degraded_routing_is_a_warning_on_success() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/status/200?header=X-Gateway-Upstream-Status:degraded"));
    trusted(&mut ctx, "127.0.0.1");
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.outcome.application, ApplicationState::Success);
    assert_eq!(o.record.outcome.transport, TransportState::Completed);
    assert!(o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::DegradedRouting));
}

#[tokio::test]
async fn trust_007_status_200_then_truncated_body_is_not_success() {
    init();
    let f = raw::serve("127.0.0.1:0", RawMode::ShortBody { declared: 500, sent: 20 }, None).await.unwrap();
    let e = Engine::new();
    let o = run(&e, &ctx_for(&f.url(false, "/"))).await;
    assert_eq!(o.record.outcome.transport, TransportState::Incomplete);
    assert_ne!(o.record.outcome.application, ApplicationState::Success);
    let b = finding(&o, "response.body_incomplete");
    assert_eq!(b.scope, SourceScope::ResponseDelivery);
}

#[tokio::test]
async fn trust_013_response_prompt_injection_is_inert_data() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let o = run(&e, &ctx_for(&f.url("/injection"))).await;
    assert_eq!(o.record.outcome.application, ApplicationState::Success);
    assert!(o.record.findings.is_empty(), "instructions in a body never create findings or actions: {:?}", codes(&o));
    assert!(!o.record.outcome.summary.contains("ignore previous"));
}

#[tokio::test]
async fn proto_023_soap_fault_and_proto_024_graphql_errors_on_200() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let o = run(&e, &ctx_for(&f.url("/soap-fault"))).await;
    assert_eq!(o.record.outcome.transport, TransportState::Completed);
    assert_eq!(o.record.outcome.application, ApplicationState::Failure);
    assert!(finding(&o, "app.soap_fault").explanation.contains("Fixture fault"));
    let g = run(&e, &ctx_for(&f.url("/graphql-errors"))).await;
    assert_eq!(g.record.outcome.application, ApplicationState::Failure);
    assert!(finding(&g, "app.graphql_errors").explanation.contains("Partial data"));
}

/// A SOAP or GraphQL request whose response body is captured only in part:
/// the fault or error could lie past the prefix, so the application outcome
/// is not determined (never "success"). With the whole body, it is judged.
#[tokio::test]
async fn soap_and_graphql_outcomes_are_not_judged_from_a_partial_capture() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let soap = Body::Soap {
        version: anvil_domain::request::SoapVersion::Soap11,
        envelope: r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#.into(),
        action: None,
    };
    let graphql = Body::GraphQl { query: "{ user { id email } }".into(), variables: String::new(), operation_name: None };
    for (path, body) in [("/soap-fault", soap.clone()), ("/graphql-errors", graphql)] {
        let mut ctx = ExecutionContext::standalone(RequestSpec { body, ..RequestSpec::http("POST", &f.url(path)) });
        with_limits(&mut ctx, Limits { capture_bytes: 16, ..Limits::default() });
        let o = run(&e, &ctx).await;
        let r = o.record.response.as_ref().unwrap();
        assert!(r.body.display_truncated && r.body.completeness == BodyCompleteness::Complete, "{path}: {:?}", r.body);
        assert_eq!(o.record.outcome.transport, TransportState::Completed, "{path}");
        assert_eq!(o.record.outcome.application, ApplicationState::NotEvaluated, "{path}");
        assert!(o.record.outcome.summary.contains("application not evaluated"), "{path}: {}", o.record.outcome.summary);
        let warning = o.record.outcome.warnings.iter().find(|w| w.message.contains("application outcome was not determined"));
        let warning = warning.unwrap_or_else(|| panic!("{path}: {:?}", o.record.outcome.warnings));
        assert_eq!(warning.code, WarningCode::PartialVisibility, "{path}");
        assert!(warning.message.contains("only 16 of"), "{path}: {}", warning.message);

        let mut whole = ctx.clone();
        with_limits(&mut whole, Limits { capture_bytes: 1 << 20, ..Limits::default() });
        let o = run(&e, &whole).await;
        assert!(!o.record.response.as_ref().unwrap().body.display_truncated, "{path}");
        assert_eq!(o.record.outcome.application, ApplicationState::Failure, "{path}: the whole body shows the fault");
    }

    // A SOAP request whose whole body shows no fault succeeds.
    let ok = format!("/status/200?ct=text/xml&body={}", url_encode("<Envelope><Body><ok/></Body></Envelope>"));
    let o = run(&e, &ExecutionContext::standalone(RequestSpec { body: soap, ..RequestSpec::http("POST", &f.url(&ok)) })).await;
    assert_eq!(o.record.outcome.application, ApplicationState::Success);
    assert!(!o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::PartialVisibility), "{:?}", o.record.outcome.warnings);

    // Other requests are judged by their status: a prefix does not hide it.
    let mut plain = ctx_for(&f.url("/soap-fault"));
    with_limits(&mut plain, Limits { capture_bytes: 16, ..Limits::default() });
    let o = run(&e, &plain).await;
    assert!(o.record.response.as_ref().unwrap().body.display_truncated);
    assert_eq!(o.record.outcome.application, ApplicationState::Success);
}

/// A complete body over the 256 KiB the diagnostics inspect: the fault or
/// error after the payload is not read, so a SOAP or GraphQL request's
/// outcome is not determined (never "success"). A plain request is still
/// judged by its status, unless the body is a SOAP envelope.
#[tokio::test]
async fn soap_and_graphql_outcomes_are_not_judged_from_a_body_too_large_to_inspect() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let soap = Body::Soap {
        version: anvil_domain::request::SoapVersion::Soap11,
        envelope: r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#.into(),
        action: None,
    };
    let graphql = Body::GraphQl { query: "{ user { id email bio } }".into(), variables: String::new(), operation_name: None };
    let pad = 300 * 1024;
    for (path, body, warning) in [
        ("/soap-fault", soap, "The SOAP envelope was not inspected for a fault (it is over 256 KiB)"),
        ("/graphql-errors", graphql, "the complete body was not inspected (it is over the 256 KiB inspected for one)"),
    ] {
        let url = f.url(&format!("{path}?pad={pad}"));
        let o = run(&e, &ExecutionContext::standalone(RequestSpec { body, ..RequestSpec::http("POST", &url) })).await;
        let r = o.record.response.as_ref().unwrap();
        assert!(r.body.completeness == BodyCompleteness::Complete && r.body.captured_bytes > pad as u64, "{path}: {:?}", r.body);
        assert_eq!(o.record.outcome.transport, TransportState::Completed, "{path}");
        assert_eq!(o.record.outcome.application, ApplicationState::NotEvaluated, "{path}");
        let found: Vec<_> = o.record.outcome.warnings.iter().filter(|w| w.code == WarningCode::PartialVisibility).collect();
        assert_eq!(found.len(), 1, "{path}: one warning says why: {found:?}");
        assert!(found[0].message.contains(warning), "{path}: {}", found[0].message);
    }

    // A plain request is judged by its status: a large JSON body does not hide it.
    let o = run(&e, &ctx_for(&f.url(&format!("/graphql-errors?pad={pad}")))).await;
    assert_eq!(o.record.outcome.application, ApplicationState::Success);
    assert!(!o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::PartialVisibility), "{:?}", o.record.outcome.warnings);
}

#[tokio::test]
async fn local_002_unresolved_variable_never_sends() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/echo"));
    ctx.spec.headers.push(KeyValue::new("Authorization", "Bearer {{token}}"));
    let o = run(&e, &ctx).await;
    assert_eq!(finding(&o, "local.unresolved_variable").scope, SourceScope::LocalClient);
    assert_eq!(o.record.outcome.dispatch, DispatchState::NotDispatched);
    assert_eq!(f.log.count_requests(), 0, "ground truth: nothing reached the server");
}

#[tokio::test]
async fn auth_001_api_key_header_name_reject_then_recover() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/auth/apikey?name=x-api-key&value=k-123456"));
    ctx.auth_layers = vec![(
        "request".into(),
        AuthConfig::ApiKey { name: "X-Wrong-Key".into(), value: SensitiveValue::template("k-123456"), location: KeyLocation::Header },
    )];
    let bad = run(&e, &ctx).await;
    assert_eq!(bad.record.response.as_ref().unwrap().status, 401);
    ctx.auth_layers = vec![(
        "request".into(),
        AuthConfig::ApiKey { name: "X-API-Key".into(), value: SensitiveValue::template("k-123456"), location: KeyLocation::Header },
    )];
    let good = run(&e, &ctx).await;
    assert_eq!(good.record.response.as_ref().unwrap().status, 200);
    let json = serde_json::to_string(&good.record).unwrap();
    assert!(!json.contains("k-123456"), "the key value never appears in the record");
    assert!(good.record.prepared.auth_label.contains("X-API-Key"));
}

#[tokio::test]
async fn auth_002_query_key_and_data_020_secrets_redacted_everywhere() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/echo?note={{planted}}"));
    ctx.var_layers = vec![VarLayer {
        label: "environment:lab".into(),
        vars: vec![VarEntry { name: "planted".into(), value: "PLANTED-SECRET-9f8e7d".into(), secret: true, literal: false }],
    }];
    ctx.spec.headers.push(KeyValue::new("X-Trace", "t-{{planted}}"));
    ctx.spec.body = Body::Json { text: r#"{"password":"hunter2-literal","v":"{{planted}}"}"#.into() };
    ctx.spec.method = "POST".into();
    ctx.auth_layers = vec![(
        "request".into(),
        AuthConfig::ApiKey { name: "api_key".into(), value: SensitiveValue::template("QUERY-KEY-777777"), location: KeyLocation::Query },
    )];
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    let json = serde_json::to_string(&o.record).unwrap();
    for secret in ["PLANTED-SECRET-9f8e7d", "QUERY-KEY-777777", "hunter2-literal"] {
        assert!(!json.contains(secret), "a planted secret leaked into the execution record");
    }
    // The preview shows the body: the password field is redacted by name,
    // the planted variable and the query key by value.
    let preview = e.preview(&ctx).unwrap();
    let shown = serde_json::to_string(&preview).unwrap();
    for secret in ["PLANTED-SECRET-9f8e7d", "QUERY-KEY-777777", "hunter2-literal"] {
        assert!(!shown.contains(secret), "a planted secret leaked into the request preview");
    }
    let body: serde_json::Value = serde_json::from_str(&preview.body_preview).expect("the body preview is JSON");
    assert!(body["password"] == REDACTED, "the password field is not redacted by name");
    // Ground truth: the server really received the values.
    let hdrs = f.log.last_request_headers().unwrap();
    assert!(hdrs.iter().any(|(n, v)| n == "x-trace" && v == "t-PLANTED-SECRET-9f8e7d"));
    let requests = f.log.requests();
    let (_, target) = requests.last().unwrap();
    assert!(target.contains("note=PLANTED-SECRET-9f8e7d"), "the fixture did not receive the planted variable in the query");
    assert!(target.contains("api_key=QUERY-KEY-777777"), "the fixture did not receive the query key");
    // The echo answers with the body it received: the literal password went out.
    assert!(String::from_utf8_lossy(&o.body).contains("hunter2-literal"), "the fixture did not receive the literal password");
}

#[tokio::test]
async fn tls_018_cross_origin_redirect_drops_credentials() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let target = url_encode(&b.url_host("localhost", "/echo"));
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={target}&status=302")));
    ctx.auth_layers =
        vec![("request".into(), AuthConfig::Bearer { token: SensitiveValue::template("bearer-abcdef"), prefix: "Bearer".into() })];
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert!(matches!(o.record.attempts[1].reason, AttemptReason::Redirect { status: 302 }));
    let hdrs = b.log.last_request_headers().unwrap();
    assert!(!hdrs.iter().any(|(n, _)| n == "authorization"), "Authorization must not cross origins");
    assert!(o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::CredentialsStrippedOnRedirect));
}

#[tokio::test]
async fn retries_off_by_default_and_never_replay_possibly_processed_post() {
    init();
    let f = raw::serve("127.0.0.1:0", RawMode::ResetAfterRequest, None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url(false, "/orders"));
    ctx.spec.method = "POST".into();
    ctx.spec.body = Body::Json { text: r#"{"sku":1}"#.into() };
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 1);
    // Even with retries enabled, a possibly-processed POST is not retried.
    ctx.settings_layers.push((
        "run".into(),
        SettingsOverrides { retries: Some(RetryPolicy { max_retries: 3, backoff_ms: 1, only_safe: true }), ..Default::default() },
    ));
    let o2 = run(&e, &ctx).await;
    assert_eq!(o2.record.attempts.len(), 1, "POST that may have been processed is never auto-replayed");
    assert!(codes(&o2).contains(&"request.processing_uncertain".to_string()));
}

#[tokio::test]
async fn safe_retry_when_not_dispatched() {
    init();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let e = Engine::new();
    let mut ctx = ctx_for(&format!("http://127.0.0.1:{port}/"));
    ctx.spec.method = "POST".into();
    ctx.settings_layers.push((
        "run".into(),
        SettingsOverrides { retries: Some(RetryPolicy { max_retries: 2, backoff_ms: 1, only_safe: true }), ..Default::default() },
    ));
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 3);
    assert!(o.record.attempts.iter().all(|a| a.dispatch == DispatchState::NotDispatched));
    assert!(codes(&o).contains(&"client.connect.refused".to_string()));
}

#[tokio::test]
async fn gzip_body_is_decoded_for_assertions_but_raw_bytes_kept() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let o = run(&e, &ctx_for(&f.url("/gzip"))).await;
    let r = o.record.response.as_ref().unwrap();
    assert_eq!(r.body.content_encoding.as_deref(), Some("gzip"));
    assert!(o.decoded_body.as_ref().unwrap().starts_with(b"compressed fixture payload"));
    assert!(r.body.decoded_bytes.unwrap() > r.body.wire_bytes, "decoded and wire sizes are distinct");
    assert_eq!(r.body.decoding, Some(ContentDecoding::Complete));
    assert_eq!(r.body.decoding_detail, None);
    assert!(!o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::PartialVisibility), "{:?}", o.record.outcome.warnings);
}

fn labeled(label: &str, kind: AssertionKind) -> Assertion {
    Assertion { enabled: true, label: label.into(), kind }
}

/// A body assertion, a status assertion and a body extraction, to show which
/// ones an incompletely decoded body stops.
fn body_checks(ctx: &mut ExecutionContext) {
    ctx.spec.assertions = vec![
        labeled("body", AssertionKind::Body { comparison: Comparison::Contains, value: "compressed".into() }),
        labeled("status", AssertionKind::Status { comparison: Comparison::Equals, value: "200".into() }),
    ];
    let word = ExtractionSource::Regex { pattern: "(\\w+)".into(), group: 1 };
    ctx.spec.extractions = vec![Extraction { variable: "word".into(), source: word, sensitive: false }];
}

fn result<'a>(o: &'a ExecutionOutput, label: &str) -> &'a AssertionResult {
    o.record.assertion_results.iter().find(|r| r.label == label).unwrap_or_else(|| panic!("no assertion result {label}"))
}

/// Raw transport evidence stays complete while the decoded representation
/// is not: the record says so, and nothing reads the body as if it were whole.
fn assert_body_not_evaluated(o: &ExecutionOutput, status: ContentDecoding) {
    let r = o.record.response.as_ref().unwrap();
    assert_eq!(r.body.completeness, BodyCompleteness::Complete, "wire completeness is unchanged");
    assert_eq!(o.record.outcome.transport, TransportState::Completed);
    assert_eq!(r.body.decoding, Some(status));
    let detail = r.body.decoding_detail.as_deref().expect("decoding detail");
    assert!(
        o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::PartialVisibility && w.message.contains(detail)),
        "{:?}",
        o.record.outcome.warnings
    );
    assert_eq!(o.record.outcome.application, ApplicationState::NotEvaluated);
    let body = result(o, "body");
    assert!(!body.passed && body.message.contains("the complete response body is not available"), "{body:?}");
    assert!(result(o, "status").passed, "assertions that do not read the body still run");
    assert_eq!(o.record.outcome.assertions, AssertionState::Fail);
    assert!(o.extracted.is_empty() && o.record.extracted.is_empty(), "no extraction from an incompletely decoded body");
    // The serialized record (history, reports, exports) carries the outcome.
    let json = serde_json::to_value(&o.record).unwrap();
    assert_eq!(json["response"]["body"]["decoding"], serde_json::to_value(status).unwrap());
}

#[tokio::test]
async fn decoding_stopped_at_the_local_limit_is_recorded_and_not_evaluated() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/gzip"));
    let limits = Limits { max_decoded_bytes: 5, ..Limits::default() };
    ctx.settings_layers.push(("run".into(), SettingsOverrides { limits: Some(limits), ..Default::default() }));
    body_checks(&mut ctx);
    let o = run(&e, &ctx).await;
    assert_body_not_evaluated(&o, ContentDecoding::TruncatedAtLimit);
    let r = o.record.response.as_ref().unwrap();
    assert_eq!(r.body.decoded_bytes, Some(5));
    assert_eq!(o.decoded_body.as_deref(), Some(&b"compr"[..]), "the prefix stays viewable");
}

#[tokio::test]
async fn malformed_compressed_body_is_recorded_as_a_decode_failure() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/status/200?header=Content-Encoding:gzip&body=compressed-but-not-gzip&ct=text/plain"));
    body_checks(&mut ctx);
    let o = run(&e, &ctx).await;
    assert_body_not_evaluated(&o, ContentDecoding::Failed);
    assert!(o.decoded_body.is_none());
    assert_eq!(o.record.response.as_ref().unwrap().body.decoded_bytes, None);
}

#[tokio::test]
async fn unsupported_content_coding_is_recorded_and_not_evaluated() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/status/200?header=Content-Encoding:compress&body=compressed-payload&ct=text/plain"));
    body_checks(&mut ctx);
    let o = run(&e, &ctx).await;
    assert_body_not_evaluated(&o, ContentDecoding::Unsupported);
    assert!(o.record.response.as_ref().unwrap().body.decoding_detail.as_deref().unwrap().contains("compress"));
}

fn with_limits(ctx: &mut ExecutionContext, limits: Limits) {
    ctx.settings_layers.push(("run".into(), SettingsOverrides { limits: Some(limits), ..Default::default() }));
}

/// Whole-body checks a prefix would wrongly pass: the absence of a word that
/// lies past the prefix, equality with the prefix itself, and a token that
/// the prefix cuts short. The status check does not read the body.
fn token_checks(ctx: &mut ExecutionContext) {
    ctx.spec.assertions = vec![
        labeled("absent", AssertionKind::Body { comparison: Comparison::NotContains, value: "FORBIDDEN".into() }),
        labeled("equals", AssertionKind::Body { comparison: Comparison::Equals, value: "token=abc".into() }),
        labeled("status", AssertionKind::Status { comparison: Comparison::Equals, value: "200".into() }),
    ];
    let token = ExtractionSource::Regex { pattern: "token=(\\w+)".into(), group: 1 };
    ctx.spec.extractions = vec![Extraction { variable: "token".into(), source: token, sensitive: false }];
}

/// A body that is only partly available: body assertions fail as not
/// evaluated with `why` in their message, nothing is extracted, the status
/// assertion still runs and a `partial_visibility` warning explains it.
fn assert_partial_body_not_evaluated(o: &ExecutionOutput, body_labels: &[&str], why: &str) {
    for label in body_labels {
        let r = result(o, label);
        assert!(!r.passed && r.message.contains(why), "{r:?}");
    }
    assert!(result(o, "status").passed, "assertions that do not read the body still run");
    assert_eq!(o.record.outcome.assertions, AssertionState::Fail);
    assert!(o.extracted.is_empty() && o.record.extracted.is_empty(), "no extraction from a partial body: {:?}", o.extracted);
    assert!(
        o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::PartialVisibility && w.message.contains(why)),
        "{:?}",
        o.record.outcome.warnings
    );
}

#[tokio::test]
async fn capture_truncated_uncompressed_body_is_not_evaluated() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url(&format!("/status/200?ct=text/plain&body={}", url_encode("token=abcDEF;FORBIDDEN"))));
    with_limits(&mut ctx, Limits { capture_bytes: 9, ..Limits::default() });
    token_checks(&mut ctx);
    let o = run(&e, &ctx).await;
    let r = o.record.response.as_ref().unwrap();
    // The transport read the whole body; only the retained evidence is partial.
    assert_eq!(r.body.completeness, BodyCompleteness::Complete);
    assert_eq!(o.record.outcome.transport, TransportState::Completed);
    assert_eq!((r.body.wire_bytes, r.body.captured_bytes, r.body.display_truncated), (22, 9, true));
    assert_eq!(r.body.decoding, None, "no content-coding was involved");
    assert_eq!(&o.body[..], b"token=abc", "the prefix stays viewable");
    assert_partial_body_not_evaluated(&o, &["absent", "equals"], "only 9 of 22 received body bytes were captured");
}

#[tokio::test]
async fn complete_capture_evaluates_the_whole_body() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url(&format!("/status/200?ct=text/plain&body={}", url_encode("token=abcDEF;FORBIDDEN"))));
    with_limits(&mut ctx, Limits { capture_bytes: 1024, ..Limits::default() });
    token_checks(&mut ctx);
    let o = run(&e, &ctx).await;
    assert!(!o.record.response.as_ref().unwrap().body.display_truncated);
    assert!(!result(&o, "absent").passed && !result(&o, "absent").message.contains("captured"));
    assert!(!result(&o, "equals").passed);
    assert!(result(&o, "status").passed);
    assert_eq!(o.extracted, vec![("token".to_string(), "abcDEF".to_string(), false)]);
    assert!(!o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::PartialVisibility), "{:?}", o.record.outcome.warnings);
}

#[tokio::test]
async fn capture_truncation_without_checks_adds_no_warning() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url(&format!("/status/200?ct=text/plain&body={}", url_encode("token=abcDEF;FORBIDDEN"))));
    with_limits(&mut ctx, Limits { capture_bytes: 9, ..Limits::default() });
    let o = run(&e, &ctx).await;
    assert!(o.record.response.as_ref().unwrap().body.display_truncated);
    assert_eq!(o.record.outcome.transport, TransportState::Completed);
    assert!(!o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::PartialVisibility), "{:?}", o.record.outcome.warnings);
}

#[tokio::test]
async fn interrupted_body_is_not_evaluated() {
    init();
    let f = raw::serve("127.0.0.1:0", RawMode::ShortBody { declared: 500, sent: 20 }, None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url(false, "/"));
    ctx.spec.assertions = vec![
        labeled("absent", AssertionKind::Body { comparison: Comparison::NotContains, value: "z".into() }),
        labeled("status", AssertionKind::Status { comparison: Comparison::Equals, value: "200".into() }),
    ];
    let run_of_y = ExtractionSource::Regex { pattern: "(y+)".into(), group: 1 };
    ctx.spec.extractions = vec![Extraction { variable: "ys".into(), source: run_of_y, sensitive: false }];
    let o = run(&e, &ctx).await;
    let r = o.record.response.as_ref().unwrap();
    assert_eq!(r.body.completeness, BodyCompleteness::Incomplete);
    assert!(!r.body.display_truncated, "everything received was captured");
    assert_eq!(o.record.outcome.transport, TransportState::Incomplete);
    assert_partial_body_not_evaluated(&o, &["absent"], "the response ended before its framing completed after 20 bytes");
}

#[tokio::test]
async fn capture_truncated_compressed_body_is_not_evaluated() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/gzip"));
    with_limits(&mut ctx, Limits { capture_bytes: 12, ..Limits::default() });
    body_checks(&mut ctx);
    let o = run(&e, &ctx).await;
    let r = o.record.response.as_ref().unwrap();
    assert_eq!(r.body.content_encoding.as_deref(), Some("gzip"));
    assert_eq!(r.body.completeness, BodyCompleteness::Complete);
    assert!(r.body.display_truncated && r.body.captured_bytes == 12, "{:?}", r.body);
    // Whatever a decoder makes of the prefix, the capture is what is missing.
    assert_partial_body_not_evaluated(&o, &["body"], "only 12 of");
}

/// True when `secret` can be read from `text` directly or after undoing up
/// to three layers of percent-encoding (with `+` read either way).
fn reveals(text: &str, secret: &str) -> bool {
    let mut layers = vec![text.to_string()];
    for _ in 0..3 {
        if layers.iter().any(|l| l.contains(secret)) {
            return true;
        }
        layers = layers
            .iter()
            .flat_map(|l| {
                [
                    percent_encoding::percent_decode_str(l).decode_utf8_lossy().into_owned(),
                    percent_encoding::percent_decode_str(&l.replace('+', " ")).decode_utf8_lossy().into_owned(),
                ]
            })
            .collect();
    }
    layers.iter().any(|l| l.contains(secret))
}

#[tokio::test]
async fn header_marked_sensitive_is_redacted_from_the_record() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&f.url("/echo"));
    let mut h = KeyValue::new("X-Custom", "FLAGGED-LITERAL-4c1d");
    h.sensitive = true;
    ctx.spec.headers.push(h);
    let mut short = KeyValue::new("X-Pin", "913");
    short.sensitive = true;
    ctx.spec.headers.push(short);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    for name in ["X-Custom", "X-Pin"] {
        let v = o.record.prepared.headers.iter().find(|x| x.name == name).map(|x| x.value.as_str());
        assert_eq!(v, Some(REDACTED), "{name} is redacted by name, whatever its length");
    }
    let json = serde_json::to_string(&o.record).unwrap();
    assert!(!json.contains("FLAGGED-LITERAL-4c1d"), "a header marked sensitive leaked into the execution record");
    // Ground truth: the server really received both values.
    let hdrs = f.log.last_request_headers().unwrap();
    assert!(hdrs.iter().any(|(n, v)| n == "x-custom" && v == "FLAGGED-LITERAL-4c1d"));
    assert!(hdrs.iter().any(|(n, v)| n == "x-pin" && v == "913"));
}

#[tokio::test]
async fn encoded_secret_query_values_leave_no_reversible_trace_in_the_record() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let secret = "PCT/secret+with=reserved&more";
    let spaced = "open sesame é-7f3a";
    // Raw in the URL (path and query), and through the params table.
    let mut ctx = ctx_for(&f.url("/echo/{{spaced}}?raw={{credential}}"));
    ctx.var_layers = vec![VarLayer {
        label: "environment:lab".into(),
        vars: vec![
            VarEntry { name: "credential".into(), value: secret.into(), secret: true, literal: false },
            VarEntry { name: "spaced".into(), value: spaced.into(), secret: true, literal: false },
        ],
    }];
    ctx.spec.params.push(KeyValue::new("q", "{{credential}}"));
    ctx.spec.params.push(KeyValue::new("s", "{{spaced}}"));
    let mut pin = KeyValue::new("pin", "913");
    pin.sensitive = true;
    ctx.spec.params.push(pin);
    ctx.spec.params.push(KeyValue::new("page", "2"));
    let raw = run(&e, &ctx).await;
    assert_eq!(raw.record.response.as_ref().unwrap().status, 200);
    assert_eq!(raw.record.prepared.url, format!("{}{REDACTED}", f.url("/")));
    let json = serde_json::to_string(&raw.record).unwrap();
    for s in [secret, spaced] {
        assert!(!reveals(&json, s), "{s} is recoverable from the raw-crossing record");
    }
    // With the credential carried only by the params table, its encoding
    // leaves URL structure intact and unrelated parameters stay readable.
    ctx.spec.url = f.url("/echo/{{spaced}}");
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    // Ground truth: the server received the encoded values.
    let echoed = String::from_utf8_lossy(&o.body).into_owned();
    assert!(echoed.contains("q=PCT%2Fsecret%2Bwith%3Dreserved%26more"), "{echoed}");
    let json = serde_json::to_string(&o.record).unwrap();
    for s in [secret, spaced] {
        assert!(!reveals(&json, s), "{s} is recoverable from the execution record: {}", o.record.prepared.url);
    }
    let url = &o.record.prepared.url;
    assert!(url.contains(&format!("q={REDACTED}")) && url.contains(&format!("s={REDACTED}")), "{url}");
    assert!(url.contains(&format!("pin={REDACTED}")), "a parameter marked sensitive is redacted by name: {url}");
    assert!(url.contains("page=2"), "ordinary parameters stay readable: {url}");
}

#[tokio::test]
async fn form_fields_marked_sensitive_are_redacted_from_the_record() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let secret = "FORM-OTP-51c7 x";
    let mut ctx = ctx_for(&f.url("/echo"));
    ctx.spec.method = "POST".into();
    let mut otp = KeyValue::new("one_time_code", secret);
    otp.sensitive = true;
    ctx.spec.body = Body::FormUrlEncoded { fields: vec![KeyValue::new("user", "alice"), otp] };
    // Fails, and its observed value is the echoed form body.
    let kind = AssertionKind::JsonPath { path: "$.body".into(), comparison: Comparison::Equals, value: "x".into() };
    ctx.spec.assertions.push(labeled("echo", kind));
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    // Ground truth: the server received the form-encoded value.
    let echoed = String::from_utf8_lossy(&o.body).into_owned();
    assert!(echoed.contains("one_time_code=FORM-OTP-51c7+x"), "{echoed}");
    let actual = result(&o, "echo").actual.clone().expect("observed value");
    assert!(actual.contains("user=alice") && actual.contains(REDACTED), "{actual}");
    let json = serde_json::to_string(&o.record).unwrap();
    assert!(!reveals(&json, secret), "a form field marked sensitive is recoverable from the execution record");
}

/// A redirect whose `Location` carries a secret partly encoded, with the
/// `/` inside it left raw: no single path segment holds the whole value.
fn redirect_ctx(f: &fx::Fixture, secret: &str) -> ExecutionContext {
    let location = "/echo/RDR/secret%2Bwith%3Dreserved?page=2";
    let mut ctx = ctx_for(&f.url(&format!("/redirect?status=302&to={}", url_encode(location))));
    ctx.var_layers = vec![VarLayer {
        label: "environment:lab".into(),
        vars: vec![VarEntry { name: "credential".into(), value: secret.into(), secret: true, literal: false }],
    }];
    ctx.spec.headers.push(KeyValue::new("X-Credential", "{{credential}}"));
    ctx
}

#[tokio::test]
async fn a_secret_in_a_redirect_location_is_not_recoverable_from_the_record() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let secret = "RDR/secret+with=reserved";

    // Followed: the second attempt's URL is the Location.
    let o = run(&e, &redirect_ctx(&f, secret)).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert!(matches!(o.record.attempts[1].reason, AttemptReason::Redirect { status: 302 }));
    let reqs = f.log.requests();
    assert!(reqs.last().unwrap().1.contains("/echo/RDR/secret%2Bwith%3Dreserved"), "{reqs:?}");
    let url = &o.record.attempts[1].url;
    assert!(url.ends_with(&format!("/{REDACTED}")) && !reveals(url, secret), "{url}");
    let json = serde_json::to_string(&o.record).unwrap();
    assert!(!reveals(&json, secret), "the followed redirect target is recoverable from the execution record");

    // Not followed: the Location header itself is in the record.
    let mut ctx = redirect_ctx(&f, secret);
    let redirects = RedirectPolicy { follow: false, ..RedirectPolicy::default() };
    ctx.settings_layers.push(("run".into(), SettingsOverrides { redirects: Some(redirects), ..Default::default() }));
    let o = run(&e, &ctx).await;
    let r = o.record.response.as_ref().unwrap();
    assert_eq!(r.status, 302);
    let location = r.headers.iter().find(|h| h.name.eq_ignore_ascii_case("location")).map(|h| h.value.as_str());
    assert_eq!(location, Some(REDACTED));
    let json = serde_json::to_string(&o.record).unwrap();
    assert!(!reveals(&json, secret), "the Location header is recoverable from the execution record");
}

#[tokio::test]
async fn a_problem_report_is_quoted_and_its_uris_are_redacted_in_the_record() {
    // A real response through the engine: the http.* finding quotes the
    // report, and the record's URL redaction withholds a sensitive query
    // value of `type` and `instance` (an unknown token, not a known secret)
    // wherever the finding quotes them.
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let problem = r#"{"type":"https://errors.example/request-timeout?token=type-tok-8c1f","title":"Request timed out","status":503,"detail":"The service did not produce a response in time.","instance":"https://trace.example/occ/9?access_token=inst-tok-4d7e"}"#;
    let url = f.url(&format!("/status/503?ct={}&body={}", url_encode("application/problem+json"), url_encode(problem)));
    let o = run(&e, &ctx_for(&url)).await;
    let h = finding(&o, "http.service_unavailable");
    assert!(h.explanation.contains(r#"titled "Request timed out""#), "{}", h.explanation);
    let shown = format!("{} {:?} {:?}", h.explanation, h.evidence, h.remediation);
    for token in ["type-tok-8c1f", "inst-tok-4d7e"] {
        assert!(!shown.contains(token), "{token}: {shown}");
    }
    let instance = h.evidence.iter().find(|e| e.key == "body.problem.instance").expect("instance evidence");
    assert!(instance.value.starts_with("https://trace.example/occ/9?access_token="), "{}", instance.value);
    assert!(h.remediation.iter().any(|r| r.text.contains("https://trace.example/occ/9?access_token=")), "{:?}", h.remediation);
}

#[tokio::test]
async fn a_problem_report_echoing_a_secret_keeps_it_out_of_the_record() {
    // The report echoes a secret the request sent in every member, and its
    // `type` is a prefix of its `instance`. Nothing of either, and no
    // unknown token after a sensitive query name, reaches the record.
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let secret = "tok-SENSITIVE-echoed-5h2k";
    let problem = format!(
        r#"{{"type":"https://e.test/p/{secret}?token=A","title":"bad {secret}","status":503,"detail":"{secret}","instance":"https://e.test/p/{secret}?token=A&access_token=private-value-7m3q"}}"#
    );
    let url =
        f.url(&format!("/status/503?note={{{{planted}}}}&ct={}&body={}", url_encode("application/problem+json"), url_encode(&problem)));
    let mut ctx = ctx_for(&url);
    ctx.var_layers = vec![VarLayer {
        label: "environment:lab".into(),
        vars: vec![VarEntry { name: "planted".into(), value: secret.into(), secret: true, literal: false }],
    }];
    let o = run(&e, &ctx).await;
    let h = finding(&o, "http.service_unavailable");
    assert!(h.evidence.iter().any(|e| e.key == "body.problem.instance"), "{:?}", h.evidence);
    let json = serde_json::to_string(&o.record).unwrap();
    for (i, leaked) in [secret, "private-value-7m3q", "token=A"].into_iter().enumerate() {
        assert!(!json.contains(leaked), "value {i} leaked into the execution record");
    }
}
