//! A header value holding non-ASCII UTF-8 (obs-text on the wire) is sent as
//! its bytes, for configured headers and for auth values, as Anvil always
//! has. http 1.6 made `HeaderValue::from_str` refuse such values, so header
//! values are checked and built from their bytes. A line break or other
//! control character is still refused locally and nothing is sent.

use anvil_domain::auth::{AuthConfig, KeyLocation};
use anvil_domain::execution::FailureKind;
use anvil_domain::request::{KeyValue, RequestSpec};
use anvil_domain::secret::SensitiveValue;
use anvil_engine::{Engine, ExecutionContext, ExecutionOutput};
use anvil_fixtures::GroundTruth;
use anvil_fixtures::http as fx;
use anvil_transport::recorder::EventCtx;
use tokio_util::sync::CancellationToken;

fn init() {
    anvil_transport::init();
    anvil_fixtures::init();
}

async fn run(e: &Engine, s: RequestSpec) -> ExecutionOutput {
    e.execute(&ExecutionContext::standalone(s), EventCtx::none(), CancellationToken::new()).await
}

/// The value of header `name` on the last request the fixture received.
fn received(f: &fx::Fixture, name: &str) -> Option<String> {
    f.log.entries().into_iter().rev().find_map(|e| match e.event {
        GroundTruth::RequestReceived { headers, .. } => headers.into_iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v),
        _ => None,
    })
}

#[tokio::test]
async fn a_utf8_header_value_is_sent_as_its_bytes() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut s = RequestSpec::http("GET", &f.url("/echo"));
    s.headers.push(KeyValue::new("X-Tenant", "café"));
    s.auth = AuthConfig::ApiKey { name: "X-Api-Key".into(), value: SensitiveValue::template("tökén"), location: KeyLocation::Header };
    let o = run(&e, s).await;
    assert!(o.record.response.is_some(), "not sent: {:?}", o.record.attempts.last().and_then(|a| a.failure.as_ref()));
    assert_eq!(received(&f, "x-tenant").as_deref(), Some("café"));
    assert_eq!(received(&f, "x-api-key").as_deref(), Some("tökén"));
}

#[tokio::test]
async fn a_header_value_with_a_line_break_is_still_refused_and_nothing_is_sent() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut s = RequestSpec::http("GET", &f.url("/echo"));
    s.headers.push(KeyValue::new("X-Tenant", "café\r\nX-Injected: 1"));
    let o = run(&e, s).await;
    let fail = o.record.attempts.last().and_then(|a| a.failure.as_ref()).expect("a local failure");
    assert_eq!(fail.kind, FailureKind::InvalidHeader, "{fail:?}");
    assert!(o.record.response.is_none());
    assert_eq!(f.log.count_requests(), 0, "a request reached the server: {:?}", f.log.requests());
}
