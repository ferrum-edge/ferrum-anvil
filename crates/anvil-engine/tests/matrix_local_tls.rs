//! Failure-matrix cases for local preparation, client-leg deadlines, TLS
//! trust scoping, proxies, body encodings and diagnostic trust. Real sockets
//! and the shared engine; fixture ground truth is only used to check that a
//! condition was (or was not) reached.

use anvil_domain::diagnostics::{Confidence, SourceScope};
use anvil_domain::execution::{DispatchState, FailureKind, Phase, PhaseStatus, TlsVerification};
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::outcome::TransportState;
use anvil_domain::request::{AttachmentRef, Body, RequestSpec};
use anvil_domain::settings::{ProxySelection, ResolverMode, SettingsOverrides, TimeoutOverrides};
use anvil_domain::tls::{HostBinding, ProxyKind, ProxyProfile, TlsProfile};
use anvil_domain::{Id, outcome::ApplicationState};
use anvil_engine::{Engine, ExecutionContext, ExecutionOutput};
use anvil_fixtures::http as fx;
use anvil_fixtures::pki::LabPki;
use anvil_fixtures::raw::{self, RawMode};
use anvil_fixtures::tlsserver::TlsServerOptions;
use anvil_transport::recorder::EventCtx;
use std::io::ErrorKind;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_util::sync::CancellationToken;

fn init() {
    anvil_transport::init();
    anvil_fixtures::init();
}

fn pki() -> &'static LabPki {
    static P: OnceLock<LabPki> = OnceLock::new();
    P.get_or_init(LabPki::generate)
}

async fn run(ctx: &ExecutionContext) -> ExecutionOutput {
    Engine::new().execute(ctx, EventCtx::none(), CancellationToken::new()).await
}

/// Execute `c` on a caller's engine, so state kept by the engine between
/// sends (prepared TLS, pooled connections) is shared.
async fn run_on(engine: &Engine, c: ExecutionContext) -> ExecutionOutput {
    engine.execute(&c, EventCtx::none(), CancellationToken::new()).await
}

fn in_workspace(mut c: ExecutionContext, isolation: &str) -> ExecutionContext {
    c.isolation = isolation.into();
    c
}

fn ctx(spec: RequestSpec) -> ExecutionContext {
    ExecutionContext::standalone(spec)
}

fn with_settings(mut c: ExecutionContext, s: SettingsOverrides) -> ExecutionContext {
    c.settings_layers.push(("run".into(), s));
    c
}

fn codes(o: &ExecutionOutput) -> Vec<String> {
    o.record.findings.iter().map(|f| f.code.clone()).collect()
}

fn has(o: &ExecutionOutput, code: &str) -> bool {
    o.record.findings.iter().any(|f| f.code == code)
}

fn last_failure(o: &ExecutionOutput) -> FailureKind {
    o.record.attempts.last().and_then(|a| a.failure.as_ref()).map(|f| f.kind).unwrap_or_else(|| panic!("no failure: {:?}", codes(o)))
}

fn tls_profile(name: &str, roots: Vec<String>, verify: bool) -> TlsProfile {
    TlsProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: name.into(),
        verify,
        use_system_roots: false,
        extra_roots_pem: roots,
        client_identity: None,
        bindings: vec![],
        min_version: Default::default(),
        server_name_override: None,
        server_spiffe: None,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    }
}

fn select_tls(mut c: ExecutionContext, p: TlsProfile) -> ExecutionContext {
    let id = p.id;
    c.tls_profiles.push(p);
    with_settings(c, SettingsOverrides { tls_profile_id: Some(id), ..Default::default() })
}

async fn tls_fixture(server: &anvil_fixtures::pki::Pem) -> fx::Fixture {
    let o = TlsServerOptions::new(server.chain_with(&pki().ca), server.key.clone());
    fx::serve("127.0.0.1:0", Some(o)).await.unwrap()
}

#[tokio::test]
async fn local_004_missing_attachment_is_local_and_nothing_is_sent() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut spec = RequestSpec::http("POST", &f.url("/echo"));
    spec.body = Body::Binary {
        attachment: AttachmentRef::Stored { sha256: "0".repeat(64), size: 10, file_name: "moved.bin".into(), media_type: None },
        content_type: Some("application/octet-stream".into()),
    };
    let o = run(&ctx(spec)).await;
    assert_eq!(last_failure(&o), FailureKind::MissingAttachment);
    assert!(has(&o, "local.missing_attachment"), "{:?}", codes(&o));
    assert_eq!(o.record.outcome.dispatch, DispatchState::NotDispatched);
    assert_eq!(f.log.count_requests(), 0, "no request reached the destination");
    assert!(!codes(&o).iter().any(|c| c.starts_with("http.") || c.starts_with("ferrum.")), "no destination blamed");
}

#[tokio::test]
async fn local_006_invalid_proxy_configuration_is_explained_locally() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let p = ProxyProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "broken proxy".into(),
        kind: ProxyKind::Http,
        address: "not a proxy address".into(),
        username: None,
        password: None,
        no_proxy: String::new(),
        tls_profile_id: None,
        hbone: None,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    };
    let pid = p.id;
    let mut c = ctx(RequestSpec::http("GET", &f.url("/")));
    c.proxy_profiles.push(p);
    let c = with_settings(c, SettingsOverrides { proxy_profile_id: Some(ProxySelection::Profile { id: pid }), ..Default::default() });
    let o = run(&c).await;
    assert_eq!(last_failure(&o), FailureKind::ProxyConfigInvalid);
    assert!(has(&o, "local.proxy_config_invalid"), "{:?}", codes(&o));
    assert_eq!(f.log.count_requests(), 0);
    assert!(!codes(&o).iter().any(|c| c.starts_with("ferrum.")), "never 'Ferrum backend is down'");
}

#[tokio::test]
async fn local_008_resolver_deadline_is_local_and_cause_beyond_resolver_unknown() {
    init();
    let dns = anvil_fixtures::dns::serve("127.0.0.1:0", anvil_fixtures::dns::DnsMode::Silent).await.unwrap();
    let c = with_settings(
        ctx(RequestSpec::http("GET", "http://api.anvil-lab.test/")),
        SettingsOverrides {
            resolver: Some(ResolverMode::Custom { nameservers: vec![dns.addr.to_string()] }),
            timeouts: Some(TimeoutOverrides { dns_ms: Some(Some(400)), ..Default::default() }),
            ..Default::default()
        },
    );
    let o = run(&c).await;
    assert_eq!(last_failure(&o), FailureKind::DnsTimeout);
    let f = o.record.findings.iter().find(|f| f.code == "client.dns.timeout").unwrap_or_else(|| panic!("{:?}", codes(&o)));
    // Name resolution is part of the caller's leg; nothing about the destination is claimed.
    assert!(matches!(f.scope, SourceScope::LocalClient | SourceScope::ClientToPeer), "{:?}", f.scope);
    assert!(f.confidence != Confidence::Confirmed || !f.explanation.to_lowercase().contains("outage"), "no definite outage claim");
    assert!(!f.does_not_prove.is_empty(), "states what the timeout does not prove");
    assert_eq!(o.record.outcome.dispatch, DispatchState::NotDispatched);
}

#[tokio::test]
async fn local_010_connect_deadline_does_not_claim_firewall_or_backend() {
    init();
    // The candidate refuses TEST-NET before dialing. Saturate a real
    // loopback listener instead, so this still exercises the connect deadline.
    let Some((listener, _fillers)) = saturated_loopback_listener().await else {
        return;
    };
    let addr = listener.local_addr().unwrap();
    let c = with_settings(
        ctx(RequestSpec::http("GET", &format!("http://{addr}/"))),
        SettingsOverrides { timeouts: Some(TimeoutOverrides { connect_ms: Some(Some(400)), ..Default::default() }), ..Default::default() },
    );
    let o = run(&c).await;
    let k = last_failure(&o);
    assert_eq!(k, FailureKind::ConnectTimeout);
    let attempt = o.record.attempts.last().unwrap();
    let failure = attempt.failure.as_ref().unwrap();
    assert_eq!(failure.phase, Phase::Connect);
    assert_eq!(failure.deadline_ms, Some(400));
    assert_eq!(attempt.phase(Phase::Connect).unwrap().status, PhaseStatus::TimedOut);
    let connection = attempt.connection.as_ref().expect("recorded dial evidence");
    assert_eq!(connection.resolved_addresses, [addr.to_string()]);
    assert_eq!(connection.connect_attempts.len(), 1);
    assert_eq!(connection.connect_attempts[0].address, addr.to_string());
    assert_eq!(connection.connect_attempts[0].failure, Some(FailureKind::ConnectTimeout));
    assert!(connection.connect_attempts[0].duration_us.is_some());
    assert!(connection.remote_address.is_none(), "no completed TCP connection");
    assert_eq!(o.record.outcome.dispatch, DispatchState::NotDispatched);
    assert!(o.record.response.is_none(), "no invented HTTP headers");
    for f in &o.record.findings {
        assert!(!(f.confidence == Confidence::Confirmed && f.explanation.to_lowercase().contains("firewall")), "{}", f.code);
        assert!(!f.code.starts_with("ferrum.") && !f.code.starts_with("http."), "{}", f.code);
    }
    // With the same deadline and an accepting loopback peer, the request succeeds.
    let peer = fx::serve("127.0.0.1:0", None).await.unwrap();
    let positive = with_settings(
        ctx(RequestSpec::http("GET", &peer.url("/echo"))),
        SettingsOverrides { timeouts: Some(TimeoutOverrides { connect_ms: Some(Some(400)), ..Default::default() }), ..Default::default() },
    );
    assert_eq!(run(&positive).await.record.response.unwrap().status, 200);
    assert_eq!(peer.log.count_requests(), 1);
}

/// A positive backlog avoids Darwin's listen(0) → somaxconn behavior. Hold
/// every completed connection and require two actual connect timeouts before
/// handing the listener to the engine. Unsupported saturation fails the test
/// on CI and is skipped elsewhere (see below).
///
/// Why this is stable on every hosted OS: Linux and macOS (the hosted macOS
/// runners included) drop a SYN while the backlog is full, so the dial can
/// only time out. Windows refuses it with a reset instead, but its TCP stack
/// retransmits a refused SYN (Max SYN
/// Retransmissions, default 2, about 500 ms apart) before reporting
/// WSAECONNREFUSED, so a refused loopback dial lasts about a second, well past
/// the 400 ms deadline. A deterministic alternative would need a blackholed
/// destination, which loopback cannot provide and the destination policy
/// refuses before dialing. The probes verify that the deadline, not a refusal,
/// ends the dial, so a runner with non-default retry settings fails here with
/// the probe error rather than flaking in the engine assertions.
///
/// Some hosts answer an overflowing loopback backlog with an immediate reset
/// or refusal instead (seen on macOS 27.2 with default settings, and Linux with
/// `net.ipv4.tcp_abort_on_overflow=1`). That host cannot stall a loopback
/// dial at all, so the precondition is missing, not the product behavior:
/// outside CI, a reset or refusal of either probe makes the caller skip with a
/// note (`None`). On CI (`CI` set, as on
/// hosted runners) it stays a failure, so a runner image that changes the
/// behavior is noticed instead of silently losing this case.
async fn saturated_loopback_listener() -> Option<(TcpListener, Vec<TcpStream>)> {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let deadline = Duration::from_millis(400);
    let started = Instant::now();
    let mut fillers = Vec::new();
    loop {
        assert!(started.elapsed() < Duration::from_secs(5), "listener did not saturate");
        match tokio::time::timeout(deadline, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => fillers.push(stream),
            Ok(Err(error)) if skips_on_this_host(&error) => return None,
            Ok(Err(error)) => panic!("saturation probe failed without timing out: {error}"),
            Err(_) => break,
        }
    }
    assert!(!fillers.is_empty(), "listener accepted positive controls before saturating");
    match tokio::time::timeout(deadline, TcpStream::connect(addr)).await {
        Err(_) => {}
        Ok(Err(error)) if skips_on_this_host(&error) => return None,
        Ok(outcome) => panic!("a second probe must verify that the backlog remains saturated: {:?}", outcome.map(|_| "connected")),
    }
    Some((listener, fillers))
}

/// Whether a probe's immediate reset or refusal skips the case: only outside
/// CI, with a note saying why.
fn skips_on_this_host(error: &std::io::Error) -> bool {
    let skip = matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused) && std::env::var_os("CI").is_none();
    if skip {
        eprintln!(
            "skipped: this host answers a full loopback backlog with an immediate \"{error}\" instead of \
             dropping the SYN, so no loopback dial can reach the connect deadline (set CI=1 to fail instead)"
        );
    }
    skip
}

#[tokio::test]
async fn tls_013_private_ca_trust_is_scoped_to_its_profile() {
    init();
    let f = tls_fixture(&pki().server).await;
    let url = f.url_host("localhost", "/");
    // One engine for every send, as in the app: a leak would come from its
    // prepared-TLS cache or its connection pool, which a fresh engine per
    // send could not show.
    let engine = Engine::new();
    let send = |c: ExecutionContext| run_on(&engine, c);
    let private_ca = tls_profile("A private CA", vec![pki().ca.cert.clone()], true);
    // Workspace A: profile trusting the private CA → verified, and its
    // connection stays pooled (keep-alive is the default).
    let a = send(in_workspace(select_tls(ctx(RequestSpec::http("GET", &url)), private_ca.clone()), "workspace-a")).await;
    assert_eq!(a.record.outcome.transport, TransportState::Completed, "{:?}", codes(&a));
    // Workspace B afterwards, same engine: no profile → the same server is
    // untrusted; the CA was never installed globally, and neither A's
    // prepared trust nor its pooled verified connection is reused.
    let b = send(in_workspace(ctx(RequestSpec::http("GET", &url)), "workspace-b")).await;
    assert_eq!(last_failure(&b), FailureKind::TlsUntrustedIssuer, "{:?}", codes(&b));
    assert!(has(&b, "client.tls.untrusted_issuer"), "{:?}", codes(&b));
    let b2 = send(in_workspace(
        select_tls(ctx(RequestSpec::http("GET", &url)), tls_profile("B other CA", vec![pki().rogue_ca.cert.clone()], true)),
        "workspace-b",
    ))
    .await;
    assert_eq!(last_failure(&b2), FailureKind::TlsUntrustedIssuer, "{:?}", codes(&b2));
    // Within workspace A too, the trust belongs to the profile: a send
    // without it does not ride A's pooled connection.
    let a_unselected = send(in_workspace(ctx(RequestSpec::http("GET", &url)), "workspace-a")).await;
    assert_eq!(last_failure(&a_unselected), FailureKind::TlsUntrustedIssuer, "{:?}", codes(&a_unselected));
    // B's failures did not disturb A: its profile still verifies the server.
    let a_again = send(in_workspace(select_tls(ctx(RequestSpec::http("GET", &url)), private_ca), "workspace-a")).await;
    assert_eq!(a_again.record.outcome.transport, TransportState::Completed, "{:?}", codes(&a_again));
}

#[tokio::test]
async fn tls_016_tls_off_and_verification_off_are_distinct() {
    init();
    let plain = fx::serve("127.0.0.1:0", None).await.unwrap();
    let off = run(&ctx(RequestSpec::http("GET", &plain.url("/")))).await;
    let conn = off.record.attempts[0].connection.as_ref().unwrap();
    assert!(conn.tls.is_none(), "plain HTTP has no TLS at all");
    assert!(!has(&off, "client.tls.verification_bypassed"));

    let untrusted = tls_fixture(&pki().server_untrusted).await;
    let bypass =
        run(&select_tls(ctx(RequestSpec::http("GET", &untrusted.url_host("localhost", "/"))), tls_profile("lab bypass", vec![], false)))
            .await;
    assert_eq!(bypass.record.outcome.transport, TransportState::Completed);
    let tls = bypass.record.attempts[0].connection.as_ref().unwrap().tls.as_ref().expect("encrypted");
    assert!(matches!(tls.verification, TlsVerification::Bypassed { .. }), "{:?}", tls.verification);
    assert!(!bypass.record.prepared.tls_verification_enabled);
    assert!(has(&bypass, "client.tls.verification_bypassed"), "{:?}", codes(&bypass));
    assert!(
        bypass.record.outcome.warnings.iter().any(|w| w.code == anvil_domain::outcome::WarningCode::InsecureTls),
        "persistent insecure-TLS warning on the record"
    );
}

#[tokio::test]
async fn tls_017_https_through_a_rejecting_proxy_is_attributed_to_the_proxy_leg() {
    init();
    let proxy =
        raw::serve("127.0.0.1:0", RawMode::Exact { response: b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n".to_vec() }, None)
            .await
            .unwrap();
    let p = ProxyProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "corporate proxy".into(),
        kind: ProxyKind::Http,
        address: proxy.addr.to_string(),
        username: None,
        password: None,
        no_proxy: String::new(),
        tls_profile_id: None,
        hbone: None,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    };
    let pid = p.id;
    let mut c = ctx(RequestSpec::http("GET", "https://api.example.com/v1/x"));
    c.proxy_profiles.push(p);
    let c = with_settings(c, SettingsOverrides { proxy_profile_id: Some(ProxySelection::Profile { id: pid }), ..Default::default() });
    let o = run(&c).await;
    assert_eq!(last_failure(&o), FailureKind::ProxyTunnelRejected);
    let f = o.record.findings.iter().find(|f| f.code.starts_with("proxy.")).unwrap_or_else(|| panic!("{:?}", codes(&o)));
    assert_eq!(f.scope, SourceScope::ForwardProxy);
    assert!(!codes(&o).iter().any(|c| c.starts_with("client.tls.")), "not an upstream TLS rejection: {:?}", codes(&o));
}

#[tokio::test]
async fn proto_025_compressed_and_binary_bodies_keep_original_bytes_and_sizes() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let gz = run(&ctx(RequestSpec::http("GET", &f.url("/gzip")))).await;
    let b = &gz.record.response.as_ref().unwrap().body;
    assert_eq!(b.content_encoding.as_deref(), Some("gzip"));
    let decoded = b.decoded_bytes.expect("decoded size reported");
    assert!(decoded > b.wire_bytes, "decoded {decoded} vs wire {}", b.wire_bytes);
    assert_eq!(gz.body.len() as u64, b.captured_bytes.min(b.wire_bytes), "raw captured bytes are the wire bytes");
    assert!(gz.decoded_body.as_ref().is_some_and(|d| d.len() as u64 == decoded));

    let bin = run(&ctx(RequestSpec::http("GET", &f.url("/binary")))).await;
    assert_eq!(&bin.body[..], &[0xff, 0xfe, 0x00, 0x01, 0x80, 0x81, 0xc3, 0x28], "non-UTF-8 bytes preserved exactly");
    assert_eq!(bin.record.response.as_ref().unwrap().body.wire_bytes, 8, "byte count, not character count");
}

fn trust(c: &mut ExecutionContext, port: u16) {
    c.integrations.push(IntegrationProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "lab gateway".into(),
        kind: IntegrationKind::FerrumGateway {
            hosts: vec![HostBinding { host: "127.0.0.1".into(), port: Some(port) }],
            compatibility_id: "ferrum-edge-1.0.1".into(),
            require_verified_tls: false,
            detail: None,
            console_url: None,
        },
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    });
}

#[tokio::test]
async fn trust_002_stripped_marker_lowers_confidence_and_keeps_http_result() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut c = ctx(RequestSpec::http("GET", &f.url("/status/502")));
    trust(&mut c, f.addr.port());
    let o = run(&c).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 502, "observed HTTP result preserved");
    assert_eq!(o.record.outcome.application, ApplicationState::Failure);
    assert!(has(&o, "ferrum.marker.absent"), "{:?}", codes(&o));
    for f in &o.record.findings {
        assert!(
            !(f.scope == SourceScope::UpstreamApplication && f.confidence == Confidence::Confirmed),
            "missing header never proves upstream origin: {}",
            f.code
        );
        assert!(!f.code.starts_with("ferrum.token."), "no token without a marker");
    }
}

#[tokio::test]
async fn trust_008_whole_request_stays_uncertain_when_an_earlier_attempt_may_have_processed() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    // A closed port for the redirect target: the final attempt is never dispatched.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let target = format!("http://{closed}/after");
    let url = f.url(&format!("/redirect?status=307&to={}", url::form_urlencoded::byte_serialize(target.as_bytes()).collect::<String>()));
    let mut spec = RequestSpec::http("POST", &url);
    spec.body = Body::Json { text: r#"{"transfer": 100}"#.into() };
    let o = run(&ctx(spec)).await;
    assert!(o.record.attempts.len() >= 2, "redirect followed: {:?}", o.record.attempts.iter().map(|a| &a.url).collect::<Vec<_>>());
    assert_eq!(o.record.attempts.last().unwrap().dispatch, DispatchState::NotDispatched);
    assert!(has(&o, "request.earlier_attempt_may_have_processed"), "{:?}", codes(&o));
    assert_ne!(o.record.outcome.dispatch, DispatchState::NotDispatched, "final not-dispatched does not prove no side effects");
}

/// PROTO-004: a server GOAWAY while a stream is in flight. The POST is not
/// replayed (its processing stays uncertain); an idempotent GET with retries
/// enabled is retried on a new connection; nothing is blamed on TLS.
#[tokio::test]
async fn proto_004_goaway_keeps_per_stream_retry_ambiguity() {
    init();
    use anvil_domain::settings::{HttpVersionPolicy, RetryPolicy};
    let retries = SettingsOverrides {
        http_version: Some(HttpVersionPolicy::H2c),
        retries: Some(RetryPolicy { max_retries: 1, backoff_ms: 10, only_safe: true }),
        ..Default::default()
    };

    let f = anvil_fixtures::goaway::serve("127.0.0.1:0").await.unwrap();
    let mut spec = RequestSpec::http("POST", &f.url("/orders"));
    spec.body = Body::Json { text: r#"{"qty": 1}"#.into() };
    let post = run(&with_settings(ctx(spec), retries.clone())).await;
    assert_eq!(post.record.attempts.len(), 1, "a possibly processed POST is never replayed automatically");
    // A GOAWAY whose last-stream-id covers this stream lets it finish; the
    // server then closing surfaces as "closed before response". When the
    // server's socket closes with the client's last frames still unread, the
    // kernel answers with a TCP RST instead (seen on macOS): a reset before
    // the response. All three are truthful; none may become a replay.
    assert!(
        matches!(last_failure(&post), FailureKind::H2GoAway | FailureKind::ClosedBeforeResponse | FailureKind::ResetBeforeResponse),
        "{:?}",
        codes(&post)
    );
    assert_ne!(post.record.outcome.dispatch, DispatchState::NotDispatched);
    assert!(
        has(&post, "exchange.h2_goaway") || has(&post, "exchange.closed_before_response") || has(&post, "exchange.reset_before_response"),
        "{:?}",
        codes(&post)
    );
    assert!(has(&post, "request.processing_uncertain"), "processing stays uncertain: {:?}", codes(&post));
    assert!(!codes(&post).iter().any(|c| c.starts_with("client.tls.")), "GOAWAY is not a TLS failure");
    assert_eq!(f.streams_seen.load(std::sync::atomic::Ordering::SeqCst), 1, "the server saw the POST exactly once");

    let g = anvil_fixtures::goaway::serve("127.0.0.1:0").await.unwrap();
    let get = run(&with_settings(ctx(RequestSpec::http("GET", &g.url("/status"))), retries)).await;
    assert_eq!(get.record.attempts.len(), 2, "idempotent GET retried on a new connection");
    assert_eq!(get.record.response.as_ref().map(|r| r.status), Some(200));
    assert_eq!(get.record.outcome.transport, TransportState::Completed);
}
