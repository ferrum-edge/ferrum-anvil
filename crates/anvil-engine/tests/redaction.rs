//! Redaction of URLs, headers and text in execution evidence: encoded forms
//! of a secret are compared after percent-decoding and replaced whole, and
//! request fields marked sensitive are redacted by name and by value.

use anvil_domain::request::RequestSpec;
use anvil_domain::secret::REDACTED;
use anvil_engine::redact::Redactor;
use anvil_engine::vars::{Resolver, VarEntry, VarLayer};
use anvil_engine::{Engine, ExecutionContext};
use anvil_fixtures::http as fx;
use anvil_transport::recorder::EventCtx;
use tokio_util::sync::CancellationToken;

const SECRET: &str = "AUDIT/secret+with=reserved";

fn redactor() -> Redactor {
    Redactor::new(vec![SECRET.into(), "open sesame 42".into()], vec![])
}

/// True when `secret` can be read ignoring ASCII case, directly or after
/// undoing three layers of percent-encoding (with `+` read either way).
fn reveals(text: &str, secret: &str) -> bool {
    let contains = |s: &str| s.to_ascii_lowercase().contains(&secret.to_ascii_lowercase());
    let mut layers = vec![text.to_string()];
    for _ in 0..3 {
        if layers.iter().any(|l| contains(l)) {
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
    layers.iter().any(|l| contains(l))
}

#[test]
fn every_valid_encoding_of_a_secret_query_value_is_replaced_whole() {
    let r = redactor();
    for q in [
        // Anvil's own component encoding.
        "AUDIT%2Fsecret%2Bwith%3Dreserved",
        // Lower-case hex.
        "AUDIT%2fsecret%2bwith%3dreserved",
        // Mixed case.
        "AUDIT%2fsecret%2Bwith%3Dreserved",
        // An unreserved character encoded as well.
        "%41UDIT%2Fsecret%2Bwith%3Dreserved",
        // Only some reserved characters encoded.
        "AUDIT/secret%2Bwith%3Dreserved",
        // Encoded twice.
        "AUDIT%252Fsecret%252Bwith%253Dreserved",
        // Form encoding of a value with spaces, and a mix of `+` and `%20`.
        "open+sesame+42",
        "open%20sesame+42",
    ] {
        let out = r.url(&format!("https://h/p?q={q}&page=2"));
        assert_eq!(out, format!("https://h/p?q={REDACTED}&page=2"), "{q}");
    }
}

#[test]
fn text_redaction_never_reprocesses_replacement_markers() {
    let r = Redactor::new(vec!["‹red".into(), "redacted›".into(), "acted›".into()], vec![]);
    let input = "‹redacted›".repeat(128);
    let once = r.text(&input);
    assert!(once.len() <= input.len() * 3);
    assert!(r.url(&input).len() <= input.len() * 3);
}

#[test]
fn a_secret_inside_a_longer_encoded_value_is_not_recoverable() {
    let r = redactor();
    for q in ["prefix-AUDIT%2Fsecret%2Bwith%3Dreserved-suffix", "prefix-AUDIT%2fsecret%2Bwith%3dreserved-suffix"] {
        let out = r.url(&format!("https://h/p?q={q}&page=2"));
        assert!(!reveals(&out, SECRET), "{q} → {out}");
        assert!(out.ends_with("&page=2"), "{out}");
    }
}

#[test]
fn raw_secrets_crossing_query_delimiters_withhold_the_path_and_query() {
    let r = Redactor::new(vec!["raw&secret=value".into()], vec![]);
    let out = r.url("https://h/p?token=raw&secret=value&page=2");
    assert!(!out.contains("raw&secret=value") && !out.contains("secret=value"), "{out}");
    assert_eq!(out, format!("https://h/{REDACTED}"));
}

#[test]
fn encoded_secrets_in_path_query_names_and_fragment_are_replaced() {
    let r = redactor();
    let mixed = "AUDIT%2fsecret%2Bwith%3Dreserved";
    assert_eq!(r.url(&format!("https://h/users/{mixed}/items")), format!("https://h/users/{REDACTED}/items"));
    let named = r.url(&format!("https://h/p?{mixed}=1&page=2"));
    assert!(named.starts_with(&format!("https://h/p?{REDACTED}=")) && named.ends_with("&page=2"), "{named}");
    assert_eq!(r.url(&format!("https://h/p?{mixed}&page=2")), format!("https://h/p?{REDACTED}&page=2"));
    assert_eq!(r.url(&format!("https://h/p?page=2#{mixed}")), format!("https://h/p?page=2#{REDACTED}"));
}

#[test]
fn urls_without_secrets_are_unchanged() {
    let r = redactor();
    for u in ["https://h/a%20b/c?x=1+2&y=%2F&z#frag", "https://h/", "/relative/path?x=%41", "https://h:8443/p?open=sesame"] {
        assert_eq!(r.url(u), u);
    }
}

#[test]
fn folded_secrets_with_noncanonical_percent_encoding_are_not_recoverable() {
    let r = Redactor::new(vec!["MixedCase77".into()], vec![]);
    for value in ["%6Dixedcase77", "%256Dixedcase77", "MIXED%43ASE77"] {
        for text in [
            r.url(&format!("https://h/{value}?page=2")),
            r.header("Location", &format!("https://h/{value}")),
            r.header("Set-Cookie", &format!("sid=x; Path=/{value}")),
            r.header("Cookie", &format!("{value}=x")),
        ] {
            assert!(!reveals(&text, "MixedCase77"), "{value} → {text}");
        }
    }
}

#[test]
fn finding_text_withholds_noncanonically_encoded_secrets() {
    use anvil_domain::diagnostics::{Confidence, DiagnosticFinding, Evidence, EvidenceSource, Owner, Remediation, Severity, SourceScope};
    let r = Redactor::new(vec!["MixedCase77".into()], vec![]);
    for value in ["%6Dixedcase77", "%256Dixedcase77", "MIXED%43ASE77"] {
        // A server-controlled header value (or reason phrase) quoted in a
        // finding must not keep a secret the header copy withholds.
        let quoted = format!("Bearer error_description=\"{value}\"");
        let mut f = DiagnosticFinding {
            code: "http.status.unauthorized".into(),
            rule_id: "http_status".into(),
            rule_version: 1,
            title: format!("401 {value}"),
            explanation: format!("The server answered `{quoted}`"),
            scope: SourceScope::UpstreamApplication,
            confidence: Confidence::Likely,
            severity: Severity::Warning,
            evidence: vec![Evidence {
                source: EvidenceSource::HttpHeader,
                key: "header.www-authenticate".into(),
                value: quoted.clone(),
                attempt: None,
            }],
            alternatives: vec![quoted.clone()],
            does_not_prove: vec![],
            remediation: vec![Remediation { text: quoted.clone(), owner: Owner::Caller }],
            owner: Owner::Caller,
            confirm_with: vec![],
        };
        r.finding(&mut f);
        let text = serde_json::to_string(&f).unwrap();
        assert!(!reveals(&text, "MixedCase77"), "{value} → {text}");
        assert_eq!(
            r.headers(&[anvil_domain::execution::HeaderEntry { name: "www-authenticate".into(), value: quoted }])[0].value,
            REDACTED
        );
    }
}

#[tokio::test]
async fn templated_methods_and_hosts_are_scrubbed_from_records_and_previews() {
    use anvil_domain::execution::{PeerIdentityCheck, TlsObservation, TlsVerification};
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut ctx = ExecutionContext::standalone(RequestSpec::http("{{word}}", &f.url("/status/200")));
    ctx.var_layers.push(VarLayer {
        label: "test".into(),
        vars: vec![VarEntry { name: "word".into(), value: "MixedCaseWord".into(), secret: true, literal: false }],
    });
    let engine = Engine::new();
    let mut out = engine.execute(&ctx, EventCtx::none(), CancellationToken::new()).await;
    assert_eq!(out.record.prepared.method, REDACTED);
    assert_eq!(out.record.attempts[0].method, REDACTED);
    ctx.spec.url = "https://{{word}}.api.test/path".into();
    let preview = engine.preview(&ctx).unwrap();
    assert_eq!(preview.method, REDACTED);
    assert!(preview.destination.contains(REDACTED) && preview.authority.contains(REDACTED));
    assert!(!serde_json::to_string(&preview).unwrap().to_ascii_lowercase().contains("mixedcaseword"));

    // A later run-level extraction must also cover every transport copy of
    // a reflected/templated host, including outer tunnel TLS evidence.
    let folded = "mixedcaseword";
    let cert = serde_json::from_value(serde_json::json!({
        "subject":folded,"issuer":folded,"subject_alt_names":[folded],
        "not_before":"2026","not_after":"2027","serial_hex":"01",
        "sha256_fingerprint":"abc","is_ca":false,"key_algorithm":"RSA"
    }))
    .unwrap();
    let tls = TlsObservation {
        server_name: folded.into(),
        sni: Some(folded.into()),
        server_name_overridden: false,
        identity_check: Some(PeerIdentityCheck::HostName { name: folded.into() }),
        peer_spiffe_id: Some(format!("spiffe://{folded}/workload")),
        version: None,
        cipher_suite: None,
        alpn_offered: vec!["h2".into()],
        alpn_negotiated: Some("h2".into()),
        verification: TlsVerification::Failed { problem: anvil_domain::execution::FailureKind::InvalidUrl, detail: folded.into() },
        peer_certificates: vec![cert],
        client_certificate_requested: None,
        client_certificate_presented: None,
        alert_received: Some(folded.into()),
        resumed: None,
    };
    out.record.prepared.proxy = Some(folded.into());
    let connection = out.record.attempts[0].connection.as_mut().expect("HTTP connection observation");
    connection.via_proxy = Some(folded.into());
    let plan = anvil_transport::proxy_protocol::HeaderPlan {
        version: anvil_domain::proxy_protocol::ProxyHeaderVersion::V2,
        command: anvil_domain::proxy_protocol::ProxyCommand::Proxy,
        family: anvil_domain::proxy_protocol::ProxyAddressFamily::Unspec,
        source: None,
        destination: None,
        raw: vec![],
        tlvs: vec![(0x02, folded.as_bytes().to_vec()), (0xEE, folded.as_bytes().to_vec())],
    };
    connection.proxy_header = Some(plan.build(None, None, None).unwrap().observation);
    connection.tls = Some(tls.clone());
    connection.tunnel = Some(
        serde_json::from_value(serde_json::json!({
            "kind":"hbone", "endpoint":format!("{folded}:15008"), "authority":format!("{folded}:443"),
            "resolved_addresses":[],"connect_attempts":[],"phases":[],"tls":tls,
            "connect_headers":[],"response_headers":[]
        }))
        .unwrap(),
    );
    let r = Redactor::new(vec!["MixedCaseWord".into()], vec![]);
    for identity in [
        PeerIdentityCheck::HostName { name: folded.into() },
        PeerIdentityCheck::SpiffeId { expected: folded.into(), trust_domain: folded.into() },
        PeerIdentityCheck::SpiffeTrustDomain { trust_domain: folded.into() },
    ] {
        out.record.attempts[0].connection.as_mut().unwrap().tls.as_mut().unwrap().identity_check = Some(identity);
        r.record_metadata(&mut out.record);
        let text = serde_json::to_string(&out.record).unwrap().to_ascii_lowercase();
        assert!(!text.contains(folded), "{text}");
        let header = out.record.attempts[0].connection.as_ref().unwrap().proxy_header.as_ref().unwrap();
        assert_eq!(header.hex, REDACTED);
        assert!(header.tlvs.iter().all(|value| value == REDACTED));
    }
}

#[test]
fn canonical_encodings_are_scrubbed_from_text_and_url_headers() {
    let r = redactor();
    let sample = ["GET /x?q=AUDIT%2Fsecret%2Bwith%3Dreserved failed", "form q=open+sesame+42", "lower AUDIT%2fsecret%2bwith%3dreserved"];
    let text = r.text(&sample.join("; "));
    assert!(!text.contains("AUDIT") && !text.contains("sesame"), "{text}");
    let location = r.header("Location", "https://idp/cb?code=AUDIT%2fsecret%2Bwith%3Dreserved&state=s1");
    assert_eq!(location, format!("https://idp/cb?code={REDACTED}&state=s1"));
}

#[test]
fn fields_marked_sensitive_are_redacted_by_name_and_by_value() {
    let res = Resolver::new(vec![], None);
    res.mark_sensitive("X-Custom", "FLAGGED-LITERAL-4c1d");
    res.mark_sensitive("pin", "913");
    let r = Redactor::for_execution(&res, &["customer_ssn".to_string()]);
    assert_eq!(r.header("x-custom", "FLAGGED-LITERAL-4c1d"), REDACTED);
    assert_eq!(r.header("X-Custom", "anything"), REDACTED, "the name alone is enough");
    assert_eq!(r.url("https://h/?pin=913&page=2"), format!("https://h/?pin={REDACTED}&page=2"), "short values by name");
    assert_eq!(r.text("echo FLAGGED-LITERAL-4c1d"), format!("echo {REDACTED}"));
    assert_eq!(r.url("https://h/?customer_ssn=1"), format!("https://h/?customer_ssn={REDACTED}"), "configured names still apply");
}

#[test]
fn a_secret_split_across_path_segments_by_a_raw_slash_is_not_recoverable() {
    let r = redactor();
    // Encoded apart from the `/`: neither segment holds the whole value.
    for u in ["https://h/users/AUDIT/secret%2Bwith%3Dreserved/items?page=2", "https://h/users/AUDIT/secret%2bwith=reserved"] {
        let out = r.url(u);
        assert_eq!(out, format!("https://h/{REDACTED}"), "{u}");
        assert!(!reveals(&out, SECRET), "{u} → {out}");
    }
    let relative = r.url("/users/AUDIT/secret%2Bwith%3Dreserved");
    assert_eq!(relative, REDACTED);
}

#[test]
fn a_secret_split_across_query_parts_by_a_raw_ampersand_is_not_recoverable() {
    let secret = "raw&secret=value";
    let r = Redactor::new(vec![secret.into()], vec![]);
    for u in ["https://h:8443/p?q=raw&secret%3Dvalue&page=2", "https://h:8443/p?q=raw&secret%3dvalue#top"] {
        let out = r.url(u);
        assert_eq!(out, format!("https://h:8443/{REDACTED}"), "{u}");
        assert!(!reveals(&out, secret), "{u} → {out}");
    }
}

#[test]
fn fragment_parameters_are_redacted_by_name_and_by_value() {
    let r = redactor();
    let out = r.url("https://app/cb#access_token=eyJ.fragment.tok&state=s1&expires_in=3600");
    assert_eq!(out, format!("https://app/cb#access_token={REDACTED}&state=s1&expires_in=3600"));
    let out = r.url("https://app/cb#code=AUDIT%2fsecret%2Bwith%3Dreserved&state=s1");
    assert_eq!(out, format!("https://app/cb#code={REDACTED}&state=s1"));
    assert_eq!(r.url("https://app/docs#section-2"), "https://app/docs#section-2", "plain fragments stay readable");
}

#[test]
fn link_and_refresh_headers_are_redacted_as_urls() {
    let r = redactor();
    let link = r.header(
        "Link",
        r#"<https://h/p?page=2&access_token=eyJ.link.tok>; rel="next", <https://h/u/AUDIT%2fsecret%2Bwith%3Dreserved>; rel="prev""#,
    );
    assert_eq!(link, format!(r#"<https://h/p?page=2&access_token={REDACTED}>; rel="next", <https://h/u/{REDACTED}>; rel="prev""#));
    let refresh = r.header("Refresh", "5; url=https://h/cb?code=AUDIT%2fsecret%2Bwith%3Dreserved&state=s1");
    assert_eq!(refresh, format!("5; url=https://h/cb?code={REDACTED}&state=s1"));
    let quoted = r.header("Refresh", "0; URL='https://h/cb?token=eyJ.refresh.tok'");
    assert_eq!(quoted, format!("0; URL='https://h/cb?token={REDACTED}'"));
    assert_eq!(r.header("Refresh", "30"), "30");
}

#[test]
fn json_escaped_secrets_are_scrubbed_from_text() {
    let secret = r#"quote"and\back-9e2f"#;
    let r = Redactor::new(vec![secret.into()], vec![]);
    let rendered = serde_json::to_string(secret).unwrap();
    assert_eq!(r.text(&format!("{rendered} is not of type \"integer\"")), format!("\"{REDACTED}\" is not of type \"integer\""));
    assert_eq!(r.text(&format!("raw {secret}")), format!("raw {REDACTED}"));
}

#[test]
fn a_link_anchor_parameter_is_redacted_as_a_url() {
    let r = redactor();
    let quoted =
        r.header("Link", r#"<https://h/next>; rel="next"; anchor="https://h/u/AUDIT%2fsecret%2Bwith%3Dreserved?token=eyJ.anchor""#);
    assert_eq!(quoted, format!(r#"<https://h/next>; rel="next"; anchor="https://h/u/{REDACTED}?token={REDACTED}""#));
    let bare = r.header("Link", "<https://h/a>; Anchor = /u/AUDIT%2fsecret%2Bwith%3Dreserved; rel=up, <https://h/b>; rel=next");
    assert_eq!(bare, format!("<https://h/a>; Anchor = /u/{REDACTED}; rel=up, <https://h/b>; rel=next"));
    let plain = r##"<https://h/a>; rel="x"; anchor="#frag", <https://h/b>; title="anchor=here""##;
    assert_eq!(r.header("Link", plain), plain, "anchors without secrets and look-alikes stay readable");
}

#[test]
fn userinfo_in_a_scheme_relative_url_is_redacted() {
    let r = redactor();
    assert_eq!(r.url("//admin:hunter2@h/p?q=1"), format!("//{REDACTED}@h/p?q=1"));
    assert_eq!(r.header("Location", "//admin:hunter2@h/"), format!("//{REDACTED}@h/"));
    assert_eq!(r.url("//h/p"), "//h/p");
    assert_eq!(r.url("/p/a@b"), "/p/a@b", "an @ in a path is not userinfo");
}

#[test]
fn raw_secrets_in_urls_without_encoding_are_still_found() {
    let r = Redactor::new(vec!["plain-secret-4b1c".into()], vec![]);
    // Exact-value scrubbing runs first; the whole-URL check then has nothing to decode.
    assert_eq!(r.url("https://h/a/plain-secret-4b1c/b"), format!("https://h/a/{REDACTED}/b"));
    assert_eq!(r.url("https://h/a/b?page=2"), "https://h/a/b?page=2");
}

/// A login redirect whose authorization endpoint path carries a secret in a
/// form exact-value scrubbing does not recognize (`%2D` is not canonical).
#[test]
fn authorization_endpoint_evidence_is_redacted_as_a_url() {
    use anvil_domain::execution::{AttemptObservation, AttemptReason, BodyCapture, BodyCompleteness, ByteCounts, DispatchState};
    use anvil_domain::execution::{HeaderEntry, ResponseRecord};
    use anvil_domain::outcome::ProtocolStatus;

    let authorize = "https://idp.test/t/path%2Dsecret-7f3a/authorize?response_type=code&client_id=c1";
    let attempt = |index: u32, reason: AttemptReason, url: &str, status: u16| AttemptObservation {
        early_data: None,
        index,
        reason,
        method: "GET".into(),
        url: url.into(),
        started_at: anvil_domain::Timestamp::now(),
        connection: None,
        phases: vec![],
        dispatch: DispatchState::Sent,
        bytes: ByteCounts::default(),
        response_status: Some(status),
        failure: None,
        duration_us: 1,
    };
    let attempts = vec![
        attempt(0, AttemptReason::Initial, "https://api.test/echo", 302),
        attempt(1, AttemptReason::Redirect { status: 302 }, authorize, 200),
    ];
    let page = b"<html>Sign in</html>";
    let response = ResponseRecord {
        status: 200,
        reason: None,
        http_version: "HTTP/1.1".into(),
        headers: vec![HeaderEntry { name: "content-type".into(), value: "text/html".into() }],
        trailers: vec![],
        trailers_received: false,
        body: BodyCapture {
            completeness: BodyCompleteness::Complete,
            wire_bytes: page.len() as u64,
            declared_length: Some(page.len() as u64),
            captured_bytes: page.len() as u64,
            display_truncated: false,
            content_type: Some("text/html".into()),
            content_encoding: None,
            decoded_bytes: None,
            decoding: None,
            decoding_detail: None,
            blob_sha256: None,
        },
    };
    let status = ProtocolStatus::Http { status: 200, reason: None };
    let diagnosis = anvil_diagnostics::diagnose(&anvil_diagnostics::DiagnosticInput {
        protocol: anvil_domain::request::Protocol::Http,
        method: "GET",
        preparation_failure: None,
        attempts: &attempts,
        response: Some(&response),
        body: page,
        stream: None,
        protocol_status: &status,
        trust: &anvil_diagnostics::FerrumTrust::NotConfigured,
        tls_verification_enabled: true,
        credentials_stripped_on_redirect: false,
        protocol_fallback_from: None,
        workload: None,
        gateway_detail: None,
        redact: None,
    });
    let mut finding = diagnosis.findings.into_iter().find(|f| f.code == "auth.browser_session_required").expect("login redirect finding");
    assert!(finding.explanation.contains("path%2Dsecret-7f3a"), "precondition: {}", finding.explanation);

    let r = Redactor::new(vec!["path-secret-7f3a".into()], vec![]);
    r.finding(&mut finding);
    let endpoint = finding.evidence.iter().find(|e| e.key == "redirect.authorization_endpoint").expect("endpoint evidence");
    assert_eq!(endpoint.value, format!("idp.test/t/{REDACTED}/authorize"));
    assert!(finding.explanation.contains(&format!("idp.test/t/{REDACTED}/authorize")), "{}", finding.explanation);
    for text in std::iter::once(&finding.explanation).chain(finding.evidence.iter().map(|e| &e.value)) {
        assert!(!reveals(text, "path-secret-7f3a"), "{text}");
    }
}

/// A server can echo a secret it received into the parts of a credential
/// header that redaction keeps (a `Set-Cookie` name, here): they are scrubbed
/// of known secrets too, so the stored record (which a history export
/// serializes as it is) does not hold it.
#[tokio::test]
async fn a_secret_echoed_into_a_set_cookie_name_is_not_kept_or_sent_by_the_jar() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let secret = "reflected-cookie-secret-4k7w";
    let mut c = ExecutionContext::standalone(RequestSpec::http("GET", &f.url("/set-cookie?name={{reflected}}&value=ordinary")));
    let vars = vec![VarEntry { name: "reflected".into(), value: secret.into(), secret: true, literal: false }];
    c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
    let engine = Engine::new();
    let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
    let record = serde_json::to_string(&o.record).unwrap();
    assert!(!record.contains(secret), "the first stored record holds the echoed secret");
    assert!(o.record.prepared.inferred.iter().any(|n| n == "a response cookie was not stored because its name contains a request secret"));
    let failure = o.record.attempts.last().and_then(|a| a.failure.as_ref());
    let r = o.record.response.as_ref().unwrap_or_else(|| panic!("no response: {failure:?}"));
    assert_eq!(r.status, 200);
    let set_cookie: Vec<&str> = r.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("set-cookie")).map(|h| h.value.as_str()).collect();
    // The attributes without a secret in them are kept.
    assert_eq!(set_cookie, vec![format!("{REDACTED}={REDACTED}; Path=/; HttpOnly")]);

    let second = engine
        .execute(&ExecutionContext::standalone(RequestSpec::http("GET", &f.url("/echo"))), EventCtx::none(), CancellationToken::new())
        .await;
    let second_record = serde_json::to_string(&second.record).unwrap();
    assert!(!second_record.contains(secret), "the second record contains a cookie named with the first execution's secret");
    assert!(second.record.prepared.inferred.iter().all(|note| !note.contains(secret)));
}

/// A server can reflect a request secret into response metadata the record
/// keeps outside the header values: a header name (lowercased on the wire),
/// the `Content-Type` and `Content-Encoding` copied into the body capture,
/// and the decoding detail and warning that quote the coding lowercased.
/// The request's own header names and `Content-Type` can carry a secret too.
/// Neither the stored record nor the effective-request preview may hold the
/// secret in any letter case.
#[tokio::test]
async fn a_secret_reflected_into_response_metadata_is_not_kept() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let secret = "Reflected-Meta-SECRET-5q9z";
    let url = f.url("/status/200?ct=text/plain;x={{reflected}}&header=X-{{reflected}}:v&header=Content-Encoding:{{reflected}}&body=plain");
    let mut spec = RequestSpec::http("GET", &url);
    spec.headers.push(anvil_domain::request::KeyValue::new("X-Sent-{{reflected}}", "v"));
    spec.headers.push(anvil_domain::request::KeyValue::new("Content-Type", "text/plain;k={{reflected}}"));
    // A body check reads the decoding failure, which quotes the coding.
    spec.assertions.push(anvil_domain::assertions::Assertion {
        enabled: true,
        label: "body".into(),
        kind: anvil_domain::assertions::AssertionKind::Body {
            comparison: anvil_domain::assertions::Comparison::Contains,
            value: "plain".into(),
        },
    });
    let mut c = ExecutionContext::standalone(spec);
    let vars = vec![VarEntry { name: "reflected".into(), value: secret.into(), secret: true, literal: false }];
    c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
    let engine = Engine::new();
    let leaks = |text: &str| text.contains(secret) || text.to_ascii_lowercase().contains(&secret.to_ascii_lowercase());

    let preview = engine.preview(&c).expect("preview");
    let preview = serde_json::to_string(&preview).unwrap();
    assert!(!leaks(&preview), "the preview holds the secret: {preview}");

    let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
    let failure = o.record.attempts.last().and_then(|a| a.failure.as_ref());
    let r = o.record.response.as_ref().unwrap_or_else(|| panic!("no response: {failure:?}"));
    assert_eq!(r.status, 200);
    // The reflection reached the response: the test exercises the fields.
    assert!(r.headers.iter().any(|h| h.name.eq_ignore_ascii_case(&format!("x-{REDACTED}"))), "{:?}", r.headers);
    assert!(r.body.content_type.as_deref().is_some_and(|ct| ct.contains(REDACTED)), "{:?}", r.body.content_type);
    assert!(r.body.content_encoding.as_deref().is_some_and(|ce| ce.contains(REDACTED)), "{:?}", r.body.content_encoding);
    assert!(o.record.prepared.headers.iter().any(|h| h.name == format!("X-Sent-{REDACTED}")), "{:?}", o.record.prepared.headers);
    assert!(!o.record.assertion_results.is_empty());
    let record = serde_json::to_string(&o.record).unwrap();
    assert!(!leaks(&record), "the stored record holds the reflected secret: {record}");
}

/// Basic, API key, HMAC, WS-Security and multi-auth (an API key and Basic)
/// with the username (or key name) `user`, each with a password or key of
/// its own.
fn auths_for(user: &str) -> Vec<anvil_domain::auth::AuthConfig> {
    use anvil_domain::auth::{AuthConfig, HmacConfig, KeyLocation, WsseConfig, WssePasswordType};
    use anvil_domain::secret::SensitiveValue;
    vec![
        AuthConfig::Basic { username: user.into(), password: SensitiveValue::template("tok-SENSITIVE-basic-pw-3k9q") },
        AuthConfig::ApiKey {
            name: user.into(),
            value: SensitiveValue::template("tok-SENSITIVE-api-key-8m2v"),
            location: KeyLocation::Header,
        },
        AuthConfig::Hmac {
            config: HmacConfig {
                profile: Default::default(),
                username: user.into(),
                secret: SensitiveValue::template("tok-SENSITIVE-hmac-5t1x"),
                algorithm: Default::default(),
                digest_header: Default::default(),
                namespace: String::new(),
            },
        },
        AuthConfig::Wsse {
            config: WsseConfig {
                username: user.into(),
                password: SensitiveValue::template("tok-SENSITIVE-wsse-pw-6p4n"),
                password_type: WssePasswordType::PasswordText,
                timestamp_ttl_secs: None,
                saml_assertion: None,
                username_token: true,
                signature: None,
            },
        },
        AuthConfig::Multi {
            profiles: vec![
                AuthConfig::ApiKey {
                    name: "X-Label-Key".into(),
                    value: SensitiveValue::template("tok-SENSITIVE-multi-key-2r8w"),
                    location: KeyLocation::Header,
                },
                AuthConfig::Basic { username: user.into(), password: SensitiveValue::template("tok-SENSITIVE-multi-pw-4h6j") },
            ],
        },
    ]
}

/// The auth label names the resolved username or API key name, and a
/// template can take either from a secret variable. The stored record (which
/// `anvil send --json` prints and history keeps) and the effective-request
/// preview redact it there, in any letter case; a plain username stays.
#[tokio::test]
async fn a_secret_username_or_key_name_is_redacted_from_the_auth_label() {
    use anvil_domain::auth::{AuthConfig, KeyLocation};
    use anvil_domain::request::{Body, SoapVersion};
    use anvil_domain::secret::SensitiveValue;
    const ENVELOPE: &str = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#;
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let secret = "tok-SENSITIVE-label-user-7c2d";
    let plain = "plain-label-user";
    let leaks = |text: &str| text.to_ascii_lowercase().contains(&secret.to_ascii_lowercase());
    let engine = Engine::new();
    let ctx_with = |auth: AuthConfig| {
        let mut spec = RequestSpec::http("POST", &f.url("/status/200"));
        // A SOAP envelope, for WS-Security to insert its header into.
        spec.body = Body::Soap { version: SoapVersion::Soap11, envelope: ENVELOPE.into(), action: None };
        spec.auth = auth;
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "api_user".into(), value: secret.into(), secret: true, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        c
    };

    for auth in auths_for("{{api_user}}") {
        let c = ctx_with(auth.clone());
        let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
        let label = &o.record.prepared.auth_label;
        assert!(label.contains(REDACTED), "{auth:?}: the label is not the prepared one, or not redacted: {label}");
        let record = serde_json::to_string(&o.record).unwrap();
        assert!(!leaks(&record), "{auth:?}: the stored record holds the secret username: {record}");

        let p = engine.preview(&c).expect("preview");
        assert!(p.auth.contains(REDACTED), "{auth:?}: {}", p.auth);
        let preview = serde_json::to_string(&p).unwrap();
        assert!(!leaks(&preview), "{auth:?}: the preview holds the secret username: {preview}");
    }

    // The preview's "would not be sent" note quotes the label too: an API
    // key value with a pasted line break is refused there.
    let c = ctx_with(AuthConfig::ApiKey {
        name: "{{api_user}}".into(),
        value: SensitiveValue::template("tok-SENSITIVE-api-key-8m2v\n"),
        location: KeyLocation::Header,
    });
    let p = engine.preview(&c).expect("preview");
    let note = p.inferred.iter().find(|i| i.starts_with("the request would not be sent: ")).unwrap_or_else(|| panic!("{:?}", p.inferred));
    assert!(note.contains(REDACTED), "the note does not quote the redacted label: {note}");
    let preview = serde_json::to_string(&p).unwrap();
    assert!(!leaks(&preview), "the preview note holds the secret key name: {preview}");

    // A username that is not a secret is kept, so the label stays useful.
    for auth in auths_for(plain) {
        let c = ctx_with(auth.clone());
        let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
        let label = &o.record.prepared.auth_label;
        assert!(label.contains(plain) && !label.contains(REDACTED), "{auth:?}: {label}");
        let p = engine.preview(&c).expect("preview");
        assert!(p.auth.contains(plain) && !p.auth.contains(REDACTED), "{auth:?}: {}", p.auth);
    }
}

/// Exact-value redaction ignores a secret shorter than 4 characters, so a
/// username or API key name that took a secret variable is hidden in the
/// auth label by where it came from, whatever its length: whole when its
/// template mixes the secret with literal text. The same value from a plain
/// variable is shown, and refusals that quote the label or the key name
/// hide it too.
#[tokio::test]
async fn a_short_secret_username_or_key_name_is_hidden_in_the_auth_label() {
    use anvil_domain::auth::{AuthConfig, KeyLocation};
    use anvil_domain::request::{Body, SoapVersion};
    use anvil_domain::secret::SensitiveValue;
    const ENVELOPE: &str = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#;
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let engine = Engine::new();
    let ctx_with = |auth: AuthConfig, value: &str, secret: bool| {
        let mut spec = RequestSpec::http("POST", &f.url("/status/200"));
        spec.body = Body::Soap { version: SoapVersion::Soap11, envelope: ENVELOPE.into(), action: None };
        spec.auth = auth;
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "short".into(), value: value.into(), secret, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        c
    };

    for (template, value) in [("{{short}}", "b"), ("{{short}}", "bo"), ("{{short}}", "bob"), ("svc-{{short}}", "bo")] {
        let shown = format!(" {})", template.replace("{{short}}", value));
        for auth in auths_for(template) {
            // A plain variable: the label names the value.
            let c = ctx_with(auth.clone(), value, false);
            let plain = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await.record.prepared.auth_label;
            assert!(plain.contains(&shown) && !plain.contains(REDACTED), "{auth:?} {value:?}: {plain}");
            assert_eq!(engine.preview(&c).expect("preview").auth, plain, "{auth:?} {value:?}");

            // A secret variable: the label hides the whole parameter.
            let hidden = plain.replace(&shown, &format!(" {REDACTED})"));
            let c = ctx_with(auth.clone(), value, true);
            let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
            assert_eq!(o.record.prepared.auth_label, hidden, "{auth:?} {value:?}");
            assert_eq!(engine.preview(&c).expect("preview").auth, hidden, "{auth:?} {value:?}");
        }
    }

    // Refusals quote the label and the key name: a header API key value with
    // a pasted line break, and a cookie API key value with a space.
    for (location, quoted) in [(KeyLocation::Header, format!("the {REDACTED} header")), (KeyLocation::Cookie, format!("'{REDACTED}'"))] {
        let value = SensitiveValue::template("tok-SENSITIVE-short-key\n has space");
        let c = ctx_with(AuthConfig::ApiKey { name: "{{short}}".into(), value, location }, "bo", true);
        let p = engine.preview(&c).expect("preview");
        let note = p.inferred.iter().find(|i| i.starts_with("the request would not be sent: "));
        let note = note.unwrap_or_else(|| panic!("{location:?}: {:?}", p.inferred));
        assert!(note.contains(&quoted), "{location:?}: {note}");
        let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
        let failure = o.record.attempts.iter().find_map(|a| a.failure.as_ref());
        let failure = failure.unwrap_or_else(|| panic!("{location:?}: the request was not refused"));
        assert!(failure.message.contains(&quoted), "{location:?}: {}", failure.message);
        assert!(!failure.message.contains("'bo'") && !failure.message.contains(" bo "), "{location:?}: {}", failure.message);
    }
}

/// A short secret (under 4 characters, which exact-value redaction of text
/// ignores) used as an API key name or a WS-Security username is hidden
/// where Anvil writes it: a header, query or cookie name in the record and
/// the preview, and the `wsse:Username` in the preview's body. The same value
/// from a plain variable is shown, and the request sent is the same.
#[tokio::test]
async fn a_short_secret_key_name_or_username_is_hidden_where_it_is_written() {
    use anvil_domain::auth::{AuthConfig, KeyLocation, WsseConfig, WssePasswordType};
    use anvil_domain::execution::HeaderEntry;
    use anvil_domain::request::{Body, SoapVersion};
    use anvil_domain::secret::SensitiveValue;
    const ENVELOPE: &str = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#;
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let engine = Engine::new();
    let ctx_with = |auth: AuthConfig, value: &str, secret: bool| {
        let mut spec = RequestSpec::http("POST", &f.url("/status/200"));
        spec.body = Body::Soap { version: SoapVersion::Soap11, envelope: ENVELOPE.into(), action: None };
        spec.auth = auth;
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "short".into(), value: value.into(), secret, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        c
    };

    for value in ["Q", "Qz", "Qz7"] {
        for secret in [false, true] {
            let case = format!("{value:?} secret={secret}");
            for location in [KeyLocation::Header, KeyLocation::Query, KeyLocation::Cookie] {
                let value_template = SensitiveValue::template("tok-SENSITIVE-short-name-4n8v");
                let auth = AuthConfig::ApiKey { name: "{{short}}".into(), value: value_template, location };
                let c = ctx_with(auth, value, secret);
                let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
                assert!(o.record.response.is_some(), "{case} {location:?}: not sent: {:?}", o.record.attempts);
                let p = engine.preview(&c).expect("preview");
                let named = |n: &str| n.trim().eq_ignore_ascii_case(value);
                let in_query = |url: &str| url.contains(&format!("?{value}=")) || url.contains(&format!("&{value}="));
                let in_cookie = |h: &[HeaderEntry]| -> bool {
                    let cookies = h.iter().filter(|h| h.name.eq_ignore_ascii_case("cookie"));
                    cookies.flat_map(|h| h.value.split(';')).any(|c| named(c.split('=').next().unwrap_or_default()))
                };
                let mut record_urls = vec![o.record.prepared.url.as_str()];
                record_urls.extend(o.record.attempts.iter().map(|a| a.url.as_str()));
                let (record_shows, preview_shows) = match location {
                    KeyLocation::Header => {
                        (o.record.prepared.headers.iter().any(|h| named(&h.name)), p.headers.iter().any(|h| named(&h.name)))
                    }
                    KeyLocation::Query => (record_urls.iter().any(|u| in_query(u)), in_query(&p.url)),
                    KeyLocation::Cookie => (in_cookie(&o.record.prepared.headers), in_cookie(&p.headers)),
                };
                // The plain name is shown where Anvil writes it; a secret one nowhere.
                assert_eq!(preview_shows, !secret, "{case} {location:?}: preview {p:?}");
                if secret {
                    assert!(!record_shows, "{case} {location:?}: record {:?}", o.record.prepared);
                }
                if secret && value.len() == 3 {
                    let record = serde_json::to_string(&o.record).unwrap().to_ascii_lowercase();
                    assert!(!record.contains("qz7"), "{case} {location:?}: {record}");
                    let preview = serde_json::to_string(&p).unwrap().to_ascii_lowercase();
                    assert!(!preview.contains("qz7"), "{case} {location:?}: {preview}");
                }
            }

            let auth = AuthConfig::Wsse {
                config: WsseConfig {
                    username: "{{short}}".into(),
                    password: SensitiveValue::template("tok-SENSITIVE-short-wsse-pw"),
                    password_type: WssePasswordType::PasswordText,
                    timestamp_ttl_secs: None,
                    saml_assertion: None,
                    username_token: true,
                    signature: None,
                },
            };
            let p = engine.preview(&ctx_with(auth, value, secret)).expect("preview");
            let plain = format!("<wsse:Username>{value}</wsse:Username>");
            let hidden = format!("<wsse:Username>{REDACTED}</wsse:Username>");
            assert_eq!(p.body_preview.contains(&plain), !secret, "{case}: {}", p.body_preview);
            assert_eq!(p.body_preview.contains(&hidden), secret, "{case}: {}", p.body_preview);
        }
    }
}

/// A cookie API key named by a short secret, which the server sets again
/// (`Set-Cookie` with the same name): the stored response shows the name
/// redacted, the jar does not keep the cookie, and a later request without
/// that auth does not send it. A plain name is shown, kept and sent.
#[tokio::test]
async fn a_short_secret_cookie_key_name_set_again_is_not_shown_or_kept() {
    use anvil_domain::auth::{AuthConfig, KeyLocation};
    use anvil_domain::secret::SensitiveValue;
    anvil_transport::init();
    anvil_fixtures::init();
    for secret in [true, false] {
        let f = fx::serve("127.0.0.1:0", None).await.unwrap();
        let engine = Engine::new();
        let mut spec = RequestSpec::http("GET", &f.url("/set-cookie?name={{short}}&value=refreshed-value"));
        let value = SensitiveValue::template("tok-SENSITIVE-jar-key-6t2b");
        spec.auth = AuthConfig::ApiKey { name: "{{short}}".into(), value, location: KeyLocation::Cookie };
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "short".into(), value: "Jc".into(), secret, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
        let r = o.record.response.as_ref().unwrap_or_else(|| panic!("secret={secret}: no response: {:?}", o.record.attempts));
        let set_cookie: Vec<&str> =
            r.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("set-cookie")).map(|h| h.value.as_str()).collect();
        let note = "a response cookie was not stored because its name contains a request secret";
        let noted = o.record.prepared.inferred.iter().any(|n| n == note);
        if secret {
            assert_eq!(set_cookie, vec![format!("{REDACTED}={REDACTED}; Path=/; HttpOnly")]);
            assert!(noted, "{:?}", o.record.prepared.inferred);
            assert!(!o.record.prepared.url.contains("=Jc") && !o.record.attempts.iter().any(|a| a.url.contains("=Jc")));
        } else {
            assert_eq!(set_cookie, vec![format!("Jc={REDACTED}; Path=/; HttpOnly")]);
            assert!(!noted, "{:?}", o.record.prepared.inferred);
        }

        // A later request without that auth: the jar sends the cookie only
        // when its name was not a secret.
        let later = ExecutionContext::standalone(RequestSpec::http("GET", &f.url("/echo")));
        let o = engine.execute(&later, EventCtx::none(), CancellationToken::new()).await;
        assert!(o.record.response.is_some(), "secret={secret}: {:?}", o.record.attempts);
        let sent = f.log.last_request_headers().unwrap();
        let cookies: Vec<&str> = sent.iter().filter(|(n, _)| n.eq_ignore_ascii_case("cookie")).map(|(_, v)| v.as_str()).collect();
        let sent_jc = cookies.iter().any(|v| v.split(';').any(|c| c.trim() == "Jc=refreshed-value"));
        assert_eq!(sent_jc, !secret, "secret={secret}: {cookies:?}");
    }
}

/// Each structured component Anvil writes or reads back is hidden when it
/// is a hidden auth parameter, however short, as written or percent-decoded
/// and in any letter case: a URL path segment, query name, value and bare
/// part, a fragment part, a header name and value, and a `Cookie` and
/// `Set-Cookie` name. Other components are kept.
#[test]
fn a_hidden_auth_parameter_is_hidden_in_every_structured_component() {
    use anvil_domain::execution::HeaderEntry;
    let resolver = Resolver::new(vec![], None);
    resolver.hidden_parameters.lock().push("Qb".into());
    let r = Redactor::for_execution(&resolver, &[]);
    assert_eq!(
        r.url("https://h/p/Qb?x=1&Qb&y=qb&%51b=2&k=Qbc#Qb"),
        format!("https://h/p/{REDACTED}?x=1&{REDACTED}&y={REDACTED}&{REDACTED}={REDACTED}&k=Qbc#{REDACTED}")
    );
    let header = |name: &str, value: &str| HeaderEntry { name: name.into(), value: value.into() };
    let shown = r.headers(&[
        header("qb", "v"),
        header("X-User", "QB"),
        header("X-Other", "kept"),
        header("Cookie", "Qb=1; other=2"),
        header("Set-Cookie", "Qb=v; Path=/"),
    ]);
    assert_eq!(shown[0], header(REDACTED, REDACTED));
    assert_eq!(shown[1], header("X-User", REDACTED));
    assert_eq!(shown[2], header("X-Other", "kept"));
    assert_eq!(shown[3], header("Cookie", &format!("{REDACTED}={REDACTED}; other={REDACTED}")));
    assert_eq!(shown[4], header("Set-Cookie", &format!("{REDACTED}={REDACTED}; Path=/")));

    // A parameter with whitespace around it: compared as resolved and
    // trimmed, against each decoding of a component: percent (as Anvil
    // writes an auth query name, `%20`), form (`+`), doubly encoded, and
    // trimmed.
    let resolver = Resolver::new(vec![], None);
    resolver.hidden_parameters.lock().push(" Wz".into());
    let r = Redactor::for_execution(&resolver, &[]);
    let pair = format!("{REDACTED}={REDACTED}");
    assert_eq!(
        r.url("https://h/q?%20Wz=1&+Wz=2&%2520Wz=3&Wz=4&%20wz%20=5&x=Wzz"),
        format!("https://h/q?{pair}&{pair}&{pair}&{pair}&{pair}&x=Wzz")
    );
    assert_eq!(r.headers(&[header(" Wz", "v")])[0], header(REDACTED, REDACTED));
}

/// A short secret API key name with whitespace around it: Anvil sends a
/// query name percent-encoded (`%20Qb`) and refuses a header or cookie name
/// with a space, quoting it. Neither the encoded nor the decoded name stays
/// in the preview's URL or notes, nor in the stored attempt URL or failure;
/// a plain name is shown.
#[tokio::test]
async fn a_short_secret_key_name_with_whitespace_is_hidden_in_every_form() {
    use anvil_domain::auth::{AuthConfig, KeyLocation};
    use anvil_domain::secret::SensitiveValue;
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let engine = Engine::new();
    for name in [" Qb", "Qb ", " Qb "] {
        for secret in [true, false] {
            for location in [KeyLocation::Query, KeyLocation::Header, KeyLocation::Cookie] {
                let case = format!("{name:?} secret={secret} {location:?}");
                let mut spec = RequestSpec::http("GET", &f.url("/status/200"));
                let value = SensitiveValue::template("tok-SENSITIVE-spaced-key-3w8r");
                spec.auth = AuthConfig::ApiKey { name: "{{short}}".into(), value, location };
                let mut c = ExecutionContext::standalone(spec);
                let vars = vec![VarEntry { name: "short".into(), value: name.into(), secret, literal: false }];
                c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
                let shows = |texts: &[String]| texts.iter().any(|t| t.contains("Qb"));

                let p = engine.preview(&c).expect("preview");
                let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
                let mut stored: Vec<String> = o.record.attempts.iter().map(|a| a.url.clone()).collect();
                stored.extend(o.record.attempts.iter().filter_map(|a| a.failure.as_ref()).map(|fail| fail.message.clone()));
                let mut previewed = vec![p.url.clone()];
                previewed.extend(p.inferred.iter().cloned());
                previewed.extend(p.headers.iter().map(|h| format!("{}: {}", h.name, h.value)));
                if secret {
                    assert!(!shows(&stored), "{case}: stored {stored:?}");
                    assert!(!shows(&previewed), "{case}: previewed {previewed:?}");
                } else {
                    // Sent in the query; refused, and named, as a header or cookie.
                    assert!(shows(&previewed), "{case}: previewed {previewed:?}");
                }
            }
        }
    }
}

/// The preview withholds a short secret WS-Security username in the body
/// before anything else is replaced, so neither a password that is literally
/// a word of the markup (`wsse`, `Username`), nor a body previewed as JSON
/// (an explicit `Content-Type: application/json`), lets it through; a SOAP
/// 1.2 action naming JSON does not make the body JSON. A plain username is
/// shown in each case.
#[tokio::test]
async fn a_short_secret_ws_security_username_is_withheld_from_every_body_preview() {
    use anvil_domain::auth::{AuthConfig, WsseConfig, WssePasswordType};
    use anvil_domain::request::{Body, KeyValue, SoapVersion};
    use anvil_domain::secret::SensitiveValue;
    const ENVELOPE_11: &str = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#;
    const ENVELOPE_12: &str = r#"<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body/></soap:Envelope>"#;
    anvil_transport::init();
    let engine = Engine::new();
    let cases: [(&str, &str, SoapVersion, Option<&str>, bool); 4] = [
        ("password wsse", "wsse", SoapVersion::Soap11, None, false),
        ("password Username", "Username", SoapVersion::Soap11, None, false),
        ("SOAP 1.2 action urn:json", "tok-SENSITIVE-wsse-pw-2c9d", SoapVersion::Soap12, Some("urn:json"), false),
        ("Content-Type application/json", "tok-SENSITIVE-wsse-pw-2c9d", SoapVersion::Soap11, None, true),
    ];
    for (case, password, version, action, json) in cases {
        for secret in [true, false] {
            let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9/soap");
            let envelope = if version == SoapVersion::Soap12 { ENVELOPE_12 } else { ENVELOPE_11 };
            spec.body = Body::Soap { version, envelope: envelope.into(), action: action.map(Into::into) };
            if json {
                spec.headers.push(KeyValue::new("Content-Type", "application/json"));
            }
            spec.auth = AuthConfig::Wsse {
                config: WsseConfig {
                    username: "{{short}}".into(),
                    password: SensitiveValue::template(password),
                    password_type: WssePasswordType::PasswordText,
                    timestamp_ttl_secs: None,
                    saml_assertion: None,
                    username_token: true,
                    signature: None,
                },
            };
            let mut c = ExecutionContext::standalone(spec);
            let vars = vec![VarEntry { name: "short".into(), value: "Wu".into(), secret, literal: false }];
            c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
            let p = engine.preview(&c).expect("preview");
            assert!(p.body_preview.contains("Security"), "{case}: no Security header: {}", p.body_preview);
            assert_eq!(p.body_preview.contains(">Wu<"), !secret, "{case} secret={secret}: {}", p.body_preview);
        }
    }
}

/// A SOAP 1.1 envelope with a `pad`-byte comment before its Body.
fn padded_envelope(pad: usize) -> String {
    let comment = "p".repeat(pad);
    format!(r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><!--{comment}--><soap:Body/></soap:Envelope>"#)
}

/// A WS-Security username hidden by where it came from (a short secret plus
/// literal padding), long enough that the preview's cut falls inside it,
/// with the password starting 72 bytes before the end of the captured
/// window, so the window holds only its first bytes and cannot recognise
/// it. The cut stays where it is in the body: the preview ends with the
/// marker where the username starts and shows no prefix of the password. A
/// plain username is shown up to the cut.
#[tokio::test]
async fn a_hidden_username_crossing_the_body_preview_cut_shows_no_password_prefix() {
    use anvil_auth::wsse::insert_security;
    use anvil_domain::auth::{AuthConfig, WsseConfig, WssePasswordType};
    use anvil_domain::request::{Body, SoapVersion};
    use anvil_domain::secret::{SensitiveValue, floor_char_boundary};
    anvil_transport::init();
    let padding = "u".repeat(65_498);
    let password = format!("tok-SENSITIVE-straddle-{}", "w".repeat(200));
    let (username, text, now) = (format!("Qb{padding}"), WssePasswordType::PasswordText, anvil_domain::Timestamp::now());
    // Where the password starts in the body sent, with a comment of `pad` bytes.
    let password_at = |pad: usize| {
        let sent = insert_security(padded_envelope(pad).as_bytes(), &username, &password, text, None, None, now).unwrap();
        String::from_utf8(sent).unwrap().find(password.as_str()).unwrap()
    };
    let pad = 131_000 - password_at(0);
    assert_eq!(password_at(pad), 131_000);
    let engine = Engine::new();
    for secret in [true, false] {
        let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9/soap");
        spec.body = Body::Soap { version: SoapVersion::Soap11, envelope: padded_envelope(pad), action: None };
        spec.auth = AuthConfig::Wsse {
            config: WsseConfig {
                username: format!("{{{{short}}}}{padding}"),
                password: SensitiveValue::template(password.clone()),
                password_type: text,
                timestamp_ttl_secs: None,
                saml_assertion: None,
                username_token: true,
                signature: None,
            },
        };
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "short".into(), value: "Qb".into(), secret, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        let p = engine.preview(&c).expect("preview");
        let tail = &p.body_preview[floor_char_boundary(&p.body_preview, p.body_preview.len().saturating_sub(200))..];
        assert!(!p.body_preview.contains("tok-SENSITIVE-straddle"), "secret={secret}: a password prefix is shown: {tail}");
        if secret {
            assert!(p.body_preview.ends_with(&format!("<wsse:Username>{REDACTED}")), "the preview does not end at the username: {tail}");
            assert!(!p.body_preview.contains("Qbuu"), "the hidden username is shown: {tail}");
        } else {
            assert!(p.body_preview.contains("<wsse:Username>Qbuu"), "the plain username is not shown: {tail}");
        }
    }
}

/// A WS-Security username hidden by where it came from (a short secret plus
/// 131,072 bytes of literal text) whose closing tag lies past the captured
/// window: the element is withheld from where its content starts, so the
/// secret is not shown anywhere in the preview. A plain username is shown up
/// to the cut.
#[tokio::test]
async fn a_hidden_username_running_past_the_captured_body_is_withheld() {
    use anvil_domain::auth::{AuthConfig, WsseConfig, WssePasswordType};
    use anvil_domain::request::{Body, SoapVersion};
    use anvil_domain::secret::{SensitiveValue, floor_char_boundary};
    anvil_transport::init();
    let padding = "u".repeat(131_072);
    let engine = Engine::new();
    for secret in [true, false] {
        let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9/soap");
        spec.body = Body::Soap { version: SoapVersion::Soap11, envelope: padded_envelope(0), action: None };
        spec.auth = AuthConfig::Wsse {
            config: WsseConfig {
                username: format!("{{{{short}}}}{padding}"),
                password: SensitiveValue::template("tok-SENSITIVE-long-user-pw"),
                password_type: WssePasswordType::PasswordText,
                timestamp_ttl_secs: None,
                saml_assertion: None,
                username_token: true,
                signature: None,
            },
        };
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "short".into(), value: "Qb".into(), secret, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        let p = engine.preview(&c).expect("preview");
        let tail = &p.body_preview[floor_char_boundary(&p.body_preview, p.body_preview.len().saturating_sub(200))..];
        if secret {
            assert!(p.body_preview.ends_with(&format!("<wsse:Username>{REDACTED}")), "the preview does not end at the username: {tail}");
            let preview = serde_json::to_string(&p).unwrap();
            assert!(!preview.contains("Qb"), "the hidden username is shown: {tail}");
        } else {
            assert!(p.body_preview.contains("<wsse:Username>Qbuu"), "the plain username is not shown: {tail}");
            assert!(!p.body_preview.contains(REDACTED), "{tail}");
        }
    }
}

/// The preview of a WS-Security request whose username is `{{short}}`
/// followed by `suffix`, in a [`padded_envelope`] of `pad` bytes, with
/// `short` a secret or a plain variable.
async fn long_username_preview(engine: &Engine, suffix: &str, pad: usize, secret: bool) -> anvil_engine::preview::EffectiveRequest {
    use anvil_domain::auth::{AuthConfig, WsseConfig, WssePasswordType};
    use anvil_domain::request::{Body, SoapVersion};
    use anvil_domain::secret::SensitiveValue;
    let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9/soap");
    spec.body = Body::Soap { version: SoapVersion::Soap11, envelope: padded_envelope(pad), action: None };
    spec.auth = AuthConfig::Wsse {
        config: WsseConfig {
            username: format!("{{{{short}}}}{suffix}"),
            password: SensitiveValue::template("tok-SENSITIVE-long-user-pw"),
            password_type: WssePasswordType::PasswordText,
            timestamp_ttl_secs: None,
            saml_assertion: None,
            username_token: true,
            signature: None,
        },
    };
    let mut c = ExecutionContext::standalone(spec);
    let vars = vec![VarEntry { name: "short".into(), value: "Qb".into(), secret, literal: false }];
    c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
    engine.preview(&c).expect("preview")
}

/// A hidden username whose closing tag straddles the end of the captured
/// window (the window holds the value and part of `</wsse:Username>`): the
/// element is withheld all the same. A plain username is shown up to the cut.
#[tokio::test]
async fn a_hidden_username_whose_closing_tag_straddles_the_capture_is_withheld() {
    use anvil_auth::wsse::insert_security;
    use anvil_domain::auth::WssePasswordType;
    anvil_transport::init();
    let suffix = "u".repeat(65_600);
    let username = format!("Qb{suffix}");
    let (password, text, now) = ("tok-SENSITIVE-long-user-pw", WssePasswordType::PasswordText, anvil_domain::Timestamp::now());
    // Where `</wsse:Username>` starts in the body sent, with a comment of `pad` bytes.
    let close_at = |pad: usize| {
        let sent = insert_security(padded_envelope(pad).as_bytes(), &username, password, text, None, None, now).unwrap();
        String::from_utf8(sent).unwrap().find(&format!("{username}</wsse:Username>")).unwrap() + username.len()
    };
    // The window (128 KiB) ends 5 bytes into the closing tag.
    let pad = 131_067 - close_at(0);
    assert_eq!(close_at(pad), 131_067);
    let engine = Engine::new();
    let p = long_username_preview(&engine, &suffix, pad, true).await;
    assert!(p.body_preview.ends_with(&format!("<wsse:Username>{REDACTED}")), "the preview does not end at the username");
    assert!(!serde_json::to_string(&p).unwrap().contains("Qb"), "the hidden username is shown");
    let p = long_username_preview(&engine, &suffix, pad, false).await;
    assert!(p.body_preview.contains("<wsse:Username>Qbuu"), "the plain username is not shown");
}

/// A hidden username of multibyte characters running past the captured
/// window, which ends at each byte of a 2- and a 3-byte code point in turn:
/// the element is withheld whatever the window's last bytes are. A plain
/// username is shown up to the cut.
#[tokio::test]
async fn a_hidden_multibyte_username_split_by_the_capture_is_withheld() {
    anvil_transport::init();
    let engine = Engine::new();
    for ch in ["é", "€"] {
        let suffix = ch.repeat(140_000 / ch.len());
        for pad in 0..ch.len() {
            let p = long_username_preview(&engine, &suffix, pad, true).await;
            let case = format!("{ch} pad={pad}");
            assert!(p.body_preview.ends_with(&format!("<wsse:Username>{REDACTED}")), "{case}: the preview does not end at the username");
            assert!(!serde_json::to_string(&p).unwrap().contains("Qb"), "{case}: the hidden username is shown");
            assert!(!p.body_preview.contains('\u{FFFD}'), "{case}");
        }
        let p = long_username_preview(&engine, &suffix, 0, false).await;
        assert!(p.body_preview.contains(&format!("<wsse:Username>Qb{ch}{ch}")), "{ch}: the plain username is not shown");
    }
}

/// A refusal quotes an API key name with Rust's string escaping (`{:?}`),
/// where a NUL is `\0` (JSON writes `\u0000`): that form of a secret is
/// redacted too, from the stored record (which `anvil send` prints, as JSON
/// or as text) and from the preview.
#[tokio::test]
async fn an_escaped_secret_key_name_in_a_refusal_is_redacted() {
    use anvil_domain::auth::{AuthConfig, KeyLocation};
    use anvil_domain::secret::SensitiveValue;
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let secret = "tok-SENSITIVE-nul\0name-4b";
    // The raw value, its JSON escape and its Rust escape all hold this.
    let leaks = |text: &str| text.to_ascii_lowercase().contains("sensitive-nul");
    let engine = Engine::new();
    for location in [KeyLocation::Header, KeyLocation::Cookie] {
        let mut spec = RequestSpec::http("GET", &f.url("/status/200"));
        let value = SensitiveValue::template("tok-SENSITIVE-api-value-9d3f");
        spec.auth = AuthConfig::ApiKey { name: "{{api_user}}".into(), value, location };
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "api_user".into(), value: secret.into(), secret: true, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];

        let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
        let failure = o.record.attempts.iter().find_map(|a| a.failure.as_ref());
        let failure = failure.unwrap_or_else(|| panic!("{location:?}: the request was not refused"));
        assert!(failure.message.contains(REDACTED), "{location:?}: {}", failure.message);
        let record = serde_json::to_string(&o.record).unwrap();
        assert!(!leaks(&record), "{location:?}: the stored record holds the key name: {record}");

        let p = engine.preview(&c).expect("preview");
        let note = p.inferred.iter().find(|i| i.starts_with("the request would not be sent: "));
        let note = note.unwrap_or_else(|| panic!("{location:?}: {:?}", p.inferred));
        assert!(note.contains(REDACTED), "{location:?}: {note}");
        let preview = serde_json::to_string(&p).unwrap();
        assert!(!leaks(&preview), "{location:?}: the preview holds the key name: {preview}");
    }
}

/// The WS-Security header Anvil generates writes the username XML-escaped:
/// that form of a secret username is redacted from the preview's body (the
/// stored record keeps only the body's size and digest) and from the label,
/// and a plain username is shown.
#[tokio::test]
async fn an_xml_escaped_secret_ws_security_username_is_redacted() {
    use anvil_domain::auth::{AuthConfig, WsseConfig, WssePasswordType};
    use anvil_domain::request::{Body, SoapVersion};
    use anvil_domain::secret::SensitiveValue;
    const ENVELOPE: &str = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#;
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let secret = "tok-SENSITIVE-xml&user<7c2d";
    // The raw value and its XML, JSON and Rust escapes all hold this.
    let leaks = |text: &str| text.to_ascii_lowercase().contains("sensitive-xml");
    let engine = Engine::new();
    let ctx_with = |user: &str| {
        let mut spec = RequestSpec::http("POST", &f.url("/status/200"));
        spec.body = Body::Soap { version: SoapVersion::Soap11, envelope: ENVELOPE.into(), action: None };
        spec.auth = AuthConfig::Wsse {
            config: WsseConfig {
                username: user.into(),
                password: SensitiveValue::template("tok-SENSITIVE-wsse-pw-6p4n"),
                password_type: WssePasswordType::PasswordText,
                timestamp_ttl_secs: None,
                saml_assertion: None,
                username_token: true,
                signature: None,
            },
        };
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "api_user".into(), value: secret.into(), secret: true, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        c
    };

    let c = ctx_with("{{api_user}}");
    let p = engine.preview(&c).expect("preview");
    assert!(p.body_preview.contains(&format!("<wsse:Username>{REDACTED}</wsse:Username>")), "{}", p.body_preview);
    let preview = serde_json::to_string(&p).unwrap();
    assert!(!leaks(&preview), "the preview holds the secret username: {preview}");
    let o = engine.execute(&c, EventCtx::none(), CancellationToken::new()).await;
    assert!(o.record.prepared.auth_label.contains(REDACTED), "{}", o.record.prepared.auth_label);
    let record = serde_json::to_string(&o.record).unwrap();
    assert!(!leaks(&record), "the stored record holds the secret username: {record}");

    // A username that is not a secret is shown, escaped as it is sent.
    let p = engine.preview(&ctx_with("plain&user")).expect("preview");
    assert!(p.body_preview.contains("<wsse:Username>plain&amp;user</wsse:Username>"), "{}", p.body_preview);
}

/// A multipart part name is written with a `"` as `%22` and nothing else
/// encoded: that form of a secret name is redacted from the preview's body.
#[tokio::test]
async fn a_quoted_secret_multipart_part_name_is_redacted() {
    use anvil_domain::request::{Body, MultipartContent, MultipartPart};
    anvil_transport::init();
    let secret = "tok-SENSITIVE-part\"name 3m1q";
    let leaks = |text: &str| text.to_ascii_lowercase().contains("sensitive-part");
    let ctx_with = |name: &str| {
        let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9/upload");
        let content = MultipartContent::Text { value: "ordinary".into() };
        spec.body = Body::Multipart { parts: vec![MultipartPart { name: name.into(), enabled: true, content, content_type: None }] };
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "part".into(), value: secret.into(), secret: true, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        c
    };
    let engine = Engine::new();
    let p = engine.preview(&ctx_with("{{part}}")).expect("preview");
    assert!(p.body_preview.contains(&format!("name=\"{REDACTED}\"")), "{}", p.body_preview);
    let preview = serde_json::to_string(&p).unwrap();
    assert!(!leaks(&preview), "the preview holds the secret part name: {preview}");

    let p = engine.preview(&ctx_with("plain\"part")).expect("preview");
    assert!(p.body_preview.contains("name=\"plain%22part\""), "{}", p.body_preview);
}

/// A gRPC metadata key is lowercased before it is checked, and the refusal
/// quotes it: a key built from a mixed-case secret is redacted from the
/// preview's failure ignoring ASCII case, which keeps its kind, and a plain
/// key is quoted as it is.
#[tokio::test]
async fn a_lowercased_secret_in_a_session_preview_failure_is_redacted() {
    use anvil_domain::execution::FailureKind;
    use anvil_domain::request::{GrpcMode, GrpcSchemaSource, GrpcSpec, GrpcWire, KeyValue, Protocol};
    anvil_transport::init();
    let secret = "tok-SENSITIVE-Mixed-Meta-5w2e";
    let ctx_with = |key: &str| {
        let mut spec = RequestSpec::http("POST", "grpc://127.0.0.1:9");
        spec.protocol = Protocol::Grpc;
        spec.grpc = Some(GrpcSpec {
            service: "anvil.lab.v1.Echo".into(),
            method: "Unary".into(),
            mode: GrpcMode::Unary,
            schema: GrpcSchemaSource::Reflection,
            messages: vec![r#"{"message":"hi"}"#.into()],
            metadata: vec![KeyValue::new(key, "v")],
            deadline_ms: None,
            plaintext: false,
            wire: GrpcWire::Grpc,
        });
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "api_user".into(), value: secret.into(), secret: true, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        c
    };
    let engine = Engine::new();
    let f = engine.preview(&ctx_with("grpc-{{api_user}}")).expect_err("a refused metadata key");
    assert_eq!(f.kind, FailureKind::InvalidHeader, "{f:?}");
    assert!(f.message.contains(REDACTED), "{}", f.message);
    let failure = serde_json::to_string(&f).unwrap().to_ascii_lowercase();
    assert!(!failure.contains(&secret.to_ascii_lowercase()), "the preview failure holds the secret: {failure}");

    let f = engine.preview(&ctx_with("grpc-plain-meta")).expect_err("a refused metadata key");
    assert_eq!(f.kind, FailureKind::InvalidHeader, "{f:?}");
    assert!(f.message.contains("grpc-plain-meta") && !f.message.contains(REDACTED), "{}", f.message);
}

/// An XML parser error quotes tag names from the body. Under the default
/// lint policy (block) the preview fails with it, under `warn` it shows it
/// as a warning: either way a secret tag name is redacted, as the stored
/// record's copy is, and a plain one is kept.
#[tokio::test]
async fn a_lint_error_quoting_a_secret_is_redacted_in_the_preview() {
    use anvil_domain::execution::FailureKind;
    use anvil_domain::request::{Body, LintSendPolicy};
    anvil_transport::init();
    let secret = "tok-SENSITIVE-tag-7q";
    let engine = Engine::new();
    let ctx_with = |xml: &str, policy: LintSendPolicy| {
        let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9/xml");
        spec.body = Body::Xml { text: xml.into() };
        spec.lint_policy = policy;
        let mut c = ExecutionContext::standalone(spec);
        let vars = vec![VarEntry { name: "tag".into(), value: secret.into(), secret: true, literal: false }];
        c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
        c
    };

    assert_eq!(LintSendPolicy::default(), LintSendPolicy::Block);
    let f = engine.preview(&ctx_with("<{{tag}}></other>", LintSendPolicy::default())).expect_err("a lint refusal");
    assert_eq!(f.kind, FailureKind::LintBlocked, "{f:?}");
    assert!(f.message.contains(REDACTED), "{}", f.message);
    let failure = serde_json::to_string(&f).unwrap();
    assert!(!failure.contains(secret), "the preview failure holds the secret tag name: {failure}");

    let p = engine.preview(&ctx_with("<{{tag}}></other>", LintSendPolicy::Warn)).expect("preview");
    let warning = p.lint_warning.as_deref().expect("a lint warning");
    assert!(warning.contains(REDACTED), "{warning}");
    let preview = serde_json::to_string(&p).unwrap();
    assert!(!preview.contains(secret), "the preview holds the secret tag name: {preview}");

    // A tag name that is not a secret is quoted as it is.
    let f = engine.preview(&ctx_with("<plaintag></other>", LintSendPolicy::default())).expect_err("a lint refusal");
    assert!(f.message.contains("plaintag") && !f.message.contains(REDACTED), "{}", f.message);
}

/// Constants are scrubbed too; operational consumers get a separate,
/// nonpersisted copy of the original metadata.
#[tokio::test]
async fn a_well_known_media_type_is_scrubbed_without_losing_operational_metadata() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut spec = RequestSpec::http("GET", &f.url("/status/200?ct=text/event-stream;%20x=stream-param-77&body=data"));
    spec.headers.push(anvil_domain::request::KeyValue::new("X-Word", "{{word}}"));
    spec.headers.push(anvil_domain::request::KeyValue::new("X-Param", "{{param}}"));
    let mut c = ExecutionContext::standalone(spec);
    let vars = vec![
        VarEntry { name: "word".into(), value: "stream".into(), secret: true, literal: false },
        VarEntry { name: "param".into(), value: "stream-param-77".into(), secret: true, literal: false },
    ];
    c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
    let o = Engine::new().execute(&c, EventCtx::none(), CancellationToken::new()).await;
    let r = o.record.response.as_ref().expect("a response");
    let ct = r.body.content_type.as_deref().unwrap_or_default();
    assert!(ct.starts_with(&format!("text/event-{REDACTED};")), "{ct}");
    assert_eq!(
        o.response_metadata.as_ref().and_then(anvil_engine::ResponseMetadata::content_type),
        Some("text/event-stream; x=stream-param-77")
    );
    assert!(!ct.contains("stream-param-77"), "{ct}");
    assert!(!format!("{:?}", o.response_metadata).contains("stream-param-77"));
}

/// The status line's reason phrase is kept in the response, the protocol
/// status and the summary: a known secret is scrubbed from all three.
#[tokio::test]
async fn a_secret_in_the_reason_phrase_is_scrubbed_from_every_copy() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut spec = RequestSpec::http("GET", &f.url("/status/403"));
    spec.headers.push(anvil_domain::request::KeyValue::new("X-Word", "{{word}}"));
    let mut c = ExecutionContext::standalone(spec);
    let vars = vec![VarEntry { name: "word".into(), value: "Forbidden".into(), secret: true, literal: false }];
    c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
    let o = Engine::new().execute(&c, EventCtx::none(), CancellationToken::new()).await;
    let r = o.record.response.as_ref().expect("a response");
    assert_eq!(r.status, 403);
    let record = serde_json::to_string(&o.record).unwrap();
    assert!(!record.contains("Forbidden"), "{record}");
}

/// Secrets crossing media-type parameters and matching coding constants are
/// removed from persisted copies after the body has been decoded.
#[tokio::test]
async fn media_type_and_coding_constants_are_scrubbed_after_decoding() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let secret = "plain;token=secret-77";
    let mut spec = RequestSpec::http("GET", &f.url("/status/200?ct=text/plain;token=secret-77&body=x"));
    spec.headers.push(anvil_domain::request::KeyValue::new("X-S", "{{s}}"));
    let mut c = ExecutionContext::standalone(spec);
    c.var_layers = vec![VarLayer {
        label: "environment:test".into(),
        vars: vec![VarEntry { name: "s".into(), value: secret.into(), secret: true, literal: false }],
    }];
    let o = Engine::new().execute(&c, EventCtx::none(), CancellationToken::new()).await;
    let record = serde_json::to_string(&o.record).unwrap();
    assert!(!record.contains(secret), "{record}");

    let mut spec = RequestSpec::http("GET", &f.url("/gzip"));
    spec.headers.push(anvil_domain::request::KeyValue::new("X-S", "{{s}}"));
    let mut c = ExecutionContext::standalone(spec);
    c.var_layers = vec![VarLayer {
        label: "environment:test".into(),
        vars: vec![VarEntry { name: "s".into(), value: "gzip".into(), secret: true, literal: false }],
    }];
    let o = Engine::new().execute(&c, EventCtx::none(), CancellationToken::new()).await;
    let r = o.record.response.as_ref().expect("a response");
    assert_eq!(r.body.content_encoding.as_deref(), Some(REDACTED));
    assert!(o.decoded_body.as_ref().is_some_and(|b| !b.is_empty()));
    assert!(o.response_metadata.as_ref().is_some_and(anvil_engine::ResponseMetadata::has_content_coding));
}

#[tokio::test]
async fn folded_metadata_is_removed_from_header_assertions_and_overlapping_media_types() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut spec = RequestSpec::http(
        "GET",
        &f.url("/status/200?ct=text/plain;token=secret-77&header=Content-Encoding:mixed-coding-77&header=x-mixed-coding-77:v&body=x"),
    );
    spec.headers.push(anvil_domain::request::KeyValue::new("Content-Type", "text/plain;token=secret-77"));
    for name in ["coding", "essence", "crossing"] {
        spec.headers.push(anvil_domain::request::KeyValue::new(format!("X-{name}"), format!("{{{{{name}}}}}")));
    }
    for name in ["content-type", "content-encoding", "x-mixed-coding-77"] {
        spec.assertions.push(anvil_domain::assertions::Assertion {
            enabled: true,
            label: String::new(),
            kind: anvil_domain::assertions::AssertionKind::Header {
                name: name.into(),
                comparison: anvil_domain::assertions::Comparison::Equals,
                value: "other".into(),
            },
        });
    }
    let mut c = ExecutionContext::standalone(spec);
    c.var_layers.push(VarLayer {
        label: "test".into(),
        vars: [("coding", "Mixed-Coding-77"), ("essence", "text/plain"), ("crossing", "PLAIN;token=secret-77")]
            .into_iter()
            .map(|(name, value)| VarEntry { name: name.into(), value: value.into(), secret: true, literal: false })
            .collect(),
    });
    let out = Engine::new().execute(&c, EventCtx::none(), CancellationToken::new()).await;
    assert_eq!(out.record.assertion_results.len(), 3);
    let response = out.record.response.as_ref().expect("response");
    assert_eq!(response.body.content_type.as_deref(), Some(REDACTED));
    assert_eq!(out.record.prepared.content_type.as_deref(), Some(REDACTED));

    let json = serde_json::to_string(&out.record).unwrap().to_ascii_lowercase();
    for secret in ["mixed-coding-77", "token=secret-77"] {
        assert!(!json.contains(secret), "{json}");
    }
}

#[test]
fn known_values_cannot_conceal_url_credentials_before_structural_redaction() {
    let r = Redactor::new(vec!["TOKEN".into(), "HTTPS://ALICE".into()], vec![]);
    for url in ["https://peer.test/?token=FreshCredential77", "https://alice:NewPassword77@example.test/path"] {
        let direct = r.url(url);
        let header = r.header("Location", url);
        for text in [
            direct,
            header,
            r.header("Link", &format!("<{url}>; rel=next")),
            r.header("Refresh", &format!("0; url={url}")),
            r.inferred(&format!("auth dpop.htu: {url}")),
        ] {
            assert!(!text.contains("FreshCredential77") && !text.contains("NewPassword77"), "{text}");
        }
    }
    let r = Redactor::new(vec![], vec!["Location".into()]);
    assert_eq!(r.header("Location", "https://peer.test/public"), REDACTED);
}

#[test]
fn local_failures_and_shared_protocol_metadata_do_not_keep_folded_secrets() {
    use anvil_domain::diagnostics::{Owner, Remediation};
    use anvil_domain::execution::{FailureKind, Phase, TransportFailure};
    use anvil_domain::outcome::{GrpcStatusSource, ProtocolStatus};
    let secret = "Folded-Meta-Secret77";
    let folded = secret.to_ascii_lowercase();
    let ctx = ExecutionContext::standalone(RequestSpec::http("GET", "https://example.test/"));
    let resolver = Resolver::new(vec![], None);
    resolver.mark_sensitive("credential", secret);
    let mut failure = TransportFailure::new(Phase::Prepare, FailureKind::InvalidUrl, folded.clone());
    failure.field = Some(folded.clone());
    let mut record = anvil_engine::record::local_failure(&ctx, &resolver, anvil_domain::Timestamp::now(), failure).record;
    assert!(!serde_json::to_string(&record).unwrap().to_ascii_lowercase().contains(&folded));
    let redactor = Redactor::new(vec![secret.into()], vec![]);
    if let Some(finding) = record.findings.first_mut() {
        finding.does_not_prove.push(folded.clone());
        finding.confirm_with.push(folded.clone());
        finding.remediation.push(Remediation { text: folded.clone(), owner: Owner::Caller });
    }
    let websocket = serde_json::from_value(serde_json::json!({
        "protocol":"websocket", "close_reason":folded, "closed_by":"peer",
        "extensions":{"offered":folded,"answered":folded,"problem":folded,"negotiation":"rejected",
            "violation":{"kind":"undecodable","detail":folded}}
    }))
    .unwrap();
    for status in [
        ProtocolStatus::Grpc {
            http_status: Some(200),
            grpc_status: Some(7),
            grpc_message: Some(folded.clone()),
            source: GrpcStatusSource::Trailers,
        },
        websocket,
    ] {
        record.outcome.protocol_status = status;
        record.attempts[0].phases[0].detail = Some(folded.clone());
        redactor.record_metadata(&mut record);
        assert!(!serde_json::to_string(&record).unwrap().to_ascii_lowercase().contains(&folded));
    }
}

#[test]
fn late_learned_encoded_secrets_cannot_hide_behind_masked_metadata_structure() {
    use anvil_domain::execution::HeaderEntry;
    let raw = "https://h/u/path%2Dsecret-7f3a/x";
    let first = Redactor::new(vec!["AUTH".into(), "LOCATION".into()], vec![]);
    let second = Redactor::new(vec!["path-secret-7f3a".into()], vec![]);
    let note = first.inferred(&format!("auth dpop.htu: {raw}"));
    assert_eq!(note, REDACTED);
    assert_eq!(second.inferred(&note), REDACTED);
    let headers = first.headers(&[HeaderEntry { name: "Location".into(), value: raw.into() }]);
    assert_eq!(headers[0].value, REDACTED);
    assert_eq!(second.headers(&headers)[0].value, REDACTED);

    let ctx = ExecutionContext::standalone(RequestSpec::http("GET", "https://h/"));
    let resolver = Resolver::new(vec![], None);
    let failure = anvil_domain::execution::TransportFailure::new(
        anvil_domain::execution::Phase::Prepare,
        anvil_domain::execution::FailureKind::InvalidUrl,
        "not sent",
    );
    let mut record = anvil_engine::record::local_failure(&ctx, &resolver, anvil_domain::Timestamp::now(), failure).record;
    record
        .assertion_results
        .push(serde_json::from_value(serde_json::json!({"label":"observed URL", "passed":false,"actual":raw,"message":"failed"})).unwrap());
    second.record_metadata(&mut record);
    assert_eq!(record.assertion_results[0].actual.as_deref(), Some(REDACTED));
}

/// The generic status finding for a 405 whose `Allow` is `allow`.
fn status_405_finding(allow: &str) -> anvil_domain::diagnostics::DiagnosticFinding {
    status_finding(405, "Allow", allow, "http.method_not_allowed")
}

/// The generic status finding `code` for a `status` response with one
/// header `name: value`.
fn status_finding(status: u16, name: &str, value: &str, code: &str) -> anvil_domain::diagnostics::DiagnosticFinding {
    status_response_finding(status, &[(name, value)], None, code)
}

/// The generic status finding `code` for a `status` response with the
/// header fields `headers` and, if given, an `application/problem+json`
/// body `problem`.
fn status_response_finding(
    status: u16,
    headers: &[(&str, &str)],
    problem: Option<&str>,
    code: &str,
) -> anvil_domain::diagnostics::DiagnosticFinding {
    use anvil_domain::execution::{BodyCapture, BodyCompleteness, HeaderEntry, ResponseRecord};
    let body = problem.unwrap_or("").as_bytes();
    let r = ResponseRecord {
        status,
        reason: None,
        http_version: "HTTP/1.1".into(),
        headers: headers.iter().map(|(name, value)| HeaderEntry { name: (*name).into(), value: (*value).into() }).collect(),
        trailers: vec![],
        trailers_received: false,
        body: BodyCapture {
            completeness: BodyCompleteness::Complete,
            wire_bytes: body.len() as u64,
            declared_length: Some(body.len() as u64),
            captured_bytes: body.len() as u64,
            display_truncated: false,
            content_type: problem.map(|_| "application/problem+json".to_string()),
            content_encoding: None,
            decoded_bytes: None,
            decoding: None,
            decoding_detail: None,
            blob_sha256: None,
        },
    };
    let protocol_status = anvil_domain::outcome::ProtocolStatus::Http { status, reason: None };
    let d = anvil_diagnostics::diagnose(&anvil_diagnostics::DiagnosticInput {
        protocol: anvil_domain::request::Protocol::Http,
        method: "PUT",
        preparation_failure: None,
        attempts: &[],
        response: Some(&r),
        body,
        stream: None,
        protocol_status: &protocol_status,
        trust: &anvil_diagnostics::FerrumTrust::NotConfigured,
        tls_verification_enabled: true,
        credentials_stripped_on_redirect: false,
        protocol_fallback_from: None,
        workload: None,
        gateway_detail: None,
        redact: None,
    });
    d.findings.into_iter().find(|f| f.code == code).expect("status finding")
}

/// The status finding for a 405 with one `Allow` field per entry of `fields`.
fn status_405_fields(fields: &[&str]) -> anvil_domain::diagnostics::DiagnosticFinding {
    let headers: Vec<(&str, &str)> = fields.iter().map(|v| ("Allow", *v)).collect();
    status_response_finding(405, &headers, None, "http.method_not_allowed")
}

/// No part of a `Retry-After` or `Allow` value is in the explanation, so a
/// secret the response echoes in one (inside the field, across its methods
/// or its padding, or crossing into the text after it) is withheld from the
/// evidence and has nothing to leave behind in the explanation, after one
/// redaction pass or two (the engine's, then a run's that learns another
/// value), with or without a problem report whose URI repeats the opening
/// sentence's words.
#[test]
fn a_secret_in_a_status_header_leaves_no_part_in_the_finding() {
    let problem = r#"{"type": "body", "title": "Not allowed"}"#;
    for (status, name, value, code, problem, secrets) in [
        (405, "Allow", "ALPHA,BRAVO", "http.method_not_allowed", None, vec!["PHA,BRA"]),
        (405, "Allow", "ALPHA, BRAVO", "http.method_not_allowed", Some(problem), vec!["body", "PHA, BRAVO. The body"]),
        (405, "Allow", "ALPHA,BRAVO", "http.method_not_allowed", Some(problem), vec!["tatu", "A, B"]),
        (405, "Allow", "ALPHA,BRAVO", "http.method_not_allowed", Some(problem), vec!["tatu", "HA,BR"]),
        (405, "Allow", "\tSECRETVERB, GET", "http.method_not_allowed", None, vec!["\tSECRETVERB"]),
        (429, "Retry-After", " 7654321\t", "http.too_many_requests", None, vec!["7654321\t"]),
        (503, "Retry-After", "7654321", "http.service_unavailable", Some(problem), vec!["7654321"]),
    ] {
        let mut f = status_response_finding(status, &[(name, value)], problem, code);
        let sentence =
            if name == "Allow" { anvil_diagnostics::rules::ALLOW_SENTENCE } else { anvil_diagnostics::rules::RETRY_AFTER_SENTENCE };
        assert!(f.explanation.contains(sentence), "{}", f.explanation);
        // One pass with every secret, then one pass for each in turn.
        let mut twice = f.clone();
        Redactor::new(secrets.iter().map(|s| s.to_string()).collect(), vec![]).finding(&mut f);
        for s in &secrets {
            Redactor::new(vec![s.to_string()], vec![]).finding(&mut twice);
        }
        let echoed = secrets.iter().any(|s| value.contains(s));
        for f in [&f, &twice] {
            let key = format!("header.{}", name.to_ascii_lowercase());
            let field = &f.evidence.iter().find(|e| e.key == key).unwrap().value;
            assert_eq!(field != value, echoed, "{value:?} {secrets:?}: {field}");
            for s in &secrets {
                assert!(!f.explanation.contains(s), "{s:?} in {}", f.explanation);
            }
            // No four characters of the value are in the explanation.
            let chars: Vec<char> = value.chars().collect();
            for window in chars.windows(4) {
                let w: String = window.iter().collect();
                assert!(!f.explanation.contains(&w), "{value:?} {secrets:?}: {w:?} in {}", f.explanation);
            }
        }
    }
}

/// A header name the user marks sensitive masks its evidence, though no
/// secret value is known; the explanation's fixed sentence stays.
#[test]
fn a_header_name_marked_sensitive_masks_its_evidence() {
    for (status, name, value, code) in
        [(405, "Allow", "GET, PURGE", "http.method_not_allowed"), (429, "Retry-After", "86400", "http.too_many_requests")]
    {
        let mut f = status_finding(status, name, value, code);
        let before = f.explanation.clone();
        Redactor::new(vec![], vec![name.to_ascii_lowercase()]).finding(&mut f);
        let key = format!("header.{}", name.to_ascii_lowercase());
        let kept: Vec<&str> = f.evidence.iter().filter(|e| e.key == key).map(|e| e.value.as_str()).collect();
        assert_eq!(kept, [REDACTED], "{:?}", f.evidence);
        assert_eq!(f.explanation, before);
    }
    // Repeated fields of a method the marker's own text holds are masked
    // once each, the explanation unchanged.
    let mut f = status_405_fields(&["e"; 6]);
    let before = f.explanation.clone();
    Redactor::new(vec![], vec!["allow".to_string()]).finding(&mut f);
    let kept: Vec<&str> = f.evidence.iter().filter(|e| e.key == "header.allow").map(|e| e.value.as_str()).collect();
    assert_eq!(kept, [REDACTED; 6], "{:?}", f.evidence);
    assert_eq!(f.explanation, before);
}

/// A hidden auth parameter, however short, in a later `Allow` field is
/// masked in the finding's evidence as in the response's headers.
#[test]
fn a_hidden_parameter_in_a_later_field_masks_its_evidence() {
    let resolver = Resolver::new(vec![], None);
    resolver.hidden_parameters.lock().push("Qb".into());
    let r = Redactor::for_execution(&resolver, &[]);
    let mut f = status_405_fields(&["GET", "Qb"]);
    r.finding(&mut f);
    let allow: Vec<&str> = f.evidence.iter().filter(|e| e.key == "header.allow").map(|e| e.value.as_str()).collect();
    assert_eq!(allow, ["GET", REDACTED]);
    assert!(!f.explanation.contains("Qb"), "{}", f.explanation);
}

/// A captured header value holding a secret once decoded is withheld,
/// though a literal match of another secret overlaps it and would break
/// the decoded match up.
#[test]
fn a_decoded_secret_under_an_overlapping_literal_match_is_withheld_from_header_evidence() {
    let mut f = status_405_finding("KEY1%2DSECRET");
    Redactor::new(vec!["KEY1".to_string(), "Y1-SECRET".to_string()], vec![]).finding(&mut f);
    assert_eq!(f.evidence.iter().find(|e| e.key == "header.allow").unwrap().value, REDACTED);
    for text in std::iter::once(&f.explanation).chain(f.evidence.iter().map(|e| &e.value)) {
        assert!(!text.contains("SECRET") && !text.contains("2D"), "{text}");
    }
}

/// Derived `header.www-authenticate.schemes` evidence (catalog-known scheme
/// names) is not masked by raw-header name-based redaction, while known
/// secrets embedded in it are still scrubbed via `metadata_text`. Raw
/// `header.www-authenticate` and dotted real headers such as
/// `header.x.auth-token` remain redacted as headers.
#[test]
fn derived_www_authenticate_schemes_evidence_is_preserved_while_raw_headers_stay_redacted() {
    use anvil_domain::diagnostics::{Confidence, DiagnosticFinding, Evidence, EvidenceSource, Owner, Severity, SourceScope};

    let ev = |key: &str, value: &str| Evidence { source: EvidenceSource::HttpHeader, key: key.into(), value: value.into(), attempt: None };
    let mut f = DiagnosticFinding {
        code: "http.status.unauthorized".into(),
        rule_id: "http_status".into(),
        rule_version: 3,
        title: "Unauthorized (401)".into(),
        explanation: "The server rejected the request.".into(),
        scope: SourceScope::UpstreamApplication,
        confidence: Confidence::Confirmed,
        severity: Severity::Warning,
        evidence: vec![
            ev("header.www-authenticate.schemes", "hmac, dpop"),
            ev("header.www-authenticate.schemes", "hmac, SecretScheme77"),
            ev("header.www-authenticate.schemes", "hmac, %53ecretScheme77"),
            ev("header.www-authenticate", "Bearer realm=\"api\""),
            ev("header.x.auth-token", "plain-dotted-header-value"),
        ],
        alternatives: vec![],
        does_not_prove: vec![],
        remediation: vec![],
        owner: Owner::Caller,
        confirm_with: vec![],
    };

    Redactor::new(vec!["SecretScheme77".into()], vec![]).finding(&mut f);

    let values: Vec<(&str, &str)> = f.evidence.iter().map(|e| (e.key.as_str(), e.value.as_str())).collect();
    assert_eq!(
        values,
        vec![
            ("header.www-authenticate.schemes", "hmac, dpop"),
            ("header.www-authenticate.schemes", &format!("hmac, {REDACTED}")),
            ("header.www-authenticate.schemes", REDACTED),
            ("header.www-authenticate", REDACTED),
            ("header.x.auth-token", REDACTED),
        ]
    );
    let json = serde_json::to_string(&f).unwrap();
    assert!(!reveals(&json, "SecretScheme77"), "{json}");
}

/// `spec` with `s` as a secret variable holding `secret`.
fn with_secret(spec: RequestSpec, secret: &str) -> ExecutionContext {
    let mut c = ExecutionContext::standalone(spec);
    let vars = vec![VarEntry { name: "s".into(), value: secret.into(), secret: true, literal: true }];
    c.var_layers = vec![VarLayer { label: "environment:test".into(), vars }];
    c
}

/// Secrets, each with a JSON object that decoding changes it in: it completes
/// an escape that starts before it, is a part of a number, is a JSON value
/// itself or holds an escape. The last is written where decoding leaves it.
const SECRETS_IN_JSON: [(&str, &str); 8] = [
    ("9f86d081884c7d659a2feaa0c55ad015", r#"{"v":"\u004{{s}}"}"#),
    ("9f86d081884c7d659a2feaa0c55ad015", r#"{"v":"\ud83d\ude0{{s}}"}"#),
    ("npm-7c1e5b90a2f4", r#"{"v":"\{{s}}"}"#),
    ("48213377", r#"{"v":{{s}}e-3}"#),
    ("12345678901234567890123456", r#"{"v":{{s}}}"#),
    (r#"{ "acct": "svc-81", "zpin": "rT5x9Q2m" }"#, r#"{"v":{{s}}}"#),
    (r"part\/one-7f3a91c2", r#"{"v":"{{s}}"}"#),
    ("9f86d081884c7d659a2feaa0c55ad015", r#"{"v":"{{s}}"}"#),
];

/// No five consecutive characters of `secret` are in `text`.
fn assert_no_part(text: &str, secret: &str, label: &str) {
    for i in 0..=secret.len() - 5 {
        assert!(!text.contains(&secret[i..i + 5]), "{label}: a part of the secret is shown: {text}");
    }
}

#[tokio::test]
async fn a_secret_that_decoding_json_changes_is_redacted_in_every_json_body_preview() {
    use anvil_domain::request::{Body, McpOperation, McpSpec, Protocol};
    anvil_transport::init();
    let engine = Engine::new();
    let shown = format!(r#"{{"v":"{REDACTED}"}}"#);
    for (secret, json) in SECRETS_IN_JSON {
        let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9/x");
        spec.body = Body::Json { text: json.into() };
        let p = engine.preview(&with_secret(spec.clone(), secret)).expect("preview");
        assert_eq!(p.body_preview, shown, "{json}");
        assert_no_part(&serde_json::to_string(&p).unwrap(), secret, json);

        spec.body = Body::GraphQl { query: "{ a }".into(), variables: json.into(), operation_name: None };
        let p = engine.preview(&with_secret(spec.clone(), secret)).expect("preview");
        assert_eq!(p.body_preview, format!(r#"{{"query":"{{ a }}","variables":{shown}}}"#), "{json}");
        assert_no_part(&serde_json::to_string(&p).unwrap(), secret, json);

        let call = McpOperation::ToolsCall { name: "t".into(), arguments: json.into() };
        let mcp: McpSpec = serde_json::from_value(serde_json::json!({ "operation": serde_json::to_value(call).unwrap() })).unwrap();
        spec.protocol = Protocol::Mcp;
        spec.body = Body::None;
        spec.mcp = Some(mcp);
        let p = engine.preview(&with_secret(spec, secret)).expect("preview");
        assert!(p.body_preview.contains(&format!(r#""arguments":{shown}"#)), "{json}: {}", p.body_preview);
        assert_no_part(&serde_json::to_string(&p).unwrap(), secret, json);
    }
}

#[test]
fn json_redaction_keeps_the_rest_of_the_body_and_its_field_names() {
    let r = Redactor::new(vec!["48213377".into(), r#"x":"y1"#.into()], vec![]);
    // A number is replaced whole; sensitive names are still found around it.
    assert_eq!(
        r.json_text(r#"{ "id": 48213377, "n": -148213377.5, "password": "literal-pw", "at": "id 48213377, \u00e9", "ok": [1, true] }"#),
        format!(r#"{{"id":"{REDACTED}","n":"{REDACTED}","password":"{REDACTED}","at":"id {REDACTED}, é","ok":[1,true]}}"#)
    );
    // A key is replaced as a key.
    assert_eq!(r.json_text(r#"{"48213377":1}"#), format!(r#"{{"{REDACTED}":1}}"#));
    // A value that holds a part of the structure leaves no JSON: withheld.
    assert_eq!(r.json_text(r#"{"x":"y1","password":"literal-pw"}"#), REDACTED);
    // What is not JSON is redacted as text.
    assert_eq!(r.json_text(r#"{"id":48213377"#), format!(r#"{{"id":{REDACTED}"#));
    // A value written with escapes is found once it is decoded.
    assert_eq!(r.json_text(r#"{"id":"\u0034\u0038213377"}"#), format!(r#"{{"id":"{REDACTED}"}}"#));
    assert_eq!(r.json_text(r#"{"id":"plain", "n": 1}"#), r#"{"id":"plain","n":1}"#);
}

/// A URL's host and port are shown as they were parsed: where that changes a
/// secret that is part of them, they are withheld everywhere.
#[tokio::test]
async fn a_secret_in_a_host_or_port_that_parsing_rewrites_is_not_shown() {
    anvil_transport::init();
    let engine = Engine::new();
    for (secret, url, forms) in [
        ("48213377", "http://{{s}}/p", vec!["2.223.173.129"]),
        ("48213377", "http://0x{{s}}/p", vec!["72.33.51.119"]),
        ("48213377", "http://{{s}}:8081/p", vec!["2.223.173.129"]),
        ("08443", "http://api.example.test:{{s}}/p", vec!["8443"]),
        // The host ends inside the value.
        ("kdfj7a/x9-2b", "http://{{s}}/p", vec!["kdfj7a", "x9-2b"]),
        ("https://internal-7f3a.example.test/base", "{{s}}/p", vec!["internal-7f3a"]),
    ] {
        let p = engine.preview(&with_secret(RequestSpec::http("GET", url), secret)).unwrap_or_else(|f| panic!("{url}: {f:?}"));
        for (field, value) in [("url", &p.url), ("destination", &p.destination), ("authority", &p.authority)] {
            assert!(value.contains(REDACTED), "{url}: {field} is {value}");
        }
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains(secret), "{url}: {json}");
        for form in forms {
            assert!(!json.contains(form), "{url}: {form} is shown: {json}");
        }
    }
    // A value that is still there is replaced alone, and other hosts are kept.
    let p = engine.preview(&with_secret(RequestSpec::http("GET", "https://{{s}}.api.example.test/p"), "Tenant-7f3a")).unwrap();
    assert_eq!(p.destination, format!("{REDACTED}.api.example.test:443"));
    assert_eq!(p.url, format!("https://{REDACTED}.api.example.test/p"));
    let p = engine.preview(&with_secret(RequestSpec::http("GET", "http://127.1/{{s}}"), "path-7f3a91")).unwrap();
    assert_eq!((p.destination.as_str(), p.authority.as_str()), ("127.0.0.1:80", "127.0.0.1"));
    assert_eq!(p.url, format!("http://127.0.0.1/{REDACTED}"));
}

#[tokio::test]
async fn a_sent_requests_record_withholds_a_host_parsed_from_a_secret() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let port = f.url("").rsplit(':').next().unwrap().trim_end_matches('/').to_string();
    // 127.0.0.1 as an integer.
    let c = with_secret(RequestSpec::http("GET", &format!("http://{{{{s}}}}:{port}/status/200")), "2130706433");
    let o = Engine::new().execute(&c, EventCtx::none(), CancellationToken::new()).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    assert_eq!(o.record.prepared.url, REDACTED);
    assert_eq!(o.record.attempts[0].url, REDACTED);
}

/// A value written into a URL is percent-encoded only where it has to be; an
/// escape that starts before it does not hide it.
#[tokio::test]
async fn a_partly_encoded_secret_after_an_unfinished_escape_is_redacted_from_the_url() {
    anvil_transport::init();
    let secret = "9f+a^b=7c1e5b90";
    let p = Engine::new().preview(&with_secret(RequestSpec::http("GET", "http://127.0.0.1:9/%4{{s}}?q=%4{{s}}"), secret)).unwrap();
    assert!(!p.url.contains("7c1e5b90") && !p.url.contains("f+a"), "{}", p.url);
    assert!(p.url.starts_with("http://127.0.0.1:9/"), "{}", p.url);
}

/// A parser's message can quote the piece of a value it stopped in.
#[tokio::test]
async fn a_parser_message_that_quotes_part_of_a_secret_is_left_out() {
    use anvil_domain::execution::FailureKind;
    use anvil_domain::request::{Body, LintSendPolicy};
    anvil_transport::init();
    let engine = Engine::new();
    let c = with_secret(RequestSpec::http("GET", "http://{{s}}"), "hunt^er7x/tail-part");
    let f = engine.preview(&c).expect_err("an invalid host");
    assert_eq!((f.kind, f.field.as_deref()), (FailureKind::InvalidUrl, Some("url")));
    assert!(!f.message.contains("er7x"), "{}", f.message);

    let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9/xml");
    spec.body = Body::Xml { text: "<{{s}}/>".into() };
    let f = engine.preview(&with_secret(spec.clone(), "acct7391:tail-b2")).expect_err("a lint refusal");
    assert_eq!(f.kind, FailureKind::LintBlocked);
    assert!(!f.message.contains("acct7391"), "{}", f.message);
    spec.lint_policy = LintSendPolicy::Warn;
    let p = engine.preview(&with_secret(spec, "acct7391:tail-b2")).expect("preview");
    let warning = p.lint_warning.expect("a lint warning");
    assert!(!warning.contains("acct7391"), "{warning}");

    // A message that quotes nothing secret is kept.
    let f = engine.preview(&with_secret(RequestSpec::http("{{s}}", "http://not^valid/"), "ZQXJ-KVBW")).expect_err("an invalid host");
    assert!(f.message.contains("not^valid"), "{}", f.message);
}
