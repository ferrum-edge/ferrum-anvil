//! Redirect hops: every hop is evaluated for its own target. Credentials
//! configured for the original origin stay there, the proxy route (NO_PROXY)
//! is decided for the new host, and Ferrum attribution comes from the origin
//! that produced the final response. Fixture logs are independent ground truth.
//! Dummy credential values use the `tok-SENSITIVE-` canary prefix.

use anvil_domain::Id;
use anvil_domain::auth::{AuthConfig, KeyLocation};
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::outcome::*;
use anvil_domain::request::{Body, KeyValue, RequestSpec};
use anvil_domain::secret::SensitiveValue;
use anvil_domain::settings::{ProxySelection, RedirectPolicy, SettingsOverrides};
use anvil_domain::tls::{ClientIdentity, HostBinding, ProxyKind, ProxyProfile, TlsProfile};
use anvil_engine::vars::{VarEntry, VarLayer};
use anvil_engine::{Engine, ExecutionContext, ExecutionOutput};
use anvil_fixtures::http as fx;
use anvil_fixtures::log::GroundTruth;
use anvil_fixtures::{ClientAuth, LabPki, TlsServerOptions};
use anvil_transport::recorder::EventCtx;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn codes(o: &ExecutionOutput) -> Vec<String> {
    o.record.findings.iter().map(|f| f.code.clone()).collect()
}

/// `(request target, headers)` of every request the fixture received, in order.
fn received(f: &fx::Fixture) -> Vec<(String, Vec<(String, String)>)> {
    f.log
        .entries()
        .into_iter()
        .filter_map(|e| match e.event {
            GroundTruth::RequestReceived { path, headers, .. } => Some((path, headers)),
            _ => None,
        })
        .collect()
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
}

fn stripped_warning(o: &ExecutionOutput) -> bool {
    o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::CredentialsStrippedOnRedirect)
}

/// The outcome says the redirect was not followed and why, and does not read
/// as a successful call: the API the redirect points to was never reached.
fn assert_refused_outcome(o: &ExecutionOutput, why: &str) {
    let w: Vec<&OutcomeWarning> = o.record.outcome.warnings.iter().filter(|w| w.code == WarningCode::RedirectNotFollowed).collect();
    assert_eq!(w.len(), 1, "{:?}", o.record.outcome.warnings);
    assert!(w[0].message.contains("not followed") && w[0].message.contains(why), "{}", w[0].message);
    assert!(w[0].message.contains("Nothing was sent to the redirect target"), "{}", w[0].message);
    // Fixed words only: the cause and the status, never the target.
    let refusal = RedirectRefusal::named_in(&w[0].message).expect("a known cause");
    assert_eq!(o.record.outcome.redirect_refusal, Some(refusal));
    assert_eq!(w[0].message, refusal.warning(o.record.response.as_ref().map(|r| r.status)));
    assert_eq!(o.record.outcome.application, ApplicationState::NotEvaluated);
    assert!(o.record.outcome.summary.contains("application not evaluated"), "{}", o.record.outcome.summary);
}

fn not_refused(o: &ExecutionOutput) -> bool {
    !o.record.outcome.warnings.iter().any(|w| w.code == WarningCode::RedirectNotFollowed)
}

fn settings(ctx: &mut ExecutionContext, s: SettingsOverrides) {
    ctx.settings_layers.push(("run".into(), s));
}

fn inferred(o: &ExecutionOutput) -> &[String] {
    &o.record.prepared.inferred
}

fn pki() -> &'static LabPki {
    static P: OnceLock<LabPki> = OnceLock::new();
    P.get_or_init(LabPki::generate)
}

/// Lab server certificate (valid for 127.0.0.1); optionally asks for a client
/// certificate without requiring one, so the log shows whether one was sent.
fn tls_options(ask_client_cert: bool) -> TlsServerOptions {
    let mut o = TlsServerOptions::new(pki().server.chain_with(&pki().ca), pki().server.key.clone());
    if ask_client_cert {
        o.client_auth = ClientAuth::Optional { ca_pem: pki().client_ca.cert.clone() };
    }
    o
}

/// Selects a TLS profile named `lab` that trusts the lab root and, with
/// `client_cert`, presents `client_a`. It has no host bindings.
fn lab_tls(ctx: &mut ExecutionContext, client_cert: bool) {
    let identity = client_cert.then(|| ClientIdentity::Pem {
        cert_chain_pem: pki().client_a.cert.clone(),
        private_key_pem: SensitiveValue::template(pki().client_a.key.clone()),
    });
    let p = TlsProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "lab".into(),
        verify: true,
        use_system_roots: false,
        extra_roots_pem: vec![pki().ca.cert.clone()],
        client_identity: identity,
        bindings: vec![],
        min_version: Default::default(),
        server_name_override: None,
        server_spiffe: None,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    };
    let id = p.id;
    ctx.tls_profiles.push(p);
    settings(ctx, SettingsOverrides { tls_profile_id: Some(id), ..Default::default() });
}

/// The client certificate CN of every completed TLS handshake, in order.
fn client_cert_cns(f: &fx::Fixture) -> Vec<Option<String>> {
    f.log
        .entries()
        .into_iter()
        .filter_map(|e| match e.event {
            GroundTruth::TlsHandshakeCompleted { client_cert_cn, .. } => Some(client_cert_cn),
            _ => None,
        })
        .collect()
}

/// Credentials configured by hand: a known credential header name, a custom
/// header marked sensitive, a header whose value holds a secret variable, a
/// manual cookie, and one ordinary header that may follow any redirect.
fn with_configured_credentials(ctx: &mut ExecutionContext) {
    ctx.var_layers = vec![VarLayer {
        label: "environment:lab".into(),
        vars: vec![VarEntry { name: "tenant_key".into(), value: "tok-SENSITIVE-tenant-5a4b3c".into(), secret: true, literal: false }],
    }];
    ctx.spec.headers.push(KeyValue::new("X-API-Key", "tok-SENSITIVE-api-key-1a2b3c"));
    let mut custom = KeyValue::new("X-Custom", "tok-SENSITIVE-custom-4d5e6f");
    custom.sensitive = true;
    ctx.spec.headers.push(custom);
    ctx.spec.headers.push(KeyValue::new("X-Tenant", "t-{{tenant_key}}"));
    ctx.spec.headers.push(KeyValue::new("Cookie", "sid=tok-SENSITIVE-cookie-7g8h9i"));
    ctx.spec.headers.push(KeyValue::new("X-Master-Key", "tok-SENSITIVE-master-9s8t7u"));
    ctx.spec.headers.push(KeyValue::new(LONG_TOKEN_HEADER, "tok-SENSITIVE-long-name-2v3w4x"));
    ctx.spec.headers.push(KeyValue::new("X-Plain", "visible"));
}

/// A credential name longer than the redactor's 48-character name limit.
const LONG_TOKEN_HEADER: &str = "X-Vendor-Specific-Upstream-Gateway-Routing-Session-Token";

const CREDENTIAL_HEADERS: [&str; 6] = ["X-API-Key", "X-Custom", "X-Tenant", "Cookie", "X-Master-Key", LONG_TOKEN_HEADER];

/// The note naming the configured headers withheld on a redirect: names
/// only, never values.
fn assert_withheld_note(o: &ExecutionOutput) {
    let note = inferred(o).iter().find(|i| i.starts_with("credential headers withheld")).expect("withheld headers are named");
    for h in CREDENTIAL_HEADERS {
        assert!(note.contains(h), "{h} is named: {note}");
    }
    assert!(!note.contains("X-Plain") && !note.contains("tok-SENSITIVE"), "{note}");
}

#[tokio::test]
async fn cross_origin_redirect_withholds_configured_credential_headers() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    // A host change on the same listener, then a port change.
    for (label, dest, next) in [("host", &a, a.url_host("localhost", "/echo")), ("port", &b, b.url("/echo"))] {
        a.log.clear();
        b.log.clear();
        let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status=302", url_encode(&next))));
        with_configured_credentials(&mut ctx);
        let o = run(&e, &ctx).await;
        assert_eq!(o.record.attempts.len(), 2, "{label}");
        assert_eq!(o.record.response.as_ref().unwrap().status, 200, "{label}");
        let on_a = received(&a);
        for h in CREDENTIAL_HEADERS {
            assert!(has_header(&on_a[0].1, h), "{label}: ground truth: {h} was sent to the configured origin");
        }
        let (_, last) = received(dest).pop().unwrap();
        for h in CREDENTIAL_HEADERS {
            assert!(!has_header(&last, h), "{label}: {h} must not follow a redirect to another origin");
        }
        assert!(last.iter().any(|(n, v)| n == "x-plain" && v == "visible"), "{label}: ordinary headers still follow");
        assert!(stripped_warning(&o), "{label}");
        assert_withheld_note(&o);
    }
}

#[tokio::test]
async fn same_origin_redirect_keeps_configured_credentials() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status=307", url_encode("/echo"))));
    with_configured_credentials(&mut ctx);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    let reqs = received(&a);
    assert_eq!(reqs.len(), 2);
    for h in CREDENTIAL_HEADERS {
        assert!(has_header(&reqs[1].1, h), "{h} stays with its own origin");
    }
    assert!(!stripped_warning(&o));
}

#[tokio::test]
async fn credentials_stay_withheld_on_later_hops_back_to_the_original_origin() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    // A -> A (same origin) -> B -> A.
    let back = a.url("/echo");
    let via_b = b.url(&format!("/redirect?to={}", url_encode(&back)));
    let same = format!("/redirect?to={}", url_encode(&via_b));
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&same))));
    with_configured_credentials(&mut ctx);
    ctx.auth_layers = vec![(
        "request".into(),
        AuthConfig::Bearer { token: SensitiveValue::template("tok-SENSITIVE-bearer-0j1k2l"), prefix: "Bearer".into() },
    )];
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 4);
    let on_a = received(&a);
    assert_eq!(on_a.len(), 3);
    for h in CREDENTIAL_HEADERS.iter().chain(&["authorization"]) {
        assert!(has_header(&on_a[0].1, h) && has_header(&on_a[1].1, h), "{h} is sent until the origin changes");
        assert!(!has_header(&on_a[2].1, h), "{h} is not restored after the chain has left the origin");
    }
    let on_b = received(&b);
    assert_eq!(on_b.len(), 1);
    for h in CREDENTIAL_HEADERS.iter().chain(&["authorization"]) {
        assert!(!has_header(&on_b[0].1, h), "{h} never reaches the other origin");
    }
}

#[tokio::test]
async fn api_key_auth_in_query_and_cookie_is_not_applied_after_an_origin_change() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url("/echo")))));
    ctx.auth_layers = vec![(
        "request".into(),
        AuthConfig::Multi {
            profiles: vec![
                AuthConfig::ApiKey {
                    name: "api_key".into(),
                    value: SensitiveValue::template("tok-SENSITIVE-query-3m4n5o"),
                    location: KeyLocation::Query,
                },
                AuthConfig::ApiKey {
                    name: "session_key".into(),
                    value: SensitiveValue::template("tok-SENSITIVE-cookie-key-6p7q8r"),
                    location: KeyLocation::Cookie,
                },
            ],
        },
    )];
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    let (first_target, first_headers) = received(&a).remove(0);
    assert!(first_target.contains("tok-SENSITIVE-query-3m4n5o"), "ground truth: the key went to the configured origin");
    assert!(has_header(&first_headers, "cookie"));
    let (target, headers) = received(&b).remove(0);
    assert!(!target.contains("api_key") && !target.contains("tok-SENSITIVE-query"), "{target}");
    assert!(!has_header(&headers, "cookie"));
    assert!(stripped_warning(&o));
}

#[tokio::test]
async fn explicit_cross_origin_forwarding_forwards_configured_credentials() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url("/echo")))));
    with_configured_credentials(&mut ctx);
    settings(
        &mut ctx,
        SettingsOverrides {
            redirects: Some(RedirectPolicy { follow: true, max: 10, forward_credentials_cross_origin: true }),
            ..Default::default()
        },
    );
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    let (_, headers) = received(&b).remove(0);
    for h in CREDENTIAL_HEADERS {
        assert!(has_header(&headers, h), "{h} is forwarded when the policy explicitly allows it");
    }
    assert!(!stripped_warning(&o));
    assert!(not_refused(&o));
}

fn post(ctx: &mut ExecutionContext, text: &str) {
    ctx.spec.method = "POST".into();
    ctx.spec.body = Body::Raw { text: text.into(), content_type: None };
}

/// A credential-named multipart text field is a secret body, but its literal
/// value is not one redaction knows: the refusal warning names neither the
/// target (which repeats the value here) nor the value.
#[tokio::test]
async fn a_refused_redirect_warning_never_quotes_its_target() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let literal = "mplit7secret";
    let target = format!("http://{literal}.example:9/echo");
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status=307", url_encode(&target))));
    ctx.spec.method = "POST".into();
    ctx.spec.body = Body::Multipart {
        parts: vec![anvil_domain::request::MultipartPart {
            name: "password".into(),
            enabled: true,
            content: anvil_domain::request::MultipartContent::Text { value: literal.into() },
            content_type: None,
        }],
    };
    let o = run(&e, &ctx).await;
    assert_refused_outcome(&o, "a 307 redirect would resend a body holding a secret to another origin");
    let warnings = serde_json::to_string(&o.record.outcome).unwrap();
    assert!(!warnings.contains(literal), "{warnings}");
}

/// A secret equal to the refusal's own words does not mask the reason: the
/// record states it from the typed cause after redaction.
#[tokio::test]
async fn a_secret_equal_to_the_refusal_words_keeps_the_reason() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status=307", url_encode(&b.url("/echo")))));
    ctx.var_layers = vec![VarLayer {
        label: "environment:lab".into(),
        vars: vec![VarEntry {
            name: "decoy".into(),
            value: "a 307 redirect would resend a body holding a secret to another origin".into(),
            secret: true,
            literal: false,
        }],
    }];
    post(&mut ctx, "note={{decoy}}");
    let o = run(&e, &ctx).await;
    assert_eq!(b.log.count_requests(), 0);
    assert_refused_outcome(&o, "a 307 redirect would resend a body holding a secret to another origin");
}

#[tokio::test]
async fn redirect_that_would_resend_a_secret_body_to_another_origin_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    for status in [307u16, 308] {
        a.log.clear();
        let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status={status}", url_encode(&b.url("/echo")))));
        with_configured_credentials(&mut ctx);
        ctx.spec.headers.push(KeyValue::new("Mcp-Session-Id", "session-1"));
        post(&mut ctx, "tenant=t-{{tenant_key}}&note=hello");
        let o = run(&e, &ctx).await;
        assert_eq!(o.record.attempts.len(), 1, "{status}");
        assert_eq!(o.record.response.as_ref().unwrap().status, status, "the redirect response stays the final response");
        assert_eq!(a.log.count_requests(), 1, "{status}");
        assert_eq!(b.log.count_requests(), 0, "{status}: ground truth: the body never reached the other origin");
        assert!(inferred(&o).iter().any(|i| i.contains("not followed") && i.contains("body holding a secret")), "{:?}", inferred(&o));
        assert!(!stripped_warning(&o), "nothing was sent without its credentials");
        assert!(!inferred(&o).iter().any(|i| i.contains("withheld")), "the refused hop withheld nothing: {:?}", inferred(&o));
        assert_refused_outcome(&o, &format!("a {status} redirect would resend a body holding a secret to another origin"));
    }

    // A body without a secret follows the 307, without the credential headers.
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status=307", url_encode(&b.url("/echo")))));
    with_configured_credentials(&mut ctx);
    post(&mut ctx, "note=hello");
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(b.log.count_requests(), 1);
    assert!(stripped_warning(&o));
    assert!(not_refused(&o));
    assert_eq!(o.record.outcome.application, ApplicationState::Success);
}

/// Form text is judged by its names under the current settings, as fields are:
/// a redaction name added after the text was imported counts.
#[tokio::test]
async fn redirect_that_would_resend_form_text_with_a_credential_name_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    for status in [307u16, 308] {
        for names in [vec![], vec!["X-Tenant".to_string()]] {
            b.log.clear();
            let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status={status}", url_encode(&b.url("/echo")))));
            ctx.spec.method = "POST".into();
            ctx.spec.body = Body::Raw {
                text: "mail=a@b.example&x%2Dtenant=private".into(),
                content_type: Some("application/x-www-form-urlencoded".into()),
            };
            ctx.redaction_names = names.clone();
            let o = run(&e, &ctx).await;
            if names.is_empty() {
                assert_eq!(b.log.count_requests(), 1, "{status}: no credential name");
                assert!(not_refused(&o));
            } else {
                assert_eq!(b.log.count_requests(), 0, "{status}: the body never reached the other origin");
                assert_refused_outcome(&o, &format!("a {status} redirect would resend a body holding a secret to another origin"));
            }
        }
    }
}

/// A secret in a form field is encoded in the body, so its bytes do not appear
/// there as such, and one in GraphQL variables can be a part of their JSON; the
/// body still stays at its origin.
#[tokio::test]
async fn redirect_that_would_resend_an_encoded_secret_body_to_another_origin_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let form = Body::FormUrlEncoded { fields: vec![KeyValue::new("user", "alice"), KeyValue::new("password", "{{password}}")] };
    let graphql = Body::GraphQl {
        query: "mutation Login($input: LoginInput!) { login(input: $input) { ok } }".into(),
        variables: r#"{"input": {{credentials}}}"#.into(),
        operation_name: None,
    };
    for (kind, body) in [("form", form), ("graphql", graphql)] {
        for status in [307u16, 308] {
            a.log.clear();
            let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status={status}", url_encode(&b.url("/echo")))));
            ctx.var_layers = vec![VarLayer {
                label: "environment:lab".into(),
                vars: vec![
                    VarEntry { name: "password".into(), value: "tok-SENSITIVE-p@ss w/rd+=".into(), secret: true, literal: false },
                    VarEntry {
                        name: "credentials".into(),
                        value: r#"{ "user": "alice", "password": "tok-SENSITIVE-gql-9z8y7x" }"#.into(),
                        secret: true,
                        literal: false,
                    },
                ],
            }];
            ctx.spec.method = "POST".into();
            ctx.spec.body = body.clone();
            let o = run(&e, &ctx).await;
            assert_eq!(o.record.attempts.len(), 1, "{kind} {status}");
            assert_eq!(o.record.response.as_ref().unwrap().status, status, "{kind}: the redirect response stays the final response");
            assert_eq!(a.log.count_requests(), 1, "{kind} {status}");
            assert_eq!(b.log.count_requests(), 0, "{kind} {status}: ground truth: the body never reached the other origin");
            let note = inferred(&o).iter().any(|i| i.contains("not followed") && i.contains("body holding a secret"));
            assert!(note, "{kind} {status}: {:?}", inferred(&o));
            assert_refused_outcome(&o, &format!("a {status} redirect would resend a body holding a secret to another origin"));
            assert!(!stripped_warning(&o), "{kind} {status}: nothing was sent without its credentials");
        }
    }
}

/// A form field marked sensitive with a literal value (no secret variable) is
/// a secret too: form encoding changes its bytes, and the body still stays at
/// its origin unless the policy allows forwarding credentials cross-origin.
#[tokio::test]
async fn redirect_that_would_resend_a_sensitive_form_field_to_another_origin_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let password = KeyValue { sensitive: true, ..KeyValue::new("password", "tok-SENSITIVE-p@ss w/rd+=") };
    let form = Body::FormUrlEncoded { fields: vec![KeyValue::new("user", "alice"), password] };
    let ctx_with = |status: u16, forward: bool| {
        let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status={status}", url_encode(&b.url("/echo")))));
        ctx.spec.method = "POST".into();
        ctx.spec.body = form.clone();
        let policy = RedirectPolicy { follow: true, max: 10, forward_credentials_cross_origin: forward };
        settings(&mut ctx, SettingsOverrides { redirects: Some(policy), ..Default::default() });
        ctx
    };
    for status in [307u16, 308] {
        a.log.clear();
        b.log.clear();
        let o = run(&e, &ctx_with(status, false)).await;
        assert_eq!(o.record.attempts.len(), 1, "{status}");
        assert_eq!(o.record.response.as_ref().unwrap().status, status, "the redirect response stays the final response");
        assert_eq!(a.log.count_requests(), 1, "{status}");
        assert_eq!(b.log.count_requests(), 0, "{status}: ground truth: the body never reached the other origin");
        let note = inferred(&o).iter().any(|i| i.contains("not followed") && i.contains("body holding a secret"));
        assert!(note, "{status}: the refusal is recorded");
        assert_refused_outcome(&o, &format!("a {status} redirect would resend a body holding a secret to another origin"));
    }

    // Allowed explicitly, the body follows the redirect.
    b.log.clear();
    let o = run(&e, &ctx_with(307, true)).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(b.log.count_requests(), 1, "the policy allows forwarding the body");
    assert!(not_refused(&o));
}

#[tokio::test]
async fn redirect_that_would_resend_a_credential_named_form_field_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    for status in [307u16, 308] {
        a.log.clear();
        b.log.clear();
        let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status={status}", url_encode(&b.url("/echo")))));
        ctx.spec.method = "POST".into();
        ctx.spec.body = Body::FormUrlEncoded { fields: vec![KeyValue::new("password", "literal-p@ssword")] };
        let o = run(&e, &ctx).await;
        assert_eq!(o.record.attempts.len(), 1, "{status}");
        assert_eq!(a.log.count_requests(), 1, "{status}");
        assert_eq!(b.log.count_requests(), 0, "{status}: credential-named form data stays at its origin");
        assert!(
            inferred(&o).iter().any(|i| i.contains("not followed") && i.contains("body holding a secret")),
            "{status}: {:?}",
            inferred(&o)
        );
        assert_refused_outcome(&o, &format!("a {status} redirect would resend a body holding a secret to another origin"));
    }
}

#[tokio::test]
async fn secret_body_follows_a_same_origin_redirect() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status=307", url_encode("/echo"))));
    with_configured_credentials(&mut ctx);
    post(&mut ctx, "tenant=t-{{tenant_key}}");
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(a.log.count_requests(), 2);
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    assert!(not_refused(&o));
}

/// A request as the fixture received it.
struct Received {
    method: String,
    body_bytes: u64,
    headers: Vec<(String, String)>,
}

/// Every request the fixture received whose path starts with `prefix`, in order.
fn received_at(f: &fx::Fixture, prefix: &str) -> Vec<Received> {
    f.log
        .entries()
        .into_iter()
        .filter_map(|e| match e.event {
            GroundTruth::RequestReceived { method, path, body_bytes, headers } if path.starts_with(prefix) => {
                Some(Received { method, body_bytes, headers })
            }
            _ => None,
        })
        .collect()
}

/// Anvil's policy for the method of a followed redirect: a 303 is followed
/// with GET (HEAD stays HEAD), and a 301 or 302 turns a POST into a GET, which
/// RFC 9110 §15.4 allows but does not require. Both go without the body. Every
/// other method, and any method after a 307 or 308, is sent again as it was,
/// body included. A POST replayed by mistake repeats its side effect at the
/// new target. The HEAD case has no body: it is about the method only.
#[tokio::test]
async fn a_redirect_rewrites_the_method_and_drops_the_body_only_where_it_must() {
    init();
    const TEXT: &str = "sku=1&qty=2";
    let sent = TEXT.len() as u64;
    let e = Engine::new();
    for (status, method, next, resent) in [
        (303u16, "POST", "GET", 0),
        (303, "PUT", "GET", 0),
        (303, "DELETE", "GET", 0),
        (303, "HEAD", "HEAD", 0),
        (301, "POST", "GET", 0),
        (302, "POST", "GET", 0),
        (301, "PUT", "PUT", sent),
        (302, "PATCH", "PATCH", sent),
        (307, "POST", "POST", sent),
        (308, "POST", "POST", sent),
    ] {
        let f = fx::serve("127.0.0.1:0", None).await.unwrap();
        let mut ctx = ctx_for(&f.url(&format!("/redirect?to=/echo&status={status}")));
        ctx.spec.method = method.into();
        if method != "HEAD" {
            ctx.spec.body = Body::Raw { text: TEXT.into(), content_type: Some("application/x-www-form-urlencoded".into()) };
        }
        let o = run(&e, &ctx).await;
        let case = format!("{status} after {method}");
        assert_eq!(o.record.response.as_ref().map(|r| r.status), Some(200), "{case}: {:?}", o.record.outcome);
        assert_eq!(o.record.attempts[1].reason, anvil_domain::execution::AttemptReason::Redirect { status }, "{case}");
        let hops = received_at(&f, "/");
        assert_eq!(hops.len(), 2, "{case}");
        let first = if method == "HEAD" { 0 } else { sent };
        assert_eq!((hops[0].method.as_str(), hops[0].body_bytes), (method, first), "{case}: the request as configured");
        assert_eq!(has_header(&hops[0].headers, "content-type"), first > 0, "{case}");
        assert_eq!((hops[1].method.as_str(), hops[1].body_bytes), (next, resent), "{case}");
        assert_eq!(has_header(&hops[1].headers, "content-type"), resent > 0, "{case}: a Content-Type goes with its body only");
    }
}

/// A 303 to another origin has no body to withhold: it is followed as a GET,
/// and neither the secret body nor the credentials reach the new origin.
#[tokio::test]
async fn a_303_to_another_origin_leaves_a_secret_body_behind_and_is_followed() {
    init();
    let (a, b) = (fx::serve("127.0.0.1:0", None).await.unwrap(), fx::serve("127.0.0.1:0", None).await.unwrap());
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}&status=303", url_encode(&b.url("/echo")))));
    with_configured_credentials(&mut ctx);
    post(&mut ctx, "tenant=t-{{tenant_key}}");
    let o = run(&e, &ctx).await;
    assert!(not_refused(&o), "{:?}", o.record.outcome.warnings);
    assert_withheld_note(&o);
    let hops = received_at(&b, "/echo");
    assert_eq!(hops.len(), 1);
    assert_eq!((hops[0].method.as_str(), hops[0].body_bytes), ("GET", 0));
    assert!(!format!("{:?}", b.log.entries()).contains("tok-SENSITIVE-"), "a credential reached the other origin");
}

// --------------------------------------------------------- scheme / TLS ---

/// One port that speaks both schemes: a TLS client hello is relayed to
/// `tls_backend` (a TLS fixture, whose log is the ground truth for that leg);
/// plain HTTP gets `plain_response` (with `{addr}` replaced by this port's
/// address) and its request head is recorded.
struct DualScheme {
    addr: std::net::SocketAddr,
    plain_heads: Arc<Mutex<Vec<String>>>,
}

impl DualScheme {
    fn plain_heads(&self) -> Vec<String> {
        self.plain_heads.lock().unwrap().clone()
    }
}

async fn dual_scheme(tls_backend: std::net::SocketAddr, plain_response: &str) -> DualScheme {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let response = plain_response.replace("{addr}", &addr.to_string());
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = heads.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen.clone();
            let response = response.clone();
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                if !matches!(s.peek(&mut first).await, Ok(1)) {
                    return;
                }
                // 0x16: a TLS handshake record.
                if first[0] == 0x16 {
                    if let Ok(mut upstream) = tokio::net::TcpStream::connect(tls_backend).await {
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
                    }
                    return;
                }
                let head = read_head(&mut s).await;
                seen.lock().unwrap().push(head);
                let _ = s.write_all(response.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    DualScheme { addr, plain_heads: heads }
}

/// Whether a recorded HTTP/1 request head carries header `name`.
fn head_has(head: &str, name: &str) -> bool {
    head.lines().skip(1).any(|l| l.split_once(':').is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(name)))
}

#[tokio::test]
async fn https_to_http_on_the_same_host_and_port_withholds_credentials() {
    init();
    let a = fx::serve("127.0.0.1:0", Some(tls_options(false))).await.unwrap();
    let dual = dual_scheme(a.addr, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    let e = Engine::new();
    let plain = format!("http://{}/echo", dual.addr);
    let mut ctx = ctx_for(&format!("https://{}/redirect?to={}", dual.addr, url_encode(&plain)));
    with_configured_credentials(&mut ctx);
    lab_tls(&mut ctx, false);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2, "{:?}", codes(&o));
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    let on_a = received(&a);
    assert_eq!(on_a.len(), 1);
    for h in CREDENTIAL_HEADERS {
        assert!(has_header(&on_a[0].1, h), "ground truth: {h} was sent over https");
    }
    let heads = dual.plain_heads();
    assert_eq!(heads.len(), 1);
    for h in CREDENTIAL_HEADERS {
        assert!(!head_has(&heads[0], h), "{h} must not follow a change to http: {}", heads[0]);
    }
    assert!(head_has(&heads[0], "x-plain"), "ordinary headers still follow");
    assert!(stripped_warning(&o));
    assert_withheld_note(&o);
    // The record's TLS summary describes the hop that produced the response.
    assert_eq!(o.record.prepared.tls_profile, None);
}

#[tokio::test]
async fn http_to_https_on_the_same_host_and_port_withholds_credentials() {
    init();
    let a = fx::serve("127.0.0.1:0", Some(tls_options(false))).await.unwrap();
    let redirect = "HTTP/1.1 302 Found\r\nLocation: https://{addr}/echo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let dual = dual_scheme(a.addr, redirect).await;
    let e = Engine::new();
    let mut ctx = ctx_for(&format!("http://{}/start", dual.addr));
    with_configured_credentials(&mut ctx);
    lab_tls(&mut ctx, false);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2, "{:?}", codes(&o));
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    let heads = dual.plain_heads();
    assert_eq!(heads.len(), 1);
    for h in CREDENTIAL_HEADERS {
        assert!(head_has(&heads[0], h), "ground truth: {h} was sent over http");
    }
    let on_a = received(&a);
    assert_eq!(on_a.len(), 1);
    for h in CREDENTIAL_HEADERS {
        assert!(!has_header(&on_a[0].1, h), "{h} must not follow a change to https");
    }
    assert!(has_header(&on_a[0].1, "x-plain"), "ordinary headers still follow");
    assert!(stripped_warning(&o));
    assert_withheld_note(&o);
    assert_eq!(o.record.prepared.tls_profile.as_deref(), Some("lab"), "the TLS summary describes the final hop");
    assert!(o.record.prepared.tls_verification_enabled);
}

#[tokio::test]
async fn client_certificate_is_not_presented_to_another_origin() {
    init();
    let a = fx::serve("127.0.0.1:0", Some(tls_options(true))).await.unwrap();
    let b = fx::serve("127.0.0.1:0", Some(tls_options(true))).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url("/echo")))));
    lab_tls(&mut ctx, true);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2, "{:?}", codes(&o));
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    let on_a = client_cert_cns(&a);
    assert!(!on_a.is_empty() && on_a.iter().all(Option::is_some), "ground truth: the configured origin got the certificate: {on_a:?}");
    let on_b = client_cert_cns(&b);
    assert!(!on_b.is_empty() && on_b.iter().all(Option::is_none), "the other origin must not get it: {on_b:?}");
}

#[tokio::test]
async fn https_redirect_whose_tls_settings_cannot_be_prepared_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", Some(tls_options(false))).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url("/echo")))));
    // The selected TLS profile no longer exists: the plain-HTTP request needs
    // no TLS settings, the https redirect target does.
    settings(&mut ctx, SettingsOverrides { tls_profile_id: Some(Id::new()), ..Default::default() });
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 1);
    assert_eq!(o.record.response.as_ref().unwrap().status, 302, "the redirect response stays the final response");
    assert!(b.log.entries().is_empty(), "ground truth: the https target was never contacted");
    assert!(inferred(&o).iter().any(|i| i.contains("not followed") && i.contains("TLS settings")), "{:?}", inferred(&o));
    assert_refused_outcome(&o, "its TLS settings could not be prepared");
    assert!(!stripped_warning(&o), "the refused hop sent nothing, so it stripped nothing");
    assert!(!inferred(&o).iter().any(|i| i.contains("withheld")), "{:?}", inferred(&o));

    // An earlier hop that crossed origins was sent without the credentials:
    // that warning stays next to the refusal of the later hop.
    let c = fx::serve("127.0.0.1:0", None).await.unwrap();
    let via_c = c.url(&format!("/redirect?to={}", url_encode(&b.url("/echo"))));
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&via_c))));
    with_configured_credentials(&mut ctx);
    settings(&mut ctx, SettingsOverrides { tls_profile_id: Some(Id::new()), ..Default::default() });
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(c.log.count_requests(), 1);
    assert!(b.log.entries().is_empty(), "ground truth: the https target was never contacted");
    assert!(stripped_warning(&o), "{:?}", o.record.outcome.warnings);
    assert_refused_outcome(&o, "its TLS settings could not be prepared");
}

// ---------------------------------------------------------------- proxy ---

/// A forward-proxy stand-in on loopback: it records the request line of every
/// connection and answers with a fixed response, so a test sees whether (and
/// for which URL) the client routed through the proxy.
struct ProxySentinel {
    addr: std::net::SocketAddr,
    lines: Arc<Mutex<Vec<String>>>,
}

impl ProxySentinel {
    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

async fn proxy_sentinel(response: String) -> ProxySentinel {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = lines.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen.clone();
            let response = response.clone();
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                let line = head.lines().next().unwrap_or("").to_string();
                seen.lock().unwrap().push(line);
                let _ = s.write_all(response.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    ProxySentinel { addr, lines }
}

/// Reads an HTTP/1 request head (up to the blank line).
async fn read_head(s: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 64 * 1024 {
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn with_proxy(ctx: &mut ExecutionContext, address: &str, no_proxy: &str) {
    let p = ProxyProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "fwd".into(),
        kind: ProxyKind::Http,
        address: address.into(),
        username: None,
        password: None,
        no_proxy: no_proxy.into(),
        tls_profile_id: None,
        hbone: None,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    };
    let id = p.id;
    ctx.proxy_profiles.push(p);
    settings(ctx, SettingsOverrides { proxy_profile_id: Some(ProxySelection::Profile { id }), ..Default::default() });
}

fn via_proxy(o: &ExecutionOutput, attempt: usize) -> Option<String> {
    o.record.attempts[attempt].connection.as_ref().and_then(|c| c.via_proxy.clone())
}

fn assert_destination_refused(o: &ExecutionOutput) {
    let attempt = o.record.attempts.last().unwrap();
    assert_eq!(attempt.dispatch, anvil_domain::execution::DispatchState::NotDispatched);
    assert_eq!(attempt.failure.as_ref().unwrap().kind, anvil_domain::execution::FailureKind::UnsupportedCombination,);
    assert!(attempt.connection.is_none(), "no pool checkout or connection occurred");
}

#[tokio::test]
async fn real_redirects_refuse_invalid_or_different_resolved_zones_before_dispatch() {
    init();
    let origin = fx::serve("127.0.0.1:0", None).await.unwrap();
    let destination = fx::serve("127.0.0.1:0", None).await.unwrap();
    for host in ["10.0.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1", "0.0.0.0", "[::ffff:10.0.0.1]", "[2002:7f00:1::]"] {
        let target = format!("http://{host}:{}/echo", destination.addr.port());
        let ctx = ctx_for(&origin.url(&format!("/redirect?status=307&to={}", url_encode(&target))));
        let o = run(&Engine::new(), &ctx).await;
        assert_eq!(o.record.attempts[0].response_status, Some(307));
        assert_eq!(o.record.attempts.len(), 2);
        assert_destination_refused(&o);
    }
    let target = format!("http://alias.test:{}/echo", destination.addr.port());
    let mut ctx = ctx_for(&origin.url(&format!("/redirect?status=308&to={}", url_encode(&target))));
    settings(
        &mut ctx,
        SettingsOverrides {
            dns_overrides: vec![anvil_domain::settings::DnsOverride { host: "alias.test".into(), addresses: vec!["10.0.0.1".into()] }],
            ..Default::default()
        },
    );
    let o = run(&Engine::new(), &ctx).await;
    assert_destination_refused(&o);
    assert_eq!(destination.log.count_requests(), 0);
    // The same hostname with an actual approved loopback dial address works.
    ctx.settings_layers.last_mut().unwrap().1.dns_overrides[0].addresses = vec!["127.0.0.1".into()];
    let o = run(&Engine::new(), &ctx).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    assert_eq!(destination.log.count_requests(), 1);
}

#[tokio::test]
async fn redirect_from_a_no_proxy_origin_to_a_proxy_route_is_refused() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let proxy = proxy_sentinel("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied".into()).await;
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url("/echo")))));
    with_proxy(&mut ctx, &proxy.addr.to_string(), &a.addr.to_string());
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(a.log.count_requests(), 1, "the NO_PROXY origin is reached directly");
    assert!(via_proxy(&o, 0).is_none());
    assert_eq!(b.log.count_requests(), 0, "ground truth: the non-exempt destination was not contacted directly");
    assert!(proxy.lines().is_empty(), "refused before forwarding body or proxy traffic");
    assert_destination_refused(&o);
}

#[tokio::test]
async fn redirect_from_an_opaque_proxy_origin_to_a_direct_route_is_refused() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    // The proxy itself answers the first request with the redirect.
    let redirect = format!("HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", b.url("/echo"));
    let proxy = proxy_sentinel(redirect).await;
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url("/start"));
    with_proxy(&mut ctx, &proxy.addr.to_string(), &b.addr.to_string());
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(proxy.lines(), vec![format!("GET {} HTTP/1.1", a.url("/start"))], "only the first hop is proxied");
    assert_eq!(a.log.count_requests(), 0);
    assert!(via_proxy(&o, 0).is_some());
    assert_eq!(b.log.count_requests(), 0, "an opaque original destination grants no direct-hop authority",);
    assert_destination_refused(&o);
}

#[tokio::test]
async fn http_to_https_proxy_redirect_is_refused_before_connect() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    // The proxy answers the plain request with a redirect to https on the
    // same host and port; the https hop needs a CONNECT tunnel.
    let redirect = format!("HTTP/1.1 302 Found\r\nLocation: https://{}/echo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", a.addr);
    let proxy = proxy_sentinel(redirect).await;
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url("/start"));
    with_proxy(&mut ctx, &proxy.addr.to_string(), "");
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(proxy.lines(), vec![format!("GET {} HTTP/1.1", a.url("/start"))]);
    assert_destination_refused(&o);
    assert!(a.log.entries().is_empty(), "ground truth: the destination was never contacted directly");
}

#[tokio::test]
async fn redirect_whose_proxy_route_cannot_be_prepared_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url("/echo")))));
    // The original origin is exempt, so the broken proxy address only matters
    // for the redirect target.
    with_proxy(&mut ctx, "not a proxy address", &a.addr.to_string());
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 1);
    assert_eq!(o.record.response.as_ref().unwrap().status, 302, "the redirect response stays the final response");
    assert_eq!(b.log.count_requests(), 0, "nothing is sent directly instead");
    assert!(o.record.prepared.inferred.iter().any(|i| i.contains("not followed")), "{:?}", o.record.prepared.inferred);
    assert_refused_outcome(&o, "its proxy route could not be prepared");
    assert!(!stripped_warning(&o), "the refused hop sent nothing, so it stripped nothing");
}

// ---------------------------------------------------------------- trust ---

fn gateway(ctx: &mut ExecutionContext, name: &str, host: &str, port: u16, compatibility_id: &str, require_verified_tls: bool) {
    ctx.integrations.push(IntegrationProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: name.into(),
        kind: IntegrationKind::FerrumGateway {
            hosts: vec![HostBinding { host: host.into(), port: Some(port) }],
            compatibility_id: compatibility_id.into(),
            require_verified_tls,
            detail: None,
            console_url: None,
        },
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    });
}

const MARKED: &str = "/status/502?header=X-Gateway-Error:connection_failure";

#[tokio::test]
async fn redirect_to_an_unbound_origin_is_not_attributed_to_the_gateway() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url(MARKED)))));
    gateway(&mut ctx, "gateway a", "127.0.0.1", a.addr.port(), "ferrum-edge-1.0.1", false);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(b.log.count_requests(), 1);
    let c = codes(&o);
    assert!(!c.iter().any(|x| x.starts_with("ferrum.token.")), "no gateway attribution from an unbound origin: {c:?}");
    assert!(c.contains(&"ferrum.marker.unverified".to_string()), "{c:?}");
    assert_eq!(o.record.compatibility_id, None);
}

#[tokio::test]
async fn redirect_between_bound_gateways_uses_the_final_origins_profile() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url(MARKED)))));
    gateway(&mut ctx, "gateway a", "127.0.0.1", a.addr.port(), "ferrum-edge-other", false);
    gateway(&mut ctx, "gateway b", "127.0.0.1", b.addr.port(), "ferrum-edge-1.0.1", false);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 2);
    assert_eq!(o.record.compatibility_id.as_deref(), Some("ferrum-edge-1.0.1"));
    assert!(codes(&o).contains(&"ferrum.token.connection_failure".to_string()), "{:?}", codes(&o));

    // The final origin's own TLS requirement applies: gateway b requires
    // verified TLS, and this hop was plain HTTP.
    let mut strict = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&b.url(MARKED)))));
    gateway(&mut strict, "gateway a", "127.0.0.1", a.addr.port(), "ferrum-edge-other", false);
    gateway(&mut strict, "gateway b", "127.0.0.1", b.addr.port(), "ferrum-edge-1.0.1", true);
    let o = run(&e, &strict).await;
    let c = codes(&o);
    assert!(!c.iter().any(|x| x.starts_with("ferrum.token.")), "{c:?}");
    assert!(c.contains(&"ferrum.marker.unverified".to_string()), "{c:?}");
}

#[tokio::test]
async fn redirect_back_to_the_bound_origin_keeps_its_attribution() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    // A -> B (unbound) -> A.
    let via_b = b.url(&format!("/redirect?to={}", url_encode(&a.url(MARKED))));
    let mut ctx = ctx_for(&a.url(&format!("/redirect?to={}", url_encode(&via_b))));
    gateway(&mut ctx, "gateway a", "127.0.0.1", a.addr.port(), "ferrum-edge-1.0.1", false);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 3);
    assert_eq!(o.record.compatibility_id.as_deref(), Some("ferrum-edge-1.0.1"));
    assert!(codes(&o).contains(&"ferrum.token.connection_failure".to_string()), "{:?}", codes(&o));
}

/// A chain cut short by the redirect limit (a loop, or a chain longer than
/// the limit), or a `Location` that is not an http(s) URL, is a redirect not
/// followed: the outcome says why and is not an application success (#712).
#[tokio::test]
async fn a_chain_cut_short_by_the_limit_or_an_unfollowable_location_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    // `n` redirects in a row, then `/echo`.
    let chain = |n: usize| {
        let mut to = "/echo".to_string();
        for _ in 0..n {
            to = format!("/redirect?to={}", url_encode(&to));
        }
        a.url(&to)
    };
    let limit = |ctx: &mut ExecutionContext, max: u8| {
        settings(
            ctx,
            SettingsOverrides {
                redirects: Some(RedirectPolicy { follow: true, max, forward_credentials_cross_origin: false }),
                ..Default::default()
            },
        )
    };

    // Three redirects under a limit of two: the third is not followed.
    let mut ctx = ctx_for(&chain(3));
    limit(&mut ctx, 2);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.attempts.len(), 3, "the initial request and two redirects");
    assert_eq!(o.record.response.as_ref().unwrap().status, 302);
    assert_eq!(a.log.count_requests(), 3, "ground truth: /echo was never requested");
    let w: Vec<&OutcomeWarning> = o.record.outcome.warnings.iter().filter(|w| w.code == WarningCode::RedirectNotFollowed).collect();
    assert_eq!(w.len(), 1, "{:?}", o.record.outcome.warnings);
    assert!(w[0].message.contains("redirect limit was reached"), "{}", w[0].message);
    assert_eq!(RedirectRefusal::named_in(&w[0].message), Some(RedirectRefusal::LimitReached));
    assert_eq!(o.record.outcome.redirect_refusal, Some(RedirectRefusal::LimitReached));
    assert_eq!(w[0].message, RedirectRefusal::LimitReached.warning(Some(302)));
    assert_eq!(o.record.outcome.application, ApplicationState::NotEvaluated);
    assert!(o.record.outcome.summary.contains("application not evaluated"), "{}", o.record.outcome.summary);
    assert!(inferred(&o).iter().any(|i| i.contains("limit of 2 redirect(s) was reached")), "{:?}", inferred(&o));

    // The same chain within the limit reaches the API.
    a.log.clear();
    let mut ctx = ctx_for(&chain(3));
    limit(&mut ctx, 3);
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 200);
    assert!(not_refused(&o));
    assert_eq!(o.record.outcome.application, ApplicationState::Success);

    // A redirect loop under the default limit.
    a.log.clear();
    let o = run(&e, &ctx_for(&chain(11))).await;
    assert_eq!(o.record.attempts.len(), 11, "the initial request and ten redirects");
    assert_refused_outcome_with(&o, RedirectRefusal::LimitReached);

    // A `Location` Anvil cannot follow, never read as a host name.
    for location in ["ftp://127.0.0.1/file", "tel:1234", "mailto:ops@example.com", "ftp:"] {
        a.log.clear();
        let o = run(&e, &ctx_for(&a.url(&format!("/redirect?to={}", url_encode(location))))).await;
        assert_eq!(o.record.attempts.len(), 1, "{location}");
        assert_eq!(a.log.count_requests(), 1, "{location}");
        assert_refused_outcome(&o, "its Location is not an http or https URL Anvil can follow");
    }

    // Not following redirects at all is the request's choice, not a cut
    // chain; a 3xx without a `Location` has nothing to follow.
    let mut ctx = ctx_for(&chain(1));
    settings(
        &mut ctx,
        SettingsOverrides {
            redirects: Some(RedirectPolicy { follow: false, max: 10, forward_credentials_cross_origin: false }),
            ..Default::default()
        },
    );
    let o = run(&e, &ctx).await;
    assert_eq!(o.record.response.as_ref().unwrap().status, 302);
    assert!(not_refused(&o));
    assert_eq!(o.record.outcome.application, ApplicationState::Success);
}

fn assert_refused_outcome_with(o: &ExecutionOutput, refusal: RedirectRefusal) {
    let w: Vec<&OutcomeWarning> = o.record.outcome.warnings.iter().filter(|w| w.code == WarningCode::RedirectNotFollowed).collect();
    assert_eq!(w.len(), 1, "{:?}", o.record.outcome.warnings);
    assert_eq!(o.record.outcome.redirect_refusal, Some(refusal));
    assert_eq!(w[0].message, refusal.warning(o.record.response.as_ref().map(|r| r.status)));
    assert_eq!(RedirectRefusal::named_in(&w[0].message), Some(refusal));
    assert_eq!(o.record.outcome.application, ApplicationState::NotEvaluated);
}

/// A redirect hop whose request cannot be prepared is not followed: a 302
/// turns a WS-Security SOAP POST into a GET without a body, which cannot be
/// signed (#712).
#[tokio::test]
async fn a_redirect_hop_whose_request_cannot_be_prepared_is_not_followed() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut s = RequestSpec::http("POST", &a.url(&format!("/redirect?to={}&status=302", url_encode("/echo"))));
    s.body = Body::Soap {
        version: anvil_domain::request::SoapVersion::Soap11,
        envelope: r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#.into(),
        action: None,
    };
    s.auth = AuthConfig::Wsse {
        config: anvil_domain::auth::WsseConfig {
            username: "alice".into(),
            password: SensitiveValue::template("pw-hop-1"),
            password_type: anvil_domain::auth::WssePasswordType::PasswordText,
            timestamp_ttl_secs: None,
            saml_assertion: None,
            username_token: true,
            signature: None,
        },
    };
    let o = run(&e, &ExecutionContext::standalone(s)).await;
    assert_eq!(o.record.attempts.len(), 1);
    assert_eq!(a.log.count_requests(), 1, "ground truth: the hop was not sent");
    assert!(inferred(&o).iter().any(|i| i.contains("was not sent")), "{:?}", inferred(&o));
    assert_refused_outcome(&o, "the request to its target could not be prepared");
}

/// RFC 9110 §15.4: when a redirect turns a request into a GET without its
/// body, the headers that describe that body go with it, in any letter case.
/// A redirect that resends the body keeps them, and one that drops nothing
/// leaves a configured header alone.
#[tokio::test]
async fn headers_about_the_content_are_dropped_with_it_on_a_redirect() {
    init();
    let e = Engine::new();
    let about_content = [
        ("Content-Encoding", "gzip"),
        ("content-language", "de"),
        ("Content-Location", "/orders/draft"),
        ("Content-Range", "bytes 0-6/7"),
        ("Content-Disposition", "inline"),
        ("Content-Digest", "sha-256=:AAAA:"),
        ("Content-MD5", "AAAA"),
        ("DIGEST", "sha-256=AAAA"),
        ("Repr-Digest", "sha-256=:AAAA:"),
        ("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT"),
        ("Expect", "100-continue"),
    ];
    for (status, method, keeps) in
        [(302, "POST", false), (301, "POST", false), (303, "PUT", false), (307, "POST", true), (302, "PUT", true), (302, "GET", true)]
    {
        let f = fx::serve("127.0.0.1:0", None).await.unwrap();
        let mut ctx = ctx_for(&f.url(&format!("/redirect?to={}&status={status}", url_encode("/echo"))));
        if method != "GET" {
            post(&mut ctx, "sku=1&n");
            ctx.spec.method = method.into();
        }
        for (name, value) in about_content {
            ctx.spec.headers.push(KeyValue::new(name, value));
        }
        ctx.spec.headers.push(KeyValue::new("Accept-Language", "de"));
        ctx.spec.headers.push(KeyValue::new("X-Content-Note", "kept"));
        let o = run(&e, &ctx).await;
        let hops = received(&f);
        assert_eq!(hops.len(), 2, "{status} after {method}: {:?}", o.record.outcome);
        for (name, _) in about_content {
            assert!(has_header(&hops[0].1, name), "{status} after {method}: {name} is sent first");
            assert_eq!(has_header(&hops[1].1, name), keeps, "{status} after {method}: {name}");
        }
        for name in ["Accept-Language", "X-Content-Note"] {
            assert!(has_header(&hops[1].1, name), "{status} after {method}: {name} is not about the content");
        }
    }
}
