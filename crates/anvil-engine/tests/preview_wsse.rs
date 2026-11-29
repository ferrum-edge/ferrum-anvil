//! The effective-request preview shows the body the send path sends when an
//! auth profile rewrites it: a WS-Security UsernameToken request previews its
//! `wsse:Security` header block, with the password (or a PasswordDigest and
//! its nonce) and any SAML assertion redacted, and the size the fixture
//! received.

use anvil_domain::Id;
use anvil_domain::auth::{AuthConfig, WsseConfig, WssePasswordType};
use anvil_domain::request::{Body, RequestSpec, SoapVersion};
use anvil_domain::secret::{REDACTED, SecretRef, SensitiveValue};
use anvil_engine::context::MemorySecrets;
use anvil_engine::{Engine, ExecutionContext};
use anvil_fixtures::http as fx;
use anvil_transport::recorder::EventCtx;
use std::collections::HashMap;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const USERNAME: &str = "preview-client";
const PASSWORD: &str = "audit-only-wsse-password-4m8c";
const ENVELOPE: &str = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#;

fn init() {
    anvil_transport::init();
    anvil_fixtures::init();
}

/// `body` up to its `wsse:Nonce` and from the end of its `wsse:UsernameToken`:
/// the parts that do not vary per send.
fn fixed_parts(body: &str) -> (&str, &str) {
    let nonce = body.find("<wsse:Nonce").unwrap_or_else(|| panic!("no wsse:Nonce in {body}"));
    let end = body.find("</wsse:UsernameToken>").unwrap_or_else(|| panic!("no wsse:UsernameToken in {body}"));
    (&body[..nonce], &body[end..])
}

#[tokio::test]
async fn preview_shows_the_ws_security_body_as_sent_with_the_password_redacted() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut s = RequestSpec::http("POST", &f.url("/echo"));
    s.body = Body::Soap { version: SoapVersion::Soap11, envelope: ENVELOPE.into(), action: None };
    s.auth = AuthConfig::Wsse {
        config: WsseConfig {
            username: USERNAME.into(),
            password: SensitiveValue::template(PASSWORD),
            password_type: WssePasswordType::PasswordText,
            timestamp_ttl_secs: None,
            saml_assertion: None,
            username_token: true,
            signature: None,
        },
    };
    let c = ExecutionContext::standalone(s);

    let p = e.preview(&c).unwrap();
    assert!(!p.inferred.iter().any(|i| i.starts_with("the request would not be sent")), "{:?}", p.inferred);
    assert!(p.body_preview.contains("<soap:Header><wsse:Security"), "the preview has no Security block: {}", p.body_preview);
    assert!(p.body_preview.contains(&format!("<wsse:Username>{USERNAME}</wsse:Username>")), "{}", p.body_preview);
    assert!(p.body_preview.contains(&format!("#PasswordText\">{REDACTED}</wsse:Password>")), "{}", p.body_preview);
    let json = serde_json::to_string(&p).unwrap();
    assert!(!json.contains(PASSWORD), "the preview holds the password: {json}");

    let o = e.execute(&c, EventCtx::none(), CancellationToken::new()).await;
    assert_eq!(o.record.response.as_ref().map(|r| r.status), Some(200), "{:?}", o.record.attempts.last().and_then(|a| a.failure.as_ref()));
    let echo: serde_json::Value = serde_json::from_slice(&o.body).expect("the echo body is JSON");
    let received = echo["body"].as_str().expect("the fixture received a text body");
    assert!(received.contains("<soap:Header><wsse:Security"), "the fixture received no Security block: {received}");
    assert!(received.contains(PASSWORD), "the fixture received no password: {received}");
    assert_eq!(echo["body_len"].as_u64(), Some(p.body_bytes), "the preview's body size differs from the one sent");
    assert_eq!(received.len() as u64, p.body_bytes);
    // The same body apart from the redacted password and the per-send nonce
    // and creation time.
    let sent = received.replace(PASSWORD, REDACTED);
    assert_eq!(fixed_parts(&p.body_preview), fixed_parts(&sent));
}

/// A SAML assertion with a marker that appears nowhere else in the request.
const ASSERTION: &str = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="audit-only-saml-7d2k"/>"#;
const ASSERTION_MARKER: &str = "audit-only-saml-7d2k";
const SOAP_DATA: &str = r#"<m:Ping xmlns:m="urn:x">visible-soap-data</m:Ping>"#;

#[tokio::test]
async fn preview_redacts_a_vault_backed_saml_assertion_and_keeps_the_soap_data() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let vault = SecretRef { id: Id::new(), label: "saml assertion".into() };
    let mut s = RequestSpec::http("POST", &f.url("/echo"));
    let envelope = ENVELOPE.replace("<soap:Body/>", &format!("<soap:Body>{SOAP_DATA}</soap:Body>"));
    s.body = Body::Soap { version: SoapVersion::Soap11, envelope, action: None };
    s.auth = AuthConfig::Wsse {
        config: WsseConfig {
            username: USERNAME.into(),
            password: SensitiveValue::template(PASSWORD),
            password_type: WssePasswordType::PasswordDigest,
            timestamp_ttl_secs: None,
            saml_assertion: Some(SensitiveValue::Secret { secret: vault.clone() }),
            username_token: true,
            signature: None,
        },
    };
    let mut c = ExecutionContext::standalone(s);
    // Stored as pasted, with surrounding whitespace; embedded trimmed.
    c.secrets = Arc::new(MemorySecrets(HashMap::from([(vault.id, Zeroizing::new(format!("\n  {ASSERTION}\n")))])));

    let p = e.preview(&c).unwrap();
    let json = serde_json::to_string(&p).unwrap();
    assert!(!json.contains(ASSERTION_MARKER), "the preview holds the SAML assertion");
    assert!(!p.inferred.iter().any(|i| i.starts_with("the request would not be sent")), "{:?}", p.inferred);
    assert!(p.body_preview.contains("<soap:Header><wsse:Security"), "the preview has no Security block: {}", p.body_preview);
    assert!(p.body_preview.contains(&format!("{REDACTED}</wsse:Security>")), "the assertion is not redacted in place: {}", p.body_preview);
    assert!(p.body_preview.contains(&format!("<wsse:Username>{USERNAME}</wsse:Username>")), "{}", p.body_preview);
    assert!(p.body_preview.contains(SOAP_DATA), "the SOAP data is not shown: {}", p.body_preview);

    // The assertion is sent, and the fixture's echo of it is redacted in the record.
    let o = e.execute(&c, EventCtx::none(), CancellationToken::new()).await;
    assert_eq!(o.record.response.as_ref().map(|r| r.status), Some(200), "{:?}", o.record.attempts.last().and_then(|a| a.failure.as_ref()));
    let echo: serde_json::Value = serde_json::from_slice(&o.body).expect("the echo body is JSON");
    let received = echo["body"].as_str().expect("the fixture received a text body");
    assert!(received.contains(ASSERTION), "the fixture did not receive the SAML assertion");
    assert!(received.contains(SOAP_DATA), "the fixture did not receive the SOAP data");
    assert_eq!(received.len() as u64, p.body_bytes, "the preview's body size differs from the one sent");
    let record = serde_json::to_string(&o.record).unwrap();
    assert!(!record.contains(ASSERTION_MARKER), "the stored record holds the SAML assertion");
}

/// The text of `s` between `start` and the next `end`.
fn between<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    let from = s.find(start).unwrap_or_else(|| panic!("no {start} in {s}")) + start.len();
    let to = s[from..].find(end).unwrap_or_else(|| panic!("no {end} in {s}")) + from;
    &s[from..to]
}

/// A PasswordDigest UsernameToken authenticates on its own: it can be
/// replayed against a service that keeps no nonce cache or Timestamp limit.
/// Its digest and nonce are secrets of the request, redacted in the preview
/// and in the stored record; the creation time is not.
#[tokio::test]
async fn a_password_digest_and_its_nonce_are_redacted_in_the_preview_and_the_record() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let mut s = RequestSpec::http("POST", &f.url("/echo"));
    s.body = Body::Soap { version: SoapVersion::Soap11, envelope: ENVELOPE.into(), action: None };
    s.auth = AuthConfig::Wsse {
        config: WsseConfig {
            username: USERNAME.into(),
            password: SensitiveValue::template(PASSWORD),
            password_type: WssePasswordType::PasswordDigest,
            timestamp_ttl_secs: Some(300),
            saml_assertion: None,
            username_token: true,
            signature: None,
        },
    };
    let c = ExecutionContext::standalone(s);

    let p = e.preview(&c).unwrap();
    assert!(p.body_preview.contains(&format!("#PasswordDigest\">{REDACTED}</wsse:Password>")), "{}", p.body_preview);
    assert!(p.body_preview.contains(&format!("#Base64Binary\">{REDACTED}</wsse:Nonce>")), "{}", p.body_preview);
    assert!(p.body_preview.contains(&format!("<wsse:Username>{USERNAME}</wsse:Username>")), "{}", p.body_preview);
    assert!(!between(&p.body_preview, "<wsu:Created>", "</wsu:Created>").contains(REDACTED), "{}", p.body_preview);

    let o = e.execute(&c, EventCtx::none(), CancellationToken::new()).await;
    assert_eq!(o.record.response.as_ref().map(|r| r.status), Some(200), "{:?}", o.record.attempts.last().and_then(|a| a.failure.as_ref()));
    let echo: serde_json::Value = serde_json::from_slice(&o.body).expect("the echo body is JSON");
    let received = echo["body"].as_str().expect("the fixture received a text body");
    // Ground truth: the token the fixture received.
    let digest = between(received, "#PasswordDigest\">", "</wsse:Password>");
    let nonce = between(received, "#Base64Binary\">", "</wsse:Nonce>");
    assert!(digest.len() == 28 && nonce.len() == 24, "a SHA-1 digest and a 16-byte nonce, in Base64");
    let record = serde_json::to_string(&o.record).unwrap();
    assert!(!record.contains(digest), "the stored record holds the PasswordDigest");
    assert!(!record.contains(nonce), "the stored record holds the nonce");
}

#[tokio::test]
async fn disabled_username_token_does_not_resolve_dormant_username_or_password() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let e = Engine::new();
    let missing_pw = SecretRef { id: Id::new(), label: "removed wsse password".into() };
    let mut s = RequestSpec::http("POST", &f.url("/echo"));
    s.body = Body::Soap { version: SoapVersion::Soap11, envelope: ENVELOPE.into(), action: None };
    s.auth = AuthConfig::Wsse {
        config: WsseConfig {
            username: "{{UNSET_WSSE_USER}}".into(),
            password: SensitiveValue::Secret { secret: missing_pw },
            password_type: WssePasswordType::PasswordDigest,
            timestamp_ttl_secs: Some(300),
            saml_assertion: None,
            username_token: false,
            signature: None,
        },
    };
    let c = ExecutionContext::standalone(s);

    let p = e.preview(&c).unwrap();
    assert!(!p.inferred.iter().any(|i| i.starts_with("the request would not be sent")), "{:?}", p.inferred);
    assert!(p.body_preview.contains("<wsu:Timestamp"), "{}", p.body_preview);
    assert!(!p.body_preview.contains("UsernameToken"), "{}", p.body_preview);

    let o = e.execute(&c, EventCtx::none(), CancellationToken::new()).await;
    assert_eq!(o.record.response.as_ref().map(|r| r.status), Some(200), "{:?}", o.record.attempts.last().and_then(|a| a.failure.as_ref()));
}
