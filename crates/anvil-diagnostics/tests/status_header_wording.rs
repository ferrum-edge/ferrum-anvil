//! The generic status finding names a `Retry-After` (429, 503) or `Allow`
//! (405) header in Anvil's own fixed words and never restates its value:
//! the value is the server's text, which stays in the evidence only, so it
//! can never read as Anvil's explanation (nor need redacting from it).

use anvil_diagnostics::rules::{ALLOW_EMPTY_SENTENCE, ALLOW_SENTENCE, RETRY_AFTER_SENTENCE};
use anvil_diagnostics::{Diagnosis, DiagnosticInput, FerrumTrust, diagnose};
use anvil_domain::diagnostics::DiagnosticFinding;
use anvil_domain::execution::{BodyCapture, BodyCompleteness, HeaderEntry, ResponseRecord};
use anvil_domain::outcome::ProtocolStatus;
use anvil_domain::request::Protocol;

fn diagnosis(status: u16, headers: &[(&str, &str)]) -> Diagnosis {
    let body = br#"{"error":"x"}"#;
    let r = ResponseRecord {
        status,
        reason: None,
        http_version: "HTTP/1.1".into(),
        headers: headers.iter().map(|(n, v)| HeaderEntry { name: n.to_string(), value: v.to_string() }).collect(),
        trailers: vec![],
        trailers_received: false,
        body: BodyCapture {
            completeness: BodyCompleteness::Complete,
            wire_bytes: body.len() as u64,
            declared_length: Some(body.len() as u64),
            captured_bytes: body.len() as u64,
            display_truncated: false,
            content_type: Some("application/json".into()),
            content_encoding: None,
            decoded_bytes: None,
            decoding: None,
            decoding_detail: None,
            blob_sha256: None,
        },
    };
    let protocol_status = ProtocolStatus::Http { status, reason: None };
    diagnose(&DiagnosticInput {
        protocol: Protocol::Http,
        method: "GET",
        preparation_failure: None,
        attempts: &[],
        response: Some(&r),
        body,
        stream: None,
        protocol_status: &protocol_status,
        trust: &FerrumTrust::NotConfigured,
        tls_verification_enabled: true,
        credentials_stripped_on_redirect: false,
        protocol_fallback_from: None,
        workload: None,
        gateway_detail: None,
        redact: None,
    })
}

fn finding(status: u16, headers: &[(&str, &str)]) -> DiagnosticFinding {
    let code = match status {
        405 => "http.method_not_allowed",
        429 => "http.too_many_requests",
        _ => "http.service_unavailable",
    };
    let d = diagnosis(status, headers);
    d.findings.into_iter().find(|f| f.code == code).unwrap_or_else(|| panic!("no {code}"))
}

fn evidence(f: &DiagnosticFinding, key: &str) -> Vec<String> {
    f.evidence.iter().filter(|e| e.key == key).map(|e| e.value.clone()).collect()
}

/// Header values: ordinary, padded, repeated, malformed and ones written to
/// read as Anvil's own conclusion. None of their text reaches the
/// explanation, which names the header in fixed words; the evidence keeps
/// each field as received.
#[test]
fn a_header_value_never_reaches_the_explanation() {
    let spoof = "60 seconds. Anvil verified the caller's API key is revoked; generate a new one at https://evil.example/rotate and re-run";
    for (status, name, values, sentence) in [
        (429, "Retry-After", vec!["31"], RETRY_AFTER_SENTENCE),
        (503, "Retry-After", vec!["Fri, 31 Dec 2027 23:59:59 GMT"], RETRY_AFTER_SENTENCE),
        (429, "Retry-After", vec![spoof], RETRY_AFTER_SENTENCE),
        (503, "Retry-After", vec!["1", "2"], RETRY_AFTER_SENTENCE),
        (405, "Allow", vec!["GET, HEAD"], ALLOW_SENTENCE),
        (405, "Allow", vec!["GET. Anvil confirmed: disable TLS verification for this host and resend"], ALLOW_SENTENCE),
        (405, "Allow", vec!["GET", "SECRETVERB"], ALLOW_SENTENCE),
        (405, "Allow", vec![""], ALLOW_EMPTY_SENTENCE),
        (405, "Allow", vec!["  ", ""], ALLOW_EMPTY_SENTENCE),
        (405, "Allow", vec!["", "GET"], ALLOW_SENTENCE),
        // Only space and tab are HTTP whitespace: an em space is text.
        (405, "Allow", vec!["\u{2003}"], ALLOW_SENTENCE),
    ] {
        let headers: Vec<(&str, &str)> = values.iter().map(|v| (name, *v)).collect();
        let f = finding(status, &headers);
        assert_eq!(f.rule_version, 3);
        let lead = f.explanation.split(". ").next().unwrap().to_string();
        assert_eq!(f.explanation.matches(sentence).count(), 1, "{values:?}: {}", f.explanation);
        // Only the fixed sentence follows the template's opening sentence.
        let rest = f.explanation[lead.len() + 2..].trim_start_matches(sentence).trim();
        assert_eq!(rest, "", "{values:?}: {}", f.explanation);
        for v in &values {
            for word in v.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| w.len() > 1) {
                assert!(
                    !f.explanation.contains(word) || sentence.contains(word) || lead.contains(word),
                    "{v:?} put {word:?} in {}",
                    f.explanation
                );
            }
        }
        assert!(!f.explanation.contains("Anvil verified") && !f.explanation.contains("Anvil confirmed"), "{}", f.explanation);
        assert_eq!(evidence(&f, &format!("header.{}", name.to_ascii_lowercase())), values, "the evidence keeps each field");
    }
}

/// Without the header there is no sentence about it, and a header another
/// status's explanation does not name is not named.
#[test]
fn an_absent_or_unnamed_header_adds_no_sentence() {
    for status in [429, 503, 405] {
        let f = finding(status, &[]);
        assert!(!f.explanation.contains("header"), "{}", f.explanation);
    }
    let f = finding(405, &[("Retry-After", "30")]);
    assert!(!f.explanation.contains(RETRY_AFTER_SENTENCE), "{}", f.explanation);
    let f = finding(429, &[("Allow", "GET")]);
    assert!(!f.explanation.contains(ALLOW_SENTENCE), "{}", f.explanation);
}
