//! A request refused by the destination network-zone policy is worded as a
//! destination refusal, not as a settings conflict about `settings.redirects`
//! (#697). The record keeps `UnsupportedCombination` / `NotDispatched`.

use anvil_diagnostics::{Diagnosis, DiagnosticInput, FerrumTrust, diagnose};
use anvil_domain::execution::{AttemptObservation, AttemptReason, ByteCounts, DispatchState, FailureKind, Phase, TransportFailure};
use anvil_domain::outcome::ProtocolStatus;
use anvil_domain::request::Protocol;

fn diagnose_failure(url: &str, failure: TransportFailure) -> Diagnosis {
    let attempts = vec![AttemptObservation {
        early_data: None,
        index: 0,
        reason: AttemptReason::Initial,
        method: "GET".into(),
        url: url.into(),
        started_at: anvil_domain::Timestamp::now(),
        connection: None,
        phases: vec![],
        dispatch: DispatchState::NotDispatched,
        bytes: ByteCounts::default(),
        response_status: None,
        failure: Some(failure),
        duration_us: 1,
    }];
    let trust = FerrumTrust::NotConfigured;
    diagnose(&DiagnosticInput {
        protocol: Protocol::Http,
        method: "GET",
        preparation_failure: None,
        attempts: &attempts,
        response: None,
        body: &[],
        stream: None,
        protocol_status: &ProtocolStatus::None,
        trust: &trust,
        tls_verification_enabled: true,
        credentials_stripped_on_redirect: false,
        protocol_fallback_from: None,
        workload: None,
        gateway_detail: None,
        redact: None,
    })
}

fn refusal(message: &str, field: &str) -> TransportFailure {
    TransportFailure::new(Phase::Connect, FailureKind::UnsupportedCombination, message).with_field(field)
}

fn codes(d: &Diagnosis) -> Vec<&str> {
    d.findings.iter().map(|f| f.code.as_str()).collect()
}

#[test]
fn an_original_request_to_a_reserved_address_is_a_destination_refusal() {
    let d = diagnose_failure(
        "http://192.0.2.1/",
        refusal("the destination resolves to 192.0.2.1, which is in an IPv4 documentation range (TEST-NET)", "url"),
    );
    let f = d.findings.iter().find(|f| f.code == "local.destination_refused").unwrap_or_else(|| panic!("{:?}", codes(&d)));
    assert!(!codes(&d).contains(&"local.unsupported_combination"), "{:?}", codes(&d));
    assert!(!f.title.contains("settings"), "{}", f.title);
    assert!(
        f.explanation.contains("192.0.2.1: the destination resolves to 192.0.2.1, which is in an IPv4 documentation range (TEST-NET). "),
        "{}",
        f.explanation
    );
    let remediation = f.remediation.iter().map(|r| r.text.as_str()).collect::<Vec<_>>().join(" ");
    assert!(!remediation.contains("settings.redirects") && remediation.contains("routable unicast address"), "{remediation}");
    // Only this attempt is known to be unsent (#697 review).
    assert!(f.explanation.starts_with("Anvil did not send this attempt to 192.0.2.1"), "{}", f.explanation);
    assert!(!f.explanation.contains('{') && !remediation.contains('{'), "{} {remediation}", f.explanation);
}

#[test]
fn a_refused_redirect_hop_names_the_redirect_setting() {
    let d = diagnose_failure(
        "http://10.0.0.1/next",
        refusal("the redirect would leave the original destination's approved network zones", "settings.redirects"),
    );
    let f = d.findings.iter().find(|f| f.code == "local.redirect_destination_refused").unwrap_or_else(|| panic!("{:?}", codes(&d)));
    assert!(
        f.explanation.starts_with("Anvil did not send this attempt to the redirect target: the redirect would leave"),
        "{}",
        f.explanation
    );
    assert!(f.does_not_prove.iter().all(|x| !x.contains("no traffic was sent")), "{:?}", f.does_not_prove);
    assert!(f.remediation.iter().any(|r| r.text.contains("settings.redirects")), "{:?}", f.remediation);
    // Never advises sending the original request (its method, body and
    // credentials) straight to the refused target.
    assert!(!f.remediation.iter().any(|r| r.text.contains("directly")), "{:?}", f.remediation);
}

#[test]
fn other_unsupported_combinations_keep_the_settings_wording() {
    let f = TransportFailure::new(Phase::Prepare, FailureKind::UnsupportedCombination, "forced HTTP/3 needs an https:// URL")
        .with_field("settings.http_version");
    let d = diagnose_failure("http://127.0.0.1:9/", f);
    assert!(codes(&d).contains(&"local.unsupported_combination"), "{:?}", codes(&d));
}
