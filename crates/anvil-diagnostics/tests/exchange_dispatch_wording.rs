//! A connection closed or reset before any response is worded from the
//! attempt's dispatch (#691): a request that was not written is never
//! described as "sent" or "may have been processed", and is not followed by
//! "check whether the operation took effect".

use anvil_diagnostics::{Diagnosis, DiagnosticInput, FerrumTrust, diagnose};
use anvil_domain::execution::{
    AttemptObservation, AttemptReason, ByteCounts, ConnectionObservation, DispatchState, FailureKind, Phase, TransportFailure,
};
use anvil_domain::outcome::ProtocolStatus;
use anvil_domain::request::Protocol;

fn attempt(kind: FailureKind, dispatch: DispatchState) -> AttemptObservation {
    AttemptObservation {
        early_data: None,
        index: 0,
        reason: AttemptReason::Initial,
        method: "POST".into(),
        url: "http://127.0.0.1:47509/orders".into(),
        started_at: anvil_domain::Timestamp::now(),
        connection: Some(ConnectionObservation {
            id: 1,
            reused: false,
            protocol: Some("http/1.1".into()),
            local_address: None,
            remote_address: Some("127.0.0.1:47509".into()),
            resolved_addresses: vec!["127.0.0.1".into()],
            resolution_source: None,
            connect_attempts: vec![],
            via_proxy: None,
            tls: None,
            prior_requests: 0,
            tunnel: None,
            proxy_header: None,
        }),
        phases: vec![],
        dispatch,
        bytes: ByteCounts::default(),
        response_status: None,
        failure: Some(TransportFailure::new(Phase::AwaitResponseHeaders, kind, "connection closed")),
        duration_us: 1,
    }
}

fn diagnose_one(kind: FailureKind, dispatch: DispatchState) -> Diagnosis {
    let attempts = vec![attempt(kind, dispatch)];
    let trust = FerrumTrust::NotConfigured;
    diagnose(&DiagnosticInput {
        protocol: Protocol::Http,
        method: "POST",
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

fn codes(d: &Diagnosis) -> Vec<&str> {
    d.findings.iter().map(|f| f.code.as_str()).collect()
}

#[test]
fn a_close_or_reset_before_the_request_was_written_says_it_was_not_sent() {
    for (kind, code) in [
        (FailureKind::ClosedBeforeResponse, "exchange.closed_before_request"),
        (FailureKind::ResetBeforeResponse, "exchange.reset_before_request"),
    ] {
        let d = diagnose_one(kind, DispatchState::NotDispatched);
        let f = d.findings.iter().find(|f| f.code == code).unwrap_or_else(|| panic!("{kind:?}: {:?}", codes(&d)));
        assert!(!codes(&d).iter().any(|c| c.ends_with("_before_response")), "{:?}", codes(&d));
        let mut text = vec![f.title.as_str(), f.explanation.as_str()];
        text.extend(f.alternatives.iter().map(String::as_str));
        text.extend(f.remediation.iter().map(|r| r.text.as_str()));
        let text = text.join(" ");
        assert!(text.contains("cannot have processed this attempt"), "{text}");
        // PROXY protocol advice comes only from the connection-aware
        // annotation (`proxy_header::annotate`): one alternative, never a
        // static one beside it that could contradict it.
        assert_eq!(f.alternatives.iter().filter(|a| a.contains("PROXY")).count(), 1, "{:?}", f.alternatives);
        for claim in ["after the request was sent", "may or may not", "took effect", "went out", "safe"] {
            assert!(!text.contains(claim), "{claim:?}: {text}");
        }
        // Earlier attempts (a redirect, a retry) are not vouched for.
        assert!(f.does_not_prove.iter().any(|x| x.contains("earlier attempts")), "{:?}", f.does_not_prove);
        assert!(!f.explanation.contains('{'), "every placeholder is filled: {}", f.explanation);
        assert!(!codes(&d).contains(&"request.processing_uncertain"), "{:?}", codes(&d));
    }
}

#[test]
fn a_close_or_reset_after_the_request_may_have_been_sent_keeps_the_uncertain_wording() {
    for (kind, code) in [
        (FailureKind::ClosedBeforeResponse, "exchange.closed_before_response"),
        (FailureKind::ResetBeforeResponse, "exchange.reset_before_response"),
    ] {
        for dispatch in [DispatchState::MayHaveBeenSent, DispatchState::Unknown] {
            let d = diagnose_one(kind, dispatch);
            let f = d.findings.iter().find(|f| f.code == code).unwrap_or_else(|| panic!("{kind:?} {dispatch:?}: {:?}", codes(&d)));
            assert!(f.explanation.contains("after the request was sent"), "{}", f.explanation);
        }
    }
}

/// A MASQUE CONNECT-UDP stream reset before the proxy answered is recorded
/// `not_dispatched` (no datagram was sent), but the proxy may have processed
/// the CONNECT: it keeps the uncertain wording.
#[test]
fn a_tunnel_request_keeps_the_uncertain_wording() {
    let attempts = vec![attempt(FailureKind::ResetBeforeResponse, DispatchState::NotDispatched)];
    let trust = FerrumTrust::NotConfigured;
    let d = diagnose(&DiagnosticInput {
        protocol: Protocol::Udp,
        method: "CONNECT",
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
    });
    assert!(!codes(&d).contains(&"exchange.reset_before_request"), "{:?}", codes(&d));
}
