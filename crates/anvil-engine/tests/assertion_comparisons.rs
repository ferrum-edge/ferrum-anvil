//! The comparison rules of docs/runner.md ("How assertions compare"): what an
//! absent value means for each comparison, how numbers and JSON types compare,
//! which value of a repeated field is read, and that a check that cannot be
//! evaluated fails whatever its comparison. A negative comparison
//! (`not_equals`, `not_contains`, `not_exists`) is the one that would
//! otherwise pass by accident.

use anvil_domain::assertions::{Assertion, AssertionKind, AssertionResult, Comparison};
use anvil_domain::execution::{BodyCapture, BodyCompleteness, HeaderEntry, ResponseRecord};
use anvil_domain::outcome::{ProtocolStatus, TransportState};
use anvil_engine::assertions::{Observed, evaluate};
use anvil_engine::redact::Redactor;

use Comparison::*;

const ALL: [Comparison; 9] = [Equals, NotEquals, Contains, NotContains, Matches, Exists, NotExists, LessThan, GreaterThan];

fn response(status: u16, headers: &[(&str, &str)]) -> ResponseRecord {
    ResponseRecord {
        status,
        reason: None,
        http_version: "HTTP/1.1".into(),
        headers: headers.iter().map(|(n, v)| HeaderEntry { name: (*n).into(), value: (*v).into() }).collect(),
        trailers: vec![],
        trailers_received: false,
        body: BodyCapture {
            wire_bytes: 0,
            declared_length: None,
            captured_bytes: 0,
            display_truncated: false,
            completeness: BodyCompleteness::Complete,
            content_type: None,
            content_encoding: None,
            decoded_bytes: None,
            decoding: None,
            decoding_detail: None,
            blob_sha256: None,
        },
    }
}

fn check(kind: AssertionKind, response: Option<&ResponseRecord>, body: &str) -> AssertionResult {
    check_timed(kind, response, body, None)
}

fn check_timed(kind: AssertionKind, response: Option<&ResponseRecord>, body: &str, latency_ms: Option<u64>) -> AssertionResult {
    let observed = Observed {
        response,
        body: body.as_bytes(),
        body_unavailable: None,
        latency_ms,
        protocol_status: &ProtocolStatus::None,
        stream: None,
        findings: &[],
        transport: TransportState::Completed,
    };
    let mut results = evaluate(&[Assertion { enabled: true, label: String::new(), kind }], &observed, &Redactor::default());
    assert_eq!(results.len(), 1);
    results.remove(0)
}

fn json(path: &str, comparison: Comparison, value: &str, body: &str) -> AssertionResult {
    check(AssertionKind::JsonPath { path: path.into(), comparison, value: value.into() }, None, body)
}

fn header(name: &str, comparison: Comparison, value: &str, r: Option<&ResponseRecord>) -> AssertionResult {
    check(AssertionKind::Header { name: name.into(), comparison, value: value.into() }, r, "")
}

/// Evaluated (not an error) with the given verdict.
#[track_caller]
fn verdict(r: &AssertionResult, passed: bool) {
    assert!(!r.message.starts_with("could not evaluate"), "{r:?}");
    assert_eq!(r.passed, passed, "{r:?}");
}

#[test]
fn an_absent_value_passes_only_the_negative_comparisons() {
    let r = response(200, &[("X-Present", "yes")]);
    for comparison in ALL {
        let passes = matches!(comparison, NotEquals | NotContains | NotExists);
        // An empty expected value is not what an absent value reads as.
        for value in ["", "1", ".*"] {
            verdict(&header("X-Absent", comparison, value, Some(&r)), passes);
            verdict(&header("X-Present", comparison, value, None), passes);
            verdict(&json("$.missing", comparison, value, r#"{"present":1}"#), passes);
        }
    }
    // A JSON null and an empty string are values, not absent ones.
    for body in [r#"{"v":null}"#, r#"{"v":""}"#] {
        verdict(&json("$.v", Exists, "", body), true);
        verdict(&json("$.v", NotExists, "", body), false);
    }
    verdict(&json("$.v", Equals, "null", r#"{"v":null}"#), true);
}

#[test]
fn numbers_compare_as_numbers_and_text_that_is_not_one_fails_both_ways() {
    for (actual, expected, less, greater) in [
        ("9", "10", true, false),
        ("10", "9", false, true),
        ("-2", "1", true, false),
        ("1e3", "999.5", false, true),
        ("0.1", "0.10", false, false),
        ("5", " 5 ", false, false),
        ("5", " 6 ", true, false),
        ("5", " 4 ", false, true),
    ] {
        for body in [format!(r#"{{"n":{actual}}}"#), format!(r#"{{"n":" {actual} "}}"#)] {
            verdict(&json("$.n", LessThan, expected, &body), less);
            verdict(&json("$.n", GreaterThan, expected, &body), greater);
        }
    }
    for (body, expected) in [
        (r#"{"n":"12ms"}"#, "100"),
        (r#"{"n":""}"#, "1"),
        (r#"{"n":true}"#, "0"),
        (r#"{"n":[1,2]}"#, "9"),
        (r#"{"n":5}"#, "ten"),
        (r#"{"n":5}"#, ""),
    ] {
        verdict(&json("$.n", LessThan, expected, body), false);
        verdict(&json("$.n", GreaterThan, expected, body), false);
    }
}

#[test]
fn a_json_path_compares_text_whatever_the_json_type() {
    for body in [r#"{"id":123,"on":true}"#, r#"{"id":"123","on":"true"}"#] {
        verdict(&json("$.id", Equals, "123", body), true);
        verdict(&json("$.id", NotEquals, "123", body), false);
        verdict(&json("$.on", Equals, "true", body), true);
    }
    // Exact text: no trimming, case folding or substring match for `equals`.
    for value in ["Ready", " ready", "read", "ready\n"] {
        verdict(&json("$.s", Equals, value, r#"{"s":"ready"}"#), false);
        verdict(&json("$.s", NotEquals, value, r#"{"s":"ready"}"#), true);
    }
    // Several nodes are their JSON array, one node is the node itself.
    verdict(&json("$.a[*]", Equals, r#"["x",2]"#, r#"{"a":["x",2]}"#), true);
    verdict(&json("$.a[*]", Equals, "x", r#"{"a":["x"]}"#), true);
    // A pattern matches anywhere unless it is anchored.
    verdict(&json("$.s", Matches, "ad", r#"{"s":"ready"}"#), true);
    verdict(&json("$.s", Matches, "^ad", r#"{"s":"ready"}"#), false);
}

#[test]
fn a_repeated_header_is_read_at_its_first_value_only() {
    let r = response(200, &[("Set-Cookie", "a=1; Secure"), ("set-cookie", "b=2")]);
    verdict(&header("SET-COOKIE", Contains, "Secure", Some(&r)), true);
    verdict(&header("SET-COOKIE", Contains, "b=2", Some(&r)), false);
    verdict(&header("SET-COOKIE", NotContains, "b=2", Some(&r)), true);
}

#[test]
fn a_check_that_cannot_be_evaluated_fails_whatever_its_comparison() {
    let r = response(200, &[("X-Mode", "live")]);
    for comparison in ALL {
        for (what, result) in [
            ("a body that is not JSON", json("$.v", comparison, "1", "<html>maintenance</html>")),
            ("an empty body", json("$.v", comparison, "1", "")),
            ("a malformed JSONPath", json("$.v[", comparison, "1", r#"{"v":1}"#)),
        ] {
            assert!(!result.passed, "{what}, {comparison:?}: {result:?}");
            assert!(result.message.starts_with("could not evaluate"), "{what}, {comparison:?}: {result:?}");
        }
    }
    // A pattern that does not compile is an error even when there is no value to match.
    for name in ["X-Mode", "X-Absent"] {
        let result = header(name, Matches, "(live", Some(&r));
        assert!(!result.passed && result.message.contains("invalid pattern"), "{result:?}");
    }
}

/// Without a response there is no status: only the comparisons an absent value
/// passes hold, and never a list of accepted statuses.
#[test]
fn a_request_without_a_response_meets_no_positive_status_check() {
    fn status(comparison: Comparison, value: &str, r: Option<&ResponseRecord>) -> AssertionResult {
        check(AssertionKind::Status { comparison, value: value.into() }, r, "")
    }
    for (comparison, value) in [(Equals, "200"), (LessThan, "500"), (GreaterThan, "0"), (Matches, "."), (Exists, "")] {
        verdict(&status(comparison, value, None), false);
        verdict(&status(comparison, value, Some(&response(200, &[]))), true);
    }
    verdict(&check(AssertionKind::StatusIn { values: vec![200, 204] }, None, ""), false);
    verdict(&check(AssertionKind::StatusIn { values: vec![200, 204] }, Some(&response(204, &[])), ""), true);
    verdict(&check(AssertionKind::StatusIn { values: vec![] }, Some(&response(204, &[])), ""), false);
}

/// The latency is the time of the attempts, so a request that failed without a
/// response has one and is held to its budget. Only a request with no attempt
/// has none, and it meets no budget.
#[test]
fn a_latency_budget_needs_a_measured_time_not_a_response() {
    let r = response(200, &[]);
    for response in [None, Some(&r)] {
        let within = |latency_ms, max| check_timed(AssertionKind::LatencyMs { max }, response, "", latency_ms);
        verdict(&within(Some(10), 100), true);
        verdict(&within(Some(100), 100), true);
        verdict(&within(Some(101), 100), false);
        verdict(&within(None, u64::MAX), false);
    }
}
