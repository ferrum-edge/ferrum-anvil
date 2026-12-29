//! JMX export (LOAD-012): what is exported, how it maps to JMeter elements,
//! and what is refused. The hosted round trip with a real Apache JMeter is
//! `tests/jmeter_roundtrip.rs` (`.github/workflows/jmeter.yml`).

mod common;

use anvil_domain::assertions::{AssertionKind, Comparison, Extraction, ExtractionSource};
use anvil_domain::auth::{AuthConfig, KeyLocation};
use anvil_domain::load::{AbortRule, ConnectionMode, Stage, WeightedStep, Workload};
use anvil_domain::request::{Body, KeyValue, LintSendPolicy, Protocol, RequestSpec};
use anvil_domain::secret::SensitiveValue;
use anvil_domain::settings::{HttpVersionPolicy, RedirectPolicy, SettingsOverrides, TimeoutOverrides};
use anvil_jmeter::{ExportOptions, ExportRefused};
use common::*;
use std::collections::BTreeSet;

fn refused(r: Result<anvil_jmeter::Export, ExportRefused>) -> ExportRefused {
    match r {
        Ok(_) => panic!("the export should have been refused"),
        Err(e) => e,
    }
}

fn codes(e: &ExportRefused) -> Vec<&'static str> {
    e.reasons.iter().map(|r| r.code).collect()
}

/// Every code literal passed to the exporter's `reason(request, code, message)`.
fn refusal_codes_in_source() -> BTreeSet<&'static str> {
    let src = include_str!("../src/export.rs");
    let mut out = BTreeSet::new();
    for (at, call) in src.match_indices("reason(") {
        let args = &src[at + call.len()..];
        let mut depth = 0usize;
        let Some(comma) = args.find(|c: char| {
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
            c == ',' && depth == 0
        }) else {
            continue;
        };
        // A code held in a variable is a literal at another call.
        if let Some(code) = args[comma + 1..].trim_start().strip_prefix('"') {
            out.insert(&code[..code.find('"').expect("a closed string literal")]);
        }
    }
    out
}

#[test]
fn load_012_the_documented_refusal_codes_are_the_ones_the_export_returns() {
    let doc = include_str!("../../../docs/load.md");
    let refused = doc.split_once("**Refused**").expect("the refusal table").1.split_once("**Listed**").expect("the end of the table").0;
    let mut documented = BTreeSet::new();
    for row in refused.lines().filter(|l| l.starts_with("| `")) {
        let codes = row.split('|').nth(1).expect("the code column");
        for code in codes.split(',') {
            assert!(documented.insert(code.trim().trim_matches('`')), "{code} has two rows in docs/load.md");
        }
    }
    let returned = refusal_codes_in_source();
    assert!(returned.contains("strict_tls") && returned.len() >= 40, "the source scan found only {returned:?}");
    assert_eq!(documented, returned, "docs/load.md (left) must list exactly the codes in src/export.rs (right)");
}

#[test]
fn load_012_a_method_from_the_dataset_does_not_prepare() {
    let (id, c) = step(RequestSpec::http("{{verb}}", "http://127.0.0.1:9/items"));
    let fx = Fx::new(iterations(1, 1), vec![(id, c, "templated")], Some(dataset("verb\nGET\n")));
    assert_eq!(export_codes(&fx), ["does_not_prepare"]);

    let (id, c) = step(RequestSpec::http("BREW", "http://127.0.0.1:9/items"));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "unknown")], None)), ["method"]);
}

#[test]
fn load_012_strict_tls_request_is_refused_never_exported() {
    // Default TLS: Anvil verifies the certificate and host name.
    let (id, c) = step(RequestSpec::http("GET", "https://api.example.test/health"));
    let fx = Fx::new(iterations(4, 2), vec![(id, c, "health")], None);
    let e = refused(fx.export(&ExportOptions::default()));
    assert!(codes(&e).contains(&"strict_tls"), "{e}");
    assert!(e.to_string().contains("accept any certificate"), "{e}");

    // A TLS profile that verifies is refused the same way.
    let mut spec = RequestSpec::http("GET", "https://api.example.test/health");
    spec.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id, mut c) = step(spec);
    with_tls_profile(&mut c, true);
    let fx = Fx::new(iterations(4, 2), vec![(id, c, "health")], None);
    let e = refused(fx.export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["strict_tls"], "{e}");
}

#[test]
fn load_012_unverified_tls_profile_exports_with_the_difference_listed() {
    let mut spec = RequestSpec::http("GET", "https://127.0.0.1:8443/health");
    spec.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id, mut c) = step(spec);
    with_tls_profile(&mut c, false);
    let fx = Fx::new(iterations(4, 2), vec![(id, c, "health")], None);
    let out = fx.export(&ExportOptions::default()).expect("exported");
    assert!(out.report.differences.iter().any(|d| d.contains("turns certificate verification off")), "{:?}", out.report.differences);
    let doc = Doc::parse(&out.jmx);
    let sampler = doc.first("HTTPSamplerProxy");
    assert_eq!(doc.prop(sampler, "HTTPSampler.protocol"), "https");
    assert_eq!(doc.prop(sampler, "HTTPSampler.port"), "8443");

    // Over https the automatic version policy would negotiate HTTP/2.
    let (id, mut c) = step(RequestSpec::http("GET", "https://127.0.0.1:8443/health"));
    with_tls_profile(&mut c, false);
    let fx = Fx::new(iterations(4, 2), vec![(id, c, "health")], None);
    assert_eq!(codes(&refused(fx.export(&ExportOptions::default()))), ["http_version"]);
}

#[test]
fn load_012_unsupported_protocols_and_settings_are_refused_with_every_reason() {
    let mut ws = RequestSpec::http("GET", "ws://127.0.0.1:9/ws");
    ws.protocol = Protocol::WebSocket;
    let (id, c) = step(ws);
    let e = refused(Fx::new(iterations(1, 1), vec![(id, c, "socket")], None).export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["unsupported_protocol"], "{e}");

    let mut h2 = RequestSpec::http("POST", "http://127.0.0.1:9/graphql");
    h2.settings.http_version = Some(HttpVersionPolicy::H2c);
    h2.body = Body::GraphQl { query: "{ a }".into(), variables: String::new(), operation_name: None };
    h2.auth = AuthConfig::Multi { profiles: vec![AuthConfig::None] };
    h2.extractions.push(Extraction {
        variable: "x".into(),
        source: ExtractionSource::Regex { pattern: "a(b)".into(), group: 1 },
        sensitive: false,
    });
    let (id, c) = step(h2);
    let mut fx = Fx::new(
        Workload::ClosedVirtualUsers {
            stages: vec![Stage { duration_secs: 5, target: 4 }, Stage { duration_secs: 5, target: 1 }],
            think_time_ms: 0,
        },
        vec![(id, c, "graphql")],
        None,
    );
    fx.plan.abort = Some(AbortRule { max_failure_permille: 100, window_secs: 10 });
    let e = refused(fx.export(&ExportOptions::default()));
    let got = codes(&e);
    for want in ["abort_rule", "http_version", "body", "auth", "workload"] {
        assert!(got.contains(&want), "missing {want} in {e}");
    }
    assert!(e.reasons.iter().all(|r| !r.message.is_empty()));
}

#[test]
fn load_012_chain_maps_to_samplers_with_dataset_assertions_and_extraction() {
    let mut login = RequestSpec::http("POST", "http://127.0.0.1:8080/echo");
    login.params.push(KeyValue::new("user", "{{user}}"));
    login.headers.push(KeyValue::new("X-Run", "{{run}}"));
    login.body = Body::Json { text: r#"{"user":"{{user}}","n":{{anvil.iteration}},"price":"$5"}"#.into() };
    // Per-iteration values in a JSON body need a non-blocking lint policy.
    login.lint_policy = LintSendPolicy::Warn;
    login.assertions.push(assertion(AssertionKind::Status { comparison: Comparison::Equals, value: "200".into() }));
    login.assertions.push(assertion(AssertionKind::JsonPath {
        path: "$.method".into(),
        comparison: Comparison::Equals,
        value: "POST".into(),
    }));
    login.extractions.push(Extraction {
        variable: "verb".into(),
        source: ExtractionSource::JsonPath { path: "$.method".into() },
        sensitive: false,
    });
    let (a, mut ca) = step(login);
    ca.var_layers.push(layer("environment", &[("run", "nightly", false)]));
    let mut next = RequestSpec::http("GET", "http://127.0.0.1:8080/status/{{code}}?via={{verb}}");
    next.assertions.push(assertion(AssertionKind::Header {
        name: "Content-Type".into(),
        comparison: Comparison::Exists,
        value: String::new(),
    }));
    let (b, cb) = step(next);
    let fx = Fx::new(iterations(10, 2), vec![(a, ca, "login"), (b, cb, "status")], Some(dataset("user,code\nalice,200\nbob,404\n")));
    let opts = ExportOptions { include_secrets: false, dataset_file: "plan.dataset.csv".into() };
    let out = fx.export(&opts).expect("exported");
    assert_eq!(out.report.expected_samples, Some(20));
    assert_eq!(out.dataset_csv.as_deref(), Some(&b"\"user\",\"code\"\n\"alice\",\"200\"\n\"bob\",\"404\"\n"[..]));
    let doc = Doc::parse(&out.jmx);

    let csv = doc.first("CSVDataSet");
    assert_eq!(doc.prop(csv, "filename"), "./plan.dataset.csv");
    assert_eq!(doc.prop(csv, "variableNames"), "anvil_ds_0,anvil_ds_1");
    assert_eq!(doc.prop(csv, "shareMode"), "shareMode.all");
    let tg = doc.first("ThreadGroup");
    assert_eq!(doc.prop(tg, "ThreadGroup.num_threads"), "2");
    assert_eq!(doc.prop(tg, "LoopController.loops"), "5");

    let samplers = doc.all("HTTPSamplerProxy");
    assert_eq!(samplers.len(), 2);
    let first = samplers[0];
    assert_eq!(doc.attr(first, "testname"), "1. login");
    assert_eq!(doc.prop(first, "HTTPSampler.method"), "POST");
    assert_eq!(doc.prop(first, "HTTPSampler.domain"), "127.0.0.1");
    assert_eq!(doc.prop(first, "HTTPSampler.path"), "/echo?user=${__urlencode(${anvil_ds_0})}");
    // Literal `$` becomes ${__char(36)} because the body holds expressions.
    assert_eq!(doc.prop(first, "Argument.value"), r#"{"user":"${anvil_ds_0}","n":${anvil_iteration},"price":"${__char(36)}5"}"#);
    let headers = doc.headers(first);
    assert!(headers.contains(&("X-Run".to_string(), "nightly".to_string())), "{headers:?}");
    assert!(headers.contains(&("Content-Type".to_string(), "application/json".to_string())), "{headers:?}");
    assert!(headers.iter().any(|(n, v)| n == "User-Agent" && v.starts_with("Ferrum-Anvil/")), "{headers:?}");
    assert!(headers.contains(&("Accept-Encoding".to_string(), "gzip, deflate, br".to_string())), "{headers:?}");
    assert!(out.report.differences.iter().any(|d| d.contains("cannot decode zstd")));
    assert_eq!(doc.prop(doc.child(first, "ResponseAssertion"), "Assertion.test_field"), "Assertion.response_code");
    let json = doc.child(first, "JSONPathAssertion");
    assert_eq!(doc.prop(json, "JSON_PATH"), "$.method");
    assert_eq!(doc.prop(json, "ISREGEX"), "true");
    assert_eq!(doc.prop(doc.child(first, "JSONPostProcessor"), "JSONPostProcessor.referenceNames"), "anvil_x_0");
    // The chain gate: every step records its status for the next one.
    assert!(doc.children(first, "RegexExtractor").iter().any(|r| doc.prop(*r, "RegexExtractor.refname") == "anvil_rc"));

    let second = samplers[1];
    assert_eq!(doc.prop(second, "HTTPSampler.path"), "/status/${anvil_ds_1}?via=${anvil_x_0}");
    let gate = doc.parent_of(second, "IfController");
    assert_eq!(doc.prop(gate, "IfController.condition"), r#"${__jexl3("${anvil_rc}" != "none")}"#);
    assert_eq!(doc.prop(gate, "IfController.useExpression"), "true");
    let counter = doc.first("CounterConfig");
    assert_eq!(doc.prop(counter, "CounterConfig.name"), "anvil_iteration");
    assert!(out.report.secret_properties.is_empty() && out.secrets_properties.is_none());
    assert!(out.report.mapping.iter().any(|m| m.anvil.contains("dataset")));
}

/// Every string property and element name of an export, as JMeter compiles it.
fn compiled_strings(doc: &Doc<'_>) -> Vec<String> {
    let names = doc.doc.descendants().filter_map(|n| n.attribute("testname").map(str::to_string));
    let values = doc.doc.descendants().filter(|n| n.has_tag_name("stringProp")).filter_map(|n| n.text().map(str::to_string));
    names.chain(values).collect()
}

#[test]
fn load_012_text_from_the_plan_stays_literal_in_every_property() {
    // Both spellings are one host to the URL parser, which keeps `$`, `{`
    // and `}` in a name.
    for url in ["http://${__char(97)}.invalid:8080/x", "http://%24%7B__char(97)%7D.invalid:8080/x"] {
        let mut s = RequestSpec::http("POST", url);
        s.headers.push(KeyValue::new("X-Note", "${__char(98)}"));
        s.params.push(KeyValue::new("q", "${__char(99)}"));
        s.body = Body::Raw { text: "${__char(100)}".into(), content_type: Some("text/plain".into()) };
        s.auth = AuthConfig::Basic { username: "${__char(101)}".into(), password: SensitiveValue::template("{{pw}}") };
        s.assertions.push(anvil_domain::assertions::Assertion {
            enabled: true,
            label: "label ${__char(102)}".into(),
            kind: AssertionKind::Body { comparison: Comparison::Contains, value: "${__char(103)}".into() },
        });
        s.extractions.push(Extraction {
            variable: "v ${__char(104)}".into(),
            source: ExtractionSource::Header { name: "X-${__char(105)}".into() },
            sensitive: false,
        });
        let (id, mut c) = step(s);
        c.var_layers.push(layer("environment", &[("pw", "hunter2-SENSITIVE", true)]));
        let mut fx = Fx::new(iterations(1, 1), vec![(id, c, "name ${__char(106)}")], Some(dataset("u\na\n")));
        fx.plan.name = "plan ${__char(107)}".into();
        let opts = ExportOptions { include_secrets: false, dataset_file: "${__char(108)}.csv".into() };
        let out = fx.export(&opts).expect("exported");
        let doc = Doc::parse(&out.jmx);
        let sampler = doc.first("HTTPSamplerProxy");
        assert_eq!(doc.prop(sampler, "HTTPSampler.domain"), "${__char(36)}{__char(97)}.invalid");
        assert_eq!(doc.attr(sampler, "testname"), "1. name $ {__char(106)}");
        assert!(doc.headers(sampler).contains(&("X-Note".into(), "${__char(36)}{__char(98)}".into())));
        // The only `__char` calls JMeter would evaluate are the encoder's own.
        for v in compiled_strings(&doc) {
            assert!(!v.replace("${__char(36)}", "").contains("${__char("), "{v}");
        }
    }
}

#[test]
fn load_012_ordinary_hosts_are_written_as_they_are() {
    for (url, host) in [
        ("http://api.example.test/", "api.example.test"),
        ("http://a_b.example.test/", "a_b.example.test"),
        ("http://192.168.0.7:81/", "192.168.0.7"),
        ("http://[::1]:81/", "[::1]"),
        ("http://b\u{fc}cher.example/", "xn--bcher-kva.example"),
    ] {
        let (id, c) = step(RequestSpec::http("GET", url));
        let out = Fx::new(iterations(1, 1), vec![(id, c, "r")], None).export(&ExportOptions::default()).expect(url);
        let doc = Doc::parse(&out.jmx);
        assert_eq!(doc.prop(doc.first("HTTPSamplerProxy"), "HTTPSampler.domain"), host, "{url}");
    }
}

#[test]
fn load_012_secrets_are_properties_and_written_only_on_the_secret_export_path() {
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/echo");
    spec.auth = AuthConfig::Bearer { token: SensitiveValue::template("{{token}}"), prefix: "Bearer".into() };
    spec.headers.push(KeyValue::new("X-Api-Key", "literal-key-SENSITIVE"));
    spec.settings.redirects = Some(RedirectPolicy { follow: false, max: 10, forward_credentials_cross_origin: false });
    let (id, mut c) = step(spec);
    c.var_layers.push(layer("workspace", &[("token", "tok-SENSITIVE-value", true)]));
    let fx = Fx::new(iterations(2, 1), vec![(id, c, "echo")], None);
    let out = fx.export(&ExportOptions::default()).expect("exported");
    assert!(!out.jmx.contains("SENSITIVE"), "no secret material in the .jmx");
    assert!(out.secrets_properties.is_none());
    let names: Vec<&str> = out.report.secret_properties.iter().map(|p| p.name.as_str()).collect();
    assert!(names.contains(&"anvil.secret.var.token"), "{names:?}");
    assert!(names.iter().any(|n| n.starts_with("anvil.secret.header.echo.x-api-key")), "{names:?}");
    let doc = Doc::parse(&out.jmx);
    let headers = doc.headers(doc.first("HTTPSamplerProxy"));
    assert!(headers.contains(&("Authorization".to_string(), "Bearer ${__P(anvil.secret.var.token,)}".to_string())), "{headers:?}");
    // The guard stops the test before any traffic when a property is missing.
    let guard = doc.first("SetupThreadGroup");
    let cond = doc.prop(doc.child(guard, "IfController"), "IfController.condition");
    assert!(cond.contains("!${__isPropDefined(anvil.secret.var.token)}"), "{cond}");

    let out = fx.export(&ExportOptions { include_secrets: true, ..Default::default() }).expect("exported");
    assert!(!out.jmx.contains("SENSITIVE"));
    let props = out.secrets_properties.expect("secrets written");
    // Never printed, even on failure.
    assert!(props.contains("anvil.secret.var.token=tok-SENSITIVE-value\n"));
    assert!(props.contains("=literal-key-SENSITIVE\n"));
    assert!(out.report.secrets_written);
}

#[test]
fn load_012_credentials_that_follow_redirects_are_refused() {
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/echo");
    spec.auth = AuthConfig::ApiKey { name: "X-Key".into(), value: SensitiveValue::template("{{k}}"), location: KeyLocation::Header };
    spec.settings.redirects = Some(RedirectPolicy::default());
    spec.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id, mut c) = step(spec);
    with_tls_profile(&mut c, false);
    c.var_layers.push(layer("workspace", &[("k", "v", true)]));
    let e = refused(Fx::new(iterations(1, 1), vec![(id, c, "echo")], None).export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["redirect_credentials", "redirect_destination_policy"], "{e}");
}

#[test]
fn load_012_workloads_become_thread_groups() {
    let (id, c) = step(RequestSpec::http("GET", "http://127.0.0.1:8080/"));
    // Closed: a step to 2, a ramp to 6 over 10 s, a hold: two thread groups.
    let closed = Workload::ClosedVirtualUsers {
        stages: vec![Stage { duration_secs: 0, target: 2 }, Stage { duration_secs: 10, target: 6 }, Stage { duration_secs: 20, target: 6 }],
        think_time_ms: 250,
    };
    let out = Fx::new(closed, vec![(id, c.clone(), "root")], None).export(&ExportOptions::default()).expect("exported");
    let doc = Doc::parse(&out.jmx);
    let groups = doc.all("ThreadGroup");
    assert_eq!(groups.len(), 2);
    let read = |g, p| doc.prop(g, p);
    assert_eq!((read(groups[0], "ThreadGroup.num_threads"), read(groups[0], "ThreadGroup.ramp_time")), ("2".into(), "0".into()));
    assert_eq!((read(groups[0], "ThreadGroup.delay"), read(groups[0], "ThreadGroup.duration")), ("0".into(), "30".into()));
    assert_eq!((read(groups[1], "ThreadGroup.num_threads"), read(groups[1], "ThreadGroup.ramp_time")), ("4".into(), "10".into()));
    assert_eq!((read(groups[1], "ThreadGroup.delay"), read(groups[1], "ThreadGroup.duration")), ("0".into(), "30".into()));
    assert_eq!(read(groups[0], "ThreadGroup.scheduler"), "true");
    let think = doc.child(groups[0], "TestAction");
    assert_eq!((read(think, "ActionProcessor.action"), read(think, "ActionProcessor.duration")), ("1".into(), "250".into()));

    // Open: the open model's schedule, with Anvil's 5 s graceful stop (cookies off).
    let open = Workload::OpenArrivalRate {
        stages: vec![Stage { duration_secs: 0, target: 5 }, Stage { duration_secs: 30, target: 5 }],
        // 5/s × the default 120 s total deadline: Anvil's cap never binds.
        max_in_flight: 600,
    };
    let mut open_spec = RequestSpec::http("GET", "http://127.0.0.1:8080/");
    open_spec.settings.cookies = Some(false);
    let (open_id, open_c) = step(open_spec);
    let mut fx = Fx::new(open, vec![(open_id, open_c, "root")], None);
    fx.plan.connection_mode = ConnectionMode::Fresh;
    let out = fx.export(&ExportOptions::default()).expect("exported");
    let doc = Doc::parse(&out.jmx);
    let g = doc.first("OpenModelThreadGroup");
    assert_eq!(doc.prop(g, "OpenModelThreadGroup.schedule"), "rate(0/s) rate(5/s) even_arrivals(30 s) rate(5/s) pause(5 s)");
    assert!(out.report.differences.iter().any(|d| d.contains("never drops an arrival")));

    // Iterations that do not divide among the lanes: gated by the same shared CounterConfig.
    let out = Fx::new(iterations(7, 3), vec![(id, c, "root")], None).export(&ExportOptions::default()).expect("exported");
    let doc = Doc::parse(&out.jmx);
    let tg = doc.first("ThreadGroup");
    assert_eq!((doc.prop(tg, "ThreadGroup.num_threads"), doc.prop(tg, "LoopController.loops")), ("3".into(), "3".into()));
    let counter = doc.child(tg, "CounterConfig");
    assert_eq!(doc.prop(counter, "CounterConfig.start"), "0");
    assert_eq!(doc.prop(counter, "CounterConfig.name"), "anvil_iteration");
    let gate = doc.child(tg, "IfController");
    assert_eq!(doc.prop(gate, "IfController.condition"), "${__jexl3(${anvil_iteration} < 7)}");
}

#[test]
fn load_012_weighted_mix_uses_a_random_variable_and_if_controllers() {
    let (a, ca) = step(RequestSpec::http("GET", "http://127.0.0.1:8080/a"));
    let (b, cb) = step(RequestSpec::http("GET", "http://127.0.0.1:8080/b"));
    let mut fx = Fx::new(iterations(10, 2), vec![(a, ca, "a"), (b, cb, "b")], None);
    fx.plan.chain.clear();
    fx.plan.mix = vec![WeightedStep { request_id: a, weight: 3 }, WeightedStep { request_id: b, weight: 1 }];
    let out = fx.export(&ExportOptions::default()).expect("exported");
    let doc = Doc::parse(&out.jmx);
    assert_eq!(doc.prop(doc.first("RandomVariableConfig"), "maximumValue"), "4");
    let ifs: Vec<String> = doc.all("IfController").into_iter().map(|n| doc.prop(n, "IfController.condition")).collect();
    assert_eq!(ifs, ["${__jexl3(${anvil_pick} > 0 && ${anvil_pick} <= 3)}", "${__jexl3(${anvil_pick} > 3 && ${anvil_pick} <= 4)}"]);
    assert_eq!(out.report.expected_samples, Some(10));
}

#[test]
fn load_012_dynamic_helpers_map_or_are_refused_where_used() {
    let mut spec = RequestSpec::http("POST", "http://127.0.0.1:8080/echo");
    spec.body = Body::Raw { text: "{{$uuid}} {{$randomInt 1 6}} {{$timestamp}}".into(), content_type: Some("text/plain".into()) };
    let (id, mut c) = step(spec);
    // An unsupported helper in an unused variable does not matter.
    c.var_layers.push(layer("workspace", &[("unused", "{{$isoTimestamp}}", false)]));
    let out = Fx::new(iterations(1, 1), vec![(id, c, "echo")], None).export(&ExportOptions::default()).expect("exported");
    let doc = Doc::parse(&out.jmx);
    assert_eq!(doc.prop(doc.first("HTTPSamplerProxy"), "Argument.value"), "${__UUID()} ${__Random(1,6,)} ${__time(/1000,)}");

    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/echo?at={{$isoTimestamp}}");
    spec.method = "GET".into();
    let (id, c) = step(spec);
    let e = refused(Fx::new(iterations(1, 1), vec![(id, c, "echo")], None).export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["dynamic_helper"], "{e}");

    // Anvil refuses a bound it cannot read, so no range is exported for it.
    let (id, c) = step(RequestSpec::http("GET", "http://127.0.0.1:8080/echo?n={{$randomInt 1 ten}}"));
    let e = refused(Fx::new(iterations(1, 1), vec![(id, c, "echo")], None).export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["dynamic_helper"], "{e}");
}

#[test]
fn load_012_basic_auth_uses_a_scoped_authorization_manager() {
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/auth/basic");
    spec.auth = AuthConfig::Basic { username: "ann".into(), password: SensitiveValue::template("{{pw}}") };
    let (id, mut c) = step(spec);
    c.var_layers.push(layer("workspace", &[("pw", "pw-SENSITIVE", true)]));
    let out = Fx::new(iterations(1, 1), vec![(id, c, "basic")], None).export(&ExportOptions::default()).expect("exported");
    assert!(!out.jmx.contains("SENSITIVE"));
    let doc = Doc::parse(&out.jmx);
    let auth = doc.child(doc.first("HTTPSamplerProxy"), "AuthManager");
    assert_eq!(doc.prop(auth, "Authorization.url"), "http://127.0.0.1:8080/");
    assert_eq!(doc.prop(auth, "Authorization.username"), "ann");
    assert_eq!(doc.prop(auth, "Authorization.password"), "${__P(anvil.secret.var.pw,)}");
}

#[test]
fn load_012_assertions_without_an_equivalent_are_refused() {
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/");
    spec.assertions.push(assertion(AssertionKind::Body { comparison: Comparison::Matches, value: "a+".into() }));
    spec.assertions.push(assertion(AssertionKind::JsonPath {
        path: "$..a[?(@.b)]".into(),
        comparison: Comparison::Exists,
        value: String::new(),
    }));
    spec.assertions.push(assertion(AssertionKind::JsonSchema { schema: "{}".into() }));
    let (id, c) = step(spec);
    let e = refused(Fx::new(iterations(1, 1), vec![(id, c, "root")], None).export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["assertion", "assertion", "assertion"], "{e}");
}

#[test]
fn load_012_a_plan_settings_override_layer_is_respected() {
    // Settings come from every layer, as at send: a workspace layer that
    // turns on HTTP/2 refuses the plan even though the request is silent.
    let (id, mut c) = step(RequestSpec::http("GET", "http://127.0.0.1:8080/"));
    c.settings_layers
        .insert(0, ("workspace".into(), SettingsOverrides { http_version: Some(HttpVersionPolicy::Http2Only), ..Default::default() }));
    let e = refused(Fx::new(iterations(1, 1), vec![(id, c, "root")], None).export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["http_version"]);
}

// ------------------------------------------------------------ review findings

fn export_codes(fx: &Fx) -> Vec<&'static str> {
    match fx.export(&ExportOptions::default()) {
        Ok(_) => vec![],
        Err(e) => e.reasons.iter().map(|r| r.code).collect(),
    }
}

fn following(spec: &mut RequestSpec) {
    spec.settings.redirects = Some(RedirectPolicy::default());
}

#[test]
fn load_012_redirects_that_can_reach_https_are_refused_unless_https_behaves_alike() {
    // A cleartext request that follows redirects: refused both because JMeter
    // cannot enforce Anvil's per-hop destination network-zone policy AND
    // because a redirect can lead to https, which Anvil verifies and JMeter would not.
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/redirect");
    following(&mut spec);
    let (id, c) = step(spec.clone());
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "r")], None)), ["redirect_destination_policy", "redirect_tls"]);
    // A TLS profile that verifies is not enough, nor HTTP/1.1 alone.
    spec.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id, mut c) = step(spec.clone());
    with_tls_profile(&mut c, true);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "r")], None)), ["redirect_destination_policy", "redirect_tls"]);
    // Even with verification off and HTTP/1.1 only, redirect-following is still
    // refused because JMeter cannot enforce Anvil's per-hop destination policy.
    let (id, mut c) = step(spec);
    with_tls_profile(&mut c, false);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "r")], None)), ["redirect_destination_policy"]);
}

#[test]
fn load_012_redirected_methods_other_than_get_and_head_are_refused() {
    let mut spec = RequestSpec::http("POST", "http://127.0.0.1:8080/echo");
    following(&mut spec);
    spec.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id, mut c) = step(spec);
    with_tls_profile(&mut c, false);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "post")], None)), ["redirect_destination_policy", "redirect_method"]);
}

#[test]
fn load_012_credentials_in_the_url_query_never_reach_the_test_plan() {
    let (id, c) = step(RequestSpec::http("GET", "http://127.0.0.1:8080/echo?page=2&access%5Ftoken=lit-SENSITIVE"));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "q")], None)), ["url_credential"]);
    // A secret variable there becomes a property.
    let (id, mut c) = step(RequestSpec::http("GET", "http://127.0.0.1:8080/echo?access_token={{tok}}"));
    c.var_layers.push(layer("workspace", &[("tok", "tok-SENSITIVE", true)]));
    let out = Fx::new(iterations(1, 1), vec![(id, c, "q")], None).export(&ExportOptions::default()).expect("exported");
    assert!(!out.jmx.contains("SENSITIVE"));
    let doc = Doc::parse(&out.jmx);
    assert_eq!(doc.prop(doc.first("HTTPSamplerProxy"), "HTTPSampler.path"), "/echo?access_token=${__P(anvil.secret.var.tok,)}");
}

/// Form text kept as written is judged by its decoded names under the current
/// settings, so a redaction name added after an import counts.
#[test]
fn load_012_credentials_in_form_text_never_reach_the_test_plan() {
    let media = "application/x-www-form-urlencoded; charset=utf-8";
    let typed = |text: &str, names: &[&str], header: bool| {
        let mut spec = RequestSpec::http("POST", "http://127.0.0.1:8080/echo");
        spec.body = Body::Raw { text: text.into(), content_type: (!header).then(|| media.to_string()) };
        if header {
            spec.headers.push(KeyValue { sensitive: true, ..KeyValue::new("Content-Type", media) });
        }
        let (id, mut c) = step(spec);
        c.redaction_names = names.iter().map(|n| n.to_string()).collect();
        c.var_layers.push(layer("workspace", &[("tok", "tok-SENSITIVE", true)]));
        Fx::new(iterations(1, 1), vec![(id, c, "form")], None)
    };
    let form = |text: &str, names: &[&str]| typed(text, names, false);
    let text = "mail=a%20b&x%2Dtenant=lit-SENSITIVE&flag";
    let out = form(text, &[]).export(&ExportOptions::default()).expect("no credential name");
    assert!(out.jmx.contains("lit-SENSITIVE"));
    assert_eq!(export_codes(&form(text, &["X-Tenant"])), ["body_credential"]);
    assert_eq!(export_codes(&form("{{$uuid}}=lit-SENSITIVE", &[])), ["body_credential"]);
    // The escape before the marker would take its first letter.
    assert_eq!(export_codes(&form("x%2{{$uuid}}tenant=lit-SENSITIVE", &[])), ["body_credential"]);
    // The type is known although the header is masked, and one refusal is enough.
    assert_eq!(export_codes(&typed("pin=x&pin=x&password=y", &[], true)), ["body_credential"]);
    // A secret variable there becomes a property, and an empty value is none.
    let out = form("x-tenant={{tok}}&password=&pin=%20+", &["X-Tenant"]).export(&ExportOptions::default()).expect("exported");
    assert!(!out.jmx.contains("tok-SENSITIVE"));
    assert_eq!(out.report.secret_properties.len(), 1);
}

#[test]
fn load_012_open_workloads_need_a_cap_that_never_binds_and_fresh_connections() {
    let open = |cap: u64| Workload::OpenArrivalRate {
        stages: vec![Stage { duration_secs: 0, target: 10 }, Stage { duration_secs: 5, target: 10 }],
        max_in_flight: cap,
    };
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/");
    spec.settings.timeouts = Some(TimeoutOverrides { total_ms: Some(Some(2_000)), ..Default::default() });
    spec.settings.cookies = Some(false);
    let (id, c) = step(spec.clone());
    let fx = |cap: u64, mode: ConnectionMode| {
        let mut f = Fx::new(open(cap), vec![(id, c.clone(), "root")], None);
        f.plan.connection_mode = mode;
        f
    };
    // 10/s for 5 s = 50 total possible arrivals. JMeter's socket read timeout
    // does not bound a slow-streaming response, so 20 (10/s * 2s) is NOT safe;
    // only a cap >= 50 guarantees Anvil's cap never binds.
    assert_eq!(export_codes(&fx(5, ConnectionMode::Fresh)), ["open_cap"]);
    assert_eq!(export_codes(&fx(20, ConnectionMode::Fresh)), ["open_cap"]);
    assert!(export_codes(&fx(50, ConnectionMode::Fresh)).is_empty());
    assert_eq!(export_codes(&fx(50, ConnectionMode::Persistent)), ["open_connections"]);

    // Even in Fresh connection mode, Anvil reuses per-slot cookie jars across
    // arrivals whereas JMeter starts a new cookie jar per arrival, so open
    // workloads with cookies enabled are refused.
    spec.settings.cookies = Some(true);
    let (cid, cc) = step(spec);
    let mut fx_cookies = Fx::new(open(50), vec![(cid, cc, "root")], None);
    fx_cookies.plan.connection_mode = ConnectionMode::Fresh;
    assert_eq!(export_codes(&fx_cookies), ["cookies"]);

    // Anvil rounds the total schedule integral once rather than rounding each
    // stage up separately: 0->3/s over 1s (1.5) + 3->0/s over 1s (1.5) = 3.0
    // total Anvil arrivals, so max_in_flight = 3 succeeds and 2 is refused.
    let ramp = |cap| Workload::OpenArrivalRate {
        stages: vec![Stage { duration_secs: 1, target: 3 }, Stage { duration_secs: 1, target: 0 }],
        max_in_flight: cap,
    };
    let mut fx_ramp_ok = Fx::new(ramp(3), vec![(id, c.clone(), "root")], None);
    fx_ramp_ok.plan.connection_mode = ConnectionMode::Fresh;
    assert!(export_codes(&fx_ramp_ok).is_empty());
    let mut fx_ramp_low = Fx::new(ramp(2), vec![(id, c, "root")], None);
    fx_ramp_low.plan.connection_mode = ConnectionMode::Fresh;
    assert_eq!(export_codes(&fx_ramp_low), ["open_cap"]);
}

#[test]
fn load_012_accept_encoding_jmeter_cannot_decode_is_refused() {
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/");
    spec.headers.push(KeyValue::new("Accept-Encoding", "zstd, gzip"));
    let (id, c) = step(spec);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "root")], None)), ["accept_encoding"]);
    // Asked for, but left encoded by Anvil (decompression off): JMeter would decode.
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/");
    spec.headers.push(KeyValue::new("Accept-Encoding", "gzip"));
    spec.settings.decompress = Some(false);
    let (id, c) = step(spec);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "root")], None)), ["accept_encoding"]);
}

#[test]
fn load_012_per_iteration_json_under_a_blocking_lint_policy_is_refused() {
    let mut spec = RequestSpec::http("POST", "http://127.0.0.1:8080/echo");
    spec.body = Body::Json { text: r#"{"user":"{{user}}"}"#.into() };
    let (id, c) = step(spec.clone());
    let fx = Fx::new(iterations(2, 1), vec![(id, c, "json")], Some(dataset("user\na\"b\n")));
    assert_eq!(export_codes(&fx), ["lint"]);
    spec.lint_policy = LintSendPolicy::Warn;
    let (id, c) = step(spec);
    let fx = Fx::new(iterations(2, 1), vec![(id, c, "json")], Some(dataset("user\na\n")));
    assert!(export_codes(&fx).is_empty());
}

#[test]
fn load_012_repeated_credential_fields_keep_their_own_values() {
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/echo");
    spec.params.push(KeyValue::new("api_key", "first-SENSITIVE"));
    spec.params.push(KeyValue::new("api_key", "second-SENSITIVE"));
    let (id, c) = step(spec);
    let fx = Fx::new(iterations(1, 1), vec![(id, c, "dup")], None);
    let out = fx.export(&ExportOptions { include_secrets: true, ..Default::default() }).expect("exported");
    assert_eq!(out.report.secret_properties.len(), 2);
    assert!(!out.jmx.contains("SENSITIVE"));
    let props = out.secrets_properties.expect("secrets written");
    assert!(props.contains("=first-SENSITIVE\n") && props.contains("=second-SENSITIVE\n"));
}

#[test]
fn load_012_credential_fragments_never_stay_in_jmx_and_mixed_per_run_is_refused() {
    // Alphabetic literal fragment joined to a secret variable in a non-Authorization
    // header or API key must move into a secret property, never stay in the JMX.
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/echo");
    spec.headers.push(KeyValue { sensitive: true, ..KeyValue::new("X-Custom-Token", "secretprefix{{tok}}") });
    spec.headers.push(KeyValue::new("Authorization", "secretprefix{{tok}}"));
    spec.headers.push(KeyValue::new("X-Api-Key", "Bearer {{tok}}"));
    spec.settings.redirects = Some(RedirectPolicy { follow: false, max: 10, forward_credentials_cross_origin: false });
    let (id, mut c) = step(spec);
    c.var_layers.push(layer("workspace", &[("tok", "VAL-SENSITIVE", true)]));
    let out = Fx::new(iterations(1, 1), vec![(id, c, "frag")], None)
        .export(&ExportOptions { include_secrets: true, ..Default::default() })
        .expect("static fragments become properties");
    assert!(!out.jmx.contains("secretprefix"), "literal credential fragment leaked into JMX");
    assert!(!out.jmx.contains("Bearer ${"), "non-Authorization header must not keep scheme prefix in JMX");
    let props = out.secrets_properties.expect("secrets written");
    assert!(props.contains("=secretprefixVAL-SENSITIVE\n"));
    assert!(props.contains("=Bearer VAL-SENSITIVE\n"));

    // Mixed literal credential fragment with a per-iteration dataset value must be refused.
    let mut mixed = RequestSpec::http("GET", "http://127.0.0.1:8080/echo");
    mixed.headers.push(KeyValue { sensitive: true, ..KeyValue::new("X-Custom-Token", "secretprefix{{user}}") });
    mixed.settings.redirects = Some(RedirectPolicy { follow: false, max: 10, forward_credentials_cross_origin: false });
    let (id, c) = step(mixed);
    let e = refused(Fx::new(iterations(1, 1), vec![(id, c, "mixed")], Some(dataset("user\nalice\n"))).export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["secret_mixed"], "{e}");
}

#[test]
fn load_012_sensitive_dataset_and_extraction_values_trigger_redirect_refusal() {
    // A normally-named header carrying a sensitive dataset column must be refused
    // when redirects are followed without cross-origin credential forwarding.
    let mut ds = dataset("user,secret_col\nalice,tok-1\n");
    ds.sensitive_columns = vec!["secret_col".into()];
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/echo");
    spec.headers.push(KeyValue::new("X-Context", "{{secret_col}}"));
    spec.settings.redirects = Some(RedirectPolicy::default());
    spec.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id, mut c) = step(spec);
    with_tls_profile(&mut c, false);
    let e = refused(
        Fx::new(iterations(1, 1), vec![(id, c, "ds")], Some(ds)).export(&ExportOptions { include_secrets: true, ..Default::default() }),
    );
    assert_eq!(codes(&e), ["redirect_credentials", "redirect_destination_policy"], "{e}");

    // A normally-named header carrying a sensitive extraction from an earlier
    // chain step must also be refused when redirects are followed.
    let mut step1 = RequestSpec::http("GET", "http://127.0.0.1:8080/login");
    step1.settings.redirects = Some(RedirectPolicy { follow: false, max: 10, forward_credentials_cross_origin: false });
    step1.extractions.push(Extraction {
        variable: "session_tok".into(),
        source: ExtractionSource::JsonPath { path: "$.token".into() },
        sensitive: true,
    });
    let mut step2 = RequestSpec::http("GET", "http://127.0.0.1:8080/profile");
    step2.headers.push(KeyValue::new("X-Context", "{{session_tok}}"));
    step2.settings.redirects = Some(RedirectPolicy::default());
    step2.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id1, c1) = step(step1);
    let (id2, mut c2) = step(step2);
    with_tls_profile(&mut c2, false);
    let e = refused(Fx::new(iterations(1, 1), vec![(id1, c1, "login"), (id2, c2, "profile")], None).export(&ExportOptions::default()));
    assert_eq!(codes(&e), ["redirect_credentials", "redirect_destination_policy"], "{e}");
}

#[test]
fn load_012_templated_accept_encoding_header_is_validated_not_overwritten() {
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/");
    spec.headers.push(KeyValue::new("{{ae_header}}", "zstd"));
    let (id, mut c) = step(spec);
    c.var_layers.push(layer("workspace", &[("ae_header", "Accept-Encoding", false)]));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "ae")], None)), ["accept_encoding"]);

    // A second Accept-Encoding header offering zstd must also be validated and refused.
    let mut dup = RequestSpec::http("GET", "http://127.0.0.1:8080/");
    dup.headers.push(KeyValue::new("Accept-Encoding", "gzip"));
    dup.headers.push(KeyValue::new("Accept-Encoding", "zstd"));
    let (id2, c2) = step(dup);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id2, c2, "dup-ae")], None)), ["accept_encoding"]);
}

#[test]
fn load_012_bearer_unrecognized_prefix_moves_to_secret_property() {
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/");
    spec.auth = AuthConfig::Bearer { token: SensitiveValue::template("{{tok}}"), prefix: "CustomSecretPrefix-SENSITIVE".into() };
    let (id, mut c) = step(spec);
    c.var_layers.push(layer("workspace", &[("tok", "secret-val", true)]));
    let out = Fx::new(iterations(1, 1), vec![(id, c, "bearer")], None)
        .export(&ExportOptions { include_secrets: true, ..Default::default() })
        .expect("exported");
    assert!(!out.jmx.contains("CustomSecretPrefix"), "unrecognized Bearer prefix leaked into JMX");
    assert!(!out.jmx.contains("SENSITIVE"), "secret text leaked into JMX");
    let props = out.secrets_properties.as_deref().expect("secrets properties");
    assert!(props.contains("CustomSecretPrefix-SENSITIVE"), "prefix must be resolved into secrets.properties");
}

#[test]
fn load_012_query_api_key_with_redirects_and_oversized_mix_weights_are_refused() {
    // Query API key on a redirect-following request is refused because JMeter
    // does not reapply query auth on same-origin redirect hops.
    let mut spec = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    spec.auth = AuthConfig::ApiKey { name: "api_key".into(), value: SensitiveValue::template("k"), location: KeyLocation::Query };
    spec.settings.redirects = Some(RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: true });
    spec.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id, mut c) = step(spec);
    with_tls_profile(&mut c, false);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id, c, "qauth")], None)),
        ["redirect_destination_policy", "redirect_query_auth"]
    );

    // Same query API key with follow=false exports cleanly.
    let mut no_follow = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    no_follow.auth = AuthConfig::ApiKey { name: "api_key".into(), value: SensitiveValue::template("k"), location: KeyLocation::Query };
    no_follow.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_nf, c_nf) = step(no_follow);
    assert!(Fx::new(iterations(1, 1), vec![(id_nf, c_nf, "qauth-nf")], None).export(&ExportOptions::default()).is_ok());

    // Inherited workspace/folder query API key is also refused when redirects are followed.
    let mut inherited = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    inherited.auth = AuthConfig::Inherit;
    inherited.settings.redirects = Some(RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: true });
    inherited.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id_inh, mut c_inh) = step(inherited);
    c_inh.auth_layers.insert(
        0,
        (
            "workspace".into(),
            AuthConfig::ApiKey { name: "api_key".into(), value: SensitiveValue::template("k"), location: KeyLocation::Query },
        ),
    );
    with_tls_profile(&mut c_inh, false);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_inh, c_inh, "qauth-inh")], None)),
        ["redirect_destination_policy", "redirect_query_auth"]
    );

    // Explicit Host and Mcp-Session-Id headers are stripped by Anvil on redirect hops
    // (Host on every hop, Mcp-Session-Id on cross-origin hops even with credential forwarding).
    let mut host_redir = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    host_redir.headers.push(KeyValue::new("Host", "api.example.test:8080"));
    host_redir.settings.redirects = Some(RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: true });
    host_redir.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id_host, mut c_host) = step(host_redir);
    with_tls_profile(&mut c_host, false);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_host, c_host, "host-redir")], None)),
        ["redirect_destination_policy", "redirect_host_header"]
    );

    // Even with redirects disabled, an explicit Host that HttpClient 4 would
    // rewrite (portless on non-default port, explicit default port, or templated)
    // is refused, while Host matching HC4's wire form exports cleanly.
    let mut host_portless = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    host_portless.headers.push(KeyValue::new("Host", "api.example.test"));
    host_portless.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_hp, c_hp) = step(host_portless);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_hp, c_hp, "host-portless")], None)), ["host_header"]);

    let mut host_default_port = RequestSpec::http("GET", "http://127.0.0.1:80/items");
    host_default_port.headers.push(KeyValue::new("Host", "api.example.test:80"));
    host_default_port.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_hdp, c_hdp) = step(host_default_port);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_hdp, c_hdp, "host-defport")], None)), ["host_header"]);

    let mut host_tmpl = RequestSpec::http("GET", "http://127.0.0.1:80/items");
    host_tmpl.headers.push(KeyValue::new("Host", "t-{{anvil.iteration}}.example.test"));
    host_tmpl.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ht, c_ht) = step(host_tmpl);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_ht, c_ht, "host-tmpl")], None)), ["host_header"]);

    let mut host_ok_nondef = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    host_ok_nondef.headers.push(KeyValue::new("Host", "api.example.test:8080"));
    host_ok_nondef.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_hok1, c_hok1) = step(host_ok_nondef);
    assert!(Fx::new(iterations(1, 1), vec![(id_hok1, c_hok1, "host-ok1")], None).export(&ExportOptions::default()).is_ok());

    let mut host_ok_def = RequestSpec::http("GET", "http://127.0.0.1:80/items");
    host_ok_def.headers.push(KeyValue::new("Host", "api.example.test"));
    host_ok_def.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_hok2, c_hok2) = step(host_ok_def);
    assert!(Fx::new(iterations(1, 1), vec![(id_hok2, c_hok2, "host-ok2")], None).export(&ExportOptions::default()).is_ok());

    let mut mcp_redir = RequestSpec::http("GET", "http://127.0.0.1:8080/mcp");
    mcp_redir.headers.push(KeyValue::new("Mcp-Session-Id", "sess-123"));
    mcp_redir.settings.redirects = Some(RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: true });
    mcp_redir.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id_mcp, mut c_mcp) = step(mcp_redir);
    with_tls_profile(&mut c_mcp, false);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_mcp, c_mcp, "mcp-redir")], None)),
        ["redirect_destination_policy", "redirect_mcp_session"]
    );

    // Basic auth with redirects followed is refused because JMeter scopes AuthManager
    // to the initial origin rather than matching Anvil's cross-origin/sticky stripping rules.
    let mut basic_redir = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    basic_redir.auth = AuthConfig::Basic { username: "ann".into(), password: SensitiveValue::template("pw") };
    basic_redir.settings.redirects = Some(RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: true });
    basic_redir.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id_basic, mut c_basic) = step(basic_redir);
    with_tls_profile(&mut c_basic, false);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_basic, c_basic, "basic-redir")], None)),
        ["redirect_destination_policy", "redirect_basic_auth"]
    );

    // Explicit Content-Length is discarded by JMeter's HttpClient 4 sampler even with redirects off.
    let mut cl_no_redir = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    cl_no_redir.headers.push(KeyValue::new("Content-Length", "0"));
    cl_no_redir.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_cl, c_cl) = step(cl_no_redir);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_cl, c_cl, "cl")], None)), ["content_length_header"]);

    let mut ct_redir = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    ct_redir.headers.push(KeyValue::new("Content-Type", "application/json"));
    ct_redir.settings.redirects = Some(RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: true });
    ct_redir.settings.http_version = Some(HttpVersionPolicy::Http1Only);
    let (id_ct, mut c_ct) = step(ct_redir);
    with_tls_profile(&mut c_ct, false);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_ct, c_ct, "ct-redir")], None)),
        ["redirect_destination_policy", "redirect_content_type"]
    );

    // Redirect-following is refused even on a clean GET with unverified TLS
    // because JMeter cannot enforce Anvil's per-hop destination network-zone policy;
    // with redirects off, the 3xx-without-Location difference is still reported.
    let mut ok_no_redir = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    ok_no_redir.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ok, c_ok) = step(ok_no_redir);
    let exported_no_redir =
        Fx::new(iterations(1, 1), vec![(id_ok, c_ok, "ok-no-redir")], None).export(&ExportOptions::default()).expect("exported");
    assert!(
        exported_no_redir.report.differences.iter().any(|d| d.contains("Redirect responses without Location")),
        "{:?}",
        exported_no_redir.report.differences
    );

    // Basic auth replaces any explicit Authorization header in Anvil (even a
    // mixed-template stale value like `stale-{{anvil.iteration}}`); export must
    // neither refuse with `secret_mixed` nor emit an Authorization HeaderManager entry.
    let mut basic_override = RequestSpec::http("GET", "http://127.0.0.1:8080/auth/basic");
    basic_override.auth = AuthConfig::Basic { username: "ann".into(), password: SensitiveValue::template("pw") };
    basic_override.headers.push(KeyValue::new("Authorization", "stale-{{anvil.iteration}}"));
    basic_override.headers.push(KeyValue::new("X-Keep", "yes"));
    basic_override.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bo, c_bo) = step(basic_override);
    let out_bo =
        Fx::new(iterations(1, 1), vec![(id_bo, c_bo, "basic-override")], None).export(&ExportOptions::default()).expect("exported");
    let doc_bo = Doc::parse(&out_bo.jmx);
    let emitted_header_names: Vec<String> = doc_bo
        .all("elementProp")
        .into_iter()
        .filter(|n| n.attribute("elementType") == Some("Header"))
        .map(|n| doc_bo.prop(n, "Header.name"))
        .collect();
    assert!(
        !emitted_header_names.iter().any(|h| h.eq_ignore_ascii_case("authorization")),
        "overridden Authorization header must not appear in HeaderManager: {emitted_header_names:?}"
    );
    assert!(emitted_header_names.iter().any(|h| h == "X-Keep"));
    assert!(out_bo.jmx.contains("AuthManager"));

    // CSVDataSet is scoped inside each load ThreadGroup (not at TestPlan or
    // SetupThreadGroup scope) so the secrets check never consumes dataset row 0.
    let ds = dataset("item\nfirst\nsecond\n");
    let mut ds_sec = RequestSpec::http("GET", "http://127.0.0.1:8080/items/{{item}}");
    ds_sec.auth = AuthConfig::Bearer { token: SensitiveValue::template("tok"), prefix: "Bearer".into() };
    ds_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ds, c_ds) = step(ds_sec);
    let out_ds = Fx::new(iterations(1, 1), vec![(id_ds, c_ds, "ds-sec")], Some(ds)).export(&ExportOptions::default()).expect("exported");
    let doc_ds = Doc::parse(&out_ds.jmx);
    assert!(doc_ds.all("SetupThreadGroup").len() == 1, "secrets check SetupThreadGroup present");
    let csv_node = doc_ds.first("CSVDataSet");
    // In JMX XML, a child of ThreadGroup sits inside the <hashTree> that immediately
    // follows <ThreadGroup> (whose parent <hashTree> holds ThreadGroup and SetupThreadGroup).
    let csv_parent_prev_tag = csv_node.parent().and_then(|ht| ht.prev_sibling_element()).map(|el| el.tag_name().name().to_string());
    assert_eq!(
        csv_parent_prev_tag.as_deref(),
        Some("ThreadGroup"),
        "CSVDataSet must be scoped inside load ThreadGroup, not TestPlan or SetupThreadGroup"
    );

    // JSONPath extraction with a semicolon is refused because JMeter's JSONPostProcessor
    // splits jsonPathExprs on ';'.
    let mut semi_jp = RequestSpec::http("GET", "http://127.0.0.1:8080/data");
    semi_jp.extractions.push(Extraction {
        variable: "val".into(),
        source: ExtractionSource::JsonPath { path: "$['a;b']".into() },
        sensitive: false,
    });
    let (id_jp, c_jp) = step(semi_jp);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_jp, c_jp, "semi-jp")], None)), ["extraction"]);

    // Large u64 weighted-mix seed is formatted as a signed Java long so JMeter
    // preserves the bit pattern instead of falling back to an unseeded RNG.
    let mut s1 = RequestSpec::http("GET", "http://127.0.0.1:8080/a");
    s1.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let mut s2 = RequestSpec::http("GET", "http://127.0.0.1:8080/b");
    s2.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (ids1, cs1) = step(s1);
    let (ids2, cs2) = step(s2);
    let mut fx_seed = Fx::new(iterations(2, 1), vec![(ids1, cs1, "a"), (ids2, cs2, "b")], None);
    fx_seed.plan.chain.clear();
    fx_seed.plan.mix = vec![WeightedStep { request_id: ids1, weight: 1 }, WeightedStep { request_id: ids2, weight: 1 }];
    fx_seed.plan.seed = u64::MAX;
    let out_seed = fx_seed.export(&ExportOptions::default()).expect("exported");
    let doc_seed = Doc::parse(&out_seed.jmx);
    assert_eq!(doc_seed.prop(doc_seed.first("RandomVariableConfig"), "randomSeed"), "-1");

    // Weighted mix whose total weight exceeds i32::MAX (JMeter RandomVariableConfig limit) is refused.
    let mut a = RequestSpec::http("GET", "http://127.0.0.1:8080/a");
    a.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let mut b = RequestSpec::http("GET", "http://127.0.0.1:8080/b");
    b.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (ida, ca) = step(a);
    let (idb, cb) = step(b);
    let mut fx = Fx::new(iterations(1, 1), vec![(ida, ca, "a"), (idb, cb, "b")], None);
    fx.plan.chain.clear();
    fx.plan.mix = vec![
        anvil_domain::load::WeightedStep { request_id: ida, weight: i32::MAX as u32 },
        anvil_domain::load::WeightedStep { request_id: idb, weight: 1 },
    ];
    assert_eq!(export_codes(&fx), ["mix_weight_range"]);

    // Cross-request secret variable isolation: step 0 overrides workspace `token`
    // in a folder layer; step 1 uses workspace `token`. Both properties must
    // resolve to their own layer's value (never shadowed by step 0's folder).
    let mut st0 = RequestSpec::http("GET", "http://127.0.0.1:8080/step0");
    st0.headers.push(KeyValue::new("X-Token", "{{token}}"));
    st0.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_st0, mut c_st0) = step(st0);
    c_st0.var_layers.push(layer("workspace", &[("token", "workspace-SECRET-val", true)]));
    c_st0.var_layers.push(layer("folder", &[("token", "folder-OVERRIDE-val", true)]));

    let mut st1 = RequestSpec::http("GET", "http://127.0.0.1:8080/step1");
    st1.headers.push(KeyValue::new("X-Token", "{{token}}"));
    st1.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_st1, mut c_st1) = step(st1);
    c_st1.var_layers.push(layer("workspace", &[("token", "workspace-SECRET-val", true)]));

    let out_iso = Fx::new(iterations(1, 1), vec![(id_st0, c_st0, "step0"), (id_st1, c_st1, "step1")], None)
        .export(&ExportOptions { include_secrets: true, ..ExportOptions::default() })
        .expect("exported");
    let props_iso = out_iso.secrets_properties.as_deref().expect("secrets written");
    assert!(props_iso.contains("=folder-OVERRIDE-val\n"), "step 0 folder override missing");
    assert!(props_iso.contains("=workspace-SECRET-val\n"), "step 1 workspace secret overwritten by step 0 folder");
    assert_eq!(out_iso.report.secret_properties.len(), 2, "distinct secret properties required");

    // Templated header name resolving to `Authorization` is overridden by Basic/Bearer auth.
    let mut tmpl_auth_hdr = RequestSpec::http("GET", "http://127.0.0.1:8080/auth/tmpl");
    tmpl_auth_hdr.auth = AuthConfig::Bearer { token: SensitiveValue::template("tok"), prefix: "Bearer".into() };
    tmpl_auth_hdr.headers.push(KeyValue::new("{{hdr_name}}", "stale-{{anvil.iteration}}"));
    tmpl_auth_hdr.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_tah, mut c_tah) = step(tmpl_auth_hdr);
    c_tah.var_layers.push(layer("workspace", &[("hdr_name", "Authorization", false)]));
    assert!(
        Fx::new(iterations(1, 1), vec![(id_tah, c_tah, "tmpl-auth")], None).export(&ExportOptions::default()).is_ok(),
        "templated header resolving to Authorization must not trigger secret_mixed when overridden by Bearer auth"
    );

    // CounterConfig and RandomVariableConfig stay out of SetupThreadGroup:
    // - single load group: scoped inside the load ThreadGroup with start 0;
    // - multi-stage closed workload with secrets: TestPlan CounterConfig starts at -1
    //   so SetupThreadGroup consumes -1 and load traffic starts at 0.
    let mut iter_sec = RequestSpec::http("GET", "http://127.0.0.1:8080/i/{{anvil.iteration}}");
    iter_sec.auth = AuthConfig::Bearer { token: SensitiveValue::template("tok"), prefix: "Bearer".into() };
    iter_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_is, c_is) = step(iter_sec.clone());
    let out_single_iter =
        Fx::new(iterations(2, 1), vec![(id_is, c_is.clone(), "iter-sec")], None).export(&ExportOptions::default()).expect("exported");
    let doc_single = Doc::parse(&out_single_iter.jmx);
    let counter_single = doc_single.first("CounterConfig");
    assert_eq!(doc_single.prop(counter_single, "CounterConfig.start"), "0");
    let counter_parent_tag = counter_single.parent().and_then(|ht| ht.prev_sibling_element()).map(|el| el.tag_name().name().to_string());
    assert_eq!(counter_parent_tag.as_deref(), Some("ThreadGroup"), "single-group CounterConfig must live inside ThreadGroup");

    let multi_closed = Workload::ClosedVirtualUsers {
        stages: vec![Stage { duration_secs: 0, target: 1 }, Stage { duration_secs: 2, target: 3 }],
        think_time_ms: 0,
    };
    let out_multi_iter = Fx::new(multi_closed, vec![(id_is, c_is, "iter-sec")], None).export(&ExportOptions::default()).expect("exported");
    let doc_multi = Doc::parse(&out_multi_iter.jmx);
    assert_eq!(doc_multi.prop(doc_multi.first("CounterConfig"), "CounterConfig.start"), "-1");

    // Open workload whose stages round down to 0 arrivals in JMeter (e.g., 0 -> 1 over 1 s = 0.5 -> 0) is refused.
    let mut open_zero_req = RequestSpec::http("GET", "http://127.0.0.1:8080/open");
    open_zero_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    open_zero_req.settings.cookies = Some(false);
    let (id_oz, c_oz) = step(open_zero_req);
    let mut fx_oz = Fx::new(
        Workload::OpenArrivalRate { stages: vec![Stage { duration_secs: 1, target: 1 }], max_in_flight: 10 },
        vec![(id_oz, c_oz, "open-zero")],
        None,
    );
    fx_oz.plan.connection_mode = ConnectionMode::Fresh;
    assert_eq!(export_codes(&fx_oz), ["workload"]);

    // Unspecified/reserved IP literal is refused with `destination_policy`, and
    // ordinary exports note that JMeter resolves DNS without Anvil's destination-zone checks.
    let mut unspec_req = RequestSpec::http("GET", "http://0.0.0.0:8080/items");
    unspec_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_unspec, c_unspec) = step(unspec_req);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_unspec, c_unspec, "unspec")], None)), ["destination_policy"]);
    assert!(
        exported_no_redir.report.differences.iter().any(|d| d.contains("Destination policy")),
        "{:?}",
        exported_no_redir.report.differences
    );

    // Non-canonical Host port (leading zero) and explicit Transfer-Encoding are refused.
    let mut host_zero_port = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    host_zero_port.headers.push(KeyValue::new("Host", "api.example.test:08080"));
    host_zero_port.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_hzp, c_hzp) = step(host_zero_port);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_hzp, c_hzp, "host-08080")], None)), ["host_header"]);

    let mut te_req = RequestSpec::http("POST", "http://127.0.0.1:8080/items");
    te_req.headers.push(KeyValue::new("Transfer-Encoding", "chunked"));
    te_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_te, c_te) = step(te_req);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_te, c_te, "te")], None)), ["transfer_encoding_header"]);

    // Mixed template secret variable (`prefix-{{suffix}}`) must expand through
    // native variable resolution rather than writing raw `{{suffix}}` into secrets.properties.
    let mut mixed_sec = RequestSpec::http("GET", "http://127.0.0.1:8080/sec");
    mixed_sec.headers.push(KeyValue::new("X-Api-Key", "{{token}}"));
    mixed_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ms, mut c_ms) = step(mixed_sec);
    c_ms.var_layers.push(layer("workspace", &[("suffix", "resolved-tail", false), ("token", "prefix-{{suffix}}", true)]));
    let out_ms = Fx::new(iterations(1, 1), vec![(id_ms, c_ms, "mixed-sec")], None)
        .export(&ExportOptions { include_secrets: true, ..ExportOptions::default() })
        .expect("exported");
    let props_ms = out_ms.secrets_properties.as_deref().expect("secrets written");
    assert!(props_ms.contains("=prefix-resolved-tail\n"), "mixed secret variable must expand recursively");
    assert!(!props_ms.contains("{{suffix}}"), "unresolved template leaked into secrets.properties");

    // Secret variable depending on a per-iteration value is refused with `secret_mixed`.
    let mut dyn_sec = RequestSpec::http("GET", "http://127.0.0.1:8080/sec");
    dyn_sec.headers.push(KeyValue::new("X-Api-Key", "{{token}}"));
    dyn_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_dsec, mut c_dsec) = step(dyn_sec);
    c_dsec.var_layers.push(layer("workspace", &[("token", "prefix-{{anvil.iteration}}", true)]));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_dsec, c_dsec, "dyn-sec")], None)), ["secret_mixed"]);

    // Closed workload that holds 0 VUs until the very end produces 0 thread groups and is refused.
    let mut zc_req = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    zc_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_zc, c_zc) = step(zc_req);
    let zero_closed = Workload::ClosedVirtualUsers {
        stages: vec![Stage { duration_secs: 1, target: 0 }, Stage { duration_secs: 0, target: 1 }],
        think_time_ms: 0,
    };
    assert_eq!(export_codes(&Fx::new(zero_closed, vec![(id_zc, c_zc, "zero-closed")], None)), ["workload"]);

    // `decompress = false` is refused even without an explicit Accept-Encoding header.
    let mut decomp_req = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    decomp_req.settings.decompress = Some(false);
    decomp_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_dc, c_dc) = step(decomp_req);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_dc, c_dc, "no-decompress")], None)), ["accept_encoding"]);

    // Nested secret variable referencing another secret variable with `{{$uuid}}` is refused (`secret_mixed`).
    let mut nested_sec = RequestSpec::http("GET", "http://127.0.0.1:8080/sec");
    nested_sec.headers.push(KeyValue::new("X-Api-Key", "{{outer}}"));
    nested_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ns, mut c_ns) = step(nested_sec);
    c_ns.var_layers.push(layer("workspace", &[("inner", "tok-{{$uuid}}", true), ("outer", "{{inner}}", true)]));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_ns, c_ns, "nested-sec")], None)), ["secret_mixed"]);

    // Whole-field credential template referencing a secret variable with `{{$uuid}}` is refused (`secret_mixed`).
    let mut tmpl_sec = RequestSpec::http("GET", "http://127.0.0.1:8080/sec");
    tmpl_sec.auth = AuthConfig::Bearer { token: SensitiveValue::template("prefix-{{inner}}"), prefix: "Bearer".into() };
    tmpl_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ts, mut c_ts) = step(tmpl_sec);
    c_ts.var_layers.push(layer("workspace", &[("inner", "dyn-{{$uuid}}", true)]));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_ts, c_ts, "tmpl-sec")], None)), ["secret_mixed"]);

    // Uneven iterations + dataset places CSVDataSet inside a 1-loop LoopController
    // underneath the IfController gate so discarded iterations never advance the CSV cursor,
    // and prefixes leading-space dataset filenames with `./` so JMeter `.trim()` preserves them.
    let mut gated_ds_req = RequestSpec::http("GET", "http://127.0.0.1:8080/u/{{user}}");
    gated_ds_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_gd, c_gd) = step(gated_ds_req);
    let out_gd = Fx::new(iterations(5, 3), vec![(id_gd, c_gd, "gated-ds")], Some(dataset("user\nalice\nbob\n")))
        .export(&ExportOptions { include_secrets: false, dataset_file: " report.dataset.csv".into() })
        .expect("exported");
    let doc_gd = Doc::parse(&out_gd.jmx);
    let csv_gd = doc_gd.first("CSVDataSet");
    assert_eq!(doc_gd.prop(csv_gd, "filename"), "./ report.dataset.csv");
    let csv_gd_parent = csv_gd.parent().and_then(|ht| ht.prev_sibling_element()).expect("gated LoopController");
    assert_eq!(csv_gd_parent.tag_name().name(), "LoopController", "gated CSVDataSet must live inside the gated 1-loop LoopController");
    assert_eq!(doc_gd.prop(csv_gd_parent, "LoopController.continue_forever"), "true");
    assert_eq!(doc_gd.prop(csv_gd_parent, "LoopController.loops"), "1");

    // Default jmeter_properties explicitly disable response/header/samplerData/on_error/sample_variables capture.
    for prop in [
        "jmeter.save.saveservice.response_data",
        "jmeter.save.saveservice.response_data.on_error",
        "jmeter.save.saveservice.samplerData",
        "jmeter.save.saveservice.requestHeaders",
        "jmeter.save.saveservice.responseHeaders",
    ] {
        assert!(
            out_gd.report.jmeter_properties.iter().any(|(k, v)| k == prop && v == "false"),
            "missing default capture-disable property {prop}=false: {:?}",
            out_gd.report.jmeter_properties
        );
    }
    assert!(
        out_gd.report.jmeter_properties.iter().any(|(k, v)| k == "sample_variables" && v.is_empty()),
        "missing default sample_variables= clearing property: {:?}",
        out_gd.report.jmeter_properties
    );

    // $randomInt upper bound i64::MAX overflows JMeter's __Random (max + 1) and must be refused.
    let mut rmax_req = RequestSpec::http("GET", "http://example.test/{{$randomInt 0 9223372036854775807}}");
    rmax_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_rmax, c_rmax) = step(rmax_req);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_rmax, c_rmax, "rmax")], None)), ["dynamic_helper"]);

    // Repeated request ID in a chain: one extraction-bearing context used twice in the chain.
    // Step 0 sees static `tok` and extracts `tok`; step 1 sees extracted `tok` through non-literal
    // secret `wrap = "{{tok}}"` and must be refused as `secret_mixed` rather than reusing step 0's key.
    let mut rep_req = RequestSpec::http("GET", "http://example.test/items");
    rep_req.headers.push(KeyValue::new("X-Api-Key", "prefix-{{wrap}}"));
    rep_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    rep_req.extractions.push(Extraction {
        variable: "tok".into(),
        source: ExtractionSource::Header { name: "X-Next-Token".into() },
        sensitive: false,
    });
    let (shared_id, mut c_rep) = step(rep_req);
    c_rep.var_layers.push(layer("env", &[("tok", "initial-static", false), ("wrap", "{{tok}}", true)]));
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(shared_id, c_rep.clone(), "rep-0"), (shared_id, c_rep, "rep-1")], None)),
        ["secret_mixed"]
    );

    // Dynamic query/form field names conservatively protect literal values as secret properties,
    // and dynamic raw URL query names with literal values are refused as `url_credential`.
    let mut dyn_param = RequestSpec::http("GET", "http://example.test/search");
    dyn_param.params.push(KeyValue::new("{{key_name}}", "top-secret-literal"));
    dyn_param.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_dp, c_dp) = step(dyn_param);
    let out_dp = Fx::new(iterations(1, 1), vec![(id_dp, c_dp, "dyn-param")], Some(dataset("key_name\napi_key\n")))
        .export(&ExportOptions::default())
        .expect("dynamic param name protects literal value as property");
    assert!(!out_dp.jmx.contains("top-secret-literal"), "literal value under dynamic query name must not appear in JMX");
    assert_eq!(out_dp.report.secret_properties.len(), 1);

    let mut dyn_raw_q = RequestSpec::http("GET", "http://example.test/search?{{key_name}}=top-secret-literal");
    dyn_raw_q.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_dq, c_dq) = step(dyn_raw_q);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_dq, c_dq, "dyn-raw-q")], Some(dataset("key_name\napi_key\n")))),
        ["url_credential"]
    );

    // Paths containing empty segments (`//`) are sent verbatim by Anvil but normalized by
    // JMeter's HttpClient 4 sampler, so export refuses them with `url_path` — for static
    // paths, dataset rows, secret-backed path segments, and unverifiable runtime values.
    let mut dbl_slash = RequestSpec::http("GET", "http://example.test/a//b");
    dbl_slash.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ds, c_ds) = step(dbl_slash);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_ds, c_ds, "dbl-slash")], None)), ["url_path"]);

    let mut ds_path = RequestSpec::http("GET", "http://example.test/items/{{seg}}/detail");
    ds_path.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_dsp, c_dsp) = step(ds_path);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_dsp, c_dsp.clone(), "ds-empty")], Some(dataset("seg\nok\n\"\"\n")))),
        ["url_path"]
    );
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_dsp, c_dsp.clone(), "ds-dbl")], Some(dataset("seg\nx//y\n")))),
        ["url_path"]
    );
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_dsp, c_dsp.clone(), "ds-query")], Some(dataset("seg\na?x=1\n")))),
        ["url_path"]
    );
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_dsp, c_dsp, "ds-frag")], Some(dataset("seg\na#b\n")))), ["url_path"]);

    let mut sec_path = RequestSpec::http("GET", "http://example.test/items/{{sec_seg}}/detail");
    sec_path.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_sp, mut c_sp) = step(sec_path.clone());
    c_sp.var_layers.push(layer("env", &[("sec_seg", "", true)]));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_sp, c_sp, "sec-empty")], None)), ["url_path"]);
    let (id_spq, mut c_spq) = step(sec_path.clone());
    c_spq.var_layers.push(layer("env", &[("sec_seg", "a?x=1", true)]));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_spq, c_spq, "sec-query")], None)), ["url_path"]);
    let (id_spf, mut c_spf) = step(sec_path);
    c_spf.var_layers.push(layer("env", &[("sec_seg", "a#b", true)]));
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_spf, c_spf, "sec-frag")], None)), ["url_path"]);

    // DELETE with a nonempty body is supported by JMeter 5.6.3's HttpDelete
    // (which extends HttpEntityEnclosingRequestBase), while GET with a body is refused.
    let mut del_body = RequestSpec::http("DELETE", "http://example.test/items/1");
    del_body.body = Body::Raw { text: "payload".into(), content_type: Some("text/plain".into()) };
    del_body.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_db, c_db) = step(del_body);
    assert!(Fx::new(iterations(1, 1), vec![(id_db, c_db, "del-body")], None).export(&ExportOptions::default()).is_ok());
    let mut get_body = RequestSpec::http("GET", "http://example.test/items/1");
    get_body.body = Body::Raw { text: "payload".into(), content_type: Some("text/plain".into()) };
    get_body.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_gb, c_gb) = step(get_body);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_gb, c_gb, "get-body")], None)), ["body"]);

    // Cookie API keys follow RFC 6265 validation just like `anvil-auth` and refuse
    // invalid names, invalid static/secret values, and dynamic values.
    let mut bad_ck_name = RequestSpec::http("GET", "http://example.test/items");
    bad_ck_name.auth =
        AuthConfig::ApiKey { name: "bad;name".into(), value: SensitiveValue::template("okval"), location: KeyLocation::Cookie };
    bad_ck_name.settings.cookies = Some(false);
    bad_ck_name.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bcn, c_bcn) = step(bad_ck_name);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_bcn, c_bcn, "bad-ck-name")], None)), ["auth"]);

    let mut bad_ck_val = RequestSpec::http("GET", "http://example.test/items");
    bad_ck_val.auth =
        AuthConfig::ApiKey { name: "sid".into(), value: SensitiveValue::template("ok;injected=1"), location: KeyLocation::Cookie };
    bad_ck_val.settings.cookies = Some(false);
    bad_ck_val.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bcv, c_bcv) = step(bad_ck_val);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_bcv, c_bcv, "bad-ck-val")], None)), ["auth"]);

    let mut dyn_ck_val = RequestSpec::http("GET", "http://example.test/items");
    dyn_ck_val.auth = AuthConfig::ApiKey { name: "sid".into(), value: SensitiveValue::template("{{tok}}"), location: KeyLocation::Cookie };
    dyn_ck_val.settings.cookies = Some(false);
    dyn_ck_val.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_dcv, c_dcv) = step(dyn_ck_val);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_dcv, c_dcv, "dyn-ck-val")], Some(dataset("tok\nabc\n")))), ["auth"]);

    // Header API key names and locally known values follow native `http::HeaderName`
    // and `http::HeaderValue` validation without leaking credential values in diagnostics.
    let mut bad_hdr_key = RequestSpec::http("GET", "http://example.test/items");
    bad_hdr_key.auth =
        AuthConfig::ApiKey { name: "X Key".into(), value: SensitiveValue::template("secret"), location: KeyLocation::Header };
    bad_hdr_key.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bhk, c_bhk) = step(bad_hdr_key);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_bhk, c_bhk, "bad-hdr-key")], None)), ["auth"]);

    let mut long_hdr_key = RequestSpec::http("GET", "http://example.test/items");
    long_hdr_key.auth =
        AuthConfig::ApiKey { name: "X".repeat(65_536), value: SensitiveValue::template("secret"), location: KeyLocation::Header };
    long_hdr_key.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_lhk, c_lhk) = step(long_hdr_key);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_lhk, c_lhk, "long-hdr-key")], None)), ["auth"]);

    let mut bad_hdr_val = RequestSpec::http("GET", "http://example.test/items");
    bad_hdr_val.auth = AuthConfig::ApiKey {
        name: "X-Api-Key".into(),
        value: SensitiveValue::template("top-secret-token\r\nInjected: 1"),
        location: KeyLocation::Header,
    };
    bad_hdr_val.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bhv, c_bhv) = step(bad_hdr_val);
    let fx_bhv = Fx::new(iterations(1, 1), vec![(id_bhv, c_bhv, "bad-hdr-val")], None);
    let err_bhv = refused(fx_bhv.export(&ExportOptions::default()));
    assert_eq!(err_bhv.reasons.iter().map(|r| r.code).collect::<Vec<_>>(), ["auth"]);
    assert!(
        err_bhv.reasons.iter().all(|r| !r.message.contains("top-secret-token")),
        "header API key value must never appear in diagnostics: {:?}",
        err_bhv.reasons
    );

    // Non-ASCII header API key values are refused without leaking the credential
    // because JMeter's HttpClient 4 serializer would alter them on the wire.
    let mut non_ascii_hdr = RequestSpec::http("GET", "http://example.test/items");
    non_ascii_hdr.auth =
        AuthConfig::ApiKey { name: "X-Api-Key".into(), value: SensitiveValue::template("secret-tökén"), location: KeyLocation::Header };
    non_ascii_hdr.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_nah, c_nah) = step(non_ascii_hdr);
    let fx_nah = Fx::new(iterations(1, 1), vec![(id_nah, c_nah, "non-ascii-hdr")], None);
    let err_nah = refused(fx_nah.export(&ExportOptions::default()));
    assert_eq!(err_nah.reasons.iter().map(|r| r.code).collect::<Vec<_>>(), ["auth"]);
    assert!(
        err_nah.reasons.iter().all(|r| !r.message.contains("tökén")),
        "non-ASCII header API key value must never appear in diagnostics: {:?}",
        err_nah.reasons
    );

    // Runtime markers must not suppress validation of adjacent literal fragments
    // or dataset cells in the same header API key value.
    let mut runtime_lit_hdr = RequestSpec::http("GET", "http://example.test/items");
    runtime_lit_hdr.auth =
        AuthConfig::ApiKey { name: "X-Api-Key".into(), value: SensitiveValue::template("{{$guid}}\r\n"), location: KeyLocation::Header };
    runtime_lit_hdr.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_rlh, c_rlh) = step(runtime_lit_hdr);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_rlh, c_rlh, "runtime-lit-hdr")], None)), ["auth"]);

    let mut ds_non_ascii_hdr = RequestSpec::http("GET", "http://example.test/items");
    ds_non_ascii_hdr.auth =
        AuthConfig::ApiKey { name: "X-Api-Key".into(), value: SensitiveValue::template("{{tok}}"), location: KeyLocation::Header };
    ds_non_ascii_hdr.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_dnh, c_dnh) = step(ds_non_ascii_hdr);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_dnh, c_dnh, "ds-non-ascii-hdr")], Some(dataset("tok\ncafé\n")))), ["auth"]);

    // Configured headers and Bearer auth apply the same ASCII wire-value check
    // (including dataset-backed cells).
    let mut cfg_ds_hdr = RequestSpec::http("GET", "http://example.test/items");
    cfg_ds_hdr.headers.push(KeyValue::new("X-Tenant", "{{tok}}"));
    let (id_cdh, c_cdh) = step(cfg_ds_hdr);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_cdh, c_cdh, "cfg-ds-hdr")], Some(dataset("tok\ncafé\n")))), ["header"]);

    let mut bearer_non_ascii = RequestSpec::http("GET", "http://example.test/items");
    bearer_non_ascii.auth = AuthConfig::Bearer { token: SensitiveValue::template("{{tok}}"), prefix: "Bearer".into() };
    bearer_non_ascii.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bna, c_bna) = step(bearer_non_ascii);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_bna, c_bna, "bearer-ds-hdr")], Some(dataset("tok\ncafé\n")))), ["auth"]);

    // A whole-field template (and a secret variable chain) mixing a deferred
    // vault secret with an invalid literal fragment is still refused without
    // touching the vault or leaking the credential text.
    struct DeferredVault(anvil_domain::secret::SecretRef);
    impl anvil_engine::context::SecretResolver for DeferredVault {
        fn validate_context(&self) -> Result<(), String> {
            Ok(())
        }
        fn variable_secret(&self, layer: usize, variable: usize) -> Option<anvil_domain::secret::SecretRef> {
            ((layer, variable) == (0, 0)).then(|| self.0.clone())
        }
        fn resolve(&self, _reference: &anvil_domain::secret::SecretRef) -> Result<zeroize::Zeroizing<String>, String> {
            panic!("vault must not be read when include_secrets is false")
        }
    }
    let mut deferred_vault_hdr = RequestSpec::http("GET", "http://example.test/items");
    deferred_vault_hdr.auth = AuthConfig::ApiKey {
        name: "X-Api-Key".into(),
        value: SensitiveValue::template("{{vault_tok}}\r\nInjected: 1"),
        location: KeyLocation::Header,
    };
    deferred_vault_hdr.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_dvh, mut c_dvh) = step(deferred_vault_hdr);
    c_dvh.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "vault_tok".into(),
            value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
            secret: true,
            literal: false,
        }],
    }];
    c_dvh.secrets =
        std::sync::Arc::new(DeferredVault(anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "api-vault".into() }));
    let fx_dvh = Fx::new(iterations(1, 1), vec![(id_dvh, c_dvh, "deferred-vault-hdr")], None);
    let err_dvh = refused(fx_dvh.export(&ExportOptions { include_secrets: false, ..ExportOptions::default() }));
    assert_eq!(err_dvh.reasons.iter().map(|r| r.code).collect::<Vec<_>>(), ["auth"]);
    assert!(
        err_dvh.reasons.iter().all(|r| !r.message.contains("Injected")),
        "header API key fragment must never appear in diagnostics: {:?}",
        err_dvh.reasons
    );

    // Same check when the header API key references a secret variable whose
    // own template combines a deferred vault variable with an invalid fragment.
    let mut chained_vault_hdr = RequestSpec::http("GET", "http://example.test/items");
    chained_vault_hdr.auth =
        AuthConfig::ApiKey { name: "X-Api-Key".into(), value: SensitiveValue::template("{{outer_tok}}"), location: KeyLocation::Header };
    chained_vault_hdr.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_cvh, mut c_cvh) = step(chained_vault_hdr);
    c_cvh.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry {
                name: "vault_tok".into(),
                value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
                secret: true,
                literal: false,
            },
            anvil_engine::vars::VarEntry {
                name: "outer_tok".into(),
                value: "{{vault_tok}}\r\nInjected: 2".into(),
                secret: true,
                literal: false,
            },
        ],
    }];
    c_cvh.secrets =
        std::sync::Arc::new(DeferredVault(anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "api-vault".into() }));
    let fx_cvh = Fx::new(iterations(1, 1), vec![(id_cvh, c_cvh, "chained-vault-hdr")], None);
    let err_cvh = refused(fx_cvh.export(&ExportOptions { include_secrets: false, ..ExportOptions::default() }));
    assert_eq!(err_cvh.reasons.iter().map(|r| r.code).collect::<Vec<_>>(), ["auth"]);
    assert!(
        err_cvh.reasons.iter().all(|r| !r.message.contains("Injected")),
        "chained secret variable fragment must never appear in diagnostics: {:?}",
        err_cvh.reasons
    );

    // With `include_secrets: true`, a collapsed header template referencing a
    // vault secret whose resolved value is invalid is refused with a single
    // `auth` reason (without leaking the secret).
    struct BadResolvedVault(anvil_domain::secret::SecretRef);
    impl anvil_engine::context::SecretResolver for BadResolvedVault {
        fn validate_context(&self) -> Result<(), String> {
            Ok(())
        }
        fn variable_secret(&self, layer: usize, variable: usize) -> Option<anvil_domain::secret::SecretRef> {
            ((layer, variable) == (0, 0)).then(|| self.0.clone())
        }
        fn resolve(&self, _reference: &anvil_domain::secret::SecretRef) -> Result<zeroize::Zeroizing<String>, String> {
            Ok(zeroize::Zeroizing::new("secret-café\r\nBad: 1".into()))
        }
    }
    let mut resolved_vault_hdr = RequestSpec::http("GET", "http://example.test/items");
    resolved_vault_hdr.auth = AuthConfig::ApiKey {
        name: "X-Api-Key".into(),
        value: SensitiveValue::template("prefix-{{vault_tok}}"),
        location: KeyLocation::Header,
    };
    resolved_vault_hdr.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_rvh, mut c_rvh) = step(resolved_vault_hdr);
    c_rvh.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "vault_tok".into(),
            value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
            secret: true,
            literal: false,
        }],
    }];
    c_rvh.secrets =
        std::sync::Arc::new(BadResolvedVault(anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "api-vault".into() }));
    let fx_rvh = Fx::new(iterations(1, 1), vec![(id_rvh, c_rvh, "resolved-vault-hdr")], None);
    let err_rvh = refused(fx_rvh.export(&ExportOptions { include_secrets: true, ..ExportOptions::default() }));
    assert_eq!(err_rvh.reasons.iter().map(|r| r.code).collect::<Vec<_>>(), ["auth"]);
    assert!(
        err_rvh.reasons.iter().all(|r| !r.message.contains("secret-café")),
        "resolved vault header value must never appear in diagnostics: {:?}",
        err_rvh.reasons
    );

    // Response-extraction values substituted into an HTTP header cannot have
    // their ASCII validity established at export and are refused cleanly.
    let mut ext_step1 = RequestSpec::http("GET", "http://example.test/login");
    ext_step1.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    ext_step1.extractions.push(Extraction {
        variable: "dyn_hdr".into(),
        source: ExtractionSource::JsonPath { path: "$.tok".into() },
        sensitive: false,
    });
    let mut ext_step2 = RequestSpec::http("GET", "http://example.test/items");
    ext_step2.headers.push(KeyValue::new("X-Dynamic", "{{dyn_hdr}}"));
    ext_step2.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_es1, c_es1) = step(ext_step1);
    let (id_es2, c_es2) = step(ext_step2);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_es1, c_es1, "ext1"), (id_es2, c_es2, "ext2")], None)), ["header"]);

    // Explicit `SensitiveValue::Secret` values containing `{{variable}}` are
    // expanded in the request's scope (matching `http_exec::resolve_auth`) and
    // validated against the ASCII header-value rule when `include_secrets` is true.
    struct TemplateVault;
    impl anvil_engine::context::SecretResolver for TemplateVault {
        fn validate_context(&self) -> Result<(), String> {
            Ok(())
        }
        fn variable_secret(&self, _layer: usize, _variable: usize) -> Option<anvil_domain::secret::SecretRef> {
            None
        }
        fn resolve(&self, _reference: &anvil_domain::secret::SecretRef) -> Result<zeroize::Zeroizing<String>, String> {
            Ok(zeroize::Zeroizing::new("prefix-{{bad_var}}".into()))
        }
    }
    let tv_ref = anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "tmpl-vault".into() };
    let mut tv_req = RequestSpec::http("GET", "http://example.test/items");
    tv_req.auth =
        AuthConfig::ApiKey { name: "X-Api-Key".into(), value: SensitiveValue::Secret { secret: tv_ref }, location: KeyLocation::Header };
    tv_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_tv, mut c_tv) = step(tv_req);
    c_tv.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry { name: "bad_var".into(), value: "val\r\nBad: 1".into(), secret: false, literal: true }],
    }];
    c_tv.secrets = std::sync::Arc::new(TemplateVault);
    let fx_tv = Fx::new(iterations(1, 1), vec![(id_tv, c_tv, "tmpl-vault-hdr")], None);
    let err_tv = refused(fx_tv.export(&ExportOptions { include_secrets: true, ..ExportOptions::default() }));
    assert_eq!(err_tv.reasons.iter().map(|r| r.code).collect::<Vec<_>>(), ["auth"]);
    assert!(
        err_tv.reasons.iter().all(|r| !r.message.contains("Bad: 1")),
        "expanded vault secret must never leak into diagnostics: {:?}",
        err_tv.reasons
    );

    // Basic auth username colon/ASCII checks still fire when combined with
    // interpolation markers or dataset columns.
    let mut basic_colon = RequestSpec::http("GET", "http://example.test/items");
    basic_colon.auth = AuthConfig::Basic { username: "{{$guid}}:evil".into(), password: SensitiveValue::template("pw") };
    basic_colon.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bc, c_bc) = step(basic_colon);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_bc, c_bc, "basic-colon")], None)), ["auth"]);

    let mut basic_ds_colon = RequestSpec::http("GET", "http://example.test/items");
    basic_ds_colon.auth = AuthConfig::Basic { username: "{{user}}".into(), password: SensitiveValue::template("pw") };
    basic_ds_colon.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bdc, c_bdc) = step(basic_ds_colon);
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_bdc, c_bdc, "basic-ds-colon")], Some(dataset("user\nalice:bob\n")))),
        ["auth"]
    );

    // Early step refusals (such as a proxy profile) still report locally
    // verifiable Basic auth username violations alongside them.
    let mut proxy_basic = RequestSpec::http("GET", "http://example.test/items");
    proxy_basic.settings.proxy_profile_id = Some(anvil_domain::settings::ProxySelection::Profile { id: anvil_domain::Id::new() });
    proxy_basic.auth = AuthConfig::Basic { username: "alice:bob".into(), password: SensitiveValue::template("pw") };
    proxy_basic.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_pb, c_pb) = step(proxy_basic);
    let mut pb_codes = export_codes(&Fx::new(iterations(1, 1), vec![(id_pb, c_pb, "proxy-basic")], None));
    pb_codes.sort();
    assert_eq!(pb_codes, ["auth", "proxy"]);

    // An invalid Basic auth username alone does not suppress later refusals
    // (such as redirect checks).
    let mut redir_basic = RequestSpec::http("GET", "http://example.test/items");
    redir_basic.auth = AuthConfig::Basic { username: "alice:bob".into(), password: SensitiveValue::template("pw") };
    redir_basic.settings.redirects = Some(RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: false });
    let (id_rb, c_rb) = step(redir_basic);
    let rb_codes = export_codes(&Fx::new(iterations(1, 1), vec![(id_rb, c_rb, "redir-basic")], None));
    assert!(rb_codes.contains(&"auth"), "expected auth refusal alongside redirect refusals: {rb_codes:?}");
    assert!(
        rb_codes.contains(&"redirect_basic_auth") && rb_codes.contains(&"redirect_destination_policy"),
        "expected redirect refusals alongside invalid Basic username: {rb_codes:?}"
    );

    // Dataset column names containing line breaks are refused because JMeter's
    // CSV Data Set skips a single physical line for the header.
    let mut ml_col_req = RequestSpec::http("GET", "http://example.test/items");
    ml_col_req.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_mlc, c_mlc) = step(ml_col_req);
    let mut bad_ds = dataset("col\nval\n");
    bad_ds.columns = vec!["col\nname".into()];
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_mlc, c_mlc, "ml-col")], Some(bad_ds))), ["dataset"]);

    // JSONPath `NotExists` is refused because JMeter's inverted JSONPathAssertion
    // passes on malformed non-JSON responses where Anvil fails.
    let mut jp_not_exists = RequestSpec::http("GET", "http://example.test/items");
    jp_not_exists.assertions.push(assertion(AssertionKind::JsonPath {
        path: "$.error".into(),
        comparison: Comparison::NotExists,
        value: String::new(),
    }));
    jp_not_exists.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_jpne, c_jpne) = step(jp_not_exists);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_jpne, c_jpne, "jp-not-exists")], None)), ["assertion"]);

    // Body assertions with empty expected text are refused across all four
    // mapped comparisons because JMeter's ResponseAssertion short-circuits
    // empty responses before comparing patterns.
    for cmp in [Comparison::Equals, Comparison::NotEquals, Comparison::Contains, Comparison::NotContains] {
        let mut empty_body = RequestSpec::http("GET", "http://example.test/items");
        empty_body.assertions.push(assertion(AssertionKind::Body { comparison: cmp, value: String::new() }));
        empty_body.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
        let (id_eb, c_eb) = step(empty_body);
        assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_eb, c_eb, "empty-body-assertion")], None)), ["assertion"]);
    }

    // Explicit port 0 is refused because JMeter treats port 0 as the scheme's default port.
    let mut port_zero = RequestSpec::http("GET", "http://127.0.0.1:0/items");
    port_zero.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_p0, c_p0) = step(port_zero);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_p0, c_p0, "port-zero")], None)), ["url_port"]);

    // Mapped finite timeouts outside 1..=i32::MAX ms are refused.
    let mut zero_to = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    zero_to.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    zero_to.settings.timeouts = Some(TimeoutOverrides { connect_ms: Some(Some(0)), ..TimeoutOverrides::default() });
    let (id_zt, c_zt) = step(zero_to);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_zt, c_zt, "zero-to")], None)), ["timeout"]);

    let mut huge_to = RequestSpec::http("GET", "http://127.0.0.1:8080/items");
    huge_to.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    huge_to.settings.timeouts =
        Some(TimeoutOverrides { response_headers_ms: Some(Some(i32::MAX as u64 + 1)), ..TimeoutOverrides::default() });
    let (id_ht, c_ht) = step(huge_to);
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_ht, c_ht, "huge-to")], None)), ["timeout"]);

    // Default jmeter_properties pin start timestamps in epoch milliseconds.
    assert!(
        out_gd.report.jmeter_properties.iter().any(|(k, v)| k == "sampleresult.timestamp.start" && v == "true"),
        "missing sampleresult.timestamp.start=true: {:?}",
        out_gd.report.jmeter_properties
    );
    assert!(
        out_gd.report.jmeter_properties.iter().any(|(k, v)| k == "jmeter.save.saveservice.timestamp_format" && v == "ms"),
        "missing jmeter.save.saveservice.timestamp_format=ms: {:?}",
        out_gd.report.jmeter_properties
    );

    // Zero-marker secret walker regressions:
    // 1. Static secret template whose literal prefix/suffix around an inline
    //    secret would spell a marker if the secret were collapsed to `""`.
    let mut split_marker_sec = RequestSpec::http("GET", "http://example.test/items");
    split_marker_sec.auth = AuthConfig::Bearer { token: SensitiveValue::template("ANVIL{{inner}}JMX000000X"), prefix: "Bearer".into() };
    split_marker_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_sms, mut c_sms) = step(split_marker_sec);
    c_sms.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry { name: "inner".into(), value: "x".into(), secret: true, literal: true }],
    }];
    let fx_sms = Fx::new(iterations(1, 1), vec![(id_sms, c_sms, "split-marker-sec")], None);
    assert!(fx_sms.export(&ExportOptions::default()).is_ok(), "static secret template must not collide with internal markers");
    let out_sms = fx_sms
        .export(&ExportOptions { include_secrets: true, ..ExportOptions::default() })
        .expect("secret export of split-marker template must succeed");
    assert!(
        out_sms.secrets_properties.as_deref().is_some_and(|p| p.contains("ANVILxJMX000000X")),
        "expected resolved static secret property"
    );

    // 2. Overwritten header secret in a chain whose template fragments around a
    //    vault variable would spell the extraction marker (`index 2`) if the
    //    vault entry were collapsed to `""`.
    struct CountingVault {
        secret: anvil_domain::secret::SecretRef,
        var_pos: (usize, usize),
        value: &'static str,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl anvil_engine::context::SecretResolver for CountingVault {
        fn validate_context(&self) -> Result<(), String> {
            Ok(())
        }
        fn variable_secret(&self, layer: usize, variable: usize) -> Option<anvil_domain::secret::SecretRef> {
            ((layer, variable) == self.var_pos).then(|| self.secret.clone())
        }
        fn resolve(&self, _reference: &anvil_domain::secret::SecretRef) -> Result<zeroize::Zeroizing<String>, String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(zeroize::Zeroizing::new(self.value.to_string()))
        }
    }
    let mut split_marker_s0 = RequestSpec::http("GET", "http://example.test/login");
    split_marker_s0.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    split_marker_s0.extractions.push(Extraction {
        variable: "tok".into(),
        source: ExtractionSource::Header { name: "X-Next-Token".into() },
        sensitive: false,
    });
    let (id_smo0, c_smo0) = step(split_marker_s0);
    let mut split_marker_ovw = RequestSpec::http("GET", "http://example.test/items");
    split_marker_ovw.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    split_marker_ovw.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    split_marker_ovw.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_smo, mut c_smo) = step(split_marker_ovw);
    c_smo.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry {
                name: "a".into(),
                value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
                secret: true,
                literal: true,
            },
            anvil_engine::vars::VarEntry { name: "suffix".into(), value: "!".into(), secret: false, literal: true },
            anvil_engine::vars::VarEntry { name: "b".into(), value: "JMX000002X{{suffix}}".into(), secret: false, literal: false },
            anvil_engine::vars::VarEntry { name: "outer".into(), value: "ANVIL{{a}}{{b}}".into(), secret: true, literal: false },
        ],
    }];
    c_smo.secrets = std::sync::Arc::new(CountingVault {
        secret: anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "ovw-vault".into() },
        var_pos: (0, 0),
        value: "x",
        calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });
    let fx_smo = Fx::new(iterations(1, 1), vec![(id_smo0, c_smo0, "split-marker-s0"), (id_smo, c_smo, "split-marker-ovw")], None);
    assert!(fx_smo.export(&ExportOptions::default()).is_ok(), "overwritten header secret must not collide with internal markers");
    assert!(
        fx_smo.export(&ExportOptions { include_secrets: true, ..ExportOptions::default() }).is_ok(),
        "overwritten header secret export must succeed"
    );

    // 3. Non-literal secret variable at the exact 8 MiB resolver output boundary
    //    (`pad` of 8 MiB - 1 byte plus a 1-byte vault secret) must not overflow
    //    during secret-free or secret-included export.
    let vault_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut boundary_sec = RequestSpec::http("GET", "http://example.test/items");
    boundary_sec.auth = AuthConfig::Bearer { token: SensitiveValue::template("{{outer}}"), prefix: "Bearer".into() };
    boundary_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_bs, mut c_bs) = step(boundary_sec);
    c_bs.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 1), secret: false, literal: true },
            anvil_engine::vars::VarEntry {
                name: "inner".into(),
                value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
                secret: true,
                literal: true,
            },
            anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{pad}}{{inner}}".into(), secret: true, literal: false },
        ],
    }];
    c_bs.secrets = std::sync::Arc::new(CountingVault {
        secret: anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "boundary-vault".into() },
        var_pos: (0, 1),
        value: "x",
        calls: std::sync::Arc::clone(&vault_calls),
    });
    let fx_bs = Fx::new(iterations(1, 1), vec![(id_bs, c_bs, "boundary-sec")], None);
    assert!(fx_bs.export(&ExportOptions::default()).is_ok(), "8 MiB boundary secret-free export must succeed");
    assert_eq!(vault_calls.load(std::sync::atomic::Ordering::Relaxed), 0, "secret-free export must not touch vault");
    assert!(
        fx_bs.export(&ExportOptions { include_secrets: true, ..ExportOptions::default() }).is_ok(),
        "8 MiB boundary secret-included export must succeed"
    );
    assert!(vault_calls.load(std::sync::atomic::Ordering::Relaxed) >= 1, "secret-included export must resolve vault");

    // 4. Overwritten header backed by a secret template with an 8 MiB - 1 byte
    //    pad followed by a 2-byte dataset cell must fail closed as `does_not_prepare`.
    let mut ovw_ds_overflow = RequestSpec::http("GET", "http://example.test/items");
    ovw_ds_overflow.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    ovw_ds_overflow.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_ds_overflow.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_odo, mut c_odo) = step(ovw_ds_overflow);
    c_odo.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 1), secret: false, literal: true },
            anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{pad}}{{col}}".into(), secret: true, literal: false },
        ],
    }];
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_odo, c_odo, "ovw-ds-overflow")], Some(dataset("col\nab\n")))),
        ["does_not_prepare"]
    );

    // 5. Validation and resolution of a non-literal vault variable share one
    //    resolver cache so a rotating SecretResolver cannot pass static
    //    validation and then export a different value.
    struct RotatingVault {
        secret: anvil_domain::secret::SecretRef,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl anvil_engine::context::SecretResolver for RotatingVault {
        fn validate_context(&self) -> Result<(), String> {
            Ok(())
        }
        fn variable_secret(&self, layer: usize, variable: usize) -> Option<anvil_domain::secret::SecretRef> {
            ((layer, variable) == (0, 0)).then(|| self.secret.clone())
        }
        fn resolve(&self, _reference: &anvil_domain::secret::SecretRef) -> Result<zeroize::Zeroizing<String>, String> {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Call 0: verify_native_preparation; Call 1: resolve_secret (shared
            // between SecretWalker validation and Resolver::resolve_entry).
            let val = if n < 2 { "static-vault-ok" } else { "{{$uuid}}" };
            Ok(zeroize::Zeroizing::new(val.to_string()))
        }
    }
    let rot_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut rot_sec = RequestSpec::http("GET", "http://example.test/items");
    rot_sec.auth = AuthConfig::Bearer { token: SensitiveValue::template("{{v}}"), prefix: "Bearer".into() };
    rot_sec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_rot, mut c_rot) = step(rot_sec);
    c_rot.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "v".into(),
            value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
            secret: true,
            literal: false,
        }],
    }];
    c_rot.secrets = std::sync::Arc::new(RotatingVault {
        secret: anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "rot-vault".into() },
        calls: std::sync::Arc::clone(&rot_calls),
    });
    let out_rot = Fx::new(iterations(1, 1), vec![(id_rot, c_rot, "rot-sec")], None)
        .export(&ExportOptions { include_secrets: true, ..ExportOptions::default() })
        .expect("shared resolver cache must export validated static vault value");
    assert_eq!(rot_calls.load(std::sync::atomic::Ordering::Relaxed), 2, "resolve_secret must read the vault once");
    assert!(
        out_rot.secrets_properties.as_deref().is_some_and(|p| p.contains("static-vault-ok")),
        "expected validated static vault value in secrets_properties"
    );

    // 6. Unbound DEFERRED_SECRET_VALUE in an overwritten header must be refused
    //    even during default secret-free export.
    let mut unbound_ovw = RequestSpec::http("GET", "http://example.test/items");
    unbound_ovw.headers.push(KeyValue::new("Authorization", "{{d}}"));
    unbound_ovw.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    unbound_ovw.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_uo, mut c_uo) = step(unbound_ovw);
    c_uo.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "d".into(),
            value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
            secret: true,
            literal: false,
        }],
    }];
    assert_eq!(export_codes(&Fx::new(iterations(1, 1), vec![(id_uo, c_uo, "unbound-ovw")], None)), ["does_not_prepare"]);

    // 7. Tenth `$counter` call emits two digits ("10") and overflows 8 MiB in an
    //    overwritten header alongside an 8 MiB - 12 byte pad and 2-byte dataset cell.
    let mut ovw_cnt = RequestSpec::http("GET", "http://example.test/items");
    ovw_cnt.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    ovw_cnt.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_cnt.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_oc, mut c_oc) = step(ovw_cnt);
    c_oc.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 12), secret: false, literal: true },
            anvil_engine::vars::VarEntry {
                name: "outer".into(),
                value: format!("{}{{{{pad}}}}{{{{col}}}}{{{{$counter}}}}", "{{$counter}}".repeat(9)),
                secret: true,
                literal: false,
            },
        ],
    }];
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_oc, c_oc, "ovw-cnt-overflow")], Some(dataset("col\nab\n")))),
        ["does_not_prepare"]
    );

    // 8. Combined width across sibling substitutions (`{{outer}}{{col}}`) in the
    //    same overwritten header overflows 8 MiB and must be refused.
    let mut ovw_sib = RequestSpec::http("GET", "http://example.test/items");
    ovw_sib.headers.push(KeyValue::new("Authorization", "{{outer}}{{col}}"));
    ovw_sib.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_sib.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_os, mut c_os) = step(ovw_sib);
    c_os.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "outer".into(),
            value: "a".repeat(8 * 1024 * 1024 - 1),
            secret: true,
            literal: true,
        }],
    }];
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_os, c_os, "ovw-sib-overflow")], Some(dataset("col\nab\n")))),
        ["does_not_prepare"]
    );

    // 9. Exact per-row dataset width over active rows allows complementary rows
    //    that each fit within 8 MiB while ignoring rows beyond the iteration count.
    let mut ovw_two_col = RequestSpec::http("GET", "http://example.test/items");
    ovw_two_col.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    ovw_two_col.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_two_col.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_otc, mut c_otc) = step(ovw_two_col);
    c_otc.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 4), secret: false, literal: true },
            anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{pad}}{{c1}}{{c2}}".into(), secret: true, literal: false },
        ],
    }];
    let fx_otc = Fx::new(iterations(2, 1), vec![(id_otc, c_otc, "ovw-two-col")], Some(dataset("c1,c2\nabc,d\na,bcd\nabcd,abcd\n")));
    assert!(fx_otc.export(&ExportOptions::default()).is_ok(), "complementary active dataset rows within 8 MiB must succeed");

    // 10. Open workload with `max_in_flight = 1` bounds `anvil.vu` to 1 digit
    //     ("0"), so an 8 MiB - 1 byte pad + `{{anvil.vu}}` fits cleanly.
    let mut open_vu = RequestSpec::http("GET", "http://example.test/items");
    open_vu.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    open_vu.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    open_vu.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    open_vu.settings.cookies = Some(false);
    let (id_ovu, mut c_ovu) = step(open_vu);
    c_ovu.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 1), secret: false, literal: true },
            anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{pad}}{{anvil.vu}}".into(), secret: true, literal: false },
        ],
    }];
    let mut fx_ovu = Fx::new(
        Workload::OpenArrivalRate {
            stages: vec![Stage { duration_secs: 0, target: 1 }, Stage { duration_secs: 1, target: 1 }],
            max_in_flight: 1,
        },
        vec![(id_ovu, c_ovu, "open-vu")],
        None,
    );
    fx_ovu.plan.connection_mode = ConnectionMode::Fresh;
    assert!(fx_ovu.export(&ExportOptions::default()).is_ok(), "open workload max_in_flight=1 must bound anvil.vu to 1 digit");

    // 11. `$counter` calls in a discarded URL `#fragment` advance the per-send
    //     counter before overwritten headers are prepared.
    let mut ovw_frag_cnt = RequestSpec::http("GET", &format!("http://example.test/items#{}", "{{$counter}}".repeat(9)));
    ovw_frag_cnt.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    ovw_frag_cnt.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_frag_cnt.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ofc, mut c_ofc) = step(ovw_frag_cnt);
    c_ofc.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 3), secret: false, literal: true },
            anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{pad}}{{col}}{{$counter}}".into(), secret: true, literal: false },
        ],
    }];
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_ofc, c_ofc, "ovw-frag-cnt")], Some(dataset("col\nab\n")))),
        ["does_not_prepare"]
    );

    // 12. `$counter` carries across multiple overwritten headers on the same request.
    let mut ovw_multi_cnt = RequestSpec::http("GET", "http://example.test/items");
    ovw_multi_cnt.headers.push(KeyValue::new("Authorization", "{{$counter}}".repeat(9)));
    ovw_multi_cnt.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    ovw_multi_cnt.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_multi_cnt.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_omc, mut c_omc) = step(ovw_multi_cnt);
    c_omc.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 3), secret: false, literal: true },
            anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{pad}}{{col}}{{$counter}}".into(), secret: true, literal: false },
        ],
    }];
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_omc, c_omc, "ovw-multi-cnt")], Some(dataset("col\nab\n")))),
        ["does_not_prepare"]
    );

    // 13. Per-row `anvil.iteration` width pairs each row with its maximum
    //     iteration index (`row = iter % rows`): 11 iterations over 10 two-byte
    //     rows (iters 0..=9) + 1 one-byte row (iter 10) fit exact 8 MiB, while
    //     12 iterations recycle row 0 at iter 11 ("11" + "ab") and overflow.
    let mut ovw_iter_row = RequestSpec::http("GET", "http://example.test/items");
    ovw_iter_row.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    ovw_iter_row.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_iter_row.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_oir, mut c_oir) = step(ovw_iter_row);
    c_oir.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 3), secret: false, literal: true },
            anvil_engine::vars::VarEntry {
                name: "outer".into(),
                value: "{{pad}}{{col}}{{anvil.iteration}}".into(),
                secret: true,
                literal: false,
            },
        ],
    }];
    let ds_11 = format!("col\n{}a\n", "ab\n".repeat(10));
    assert!(
        Fx::new(iterations(11, 1), vec![(id_oir, c_oir.clone(), "ovw-iter-11")], Some(dataset(&ds_11)))
            .export(&ExportOptions::default())
            .is_ok(),
        "11 iterations pairing single-digit iters with 2-byte cells and iter 10 with 1-byte cell must fit 8 MiB"
    );
    assert_eq!(
        export_codes(&Fx::new(iterations(12, 1), vec![(id_oir, c_oir, "ovw-iter-12")], Some(dataset(&ds_11)))),
        ["does_not_prepare"]
    );

    // 14. A deferred non-literal vault variable in an earlier overwritten header
    //     can hide `$counter` calls when `include_secrets` is false, so later
    //     `$counter` uses near the 8 MiB boundary fail closed in both modes.
    let mut ovw_vcnt = RequestSpec::http("GET", "http://example.test/items");
    ovw_vcnt.headers.push(KeyValue::new("Authorization", "{{hidden_cnt}}"));
    ovw_vcnt.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    ovw_vcnt.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_vcnt.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ovc, mut c_ovc) = step(ovw_vcnt);
    c_ovc.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry {
                name: "hidden_cnt".into(),
                value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
                secret: true,
                literal: false,
            },
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 3), secret: false, literal: true },
            anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{pad}}{{col}}{{$counter}}".into(), secret: true, literal: false },
        ],
    }];
    c_ovc.secrets = std::sync::Arc::new(CountingVault {
        secret: anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "hidden-cnt-vault".into() },
        var_pos: (0, 0),
        value: "{{$counter}}{{$counter}}{{$counter}}{{$counter}}{{$counter}}{{$counter}}{{$counter}}{{$counter}}{{$counter}}",
        calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });
    let fx_ovc = Fx::new(iterations(1, 1), vec![(id_ovc, c_ovc, "ovw-vault-cnt")], Some(dataset("col\nab\n")));
    assert_eq!(export_codes(&fx_ovc), ["does_not_prepare"]);
    let err_ovc_sec = refused(fx_ovc.export(&ExportOptions { include_secrets: true, ..ExportOptions::default() }));
    assert_eq!(err_ovc_sec.reasons.iter().map(|r| r.code).collect::<Vec<_>>(), ["does_not_prepare"]);

    // 15. Many empty literal and zero-width dataset column references after a
    //     near-boundary per-row dataset + iteration header evaluate cleanly.
    let mut ovw_empty_refs = RequestSpec::http("GET", "http://example.test/items");
    ovw_empty_refs.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    ovw_empty_refs.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_empty_refs.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_oer, mut c_oer) = step(ovw_empty_refs);
    c_oer.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 8), secret: false, literal: true },
            anvil_engine::vars::VarEntry { name: "empty".into(), value: String::new(), secret: false, literal: true },
            anvil_engine::vars::VarEntry {
                name: "outer".into(),
                value: format!("{{{{pad}}}}{{{{col}}}}{{{{anvil.iteration}}}}{}{}", "{{empty}}".repeat(200), "{{empty_col}}".repeat(200)),
                secret: true,
                literal: false,
            },
        ],
    }];
    let ds_1000 = format!("col,empty_col\n1234567,\n{}", "ab,\n".repeat(999));
    assert!(
        Fx::new(iterations(1000, 1), vec![(id_oer, c_oer, "ovw-empty-refs")], Some(dataset(&ds_1000)))
            .export(&ExportOptions::default())
            .is_ok(),
        "empty literal and zero-width dataset column references after near-boundary dataset + iteration must succeed"
    );

    // 16. Unterminated `{{` after an exact 8 MiB substitution is trailing
    //     literal text in `Resolver::resolve_inner` and must not fail export.
    let mut ovw_unterm = RequestSpec::http("GET", "http://example.test/items");
    ovw_unterm.headers.push(KeyValue::new("Authorization", "{{pad}}{{"));
    ovw_unterm.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_unterm.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ou, mut c_ou) = step(ovw_unterm);
    c_ou.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024), secret: true, literal: true }],
    }];
    assert!(
        Fx::new(iterations(1, 1), vec![(id_ou, c_ou, "ovw-unterm")], None).export(&ExportOptions::default()).is_ok(),
        "unterminated '{{' after exact 8 MiB substitution must match Resolver::resolve_inner"
    );

    // 17. An earlier parent-frame 8 MiB overflow from a dataset substitution
    //     must take precedence over a subsequent nested extraction `header`
    //     refusal (`does_not_prepare`, not `header`).
    let mut ovw_pof_s0 = RequestSpec::http("GET", "http://example.test/login");
    ovw_pof_s0.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    ovw_pof_s0.extractions.push(Extraction {
        variable: "tok".into(),
        source: ExtractionSource::Header { name: "X-Next-Token".into() },
        sensitive: false,
    });
    let (id_pof0, c_pof0) = step(ovw_pof_s0);
    let mut ovw_pof_s1 = RequestSpec::http("GET", "http://example.test/items");
    ovw_pof_s1.headers.push(KeyValue::new("Authorization", "{{pad}}{{col}}{{child}}"));
    ovw_pof_s1.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_pof_s1.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_pof1, mut c_pof1) = step(ovw_pof_s1);
    c_pof1.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![
            anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 2), secret: true, literal: true },
            anvil_engine::vars::VarEntry { name: "child".into(), value: "{{tok}}".into(), secret: false, literal: false },
        ],
    }];
    assert_eq!(
        export_codes(&Fx::new(
            iterations(1, 1),
            vec![(id_pof0, c_pof0.clone(), "pof-s0"), (id_pof1, c_pof1, "pof-s1")],
            Some(dataset("col\nabc\n")),
        )),
        ["does_not_prepare"]
    );

    // 18. A literal segment right before a runtime extraction that pushes the
    //     accumulated output past 8 MiB (`{{pad}}{{col}}x{{tok}}` with 8 MiB-3
    //     pad + 3-byte `col` + 1-byte `x`) must also report `does_not_prepare`.
    let mut ovw_lit_ext = RequestSpec::http("GET", "http://example.test/items");
    ovw_lit_ext.headers.push(KeyValue::new("Authorization", "{{pad}}{{col}}x{{tok}}"));
    ovw_lit_ext.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    ovw_lit_ext.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ole, mut c_ole) = step(ovw_lit_ext);
    c_ole.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "pad".into(),
            value: "a".repeat(8 * 1024 * 1024 - 3),
            secret: true,
            literal: true,
        }],
    }];
    assert_eq!(
        export_codes(&Fx::new(
            iterations(1, 1),
            vec![(id_pof0, c_pof0.clone(), "ole-s0"), (id_ole, c_ole.clone(), "ole-s1")],
            Some(dataset("col\nabc\n")),
        )),
        ["does_not_prepare"]
    );
    // Mixed active rows (`a` fits at 8 MiB, `abc` overflows): refused as
    // `does_not_prepare` without falsely claiming every send fails locally.
    let err_ole_mixed = refused(
        Fx::new(iterations(2, 1), vec![(id_pof0, c_pof0, "ole-m0"), (id_ole, c_ole, "ole-m1")], Some(dataset("col\na\nabc\n")))
            .export(&ExportOptions::default()),
    );
    assert_eq!(codes(&err_ole_mixed), ["does_not_prepare"]);
    assert!(
        err_ole_mixed.reasons.iter().all(|r| !r.message.contains("every send would fail locally")),
        "mixed-row overflow must not claim every send fails locally: {:?}",
        err_ole_mixed.reasons
    );

    // 19. A 1-arrival open workload only reaches row 0, so an invalid DEL byte
    //     in unreachable row 1 must not trigger a false `does_not_prepare`.
    let mut open_del = RequestSpec::http("GET", "http://example.test/items");
    open_del.headers.push(KeyValue::new("Authorization", "{{outer}}"));
    open_del.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    open_del.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    open_del.settings.cookies = Some(false);
    let (id_od, mut c_od) = step(open_del);
    c_od.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{col}}".into(), secret: true, literal: false }],
    }];
    let mut fx_od = Fx::new(
        Workload::OpenArrivalRate {
            stages: vec![Stage { duration_secs: 0, target: 1 }, Stage { duration_secs: 1, target: 1 }],
            max_in_flight: 1,
        },
        vec![(id_od, c_od, "open-del")],
        Some(dataset("col\nok\n\x7f\n")),
    );
    fx_od.plan.connection_mode = ConnectionMode::Fresh;
    assert!(fx_od.export(&ExportOptions::default()).is_ok(), "unreachable row 1 DEL byte in 1-arrival open workload must not fail export");

    // 20. Two open-workload arrivals with `max_in_flight = 11` only pop slots
    //     0 and 1 (single-digit `anvil.vu`), so `8 MiB - 2` pad + `{{anvil.vu}}`
    //     + 1-byte cell fits cleanly, while mixed `a`/`ab` refuses accurately.
    let mut open_two = RequestSpec::http("GET", "http://example.test/items");
    open_two.headers.push(KeyValue::new("Authorization", "{{pad}}{{anvil.vu}}{{col}}"));
    open_two.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
    open_two.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    open_two.settings.cookies = Some(false);
    let (id_ot, mut c_ot) = step(open_two);
    c_ot.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "pad".into(),
            value: "a".repeat(8 * 1024 * 1024 - 2),
            secret: true,
            literal: true,
        }],
    }];
    let mut fx_ot_ok = Fx::new(
        Workload::OpenArrivalRate {
            stages: vec![Stage { duration_secs: 0, target: 2 }, Stage { duration_secs: 1, target: 2 }],
            max_in_flight: 11,
        },
        vec![(id_ot, c_ot.clone(), "open-two-ok")],
        Some(dataset("col\na\na\n")),
    );
    fx_ot_ok.plan.connection_mode = ConnectionMode::Fresh;
    assert!(fx_ot_ok.export(&ExportOptions::default()).is_ok(), "2-arrival open workload with cap 11 uses only 1-digit VU slots 0..1");

    let mut fx_ot_mixed = Fx::new(
        Workload::OpenArrivalRate {
            stages: vec![Stage { duration_secs: 0, target: 2 }, Stage { duration_secs: 1, target: 2 }],
            max_in_flight: 11,
        },
        vec![(id_ot, c_ot, "open-two-mixed")],
        Some(dataset("col\na\nab\n")),
    );
    fx_ot_mixed.plan.connection_mode = ConnectionMode::Fresh;
    let err_ot_mixed = refused(fx_ot_mixed.export(&ExportOptions::default()));
    assert_eq!(codes(&err_ot_mixed), ["does_not_prepare"]);
    assert!(
        err_ot_mixed.reasons.iter().all(|r| !r.message.contains("every send would fail locally")),
        "mixed-row open overflow must not claim every send fails locally: {:?}",
        err_ot_mixed.reasons
    );

    // 21. A URL `#fragment` whose expansion exceeds 8 MiB on a later active
    //     dataset row (empty in row 0, 128 bytes in row 1) must be refused
    //     even though JMeter strips the fragment.
    let mut url_frag_ovf = RequestSpec::http("GET", "http://example.test/items#{{pad}}{{col}}");
    url_frag_ovf.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_ufo, mut c_ufo) = step(url_frag_ovf);
    c_ufo.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "pad".into(),
            value: "a".repeat(8 * 1024 * 1024 - 64),
            secret: true,
            literal: true,
        }],
    }];
    let ds_frag = format!("col\n\"\"\n{}\n", "x".repeat(128));
    assert_eq!(
        export_codes(&Fx::new(iterations(2, 1), vec![(id_ufo, c_ufo, "url-frag-ovf")], Some(dataset(&ds_frag)))),
        ["does_not_prepare"]
    );

    // 22. Complementary dataset rows with only 1 byte of headroom (`8 MiB - 1`
    //     pad + `{{c1}}{{c2}}` with rows `("x", "")` and `("", "x")`) fit on
    //     every active row and must succeed for both secret and non-secret pads.
    for pad_secret in [true, false] {
        let mut ovw_1b = RequestSpec::http("GET", "http://example.test/items");
        ovw_1b.headers.push(KeyValue::new("Authorization", "{{pad}}{{c1}}{{c2}}"));
        ovw_1b.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
        ovw_1b.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
        let (id_o1b, mut c_o1b) = step(ovw_1b);
        c_o1b.var_layers = vec![anvil_engine::vars::VarLayer {
            label: "workspace".into(),
            vars: vec![anvil_engine::vars::VarEntry {
                name: "pad".into(),
                value: "a".repeat(8 * 1024 * 1024 - 1),
                secret: pad_secret,
                literal: true,
            }],
        }];
        let fx_o1b = Fx::new(iterations(2, 1), vec![(id_o1b, c_o1b, "ovw-1b-headroom")], Some(dataset("c1,c2\nx,\n,x\n")));
        assert!(fx_o1b.export(&ExportOptions::default()).is_ok(), "complementary 1-byte-headroom rows must succeed");
    }

    // 23. A 3-digit `ExtractionSource::Status` variable appended to an exact
    //     8 MiB URL fragment overflows `MAX_OUTPUT` and must be refused.
    let mut st_s0 = RequestSpec::http("GET", "http://example.test/login");
    st_s0.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    st_s0.extractions.push(Extraction { variable: "status".into(), source: ExtractionSource::Status, sensitive: false });
    let (id_st0, c_st0) = step(st_s0);
    let url_prefix = "http://example.test/items#";
    let mut st_s1 = RequestSpec::http("GET", &format!("{url_prefix}{{{{pad}}}}{{{{status}}}}"));
    st_s1.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_st1, mut c_st1) = step(st_s1);
    c_st1.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "pad".into(),
            value: "a".repeat(8 * 1024 * 1024 - url_prefix.len()),
            secret: true,
            literal: true,
        }],
    }];
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_st0, c_st0.clone(), "st-s0"), (id_st1, c_st1.clone(), "st-s1")], None)),
        ["does_not_prepare"]
    );

    // 23b. A later Header extraction of the same variable that can miss retains
    //      the earlier 3-digit Status value, so an 8 MiB fragment still
    //      overflows both in `verify_native_preparation` and on a later dataset
    //      row checked by `SecretWalker`.
    let mut st_mid = RequestSpec::http("GET", "http://example.test/mid");
    st_mid.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    st_mid.extractions.push(Extraction {
        variable: "status".into(),
        source: ExtractionSource::Header { name: "X-Maybe-Missing".into() },
        sensitive: false,
    });
    let (id_stm, c_stm) = step(st_mid);
    assert_eq!(
        export_codes(&Fx::new(
            iterations(1, 1),
            vec![(id_st0, c_st0.clone(), "st-s0b"), (id_stm, c_stm.clone(), "st-mid"), (id_st1, c_st1, "st-s1b")],
            None,
        )),
        ["does_not_prepare"]
    );
    let mut st_s1_walker = RequestSpec::http("GET", &format!("{url_prefix}{{{{pad}}}}{{{{col}}}}{{{{status}}}}"));
    st_s1_walker.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_st1w, mut c_st1w) = step(st_s1_walker);
    c_st1w.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "pad".into(),
            value: "a".repeat(8 * 1024 * 1024 - url_prefix.len() - 4),
            secret: true,
            literal: true,
        }],
    }];
    assert_eq!(
        export_codes(&Fx::new(
            iterations(2, 1),
            vec![(id_st0, c_st0, "st-s0w"), (id_stm, c_stm, "st-midw"), (id_st1w, c_st1w, "st-s1w")],
            Some(dataset("col\n\"\"\nab\n")),
        )),
        ["does_not_prepare"]
    );

    // 24. A closed workload with 1 VU, 1s duration, and 2000 ms think time can
    //     only execute iteration `0` (1 digit), so an 8 MiB - 1 byte URL
    //     fragment plus `{{anvil.iteration}}` fits for both secret and plain pads.
    for pad_secret in [true, false] {
        let mut cl_iter = RequestSpec::http("GET", &format!("{url_prefix}{{{{pad}}}}{{{{anvil.iteration}}}}"));
        cl_iter.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
        let (id_ci, mut c_ci) = step(cl_iter);
        c_ci.var_layers = vec![anvil_engine::vars::VarLayer {
            label: "workspace".into(),
            vars: vec![anvil_engine::vars::VarEntry {
                name: "pad".into(),
                value: "a".repeat(8 * 1024 * 1024 - url_prefix.len() - 1),
                secret: pad_secret,
                literal: true,
            }],
        }];
        let fx_ci = Fx::new(
            Workload::ClosedVirtualUsers {
                stages: vec![Stage { duration_secs: 0, target: 1 }, Stage { duration_secs: 1, target: 1 }],
                think_time_ms: 2_000,
            },
            vec![(id_ci, c_ci, "closed-iter-1digit")],
            None,
        );
        assert!(fx_ci.export(&ExportOptions::default()).is_ok(), "closed workload with 1 VU / 1s / 2s think time only runs iteration 0");
    }

    // 25. An exact 8 MiB URL fragment followed by a deferred vault variable:
    //     secret-free export refuses with `secret_unavailable` (cannot verify
    //     empty vs non-empty without reading the vault), while secret-included
    //     export accepts an empty vault secret and refuses a non-empty one.
    for (vault_val, expect_secret_ok) in [("", true), ("x", false)] {
        let mut frag_vault = RequestSpec::http("GET", &format!("{url_prefix}{{{{pad}}}}{{{{v}}}}"));
        frag_vault.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
        let (id_fv, mut c_fv) = step(frag_vault);
        c_fv.var_layers = vec![anvil_engine::vars::VarLayer {
            label: "workspace".into(),
            vars: vec![
                anvil_engine::vars::VarEntry {
                    name: "pad".into(),
                    value: "a".repeat(8 * 1024 * 1024 - url_prefix.len()),
                    secret: true,
                    literal: true,
                },
                anvil_engine::vars::VarEntry {
                    name: "v".into(),
                    value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
                    secret: true,
                    literal: true,
                },
            ],
        }];
        c_fv.secrets = std::sync::Arc::new(CountingVault {
            secret: anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "frag-vault".into() },
            var_pos: (0, 1),
            value: vault_val,
            calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let fx_fv = Fx::new(iterations(1, 1), vec![(id_fv, c_fv, "frag-vault")], None);
        assert_eq!(export_codes(&fx_fv), ["secret_unavailable"]);
        let sec_res = fx_fv.export(&ExportOptions { include_secrets: true, ..ExportOptions::default() });
        if expect_secret_ok {
            assert!(sec_res.is_ok(), "exact 8 MiB URL fragment + empty vault must succeed with include_secrets");
        } else {
            assert_eq!(codes(&refused(sec_res)), ["does_not_prepare"]);
        }
    }

    // 26. Non-ASCII UTF-8 URLs (with and without literal `#fragment`) must not
    //     panic in `strip_literal_url_fragment` and must preserve percent-encoded paths.
    for (raw_url, expected_path) in [
        ("http://example.test/caf\u{00e9}#anchor", "/caf%C3%A9"),
        ("http://example.test/caf\u{00e9}", "/caf%C3%A9"),
        ("http://example.test/items #anchor", "/items%20"),
    ] {
        let mut r = RequestSpec::http("GET", raw_url);
        r.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
        let (id_u, c_u) = step(r);
        let out = Fx::new(iterations(1, 1), vec![(id_u, c_u, "utf8-space-url")], None)
            .export(&ExportOptions::default())
            .expect("UTF-8 / pre-fragment-space URL must export cleanly");
        let doc = Doc::parse(&out.jmx);
        assert_eq!(doc.prop(doc.first("HTTPSamplerProxy"), "HTTPSampler.path"), expected_path);
    }

    // 27. A header-only response extraction appended to an exact 8 MiB URL
    //     fragment (or reaching 8 MiB on a later active dataset row) must be
    //     refused as `does_not_prepare` because any non-empty extracted value
    //     exceeds `Resolver::MAX_OUTPUT`.
    let mut hdr_s0 = RequestSpec::http("GET", "http://example.test/login");
    hdr_s0.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    hdr_s0.extractions.push(Extraction {
        variable: "hdr_tok".into(),
        source: ExtractionSource::Header { name: "X-Tok".into() },
        sensitive: false,
    });
    let (id_hs0, c_hs0) = step(hdr_s0);
    let mut hdr_s1 = RequestSpec::http("GET", &format!("{url_prefix}{{{{pad}}}}{{{{hdr_tok}}}}"));
    hdr_s1.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_hs1, mut c_hs1) = step(hdr_s1);
    c_hs1.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "pad".into(),
            value: "a".repeat(8 * 1024 * 1024 - url_prefix.len()),
            secret: true,
            literal: true,
        }],
    }];
    assert_eq!(
        export_codes(&Fx::new(iterations(1, 1), vec![(id_hs0, c_hs0.clone(), "hdr-s0"), (id_hs1, c_hs1, "hdr-s1")], None)),
        ["does_not_prepare"]
    );
    let mut hdr_s1_ds = RequestSpec::http("GET", &format!("{url_prefix}{{{{pad}}}}{{{{col}}}}{{{{hdr_tok}}}}"));
    hdr_s1_ds.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
    let (id_hs1d, mut c_hs1d) = step(hdr_s1_ds);
    c_hs1d.var_layers = vec![anvil_engine::vars::VarLayer {
        label: "workspace".into(),
        vars: vec![anvil_engine::vars::VarEntry {
            name: "pad".into(),
            value: "a".repeat(8 * 1024 * 1024 - url_prefix.len() - 1),
            secret: true,
            literal: true,
        }],
    }];
    assert_eq!(
        export_codes(&Fx::new(
            iterations(2, 1),
            vec![(id_hs0, c_hs0, "hdr-s0d"), (id_hs1d, c_hs1d, "hdr-s1d")],
            Some(dataset("col\n\"\"\na\n")),
        )),
        ["does_not_prepare"]
    );

    // 28. An exact 8 MiB static secret property (`Bearer` token backed by a
    //     non-literal secret variable `outer = "{{pad}}{{v}}"`) must refuse
    //     with `secret_unavailable` when `include_secrets` is false, accept an
    //     empty vault value `""` when `include_secrets` is true, and refuse a
    //     non-empty vault value `"x"` with `does_not_prepare`.
    for (vault_val, expect_secret_ok) in [("", true), ("x", false)] {
        let mut static_v = RequestSpec::http("GET", "http://example.test/items");
        static_v.auth = AuthConfig::Bearer { token: SensitiveValue::template("{{outer}}"), prefix: "Bearer".into() };
        static_v.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });
        let (id_sv, mut c_sv) = step(static_v);
        c_sv.var_layers = vec![anvil_engine::vars::VarLayer {
            label: "workspace".into(),
            vars: vec![
                anvil_engine::vars::VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024), secret: true, literal: true },
                anvil_engine::vars::VarEntry {
                    name: "v".into(),
                    value: anvil_engine::vars::DEFERRED_SECRET_VALUE.into(),
                    secret: true,
                    literal: true,
                },
                anvil_engine::vars::VarEntry { name: "outer".into(), value: "{{pad}}{{v}}".into(), secret: true, literal: false },
            ],
        }];
        c_sv.secrets = std::sync::Arc::new(CountingVault {
            secret: anvil_domain::secret::SecretRef { id: anvil_domain::Id::new(), label: "static-vault".into() },
            var_pos: (0, 1),
            value: vault_val,
            calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let fx_sv = Fx::new(iterations(1, 1), vec![(id_sv, c_sv, "static-vault")], None);
        assert_eq!(export_codes(&fx_sv), ["secret_unavailable"]);
        let sec_res = fx_sv.export(&ExportOptions { include_secrets: true, ..ExportOptions::default() });
        if expect_secret_ok {
            assert!(sec_res.is_ok(), "exact 8 MiB static property + empty vault must succeed with include_secrets");
        } else {
            assert_eq!(codes(&refused(sec_res)), ["does_not_prepare"]);
        }
    }
}
