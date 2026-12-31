//! Collection-runner scenarios over real sockets: fixtures + the shared
//! engine. The provider hands the runner in-memory contexts; nothing about
//! the engine is mocked. Fixture ground truth is used only to check what
//! actually reached the peer.

use anvil_domain::Id;
use anvil_domain::assertions::{Assertion, AssertionKind, Comparison, Extraction, ExtractionSource};
use anvil_domain::outcome::{ApplicationState, AssertionState, TransportState};
use anvil_domain::request::{Body, KeyValue, RequestSpec};
use anvil_domain::runner::*;
use anvil_domain::settings::{Limits, SettingsOverrides};
use anvil_domain::workspace::DatasetFormat;
use anvil_engine::vars::{VarEntry, VarLayer};
use anvil_engine::{Engine, ExecutionContext, ExecutionOutput};
use anvil_fixtures::GroundTruth;
use anvil_fixtures::http as fx;
use anvil_runner::provider::MemoryProvider;
use anvil_runner::{PlannedStep, ProvidedStep, RunDataset, RunError, RunOptions, RunPlan, StepError, StepProvider};
use parking_lot::Mutex;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn init() {
    anvil_transport::init();
    anvil_fixtures::init();
}

fn assertion(kind: AssertionKind) -> Assertion {
    Assertion { enabled: true, label: String::new(), kind }
}

/// Records what the runner hands over for history, like the app does.
#[derive(Default)]
struct Recording {
    inner: MemoryProvider,
    records: Mutex<Vec<(String, Vec<u8>)>>,
}

impl Recording {
    fn add(&mut self, name: &str, spec: RequestSpec) -> Id {
        let id = Id::new();
        let mut ctx = ExecutionContext::standalone(spec);
        ctx.request_id = Some(id);
        self.inner.insert(id, name, ctx);
        id
    }

    /// A step prepared under a sealed import root (`ExecutionContext::scope`).
    fn add_scoped(&mut self, name: &str, spec: RequestSpec, scope: Option<Id>) -> Id {
        let id = Id::new();
        let mut ctx = ExecutionContext::standalone(spec);
        ctx.request_id = Some(id);
        ctx.scope = scope;
        self.inner.insert(id, name, ctx);
        id
    }

    fn add_with(&mut self, name: &str, spec: RequestSpec, settings: SettingsOverrides) -> Id {
        let id = Id::new();
        let mut ctx = ExecutionContext::standalone(spec);
        ctx.request_id = Some(id);
        ctx.settings_layers.push(("request".into(), settings));
        self.inner.insert(id, name, ctx);
        id
    }

    fn history_text(&self) -> String {
        self.records.lock().iter().map(|(r, b)| format!("{r}\n{}", String::from_utf8_lossy(b))).collect::<Vec<_>>().join("\n")
    }
}

impl StepProvider for Recording {
    fn step(&self, request_id: &Id) -> Result<ProvidedStep, StepError> {
        self.inner.step(request_id)
    }

    fn record(&self, out: &ExecutionOutput) -> Result<(), StepError> {
        self.records.lock().push((serde_json::to_string(&out.record).unwrap(), out.body.to_vec()));
        Ok(())
    }
}

fn plan(steps: &[(Id, &str)]) -> RunPlan {
    let mut p = RunPlan::folder(Id::new(), None, "Tests", steps.iter().map(|(i, n)| (*i, n.to_string())).collect());
    p.name = "Runner test".into();
    p
}

fn exports(r: &RunReport) -> (String, String, String) {
    (anvil_runner::to_json(r), anvil_runner::to_junit(r), anvil_runner::to_html(r))
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn chaining_extracts_a_token_and_the_next_step_sends_it() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let mut login = RequestSpec::http("POST", &f.url("/status/200"));
    login.params.push(KeyValue::new("body", r#"{"token":"\u007b\u007bsecret\u007d\u007d","user":"alice"}"#));
    login.extractions.push(Extraction {
        variable: "auth_token".into(),
        source: ExtractionSource::JsonPath { path: "$.token".into() },
        sensitive: false,
    });
    login.assertions.push(assertion(AssertionKind::Status { comparison: Comparison::Equals, value: "200".into() }));
    let login_id = p.add("Login", login);
    let mut me = RequestSpec::http("GET", &f.url("/echo"));
    me.headers.push(KeyValue::new("X-Token", "{{auth_token}}"));
    me.headers.push(KeyValue::new("X-Step", "{{anvil.iteration}}/{{anvil.step}}"));
    let me_id = p.add("Me", me);
    p.inner.steps.get_mut(&me_id).unwrap().1.var_layers.push(VarLayer {
        label: "workspace".into(),
        vars: vec![VarEntry { name: "secret".into(), value: "vault-secret-1".into(), secret: true, literal: false }],
    });

    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, plan(&[(login_id, "Login"), (me_id, "Me")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r.completion, RunnerCompletion::Completed);
    assert!(r.passed(), "{r:#?}");
    assert_eq!(r.totals.steps_executed, 2);
    let steps = &r.iterations[0].steps;
    assert_eq!(steps[0].extracted, vec!["auth_token".to_string()]);
    assert_eq!(steps[0].assertions, Some(AssertionState::Pass));
    assert_eq!(steps[1].status, RunStepStatus::Passed);
    assert!(steps[0].execution_id.is_some() && steps[0].execution_id != steps[1].execution_id);
    // Ground truth: the fixture received the extracted token on step 2.
    let seen = f.log.last_request_headers().unwrap();
    assert_eq!(header(&seen, "x-token"), Some("{{secret}}"));
    assert_eq!(header(&seen, "x-step"), Some("0/1"), "anvil.iteration / anvil.step builtins");
    assert_eq!(p.records.lock().len(), 2, "each executed step is handed over for history");
}

#[tokio::test]
async fn oversized_sensitive_extractions_fail_closed_and_discard_response_data() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let mut request = RequestSpec::http("POST", &f.url("/echo"));
    request.body = Body::Raw { text: "x".repeat(64 * 1024 + 1), content_type: Some("text/plain".into()) };
    request.extractions.push(Extraction {
        variable: "large_secret".into(),
        source: ExtractionSource::JsonPath { path: "$.body".into() },
        sensitive: true,
    });
    let request_id = p.add("Large extraction", request);

    let engine = Engine::new();
    let report = anvil_runner::run(&engine, &p, plan(&[(request_id, "Large extraction")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();

    assert!(!report.passed(), "{report:#?}");
    assert!(report.iterations[0].steps[0].extracted.is_empty());
    assert!(report.notes.iter().any(|note| note.contains("large_secret") && note.contains("64 KiB limit")));
    let record = p.records.lock();
    assert!(record[0].1.is_empty(), "the response body was discarded");
    assert!(record[0].0.contains("large_secret"));
    assert!(record[0].0.contains("\"attempts\":[]"), "redirect records were discarded");
    assert!(record[0].0.contains("\"assertion_results\":[]"), "assertion results were discarded");
    assert!(!record[0].0.contains("\"response\":"), "response headers and body were discarded");
    assert!(!record[0].0.contains(&"x".repeat(64 * 1024 + 1)));
}

#[tokio::test]
async fn oversized_sensitive_extractions_do_not_store_cookies_or_fall_back_to_outer_variables() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let mut request = RequestSpec::http("GET", &f.url("/sse?count=3000&interval=0&set_cookie=oversized%3Dstored"));
    request.extractions.push(Extraction {
        variable: "large_secret".into(),
        source: ExtractionSource::Regex { pattern: "(?s)(.*)".into(), group: 1 },
        sensitive: true,
    });
    let first_id = p.add("Large extraction", request);

    let second_id = Id::new();
    let mut second = ExecutionContext::standalone(RequestSpec::http("GET", &f.url("/echo")));
    second.request_id = Some(second_id);
    second.spec.headers.push(KeyValue::new("X-Token", "{{large_secret}}"));
    second.var_layers.push(VarLayer {
        label: "workspace".into(),
        vars: vec![VarEntry { name: "large_secret".into(), value: "outer-value".into(), secret: false, literal: false }],
    });
    p.inner.insert(second_id, "Use large extraction", second);

    let third_id = p.add("Check cookie jar", RequestSpec::http("GET", &f.url("/echo")));
    let engine = Engine::new();
    let report = anvil_runner::run(
        &engine,
        &p,
        plan(&[(first_id, "Large extraction"), (second_id, "Use large extraction"), (third_id, "Check cookie jar")]),
        RunOptions::default(),
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let steps = &report.iterations[0].steps;
    assert_eq!(steps[0].status, RunStepStatus::Failed);
    assert_ne!(steps[1].status, RunStepStatus::Passed);
    assert!(!engine.has_cookie_jar("standalone"));
    let records = p.records.lock();
    assert!(records[1].0.contains("large_secret"), "the later step reports the unavailable variable");
    assert!(!records[2].0.contains("oversized=stored"));
    assert!(!records[2].0.contains("Cookie"), "the discarded response cookie was not sent later");
}

#[tokio::test]
async fn a_later_extraction_within_the_limit_makes_the_variable_available_again() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let mut large = RequestSpec::http("POST", &f.url("/echo"));
    large.body = Body::Raw { text: "x".repeat(64 * 1024 + 1), content_type: Some("text/plain".into()) };
    large.extractions.push(Extraction {
        variable: "session".into(),
        source: ExtractionSource::JsonPath { path: "$.body".into() },
        sensitive: true,
    });
    let large_id = p.add("Large extraction", large);
    let mut small = RequestSpec::http("POST", &f.url("/status/200"));
    small.params.push(KeyValue::new("body", r#"{"token":"tok-small-0001"}"#));
    small.extractions.push(Extraction {
        variable: "session".into(),
        source: ExtractionSource::JsonPath { path: "$.token".into() },
        sensitive: true,
    });
    let small_id = p.add("Small extraction", small);
    let mut send = RequestSpec::http("GET", &f.url("/echo"));
    send.headers.push(KeyValue::new("X-Token", "{{session}}"));
    let send_id = p.add("Send", send);

    let engine = Engine::new();
    let report = anvil_runner::run(
        &engine,
        &p,
        plan(&[(large_id, "Large extraction"), (small_id, "Small extraction"), (send_id, "Send")]),
        RunOptions::default(),
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let steps = &report.iterations[0].steps;
    assert_eq!(steps[0].status, RunStepStatus::Failed);
    assert_eq!(steps[2].status, RunStepStatus::Passed, "{report:#?}");
    let seen = f.log.last_request_headers().unwrap();
    assert_eq!(header(&seen, "x-token"), Some("tok-small-0001"));
}

fn token_login(f: &fx::Fixture, token: &str) -> RequestSpec {
    let mut s = RequestSpec::http("POST", &f.url("/status/200"));
    s.params.push(KeyValue::new("body", format!(r#"{{"token":"{token}"}}"#)));
    s.extractions.push(Extraction {
        variable: "auth_token".into(),
        source: ExtractionSource::JsonPath { path: "$.token".into() },
        sensitive: true,
    });
    s
}

fn step_echo(f: &fx::Fixture, step: &str, headers: &[(&str, &str)]) -> RequestSpec {
    let mut s = RequestSpec::http("GET", &f.url("/echo"));
    s.headers.push(KeyValue::new("X-Step", step));
    for (name, value) in headers {
        s.headers.push(KeyValue::new(*name, *value));
    }
    s
}

/// `(X-Step, X-Token, X-Pass)` of every request the fixture received.
fn received_steps(f: &fx::Fixture) -> Vec<(String, Option<String>, Option<String>)> {
    f.log
        .entries()
        .into_iter()
        .filter_map(|e| match e.event {
            GroundTruth::RequestReceived { headers, .. } => {
                let get = |n: &str| header(&headers, n).map(str::to_string);
                Some((get("x-step")?, get("x-token"), get("x-pass")))
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn extracted_values_and_dataset_rows_stay_on_their_side_of_an_import_root() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let root = Some(Id::new());
    let mut p = Recording::default();
    let login = p.add("Login", token_login(&f, "tok-user-0001"));
    // Under a sealed import root: a value extracted outside it and the run's
    // dataset row are not there, so these two are never sent.
    let leak = p.add_scoped("Leak", step_echo(&f, "leak", &[("X-Token", "{{auth_token}}")]), root);
    let row = p.add_scoped("Row", step_echo(&f, "row", &[("X-Pass", "{{password}}")]), root);
    // What the root's own steps extract stays under it.
    let own = p.add_scoped("Own", token_login(&f, "tok-imported-0002"), root);
    let imported = p.add_scoped("Imported", step_echo(&f, "imported", &[("X-Token", "{{auth_token}}")]), root);
    let me = p.add("Me", step_echo(&f, "me", &[("X-Token", "{{auth_token}}"), ("X-Pass", "{{password}}")]));
    let mut pl = plan(&[(login, "Login"), (leak, "Leak"), (row, "Row"), (own, "Own"), (imported, "Imported"), (me, "Me")]);
    pl.dataset = Some(RunDataset::parse("users", DatasetFormat::Csv, b"password\npw-row-secret-1\n", &["password".into()]).unwrap());

    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
    let steps = &r.iterations[0].steps;
    assert_ne!(steps[1].status, RunStepStatus::Passed);
    assert_ne!(steps[2].status, RunStepStatus::Passed);
    assert_eq!(steps[4].status, RunStepStatus::Passed, "{r:#?}");
    assert_eq!(steps[5].status, RunStepStatus::Passed, "{r:#?}");
    // Ground truth: what reached the peer.
    let some = |s: &str| Some(s.to_string());
    let expected =
        [("imported".to_string(), some("tok-imported-0002"), None), ("me".to_string(), some("tok-user-0001"), some("pw-row-secret-1"))];
    assert_eq!(received_steps(&f), expected);
    // The report says why the root's steps got no dataset row.
    let skipped = anvil_engine::context::DATASET_SKIPPED_UNDER_IMPORT_ROOT;
    assert_eq!(r.notes.iter().filter(|n| n.as_str() == skipped).count(), 1, "{:?}", r.notes);
}

/// docs/runner.md: "Extracted values never cross iterations". A step that
/// uses a token before this iteration's login must not send the previous
/// iteration's (another dataset row's user, say): it is not sent at all.
#[tokio::test]
async fn a_value_extracted_in_one_iteration_is_not_sent_in_the_next() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let early = p.add("Early", step_echo(&f, "early", &[("X-Token", "{{auth_token}}")]));
    let login = p.add("Login", token_login(&f, "tok-user-0001"));
    let after = p.add("After", step_echo(&f, "after", &[("X-Token", "{{auth_token}}")]));
    let mut pl = plan(&[(early, "Early"), (login, "Login"), (after, "After")]);
    pl.iterations = 2;
    let r = anvil_runner::run(&Engine::new(), &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert_eq!(r.iterations.len(), 2);
    for it in &r.iterations {
        let status: Vec<RunStepStatus> = it.steps.iter().map(|s| s.status).collect();
        assert_eq!(status, [RunStepStatus::Failed, RunStepStatus::Passed, RunStepStatus::Passed], "iteration {}", it.index);
        assert_eq!(it.steps[0].failed_dimensions, [OutcomeDimension::Transport]);
    }
    // Ground truth: the early step never reached the peer.
    let after = ("after".to_string(), Some("tok-user-0001".to_string()), None);
    assert_eq!(received_steps(&f), [after.clone(), after]);
}

/// docs/runner.md, "Variables and precedence": saved variables, then the
/// iteration's dataset row, then what this iteration extracted. A key missing
/// from a JSON row leaves the variable to the saved value, while `null` is an
/// empty string that overrides it.
#[tokio::test]
async fn a_dataset_row_overrides_saved_variables_and_an_extraction_overrides_the_row() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let before = p.add("Before", step_echo(&f, "before", &[("X-Token", "[{{auth_token}}]")]));
    let login = p.add("Login", token_login(&f, "tok-extracted-3"));
    let after = p.add("After", step_echo(&f, "after", &[("X-Token", "[{{auth_token}}]")]));
    for (_, ctx) in p.inner.steps.values_mut() {
        let saved = VarEntry { name: "auth_token".into(), value: "saved-1".into(), secret: false, literal: false };
        ctx.var_layers.push(VarLayer { label: "environment:lab".into(), vars: vec![saved] });
    }
    let mut pl = plan(&[(before, "Before"), (login, "Login"), (after, "After")]);
    let rows = br#"[{"auth_token":"row-2"},{"other":"x"},{"auth_token":null}]"#;
    pl.dataset = Some(RunDataset::parse("tokens", DatasetFormat::Json, rows, &[]).unwrap());
    let r = anvil_runner::run(&Engine::new(), &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert!(r.passed(), "{r:#?}");
    let sent: Vec<(String, String)> = received_steps(&f).into_iter().map(|(step, token, _)| (step, token.unwrap())).collect();
    let expected = [
        ("before", "[row-2]"),
        ("after", "[tok-extracted-3]"),
        ("before", "[saved-1]"),
        ("after", "[tok-extracted-3]"),
        ("before", "[]"),
        ("after", "[tok-extracted-3]"),
    ];
    assert_eq!(sent, expected.map(|(step, token)| (step.to_string(), token.to_string())));
}

#[tokio::test]
async fn csv_and_json_datasets_drive_iterations_and_sensitive_columns_stay_out_of_reports() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    for (format, bytes) in [
        (DatasetFormat::Csv, b"user,password\nalice,pw-alice-secret-1\nbob,pw-bob-secret-22\n".to_vec()),
        (
            DatasetFormat::Json,
            br#"[{"user":"alice","password":"pw-alice-secret-1"},{"user":"bob","password":"pw-bob-secret-22"}]"#.to_vec(),
        ),
    ] {
        f.log.clear();
        let mut p = Recording::default();
        let mut spec = RequestSpec::http("GET", &f.url("/echo"));
        spec.params.push(KeyValue::new("user", "{{user}}"));
        spec.params.push(KeyValue::new("pw", "{{password}}"));
        spec.headers.push(KeyValue::new("X-Pass", "{{password}}"));
        // The echo body carries the password back; this assertion's observed
        // value therefore contains it.
        spec.assertions.push(assertion(AssertionKind::JsonPath {
            path: "$.target".into(),
            comparison: Comparison::Contains,
            value: "no-such-thing".into(),
        }));
        let id = p.add("Echo {{user}}", spec);
        let mut pl = plan(&[(id, "Echo")]);
        pl.dataset = Some(RunDataset::parse("users", format, &bytes, &["password".into()]).unwrap());
        let engine = Engine::new();
        let r = anvil_runner::run(&engine, &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
        assert_eq!(r.totals.iterations_planned, 2, "iterations default to the dataset rows");
        assert_eq!(r.iterations.iter().map(|i| i.dataset_row).collect::<Vec<_>>(), vec![Some(1), Some(2)]);
        assert_eq!(r.totals.assertion_failures, 2);
        assert_eq!(r.totals.transport_failures + r.totals.application_failures, 0);
        let ds = r.dataset.as_ref().unwrap();
        assert_eq!((ds.rows, ds.sensitive_columns.clone()), (2, vec!["password".to_string()]));
        assert!(!r.notes.iter().any(|n| n.as_str() == anvil_engine::context::DATASET_SKIPPED_UNDER_IMPORT_ROOT), "{:?}", r.notes);

        // Ground truth: each row reached the fixture with its real values.
        let reqs = f.log.requests();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].1.contains("user=alice") && reqs[0].1.contains("pw=pw-alice-secret-1"), "{reqs:?}");
        assert!(reqs[1].1.contains("user=bob"));
        let seen = f.log.last_request_headers().unwrap();
        assert_eq!(header(&seen, "x-pass"), Some("pw-bob-secret-22"));

        let (json, junit, html) = exports(&r);
        for (label, text) in [("json", &json), ("junit", &junit), ("html", &html), ("history", &p.history_text())] {
            assert!(
                !text.contains("pw-alice-secret-1") && !text.contains("pw-bob-secret-22"),
                "{format:?} {label} leaked a sensitive column"
            );
        }
        assert!(json.contains("user=alice"), "non-sensitive values are kept");
    }
}

#[tokio::test]
async fn sensitive_extraction_is_redacted_from_report_junit_html_and_history() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let token = "tok-SENSITIVE-9876";
    let mut p = Recording::default();
    let mut login = RequestSpec::http("POST", &f.url("/status/200"));
    login.params.push(KeyValue::new("body", format!(r#"{{"access":"{token}"}}"#)));
    login.params.push(KeyValue::new("header", format!("X-Issued:{token}")));
    login.extractions.push(Extraction {
        variable: "access".into(),
        source: ExtractionSource::JsonPath { path: "$.access".into() },
        sensitive: true,
    });
    // Fails, and its observed value is the token itself — which the engine
    // cannot know is sensitive yet (it is extracted by this very step).
    login.assertions.push(assertion(AssertionKind::Header { name: "X-Issued".into(), comparison: Comparison::Equals, value: "x".into() }));
    let login_id = p.add("Login", login);
    let mut use_it = RequestSpec::http("GET", &f.url("/echo"));
    use_it.params.push(KeyValue::new("t", "{{access}}"));
    use_it.headers.push(KeyValue::new("X-Custom-Auth", "{{access}}"));
    use_it.assertions.push(assertion(AssertionKind::JsonPath {
        path: "$.target".into(),
        comparison: Comparison::Equals,
        value: "x".into(),
    }));
    let use_id = p.add("Use", use_it);

    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, plan(&[(login_id, "Login"), (use_id, "Use")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r.totals.steps_executed, 2);
    assert_eq!(r.totals.assertion_failures, 2);
    let seen = f.log.last_request_headers().unwrap();
    assert_eq!(header(&seen, "x-custom-auth"), Some(token), "the real value is sent");
    let (json, junit, html) = exports(&r);
    for (label, text) in [("json", &json), ("junit", &junit), ("html", &html), ("history", &p.history_text())] {
        assert!(!text.contains(token), "{label} leaked the sensitive extracted value");
    }
    assert!(json.contains(anvil_domain::secret::REDACTED), "values are replaced, not dropped silently");
    assert_eq!(p.records.lock().len(), 2);
}

#[tokio::test]
async fn stop_on_failure_stops_only_the_iteration_and_fail_on_is_configurable() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let ok = p.add("OK", RequestSpec::http("GET", &f.url("/status/200")));
    let boom = p.add("Boom", RequestSpec::http("GET", &f.url("/status/500")));
    let after = p.add("After", RequestSpec::http("GET", &f.url("/count/after")));
    let engine = Engine::new();

    let mut pl = plan(&[(ok, "OK"), (boom, "Boom"), (after, "After")]);
    pl.stop_on_failure = true;
    pl.iterations = 2;
    let r = anvil_runner::run(&engine, &p, pl.clone(), RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert_eq!(r.completion, RunnerCompletion::Completed, "stop_on_failure ends iterations, not the run");
    assert_eq!(r.iterations.len(), 2);
    for it in &r.iterations {
        assert_eq!(it.status, RunIterationStatus::Failed);
        assert_eq!(it.stopped_at_step, Some(1));
        assert_eq!(it.steps[1].status, RunStepStatus::Failed);
        assert_eq!(it.steps[1].failed_dimensions, vec![OutcomeDimension::Application]);
        assert_eq!(it.steps[1].transport, Some(TransportState::Completed), "the exchange itself completed");
        assert_eq!(it.steps[2].status, RunStepStatus::Skipped);
        assert!(it.steps[2].execution_id.is_none());
    }
    assert_eq!(*f.state.counters.lock().get("after").unwrap_or(&0), 0, "ground truth: the step after the failure was never sent");
    assert_eq!((r.totals.steps_skipped, r.totals.steps_failed, r.totals.steps_passed), (2, 2, 2));

    // Application failures not counted: step 2 passes, step 3 runs.
    let opts = RunOptions { fail_on: FailOn { application: false, ..FailOn::default() }, ..Default::default() };
    let r = anvil_runner::run(&engine, &p, pl, opts, CancellationToken::new()).await.unwrap();
    assert!(r.passed());
    assert_eq!(r.iterations[0].steps[1].status, RunStepStatus::Passed);
    assert_eq!(r.iterations[0].steps[1].failed_dimensions, vec![OutcomeDimension::Application], "the dimension is still reported");
    assert_eq!(r.totals.application_failures, 2);
    assert_eq!(*f.state.counters.lock().get("after").unwrap(), 2);
}

#[tokio::test]
async fn assertion_failures_are_distinct_from_transport_failures() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut p = Recording::default();
    let mut wrong = RequestSpec::http("GET", &f.url("/status/200"));
    wrong.assertions.push(assertion(AssertionKind::Status { comparison: Comparison::Equals, value: "201".into() }));
    let a = p.add("Wrong status", wrong);
    let b = p.add("Nobody home", RequestSpec::http("GET", &format!("http://127.0.0.1:{closed}/")));
    let engine = Engine::new();
    let r =
        anvil_runner::run(&engine, &p, plan(&[(a, "Wrong status"), (b, "Nobody home")]), RunOptions::default(), CancellationToken::new())
            .await
            .unwrap();
    let s = &r.iterations[0].steps;
    assert_eq!(s[0].status, RunStepStatus::Failed);
    assert_eq!(s[0].failed_dimensions, vec![OutcomeDimension::Assertions]);
    assert_eq!(
        (s[0].transport, s[0].application, s[0].assertions),
        (Some(TransportState::Completed), Some(ApplicationState::Success), Some(AssertionState::Fail))
    );
    assert_eq!(s[1].status, RunStepStatus::Failed);
    assert_eq!(s[1].failed_dimensions, vec![OutcomeDimension::Transport]);
    assert_eq!((s[1].transport, s[1].application), (Some(TransportState::Failed), Some(ApplicationState::NotEvaluated)));
    assert!(s[1].message.is_some(), "the typed transport failure is surfaced");
    assert_eq!((r.totals.transport_failures, r.totals.application_failures, r.totals.assertion_failures), (1, 0, 1));

    let junit = anvil_runner::to_junit(&r);
    let doc = roxmltree::Document::parse(&junit).unwrap();
    let cases: Vec<_> = doc.descendants().filter(|n| n.has_tag_name("testcase")).collect();
    assert_eq!(cases.len(), 2);
    let failure = cases[0].children().find(|n| n.has_tag_name("failure")).expect("assertion failure is a JUnit failure");
    assert_eq!(failure.attribute("type"), Some("assertion"));
    let error = cases[1].children().find(|n| n.has_tag_name("error")).expect("transport failure is a JUnit error");
    assert_eq!(error.attribute("type"), Some("transport"));
    let root = doc.root_element();
    assert_eq!((root.attribute("failures"), root.attribute("errors")), (Some("1"), Some("1")));
}

#[tokio::test]
async fn untrusted_scenarios_are_refused_unless_explicitly_allowed() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let id = p.add("Imported", RequestSpec::http("GET", &f.url("/status/200")));
    let scenario = anvil_domain::workspace::Scenario {
        meta: Default::default(),
        workspace_id: Id::new(),
        name: "Imported flow".into(),
        description: String::new(),
        steps: vec![anvil_domain::workspace::ScenarioStep { request_id: id, enabled: true, delay_ms: 0 }],
        dataset_id: None,
        iterations: 1,
        stop_on_failure: false,
        trusted: false,
    };
    let pl = RunPlan::from_scenario(&scenario, &|_| "Imported".into(), None);
    let engine = Engine::new();
    let e = anvil_runner::run(&engine, &p, pl.clone(), RunOptions::default(), CancellationToken::new()).await.unwrap_err();
    assert!(matches!(e, RunError::Untrusted(_)), "{e}");
    assert!(e.to_string().contains("Nothing was sent"));
    assert_eq!(f.log.count_requests(), 0, "ground truth: nothing reached the peer");

    let r = anvil_runner::run(&engine, &p, pl, RunOptions { allow_untrusted: true, ..Default::default() }, CancellationToken::new())
        .await
        .unwrap();
    assert!(matches!(r.source, RunSource::Scenario { untrusted_override: true, .. }));
    assert!(r.notes.iter().any(|n| n.contains("not trusted")));
    assert!(anvil_runner::to_html(&r).contains("Untrusted scenario"));
    assert_eq!(f.log.count_requests(), 1);
}

#[tokio::test]
async fn cancellation_mid_run_finishes_with_a_partial_report() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let fast = p.add("Fast", RequestSpec::http("GET", &f.url("/status/200")));
    let slow = p.add("Slow", RequestSpec::http("GET", &f.url("/delay-headers/10000")));
    let never = p.add("Never", RequestSpec::http("GET", &f.url("/count/never")));
    let mut pl = plan(&[(fast, "Fast"), (slow, "Slow"), (never, "Never")]);
    pl.iterations = 3;
    let cancel = CancellationToken::new();
    let events: Arc<Mutex<Vec<RunEvent>>> = Arc::default();
    let (ev2, c2) = (events.clone(), cancel.clone());
    let sink: anvil_runner::RunEventSink = Arc::new(move |e: RunEvent| {
        if let RunEvent::StepStarted { step: 1, .. } = &e {
            let c = c2.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                c.cancel();
            });
        }
        ev2.lock().push(e);
    });
    let engine = Engine::new();
    let t = std::time::Instant::now();
    let r = anvil_runner::run(&engine, &p, pl, RunOptions { events: Some(sink), ..Default::default() }, cancel).await.unwrap();
    assert!(t.elapsed() < std::time::Duration::from_secs(5), "cancel is prompt");
    assert_eq!(r.completion, RunnerCompletion::Canceled);
    assert!(r.partial && !r.passed());
    assert_eq!((r.totals.iterations_planned, r.totals.iterations_started, r.totals.iterations_incomplete), (3, 1, 1));
    let s = &r.iterations[0].steps;
    assert_eq!(s[0].status, RunStepStatus::Passed);
    assert_eq!(s[1].status, RunStepStatus::Canceled);
    assert_eq!(s[1].transport, Some(TransportState::Canceled));
    assert!(s[1].execution_id.is_some(), "the in-flight step still has its record");
    assert_eq!(s[2].status, RunStepStatus::Canceled);
    assert!(s[2].execution_id.is_none());
    assert_eq!((r.totals.steps_canceled_in_flight, r.totals.steps_canceled), (1, 1));
    assert_eq!(*f.state.counters.lock().get("never").unwrap_or(&0), 0, "ground truth: nothing after the cancel was sent");
    let ev = events.lock();
    assert!(matches!(ev.first(), Some(RunEvent::RunStarted { .. })));
    assert!(matches!(ev.last(), Some(RunEvent::RunFinished { completion: RunnerCompletion::Canceled, .. })));
    let (_, junit, html) = exports(&r);
    roxmltree::Document::parse(&junit).unwrap();
    assert!(html.contains("Partial report"));
}

/// Canceling while a step waits out its delay ends the wait: the step says it
/// was not sent, and neither it nor anything after it reaches the peer.
#[tokio::test]
async fn cancellation_during_think_time_sends_nothing_more() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let first = p.add("First", RequestSpec::http("GET", &f.url("/count/first")));
    let waiting = p.add("Waiting", RequestSpec::http("GET", &f.url("/count/waiting")));
    let mut pl = plan(&[(first, "First"), (waiting, "Waiting"), (first, "Later")]);
    pl.steps[1].delay_ms = anvil_runner::MAX_DELAY_MS;
    pl.iterations = 2;
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    // The run has no other await between finishing step 0 and the delay, so
    // on this current-thread runtime the task cancels during the delay.
    let sink: anvil_runner::RunEventSink = Arc::new(move |e: RunEvent| {
        if let RunEvent::StepFinished { step: 0, .. } = &e {
            let c = c.clone();
            tokio::spawn(async move { c.cancel() });
        }
    });
    let opts = RunOptions { events: Some(sink), ..Default::default() };
    let engine = Engine::new();
    let run = anvil_runner::run(&engine, &p, pl, opts, cancel);
    let r = tokio::time::timeout(std::time::Duration::from_secs(60), run).await.expect("the delay is cut short").unwrap();
    assert_eq!(r.completion, RunnerCompletion::Canceled);
    assert!(r.partial && !r.passed());
    assert_eq!(r.iterations.len(), 1);
    let s = &r.iterations[0].steps;
    assert_eq!(s.iter().map(|x| x.status).collect::<Vec<_>>(), [RunStepStatus::Passed, RunStepStatus::Canceled, RunStepStatus::Canceled]);
    assert_eq!((s[1].message.as_deref(), s[1].execution_id), (Some("canceled during think time; not sent"), None));
    assert_eq!((r.totals.steps_canceled_in_flight, r.totals.steps_canceled), (0, 2));
    assert_eq!(f.log.requests(), [("GET".to_string(), "/count/first".to_string())]);
}

#[tokio::test]
async fn junit_is_well_formed_with_hostile_names_and_html_escapes_response_markup() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let script = "<script>alert('x')</script>";
    let mut spec = RequestSpec::http("GET", &f.url("/status/200"));
    spec.params.push(KeyValue::new("body", format!(r#"{{"msg":"{script}","n":"]]> & \u0001"}}"#)));
    spec.params.push(KeyValue::new("header", format!("X-Note:{script}")));
    spec.assertions.push(assertion(AssertionKind::Header { name: "X-Note".into(), comparison: Comparison::Equals, value: "ok".into() }));
    spec.assertions.push(assertion(AssertionKind::JsonPath { path: "$.msg".into(), comparison: Comparison::Equals, value: "ok".into() }));
    spec.assertions.push(assertion(AssertionKind::JsonPath { path: "$.n".into(), comparison: Comparison::Equals, value: "ok".into() }));
    let hostile = "Login <b>&amp;</b> \"q\" 'a' \u{1} ]]> --";
    let id = p.add(hostile, spec);
    let engine = Engine::new();
    let mut pl = plan(&[(id, hostile)]);
    pl.name = format!("Suite {script}");
    let r = anvil_runner::run(&engine, &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
    let step = &r.iterations[0].steps[0];
    assert!(
        step.assertion_results.iter().any(|a| a.actual.as_deref() == Some(script)),
        "the response-derived markup is in the report: {step:#?}"
    );

    let (_, junit, html) = exports(&r);
    let doc = roxmltree::Document::parse(&junit).expect("JUnit XML is well-formed");
    let case = doc.descendants().find(|n| n.has_tag_name("testcase")).unwrap();
    assert!(case.attribute("name").unwrap().contains("Login <b>&amp;</b>"), "names round-trip through escaping");
    assert!(case.children().any(|n| n.has_tag_name("failure")));

    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script"), "no script element can appear");
    assert!(lower.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
    assert!(!lower.contains(" src=") && !lower.contains(" href=") && !lower.contains("<link") && !lower.contains("<img"));
    assert!(html.contains("Content-Security-Policy") && html.contains("default-src 'none'"));
    assert!(!html.contains('\u{1}'));
}

#[tokio::test]
async fn report_is_bounded_and_events_are_throttled_without_losing_totals() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let a = p.add("A", RequestSpec::http("GET", &f.url("/status/200")));
    let b = p.add("B", RequestSpec::http("GET", &f.url("/status/404")));
    let mut pl = plan(&[(a, "A"), (b, "B")]);
    pl.iterations = 6;
    let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n2 = n.clone();
    let sink: anvil_runner::RunEventSink = Arc::new(move |_| {
        n2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    });
    let engine = Engine::new();
    let r = anvil_runner::run(
        &engine,
        &p,
        pl,
        RunOptions { max_report_steps: Some(3), events: Some(sink), ..Default::default() },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!((r.totals.steps_passed, r.totals.steps_failed), (6, 6), "totals count everything");
    let retained: usize = r.iterations.iter().map(|i| i.steps.len()).sum();
    let omitted: u32 = r.iterations.iter().map(|i| i.steps_omitted).sum();
    assert_eq!(retained + omitted as usize, 12);
    assert!(omitted > 0 && r.notes.iter().any(|x| x.contains("at most 3")));
    // Failed steps are kept preferentially.
    assert!(r.iterations.iter().flat_map(|i| &i.steps).filter(|s| s.status == RunStepStatus::Failed).count() == 6);
    assert!(n.load(std::sync::atomic::Ordering::Relaxed) > 0);
}

#[tokio::test]
async fn provider_errors_are_step_errors_and_fatal_errors_abort() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    struct Flaky {
        inner: Recording,
        missing: Id,
        fatal: Id,
    }
    impl StepProvider for Flaky {
        fn step(&self, id: &Id) -> Result<ProvidedStep, StepError> {
            if *id == self.missing {
                return Err(StepError::Step("request was deleted".into()));
            }
            if *id == self.fatal {
                return Err(StepError::Fatal("Anvil locked during the run".into()));
            }
            self.inner.step(id)
        }
    }
    let mut inner = Recording::default();
    let ok = inner.add("OK", RequestSpec::http("GET", &f.url("/status/200")));
    let (missing, fatal) = (Id::new(), Id::new());
    let p = Flaky { inner, missing, fatal };
    let steps = vec![
        PlannedStep { request_id: missing, name: "Gone".into(), enabled: true, delay_ms: 0 },
        PlannedStep { request_id: ok, name: "OK".into(), enabled: true, delay_ms: 0 },
        PlannedStep { request_id: ok, name: "Disabled".into(), enabled: false, delay_ms: 0 },
        PlannedStep { request_id: fatal, name: "Locked".into(), enabled: true, delay_ms: 0 },
        PlannedStep { request_id: ok, name: "After".into(), enabled: true, delay_ms: 0 },
    ];
    let mut pl = plan(&[]);
    pl.steps = steps;
    pl.iterations = 2;
    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert_eq!(r.completion, RunnerCompletion::Aborted);
    assert_eq!(r.abort_reason.as_deref(), Some("Anvil locked during the run"));
    let s = &r.iterations[0].steps;
    assert_eq!(
        s.iter().map(|x| x.status).collect::<Vec<_>>(),
        vec![RunStepStatus::Error, RunStepStatus::Passed, RunStepStatus::Skipped, RunStepStatus::Error, RunStepStatus::Canceled]
    );
    assert_eq!(r.iterations.len(), 1, "no further iteration after an abort");
    assert_eq!(f.log.count_requests(), 1);
    assert_eq!((r.totals.steps_errored, r.totals.steps_skipped, r.totals.steps_canceled), (2, 1, 1));
}

/// A step that could not be prepared is a failure for `stop_on_failure` too:
/// the steps that build on it are not sent, and the next iteration still runs.
#[tokio::test]
async fn stop_on_failure_also_stops_at_a_step_that_could_not_be_prepared() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let ok = p.add("OK", step_echo(&f, "ok", &[]));
    let after = p.add("After", step_echo(&f, "after", &[]));
    let mut pl = plan(&[(ok, "OK"), (Id::new(), "Gone"), (after, "After")]);
    pl.stop_on_failure = true;
    pl.iterations = 2;
    let r = anvil_runner::run(&Engine::new(), &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert_eq!(r.completion, RunnerCompletion::Completed);
    assert_eq!(r.iterations.len(), 2);
    for it in &r.iterations {
        let status: Vec<RunStepStatus> = it.steps.iter().map(|s| s.status).collect();
        assert_eq!(status, [RunStepStatus::Passed, RunStepStatus::Error, RunStepStatus::Skipped]);
        assert_eq!((it.status, it.stopped_at_step), (RunIterationStatus::Failed, Some(1)));
    }
    let sent: Vec<String> = received_steps(&f).into_iter().map(|(step, ..)| step).collect();
    assert_eq!(sent, ["ok", "ok"]);
}

/// The history hand-over after a step was sent: a step that cannot be
/// recorded is noted and the run goes on, while a fatal error (the vault
/// locked) aborts it before the next step. The step already sent keeps its
/// own result either way.
#[tokio::test]
async fn a_step_that_cannot_be_recorded_is_noted_and_a_fatal_record_error_aborts() {
    init();
    struct Unrecorded(Recording, StepError);
    impl StepProvider for Unrecorded {
        fn step(&self, id: &Id) -> Result<ProvidedStep, StepError> {
            self.0.step(id)
        }
        fn record(&self, _: &ExecutionOutput) -> Result<(), StepError> {
            Err(self.1.clone())
        }
    }
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    for fatal in [false, true] {
        f.log.clear();
        let mut inner = Recording::default();
        let a = inner.add("A", step_echo(&f, "a", &[]));
        let b = inner.add("B", step_echo(&f, "b", &[]));
        let why = "the history store is locked".to_string();
        let p = Unrecorded(inner, if fatal { StepError::Fatal(why.clone()) } else { StepError::Step(why.clone()) });
        let r = anvil_runner::run(&Engine::new(), &p, plan(&[(a, "A"), (b, "B")]), RunOptions::default(), CancellationToken::new())
            .await
            .unwrap();
        let sent: Vec<String> = received_steps(&f).into_iter().map(|(step, ..)| step).collect();
        let s = &r.iterations[0].steps;
        assert_eq!(s[0].status, RunStepStatus::Passed);
        if fatal {
            assert_eq!((r.completion, r.abort_reason.as_deref()), (RunnerCompletion::Aborted, Some(why.as_str())));
            assert!(r.partial && !r.passed());
            assert_eq!((s[1].status, r.iterations[0].status), (RunStepStatus::Canceled, RunIterationStatus::Incomplete));
            assert_eq!(sent, ["a"], "nothing is sent after the abort");
        } else {
            assert!(r.passed(), "{r:#?}");
            assert_eq!(sent, ["a", "b"]);
            assert!(r.notes.iter().any(|n| n.contains("could not be recorded in history") && n.contains(&why)), "{:?}", r.notes);
        }
    }
}

#[tokio::test]
async fn invalid_plans_are_rejected_before_any_traffic() {
    let p = Recording::default();
    let engine = Engine::new();
    let mut pl = plan(&[(Id::new(), "x")]);
    pl.steps[0].enabled = false;
    assert!(matches!(anvil_runner::run(&engine, &p, pl, RunOptions::default(), CancellationToken::new()).await, Err(RunError::Invalid(_))));
    let pl = plan(&[(Id::new(), "x")]);
    let e = anvil_runner::run(&engine, &p, pl.clone(), RunOptions { iterations: Some(0), ..Default::default() }, CancellationToken::new())
        .await;
    assert!(matches!(e, Err(RunError::Invalid(_))));
    let e = anvil_runner::run(
        &engine,
        &p,
        pl.clone(),
        RunOptions { iterations: Some(1_000_000), ..Default::default() },
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(e, Err(RunError::Invalid(m)) if m.contains("limit")));
    let mut slow = pl;
    slow.steps[0].delay_ms = anvil_runner::MAX_DELAY_MS + 1;
    assert!(anvil_runner::run(&engine, &p, slow, RunOptions::default(), CancellationToken::new()).await.is_err());
}

/// A run whose dataset makes `fixture payload` (text inside the fixture's
/// gzip body) a sensitive run value, with one step: the response body kept
/// for history and the report notes.
async fn encoded_body_run(path: &str, settings: SettingsOverrides) -> (Vec<u8>, Vec<String>) {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let id = p.add_with("Encoded", RequestSpec::http("GET", &f.url(path)), settings);
    let mut pl = plan(&[(id, "Encoded")]);
    pl.dataset = Some(RunDataset::parse("rows", DatasetFormat::Csv, b"marker\nfixture payload\n", &["marker".into()]).unwrap());
    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert_eq!(r.totals.steps_executed, 1);
    let records = p.records.lock();
    assert_eq!(records.len(), 1);
    (records[0].1.clone(), r.notes.clone())
}

fn assert_body_dropped(body: &[u8], notes: &[String]) {
    assert!(body.is_empty(), "a content-encoded body that could not be checked was kept: {} bytes", body.len());
    assert!(notes.iter().any(|n| n.contains("not kept in history")), "{notes:?}");
}

#[tokio::test]
async fn encoded_body_with_a_secret_past_the_decode_limit_is_not_kept() {
    // The decoded prefix ("compr") holds no secret, but the compressed bytes do.
    let limits = Limits { max_decoded_bytes: 5, ..Limits::default() };
    let (body, notes) = encoded_body_run("/gzip", SettingsOverrides { limits: Some(limits), ..Default::default() }).await;
    assert_body_dropped(&body, &notes);
}

#[tokio::test]
async fn malformed_compressed_body_is_not_kept() {
    let path = "/status/200?header=Content-Encoding:gzip&body=not-gzip%20fixture%20payload&ct=text/plain";
    let (body, notes) = encoded_body_run(path, SettingsOverrides::default()).await;
    assert_body_dropped(&body, &notes);
}

#[tokio::test]
async fn encoded_body_is_not_kept_when_decompression_is_off() {
    let (body, notes) = encoded_body_run("/gzip", SettingsOverrides { decompress: Some(false), ..Default::default() }).await;
    assert_body_dropped(&body, &notes);
}

#[tokio::test]
async fn completely_decoded_body_without_a_run_secret_is_kept() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let id = p.add("Gzip", RequestSpec::http("GET", &f.url("/gzip")));
    let mut pl = plan(&[(id, "Gzip")]);
    pl.dataset = Some(RunDataset::parse("rows", DatasetFormat::Csv, b"marker\nnot-in-the-body\n", &["marker".into()]).unwrap());
    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, pl, RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert!(!r.notes.iter().any(|n| n.contains("not kept in history")), "{:?}", r.notes);
    assert!(!p.records.lock()[0].1.is_empty(), "the compressed body is kept");
}

#[tokio::test]
async fn sensitive_header_extractions_scrub_metadata_and_preserve_identity_body_handling() {
    init();
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    for token in ["identity", "Forbidden", "Mixed-Coding-77"] {
        let mut p = Recording::default();
        let mut spec = RequestSpec::http("GET", &f.url("/status/403"));
        spec.params.push(KeyValue::new("ct", format!("application/x-{token}")));
        spec.params.push(KeyValue::new("body", "safe body"));
        spec.params.push(KeyValue::new("header", format!("X-Issued:{token}")));
        spec.params.push(KeyValue::new("header", format!("Content-Encoding:{}", token.to_ascii_lowercase())));
        spec.params.push(KeyValue::new("header", format!("x-{}:v", token.to_ascii_lowercase())));
        spec.extractions.push(Extraction {
            variable: "issued".into(),
            source: ExtractionSource::Header { name: "X-Issued".into() },
            sensitive: true,
        });
        spec.assertions.push(assertion(AssertionKind::Header {
            name: "Content-Encoding".into(),
            comparison: Comparison::Equals,
            value: "other".into(),
        }));
        let id = p.add("Issue", spec);
        let report =
            anvil_runner::run(&Engine::new(), &p, plan(&[(id, "Issue")]), RunOptions::default(), CancellationToken::new()).await.unwrap();
        assert_eq!(report.totals.steps_executed, 1);
        let records = p.records.lock();
        assert_eq!(records.len(), 1);
        let record: anvil_domain::execution::ExecutionRecord = serde_json::from_str(&records[0].0).unwrap();
        assert!(record.response.as_ref().unwrap().body.content_type.as_deref().unwrap().contains(anvil_domain::secret::REDACTED));
        // Closed-vocabulary identifiers (http.forbidden) describe the
        // status, not a reflected value, and must retain their identity.
        assert!(record.findings.iter().any(|f| f.code == "http.forbidden"));
        let mut content: serde_json::Value = serde_json::from_str(&records[0].0).unwrap();
        for finding in content["findings"].as_array_mut().unwrap() {
            finding.as_object_mut().unwrap().remove("code");
            finding.as_object_mut().unwrap().remove("rule_id");
        }
        let content = content.to_string();
        assert!(!content.to_ascii_lowercase().contains(&token.to_ascii_lowercase()), "{content}");
        if token == "identity" {
            assert_eq!(records[0].1, b"safe body", "identity remains uncoded even after its record value is redacted");
        } else {
            assert!(records[0].1.is_empty(), "unsupported encoded bodies cannot be checked and retained");
        }
    }
}

/// The `message` attribute of the first `element` (`failure`, `error`) in a
/// JUnit report.
fn junit_attribute(junit: &str, element: &str) -> String {
    let doc = roxmltree::Document::parse(junit).unwrap_or_else(|e| panic!("{e}: {junit}"));
    let node = doc.descendants().find(|n| n.has_tag_name(element)).unwrap_or_else(|| panic!("no <{element}>: {junit}"));
    node.attribute("message").unwrap_or_else(|| panic!("no message: {junit}")).to_string()
}

/// A chain that stopped at an interactive login never reached the API the
/// step calls: the step fails on its application dimension, as for a
/// redirect Anvil refused to follow, and says why (#713).
#[tokio::test]
async fn a_request_stopped_at_a_login_step_fails_the_step() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let id =
        p.add("Login", RequestSpec::http("GET", &a.url("/redirect?to=%2Foauth%2Fauthorize%3Fresponse_type%3Dcode%26client_id%3Dfixture")));
    let ok = p.add("Ok", RequestSpec::http("GET", &a.url("/redirect?to=%2Fecho")));
    let engine = Engine::new();
    let r =
        anvil_runner::run(&engine, &p, plan(&[(id, "Login"), (ok, "Ok")]), RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert!(!r.passed(), "{r:#?}");
    let step = &r.iterations[0].steps[0];
    assert_eq!(step.status, RunStepStatus::Failed, "{step:#?}");
    assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Application]);
    assert_eq!(step.application, Some(ApplicationState::NotEvaluated));
    let message = step.message.as_deref().unwrap_or_default();
    assert!(message.contains("stopped at a login step"), "{message}");
    assert_eq!(r.iterations[0].steps[1].status, RunStepStatus::Passed, "a redirect followed to the API passes");
    let junit = exports(&r).1;
    assert!(junit.contains("stopped at a login step"), "{junit}");
}

#[tokio::test]
async fn a_redirect_anvil_refused_to_follow_fails_the_step_and_says_why() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let b = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let to: String = url::form_urlencoded::byte_serialize(b.url("/echo").as_bytes()).collect();
    let mut spec = RequestSpec::http("POST", &a.url(&format!("/redirect?to={to}&status=307")));
    spec.body = Body::Raw { text: "password={{pw}}".into(), content_type: None };
    let id = p.add("FormRedirect", spec);
    p.inner.steps.get_mut(&id).unwrap().1.var_layers.push(VarLayer {
        label: "environment".into(),
        vars: vec![VarEntry { name: "pw".into(), value: "FORM-SECRET-PW".into(), secret: true, literal: false }],
    });
    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, plan(&[(id, "FormRedirect")]), RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert_eq!(b.log.count_requests(), 0, "ground truth: the body never reached the other origin");
    assert!(!r.passed(), "{r:#?}");
    let step = &r.iterations[0].steps[0];
    assert_eq!(step.status, RunStepStatus::Failed);
    assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Application]);
    assert_eq!(step.application, Some(ApplicationState::NotEvaluated));
    assert_eq!(step.http_status, Some(307));
    let message = step.message.as_deref().unwrap_or_default();
    assert!(message.contains("not followed") && message.contains("body holding a secret"), "{message}");
    let (json, junit, html) = exports(&r);
    for (name, text) in [("json", &json), ("junit", &junit), ("html", &html)] {
        assert!(text.contains("not followed"), "{name} names the refused redirect");
        assert!(!text.contains("FORM-SECRET-PW"), "{name} never holds the secret");
    }
    // The JUnit failure's message attribute (what CI summaries show) says why.
    let attribute = junit_attribute(&junit, "failure");
    assert!(attribute.contains("application failure") && attribute.contains("not followed"), "{attribute}");

    // A redirect response whose body is cut short: the step names both the
    // read failure and the refused redirect.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cut = listener.local_addr().unwrap();
    let location = b.url("/echo");
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf).await;
            let head = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 100\r\n\r\npartial");
            let _ = s.write_all(head.as_bytes()).await;
        }
    });
    let mut cut_spec = RequestSpec::http("POST", &format!("http://{cut}/start"));
    cut_spec.body = Body::Raw { text: "password={{pw}}".into(), content_type: None };
    let cut_id = p.add("CutRedirect", cut_spec);
    p.inner.steps.get_mut(&cut_id).unwrap().1.var_layers.push(VarLayer {
        label: "environment".into(),
        vars: vec![VarEntry { name: "pw".into(), value: "FORM-SECRET-PW".into(), secret: true, literal: false }],
    });
    let r =
        anvil_runner::run(&engine, &p, plan(&[(cut_id, "CutRedirect")]), RunOptions::default(), CancellationToken::new()).await.unwrap();
    let step = &r.iterations[0].steps[0];
    assert_eq!(step.status, RunStepStatus::Failed);
    assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Transport, OutcomeDimension::Application]);
    let message = step.message.as_deref().unwrap_or_default();
    // The refusal first, then the read failure.
    assert!(message.starts_with("The redirect was not followed: a 307 redirect would resend a body"), "{message}");
    let failure = message.split_once("redirect itself.; ").map(|(_, f)| f);
    let failure = failure.unwrap_or_else(|| panic!("both reasons: {message}"));
    assert!(!failure.is_empty(), "{message}");
    let (_, junit, _) = exports(&r);
    let error = junit_attribute(&junit, "error");
    assert!(error.contains("not followed") && error.contains(failure), "{error}");
    assert_eq!(b.log.count_requests(), 0);

    // The same with a redirect target long enough to fill the message: the
    // read failure is still there, after the refusal.
    let failure = failure.to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let long_cut = listener.local_addr().unwrap();
    let long_host = vec!["a".repeat(60); 22].join(".");
    let location = format!("http://{long_host}:9/echo");
    assert!(location.len() > 1_300);
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf).await;
            let head = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 100\r\n\r\npartial");
            let _ = s.write_all(head.as_bytes()).await;
        }
    });
    let mut long_spec = RequestSpec::http("POST", &format!("http://{long_cut}/start"));
    long_spec.body = Body::Raw { text: "password={{pw}}".into(), content_type: None };
    let long_id = p.add("LongCutRedirect", long_spec);
    p.inner.steps.get_mut(&long_id).unwrap().1.var_layers.push(VarLayer {
        label: "environment".into(),
        vars: vec![VarEntry { name: "pw".into(), value: "FORM-SECRET-PW".into(), secret: true, literal: false }],
    });
    let r = anvil_runner::run(&engine, &p, plan(&[(long_id, "LongCutRedirect")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();
    let step = &r.iterations[0].steps[0];
    assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Transport, OutcomeDimension::Application]);
    let message = step.message.as_deref().unwrap_or_default();
    assert!(message.starts_with("The redirect was not followed: a 307 redirect would resend a body"), "{message}");
    assert!(message.ends_with(&format!("; {failure}")), "{message}");
    assert!(message.len() <= 1_024, "{}", message.len());
    let (_, junit, _) = exports(&r);
    let error = junit_attribute(&junit, "error");
    assert!(error.contains("not followed") && error.contains(&failure), "{error}");

    // A 307 whose body an oversized sensitive extraction discards: the step
    // still records the refused redirect, in fixed words.
    let big = format!(r#"{{"body":"{}"}}"#, "v".repeat(65_537));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let large = listener.local_addr().unwrap();
    let location = b.url("/echo");
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf).await;
            let head = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{big}",
                big.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
        }
    });
    let mut large_spec = RequestSpec::http("POST", &format!("http://{large}/start"));
    large_spec.body = Body::Raw { text: "password={{pw}}".into(), content_type: None };
    large_spec.extractions.push(Extraction {
        variable: "large_secret".into(),
        source: ExtractionSource::JsonPath { path: "$.body".into() },
        sensitive: true,
    });
    let large_id = p.add("LargeRedirect", large_spec);
    p.inner.steps.get_mut(&large_id).unwrap().1.var_layers.push(VarLayer {
        label: "environment".into(),
        vars: vec![VarEntry { name: "pw".into(), value: "FORM-SECRET-PW".into(), secret: true, literal: false }],
    });
    let only_application = RunOptions { fail_on: FailOn { transport: false, ..FailOn::default() }, ..Default::default() };
    let r = anvil_runner::run(&engine, &p, plan(&[(large_id, "LargeRedirect")]), only_application, CancellationToken::new()).await.unwrap();
    let step = &r.iterations[0].steps[0];
    assert!(!r.passed(), "the application dimension still fails the step");
    assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Transport, OutcomeDimension::Application]);
    // The cause in fixed words, then the discarded response's reason.
    let message = step.message.as_deref().unwrap_or_default();
    assert!(
        message.starts_with(
            "The redirect was not followed: a redirect would resend a body holding a secret to another origin. Nothing was sent to the redirect target"
        ),
        "{message}"
    );
    assert!(message.contains("(its details were discarded with the response data)"), "{message}");
    assert!(
        message.ends_with("; Sensitive extraction 'large_secret' exceeded the 64 KiB limit; response data was discarded."),
        "{message}"
    );
    assert!(!message.contains(&large.to_string()) && !message.contains("/echo"), "no response data: {message}");
    assert!(!message.contains(&b.addr.to_string()), "not the redirect target: {message}");
    let (json, junit, _) = exports(&r);
    assert!(!json.contains(&"v".repeat(1024)), "the oversized value is not kept");
    let failure = junit_attribute(&junit, "failure");
    assert!(
        failure.contains("a redirect would resend a body holding a secret") && failure.contains("exceeded the 64 KiB limit"),
        "{failure}"
    );
    // Transport failures counted too (the default): the step is an error
    // that keeps both reasons.
    let r = anvil_runner::run(&engine, &p, plan(&[(large_id, "LargeRedirect")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();
    let (_, junit, _) = exports(&r);
    let error = junit_attribute(&junit, "error");
    assert!(error.contains("a redirect would resend a body holding a secret") && error.contains("exceeded the 64 KiB limit"), "{error}");
    assert_eq!(b.log.count_requests(), 0);

    // The cause survives a second discard, and a secret that redacts the
    // engine's wording of it: it travels as a type, not as words.
    let mut twice_spec = RequestSpec::http("POST", &format!("http://{large}/start"));
    twice_spec.body = Body::Raw { text: "password={{pw}}&note={{decoy}}".into(), content_type: None };
    for variable in ["large_one", "large_two"] {
        twice_spec.extractions.push(Extraction {
            variable: variable.into(),
            source: ExtractionSource::JsonPath { path: "$.body".into() },
            sensitive: true,
        });
    }
    let twice_id = p.add("TwiceDiscarded", twice_spec);
    p.inner.steps.get_mut(&twice_id).unwrap().1.var_layers.push(VarLayer {
        label: "environment".into(),
        vars: vec![
            VarEntry { name: "pw".into(), value: "FORM-SECRET-PW".into(), secret: true, literal: false },
            VarEntry { name: "decoy".into(), value: "307 redirect would resend".into(), secret: true, literal: false },
        ],
    });
    let r = anvil_runner::run(&engine, &p, plan(&[(twice_id, "TwiceDiscarded")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();
    let step = &r.iterations[0].steps[0];
    assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Transport, OutcomeDimension::Application]);
    let message = step.message.as_deref().unwrap_or_default();
    assert!(
        message.starts_with(
            "The redirect was not followed: a redirect would resend a body holding a secret to another origin. Nothing was sent"
        ),
        "{message}"
    );
    assert!(message.contains("exceeded the 64 KiB limit"), "{message}");
    assert!(!message.contains(&b.addr.to_string()) && !message.contains(&large.to_string()), "{message}");
    let (_, junit, _) = exports(&r);
    let error = junit_attribute(&junit, "error");
    assert!(error.contains("a redirect would resend a body holding a secret") && error.contains("exceeded the 64 KiB limit"), "{error}");
    assert_eq!(b.log.count_requests(), 0);

    // A complete 307 whose run secret overlaps the refusal's words: the step
    // still states the cause, in fixed words.
    let mut overlap_spec = RequestSpec::http("POST", &a.url(&format!("/redirect?to={to}&status=307")));
    overlap_spec.body = Body::Raw { text: "password={{pw}}&note={{decoy}}".into(), content_type: None };
    let overlap_id = p.add("OverlapRedirect", overlap_spec);
    p.inner.steps.get_mut(&overlap_id).unwrap().1.var_layers.push(VarLayer {
        label: "environment".into(),
        vars: vec![
            VarEntry { name: "pw".into(), value: "FORM-SECRET-PW".into(), secret: true, literal: false },
            VarEntry { name: "decoy".into(), value: "redirect would resend a body".into(), secret: true, literal: false },
        ],
    });
    let r = anvil_runner::run(&engine, &p, plan(&[(overlap_id, "OverlapRedirect")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();
    let step = &r.iterations[0].steps[0];
    assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Application]);
    assert_eq!(
        step.message.as_deref(),
        Some(
            "The redirect was not followed: a 307 redirect would resend a body holding a secret to another origin. Nothing was sent to the redirect target, so the API it points to was not called; the response is the 307 redirect itself."
        )
    );
    let (_, junit, _) = exports(&r);
    assert!(junit_attribute(&junit, "failure").contains("a 307 redirect would resend a body holding a secret"), "{junit}");

    // A credential-named multipart field's literal value, repeated in the
    // redirect's target, reaches no report: the refusal never quotes it.
    let literal = "mplit7secret";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirecting = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf).await;
            let head = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{literal}.example:9/echo\r\nContent-Length: 0\r\n\r\n");
            let _ = s.write_all(head.as_bytes()).await;
        }
    });
    let mut multipart = RequestSpec::http("POST", &format!("http://{redirecting}/start"));
    multipart.body = Body::Multipart {
        parts: vec![anvil_domain::request::MultipartPart {
            name: "password".into(),
            enabled: true,
            content: anvil_domain::request::MultipartContent::Text { value: literal.into() },
            content_type: None,
        }],
    };
    let multipart_id = p.add("MultipartRedirect", multipart);
    let r = anvil_runner::run(&engine, &p, plan(&[(multipart_id, "MultipartRedirect")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();
    let step = &r.iterations[0].steps[0];
    assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Application]);
    let message = step.message.as_deref().unwrap_or_default();
    assert!(message.starts_with("The redirect was not followed: a 307 redirect would resend"), "{message}");
    let (json, junit, html) = exports(&r);
    for (name, text) in [("message", message), ("json", &json), ("junit", &junit), ("html", &html)] {
        assert!(!text.contains(literal), "{name} never holds the literal: {text}");
    }

    // Counted only when application failures are.
    let opts = RunOptions { fail_on: FailOn { application: false, ..FailOn::default() }, ..Default::default() };
    let r = anvil_runner::run(&engine, &p, plan(&[(id, "FormRedirect")]), opts, CancellationToken::new()).await.unwrap();
    assert!(r.passed());
    assert_eq!(r.iterations[0].steps[0].failed_dimensions, vec![OutcomeDimension::Application], "the dimension is still reported");
}

/// A redirect chain cut short by the redirect limit, or one whose `Location`
/// is not an http(s) URL, never reached the API: the step fails on its
/// application dimension and says why (#712).
#[tokio::test]
async fn a_redirect_chain_cut_short_fails_the_step_and_says_why() {
    init();
    let a = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let enc = |s: &str| -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() };
    let hop = format!("/redirect?to={}", enc("/echo"));
    let limited = SettingsOverrides {
        redirects: Some(anvil_domain::settings::RedirectPolicy { follow: true, max: 1, forward_credentials_cross_origin: false }),
        ..Default::default()
    };
    let looped = p.add_with("Loop", RequestSpec::http("GET", &a.url(&format!("/redirect?to={}", enc(&hop)))), limited);
    let ftp = p.add("Ftp", RequestSpec::http("GET", &a.url(&format!("/redirect?to={}", enc("ftp://127.0.0.1/file")))));
    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, plan(&[(looped, "Loop"), (ftp, "Ftp")]), RunOptions::default(), CancellationToken::new())
        .await
        .unwrap();
    assert!(!r.passed(), "{r:#?}");
    for (step, why) in r.iterations[0].steps.iter().zip(["redirect limit was reached", "not an http or https URL"]) {
        assert_eq!(step.status, RunStepStatus::Failed, "{step:#?}");
        assert_eq!(step.failed_dimensions, vec![OutcomeDimension::Application]);
        assert_eq!(step.application, Some(ApplicationState::NotEvaluated));
        assert_eq!(step.http_status, Some(302));
        let message = step.message.as_deref().unwrap_or_default();
        assert!(message.contains("not followed") && message.contains(why), "{message}");
    }
    let junit = exports(&r).1;
    assert!(junit.contains("redirect limit was reached"), "{junit}");
}

/// A step that values of the run send to a gateway's host starts no
/// diagnostic lookup: whether a saved request may start one is judged by
/// where it connects as saved. The step still runs, and its record says why
/// no lookup ran. A step whose saved request goes to the gateway keeps it.
#[tokio::test]
async fn a_step_sent_to_a_gateway_by_an_extracted_value_starts_no_diagnostic_lookup() {
    use anvil_domain::integration::{DiagnosticDetailAccess, IntegrationKind, IntegrationProfile};
    use anvil_domain::secret::SensitiveValue;
    use anvil_domain::tls::HostBinding;
    use anvil_engine::gateway_detail::{RUN_LOOKUPS_LIMITED_NOTE, RUN_STEP_LOOKUP_NOTE};
    init();
    let gateway = fx::serve("127.0.0.1:0", None).await.unwrap();
    let admin = fx::serve("127.0.0.1:0", None).await.unwrap();
    let port = gateway.addr.port();
    let profile = IntegrationProfile {
        id: Id::new(),
        workspace_id: Id::new(),
        name: "lab gateway".into(),
        kind: IntegrationKind::FerrumGateway {
            hosts: vec![HostBinding { host: "127.0.0.1".into(), port: Some(port) }],
            compatibility_id: "ferrum-edge-1.0.1".into(),
            require_verified_tls: false,
            detail: Some(DiagnosticDetailAccess {
                base_url: admin.url(""),
                credential: SensitiveValue::template("lab-token"),
                namespace: None,
            }),
            console_url: None,
        },
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    };
    let reference = "fd1_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f";
    // "Find" answers the gateway's host; "Probe" goes to `{{h}}`, saved as `saved_host`.
    let scenario = |saved_host: &str| {
        let mut p = Recording::default();
        let mut find = RequestSpec::http("POST", &gateway.url("/status/200"));
        find.params.push(KeyValue::new("body", r#"{"h":"127.0.0.1"}"#));
        find.extractions.push(Extraction {
            variable: "h".into(),
            source: ExtractionSource::JsonPath { path: "$.h".into() },
            sensitive: false,
        });
        let find_id = p.add("Find", find);
        let url = format!(
            "http://{{{{h}}}}:{port}/status/502?header=X-Gateway-Error:connection_failure&header=X-Ferrum-Diagnostic-Ref:{reference}"
        );
        let probe_id = p.add("Probe", RequestSpec::http("GET", &url));
        let step = &mut p.inner.steps.get_mut(&probe_id).unwrap().1;
        step.var_layers.push(VarLayer {
            label: "workspace".into(),
            vars: vec![VarEntry { name: "h".into(), value: saved_host.into(), secret: false, literal: false }],
        });
        step.integrations.push(profile.clone());
        (p, plan(&[(find_id, "Find"), (probe_id, "Probe")]))
    };
    let engine = Engine::new();

    let (p, steps) = scenario("uncovered.invalid");
    let r = anvil_runner::run(&engine, &p, steps, RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert_eq!(r.totals.steps_executed, 2, "{r:#?}");
    assert_eq!(gateway.log.count_requests(), 2, "the probe reached the gateway");
    assert_eq!(admin.log.count_requests(), 0, "no lookup for a step the run's values sent to the gateway");
    assert!(p.history_text().contains(RUN_STEP_LOOKUP_NOTE), "{}", p.history_text());
    assert_eq!(
        r.notes.iter().filter(|n| n.as_str() == RUN_LOOKUPS_LIMITED_NOTE).count(),
        1,
        "the run's report says so once: {:?}",
        r.notes
    );

    let (p, steps) = scenario("127.0.0.1");
    let r = anvil_runner::run(&engine, &p, steps, RunOptions::default(), CancellationToken::new()).await.unwrap();
    assert!(admin.log.count_requests() > 0, "a step whose saved request goes to the gateway keeps its lookup");
    assert!(!p.history_text().contains(RUN_STEP_LOOKUP_NOTE), "{}", p.history_text());
    assert!(!r.notes.iter().any(|n| n == RUN_LOOKUPS_LIMITED_NOTE), "{:?}", r.notes);
}

/// `RunStep::delay_ms` is the think time waited: a step canceled while it
/// waits reports how long it waited, not how long it would have.
#[tokio::test]
async fn a_step_canceled_during_think_time_reports_the_time_it_waited() {
    init();
    const WAITED_MS: u64 = 40;
    let f = fx::serve("127.0.0.1:0", None).await.unwrap();
    let mut p = Recording::default();
    let id = p.add("Echo", step_echo(&f, "echo", &[]));
    let mut pl = plan(&[(id, "First"), (id, "Waiting")]);
    pl.steps[0].delay_ms = 1;
    pl.steps[1].delay_ms = anvil_runner::MAX_DELAY_MS;
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    // On this current-thread runtime the task starts once the second step waits.
    let sink: anvil_runner::RunEventSink = Arc::new(move |e: RunEvent| {
        if let RunEvent::StepFinished { step: 0, .. } = &e {
            let c = c.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(WAITED_MS)).await;
                c.cancel();
            });
        }
    });
    let engine = Engine::new();
    let r = anvil_runner::run(&engine, &p, pl, RunOptions { events: Some(sink), ..Default::default() }, cancel).await.unwrap();
    let s = &r.iterations[0].steps;
    assert_eq!((s[0].status, s[0].delay_ms), (RunStepStatus::Passed, 1), "a wait that ended reports its whole time");
    assert_eq!(s[1].status, RunStepStatus::Canceled);
    assert!((WAITED_MS..anvil_runner::MAX_DELAY_MS).contains(&s[1].delay_ms), "{}", s[1].delay_ms);
}
