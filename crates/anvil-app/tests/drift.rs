//! Contract drift from history: real sends of an imported collection are
//! compared with the import's description, one send is checked on its own,
//! and reimporting the revised description resolves what it documents.

use anvil_app::App;
use anvil_app::exec::SendOptions;
use anvil_app::profiles::ProfileManager;
use anvil_app::specs::SpecTarget;
use anvil_contract::DriftKind;
use anvil_domain::Id;
use anvil_domain::request::RequestSpec;
use anvil_import::ImportOptions;
use anvil_storage::KdfParams;
use anvil_transport::recorder::EventCtx;
use std::path::Path;
use tokio_util::sync::CancellationToken;

fn new_app(root: &Path) -> App {
    let pm = ProfileManager::new(root);
    let (s, dek, _recovery) = pm.create_passphrase("t", "correct horse battery", KdfParams::testing()).unwrap();
    let h = anvil_storage::vault::read_header(&s.dir).unwrap();
    App::open(s.dir, h, dek).unwrap()
}

/// The fixture's `/status/{code}` answers `{"status": code, "source": …}`.
fn spec(base: &str) -> String {
    r#"{"openapi":"3.1.0","info":{"title":"Fixture","version":"1"},"servers":[{"url":"BASE"}],
      "paths":{"/status/{code}":{"get":{"operationId":"status",
        "parameters":[{"name":"code","in":"path","required":true,"schema":{"type":"integer"},"example":200}],
        "responses":{"200":{"description":"ok","content":{"application/json":{"schema":
          {"type":"object","required":["status"],"properties":{"status":{"type":"integer"}}}}}}}}}}}"#
        .replace("BASE", base)
}

async fn send(app: &App, ws: &Id, request: &Id, env: Option<Id>) -> Id {
    let opts = SendOptions { environment: env, record_history: true, ..Default::default() };
    let out = app.send(Some(*request), ws, None, opts, EventCtx::none(), CancellationToken::new()).await.unwrap();
    out.record.id
}

#[tokio::test(flavor = "multi_thread")]
async fn history_drift_is_found_and_a_reimport_of_the_revision_resolves_it() {
    anvil_fixtures::init();
    let f = anvil_fixtures::http::serve("127.0.0.1:0", None).await.unwrap();
    let base = f.url("").trim_end_matches('/').to_string();
    let root = tempfile::tempdir().unwrap();
    let app = new_app(root.path());
    let done = app.spec_import(spec(&base).as_bytes(), "fixture.json", &ImportOptions::default(), SpecTarget::NewWorkspace).unwrap();
    let ws = done.workspace_id;
    let env = app.workspace(&ws).unwrap().active_environment_id;
    let imported = app.requests(&ws).unwrap().pop().unwrap();
    // Requests the user added to the imported workspace are its collection too.
    let not_found = app.create_request(&ws, None, "Missing", RequestSpec::http("GET", &f.url("/status/404"))).unwrap();
    let echo = app.create_request(&ws, None, "Echo", RequestSpec::http("GET", &f.url("/echo"))).unwrap();

    send(&app, &ws, &imported.meta.id, env).await;
    let missing = send(&app, &ws, &not_found.meta.id, env).await;
    send(&app, &ws, &echo.meta.id, env).await;

    let r = app.drift_report(&done.import_id, 100).unwrap();
    assert_eq!((r.observations, r.matched), (3, 2), "{:#?}", r.findings);
    let kinds: Vec<DriftKind> = r.findings.iter().map(|x| x.kind).collect();
    assert!(kinds.contains(&DriftKind::UndeclaredStatus), "{:#?}", r.findings);
    assert!(kinds.contains(&DriftKind::UndeclaredPath), "{:#?}", r.findings);
    let status = r.operations.iter().find(|o| o.operation == "GET /status/{code}").unwrap();
    assert_eq!(status.calls, 2);
    assert!(status.latency_ms.is_some());
    assert!(
        r.suggestions.iter().any(|s| s.title == "Document property `source` of the 200 response of GET /status/{code}"),
        "{:#?}",
        r.suggestions
    );

    // One send on its own, as the response panel shows it.
    let (rec, one) = app.drift_check_execution(&missing).unwrap().expect("linked to the import");
    assert_eq!(rec.source.import_id, done.import_id);
    assert_eq!(one.observations, 1);
    assert_eq!(one.findings[0].kind, DriftKind::UndeclaredStatus);
    assert!(one.findings[0].message.contains("returned 404"));

    // Reimport the description revised with the recommended suggestions.
    let ids: Vec<String> = r.suggestions.iter().filter(|s| s.recommended).map(|s| s.id.clone()).collect();
    let (rev, plan) = app.drift_reimport_plan(&done.import_id, &ids, 100).unwrap();
    assert_eq!(rev.applied.len(), ids.len());
    assert_eq!(plan.added.len(), 1, "GET /echo becomes a request");
    // Saving refuses a suggestion that is not in the fresh report.
    let err = app.drift_revise_exact(&done.import_id, &["000000000000".to_string()], 100).unwrap_err();
    assert!(err.to_string().contains("changed since this report"), "{err}");
    assert_eq!(app.drift_revise_exact(&done.import_id, &ids, 100).unwrap().digest, rev.digest);
    // Only the previewed revision applies.
    let err = app.drift_reimport_apply(&done.import_id, &ids[1..], 100, &rev.digest).unwrap_err();
    assert!(err.to_string().contains("changed since the preview"), "{err}");
    let (_, changed) = app.drift_reimport_apply(&done.import_id, &ids, 100, &rev.digest).unwrap();
    assert!(changed >= 1);
    // The stored original is the revision now, under the earlier id too.
    let revised = String::from_utf8(app.spec_original(&done.import_id).unwrap()).unwrap();
    assert!(revised.contains("\"404\"") && revised.contains("/echo"), "{revised}");
    let again = app.drift_report(&done.import_id, 100).unwrap();
    let left: Vec<DriftKind> = again.findings.iter().map(|x| x.kind).collect();
    assert!(!left.contains(&DriftKind::UndeclaredStatus) && !left.contains(&DriftKind::UndeclaredPath), "{:#?}", again.findings);
    assert_eq!(again.matched, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_outside_any_import_has_no_drift_check() {
    anvil_fixtures::init();
    let f = anvil_fixtures::http::serve("127.0.0.1:0", None).await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let app = new_app(root.path());
    let ws = app.create_workspace("Plain").unwrap().meta.id;
    let r = app.create_request(&ws, None, "Echo", RequestSpec::http("GET", &f.url("/echo"))).unwrap();
    let id = send(&app, &ws, &r.meta.id, None).await;
    assert!(app.drift_check_execution(&id).unwrap().is_none());
    assert!(app.drift_check_execution(&Id::new()).is_err());
}

#[tokio::test]
async fn redacted_media_types_are_unknown_instead_of_false_contract_drift() {
    use anvil_contract::observe::{BodyBudget, ObservedBody};
    use anvil_domain::request::{Body, KeyValue};
    use anvil_engine::vars::{VarEntry, VarLayer};
    use anvil_engine::{Engine, ExecutionContext};
    anvil_fixtures::init();
    let f = anvil_fixtures::http::serve("127.0.0.1:0", None).await.unwrap();
    let mut request = RequestSpec::http("POST", &f.url("/status/200"));
    request.body = Body::Raw { text: "{}".into(), content_type: Some("application/json".into()) };
    request.headers.push(KeyValue::new("X-Secret", "{{word}}"));
    let mut ctx = ExecutionContext::standalone(request);
    ctx.var_layers.push(VarLayer {
        label: "test".into(),
        vars: vec![VarEntry { name: "word".into(), value: "json".into(), secret: true, literal: false }],
    });
    let out = Engine::new().execute(&ctx, EventCtx::none(), CancellationToken::new()).await;
    assert!(out.record.prepared.content_type.as_deref().unwrap().contains(anvil_domain::secret::REDACTED));
    let obs = anvil_app::drift::observation(&out.record, Some(&out.body), None, &mut BodyBudget::default());
    assert!(obs.request_content_type.is_none());
    let response = obs.response.as_ref().unwrap();
    assert!(response.content_type.is_none());
    assert!(matches!(&response.body, ObservedBody::Unavailable(why) if why.contains("redacted")));
    let spec = anvil_contract::Spec::parse(br#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/status/200":{"post":{"requestBody":{"content":{"application/json":{}}},"responses":{"200":{"description":"ok","content":{"application/json":{}}}}}}}}"#).unwrap();
    let report = anvil_contract::analyze(&spec, &[obs], &anvil_contract::DriftOptions::default());
    assert!(!report.findings.iter().any(|f| matches!(f.kind, DriftKind::UndeclaredRequestContentType | DriftKind::UndeclaredContentType)));
    assert!(report.notes.iter().any(|n| n.contains("redacted")), "{:?}", report.notes);

    let mut record = out.record;
    let body = &mut record.response.as_mut().unwrap().body;
    body.completeness = anvil_domain::execution::BodyCompleteness::NoBody;
    let obs = anvil_app::drift::observation(&record, Some(&[]), None, &mut BodyBudget::default());
    assert!(matches!(obs.response.unwrap().body, ObservedBody::Empty));
    let body = &mut record.response.as_mut().unwrap().body;
    body.completeness = anvil_domain::execution::BodyCompleteness::Complete;
    body.wire_bytes = 0;
    let obs = anvil_app::drift::observation(&record, None, None, &mut BodyBudget::default());
    assert!(matches!(obs.response.unwrap().body, ObservedBody::Empty));
    // A complete body that decoded to nothing (an empty gzip stream), kept
    // by size only, is empty.
    let body = &mut record.response.as_mut().unwrap().body;
    body.wire_bytes = 20;
    body.decoded_bytes = Some(0);
    let obs = anvil_app::drift::observation(&record, None, None, &mut BodyBudget::default());
    assert!(matches!(obs.response.unwrap().body, ObservedBody::Empty));
    let body = &mut record.response.as_mut().unwrap().body;
    body.wire_bytes = 0;
    body.decoded_bytes = None;
    // Canceled (or cut short) before any body byte arrived: not an empty body,
    // so no "empty body" finding against declared JSON.
    for completeness in [anvil_domain::execution::BodyCompleteness::Canceled, anvil_domain::execution::BodyCompleteness::Incomplete] {
        record.response.as_mut().unwrap().body.completeness = completeness;
        for raw in [None, Some(&[][..])] {
            let obs = anvil_app::drift::observation(&record, raw, None, &mut BodyBudget::default());
            assert!(matches!(&obs.response.as_ref().unwrap().body, ObservedBody::Unavailable(_)), "{completeness:?} {raw:?}");
            let spec = anvil_contract::Spec::parse(br#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/status/200":{"post":{"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object"}}}}}}}}}"#).unwrap();
            let report = anvil_contract::analyze(&spec, &[obs], &anvil_contract::DriftOptions::default());
            assert!(!report.findings.iter().any(|f| f.message.contains("empty body")), "{:#?}", report.findings);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_body_scrubbed_of_sensitive_values_is_unchecked_not_invalid() {
    use anvil_contract::observe::{BODY_NOT_JSON, BodyBudget, ObservedBody};
    use anvil_engine::{Engine, ExecutionContext};
    anvil_fixtures::init();
    let f = anvil_fixtures::http::serve("127.0.0.1:0", None).await.unwrap();
    let ctx = ExecutionContext::standalone(RequestSpec::http("GET", &f.url("/status/200")));
    let out = Engine::new().execute(&ctx, EventCtx::none(), CancellationToken::new()).await;
    // History replaced a sensitive extracted number: no longer JSON.
    let scrubbed = format!("{{\"status\":{}}}", anvil_domain::secret::REDACTED);
    let obs = anvil_app::drift::observation(&out.record, Some(scrubbed.as_bytes()), None, &mut BodyBudget::default());
    assert!(matches!(&obs.response.unwrap().body, ObservedBody::Unavailable(why) if why.contains("redacted")));
    // A body that was never JSON is still reported as such.
    let obs = anvil_app::drift::observation(&out.record, Some(b"<html>502</html>"), None, &mut BodyBudget::default());
    assert!(matches!(&obs.response.unwrap().body, ObservedBody::Unavailable(why) if why == BODY_NOT_JSON));
}
