//! `anvil spec-drift` with a HAR capture: needs no profile, reports drift,
//! writes the revised description and a JSON Patch, exits 0/2/3.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo(p: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(p).to_string_lossy().into_owned()
}

fn anvil(data: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .env_remove("ANVIL_PASSPHRASE")
        .env_remove("ANVIL_PROFILE")
        .output()
        .unwrap()
}

#[test]
fn spec_drift_from_a_har_capture() {
    let data = tempfile::tempdir().unwrap();
    let (spec, har) = (repo("samples/contract/shop.yaml"), repo("samples/contract/shop-traffic.har"));
    let revised: PathBuf = data.path().join("revised.yaml");
    let patch: PathBuf = data.path().join("patch.json");
    let out = anvil(
        data.path(),
        &["spec-drift", &spec, "--har", &har, "--revised", revised.to_str().unwrap(), "--patch", patch.to_str().unwrap()],
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "schema mismatches are errors: {text}");
    assert!(text.contains("GET /orders/{id} returned 404, which is not a documented response"), "{text}");
    assert!(text.contains("[x]") && text.contains("Document GET /customers/{customerId}"), "{text}");
    let revised = std::fs::read_to_string(&revised).unwrap();
    assert!(revised.contains("/customers/{customerId}:") && revised.contains("'404':"), "{revised}");
    let ops: serde_json::Value = serde_json::from_slice(&std::fs::read(&patch).unwrap()).unwrap();
    assert!(ops.as_array().unwrap().iter().any(|o| o["op"] == "add" && o["path"] == "/paths/~1orders/get/parameters/-"));

    // The revision (recommended additions) leaves only the relaxations' errors.
    let out = anvil(
        data.path(),
        &["spec-drift", data.path().join("revised.yaml").to_str().unwrap(), "--har", &har, "--format", "json", "--fail-on", "warn"],
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let kinds: Vec<&str> = report["findings"].as_array().unwrap().iter().map(|f| f["kind"].as_str().unwrap()).collect();
    assert!(!kinds.contains(&"undeclared_status") && !kinds.contains(&"undeclared_path"), "{kinds:?}");
    assert_eq!(out.status.code(), Some(2));
    assert!(std::fs::read_dir(data.path()).unwrap().all(|e| e.unwrap().file_type().unwrap().is_file()), "no profile was created");

    let out = anvil(data.path(), &["spec-drift", &spec, "--har", &spec]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a HAR archive"));
    let out = anvil(data.path(), &["spec-drift", &spec, "--har", &har, "--fail-on", "never"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn spec_drift_fails_closed_when_bodies_could_not_be_checked() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    // The response schema is in another file, which drift cannot compile.
    let spec = r#"openapi: 3.0.3
info: {title: Pets, version: "1"}
servers: [{url: "http://127.0.0.1:9/"}]
paths:
  /pets/{id}:
    get:
      parameters: [{name: id, in: path, required: true, schema: {type: integer}}]
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema: {$ref: "./pet.yaml"}
"#;
    std::fs::write(dir.join("spec.yaml"), spec).unwrap();
    std::fs::write(dir.join("pet.yaml"), "type: object\nrequired: [id, name]\n").unwrap();
    let har = serde_json::json!({"log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:9/pets/1", "headers": []},
        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": 30, "mimeType": "application/json", "text": "{\"id\":\"not-an-int\",\"name\":42}"}}}]}});
    std::fs::write(dir.join("t.har"), har.to_string()).unwrap();
    let (spec, har) = (dir.join("spec.yaml"), dir.join("t.har"));
    let (spec, har) = (spec.to_str().unwrap(), har.to_str().unwrap());

    let out = anvil(dir, &["spec-drift", spec, "--har", har, "--fail-on", "info"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{text}");
    assert!(!text.contains("every exchange matches"), "{text}");
    assert!(text.contains("1 response body could not be checked"), "{text}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--allow-incomplete"));

    let out = anvil(dir, &["spec-drift", spec, "--har", har, "--format", "json", "--allow-incomplete"]);
    assert_eq!(out.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["unchecked_bodies"], 1);
}

/// A one-exchange HAR whose 200 response has `{"count":"wrong"}`, with the
/// description beside it, in `dir`.
fn write_case(dir: &Path, name: &str, url: &str, doc: serde_json::Value) -> (String, String) {
    let body = r#"{"count":"wrong"}"#;
    let har = serde_json::json!({"log": {"version": "1.2", "entries": [{
        "startedDateTime": "2026-12-01T10:00:00Z", "time": 20,
        "request": {"method": "GET", "url": url, "headers": [], "queryString": []},
        "response": {"status": 200, "headers": [], "bodySize": body.len(),
            "content": {"size": body.len(), "mimeType": "application/json", "text": body}}}]}});
    let (spec, capture) = (dir.join(format!("{name}.json")), dir.join(format!("{name}.har")));
    std::fs::write(&spec, doc.to_string()).unwrap();
    std::fs::write(&capture, har.to_string()).unwrap();
    (spec.to_string_lossy().into_owned(), capture.to_string_lossy().into_owned())
}

/// A GET operation answering 200 with an object, whose `count` must be an
/// integer when `strict`.
fn get_op(strict: bool, param: Option<&str>) -> serde_json::Value {
    let mut schema = serde_json::json!({"type": "object"});
    if strict {
        schema["properties"] = serde_json::json!({"count": {"type": "integer"}});
    }
    let mut get = serde_json::json!({"responses": {"200": {"description": "OK", "content": {"application/json": {"schema": schema}}}}});
    if let Some(p) = param {
        get["parameters"] = serde_json::json!([{"name": p, "in": "path", "required": true, "schema": {"type": "string"}}]);
    }
    serde_json::json!({"get": get})
}

/// `anvil spec-drift --format json --fail-on error`: the exit code and each
/// operation's calls.
fn drift_calls(data: &Path, spec: &str, har: &str) -> (Option<i32>, Vec<(String, u64)>, Vec<String>) {
    let out = anvil(data, &["spec-drift", spec, "--har", har, "--format", "json", "--fail-on", "error"]);
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let calls = report["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| (o["path"].as_str().unwrap().to_string(), o["calls"].as_u64().unwrap()))
        .collect();
    let errors = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["severity"] == "error")
        .map(|f| format!("{} {}", f["kind"].as_str().unwrap(), f["operation"].as_str().unwrap_or("")))
        .collect();
    (out.status.code(), calls, errors)
}

/// Under the one server `https://shop.example/v1`, `/v1/orders` is the
/// operation `/orders` and `/v1/v1/orders` is `/v1/orders`: each is checked
/// against its own schema and credited in coverage (#681).
#[test]
fn spec_drift_strips_the_declared_base_path_before_matching() {
    let data = tempfile::tempdir().unwrap();
    for (sent, strict, loose) in [("/v1/orders", "/orders", "/v1/orders"), ("/v1/v1/orders", "/v1/orders", "/orders")] {
        let doc = serde_json::json!({"openapi": "3.1.0", "info": {"title": "Shop", "version": "1"},
            "servers": [{"url": "https://shop.example/v1"}],
            "paths": {strict: get_op(true, None), loose: get_op(false, None)}});
        let (spec, har) = write_case(data.path(), "base", &format!("https://shop.example{sent}"), doc);
        let (code, calls, errors) = drift_calls(data.path(), &spec, &har);
        let mut want = vec![(strict.to_string(), 1), (loose.to_string(), 0)];
        want.sort();
        let mut calls = calls;
        calls.sort();
        assert_eq!(calls, want, "{sent}");
        assert_eq!(errors, [format!("response_schema_mismatch GET {strict}")], "{sent}");
        assert_eq!(code, Some(2), "{sent}");
    }
}

#[test]
fn spec_drift_reports_a_body_without_a_media_type_and_an_empty_body() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let spec = r#"openapi: 3.0.3
info: {title: Pets, version: "1"}
servers: [{url: "http://127.0.0.1:9/"}]
paths:
  /pets/{id}:
    get:
      parameters: [{name: id, in: path, required: true, schema: {type: integer}}]
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema: {type: object, required: [id, name], properties: {id: {type: integer}, name: {type: string}}}
"#;
    std::fs::write(dir.join("spec.yaml"), spec).unwrap();
    let har = |headers: serde_json::Value, mime: &str, text: &str| {
        serde_json::json!({"log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:9/pets/1", "headers": []},
            "response": {"status": 200, "headers": headers, "content": {"size": text.len(), "mimeType": mime, "text": text}}}]}})
        .to_string()
    };
    let body = r#"{"id":"not-an-int","name":42}"#;
    std::fs::write(dir.join("noct.har"), har(serde_json::json!([]), "", body)).unwrap();
    let json_ct = serde_json::json!([{"name": "Content-Type", "value": "application/json"}]);
    std::fs::write(dir.join("empty.har"), har(json_ct, "application/json", "")).unwrap();
    let spec = dir.join("spec.yaml");
    for (file, needle, fail_on) in [("noct.har", "had a body without a Content-Type", "warn"), ("empty.har", "had an empty body", "error")]
    {
        let out = anvil(dir, &["spec-drift", spec.to_str().unwrap(), "--har", dir.join(file).to_str().unwrap(), "--fail-on", fail_on]);
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(2), "{file}: {text}");
        assert!(text.contains(needle) && !text.contains("No drift"), "{file}: {text}");
    }
}

/// A mixed segment whose text is percent-encoded (`report%20{id}.json`)
/// takes the request ahead of a bare parameter, so its schema is checked
/// (#680).
#[test]
fn spec_drift_checks_the_mixed_segment_with_encoded_text() {
    let data = tempfile::tempdir().unwrap();
    let doc = serde_json::json!({"openapi": "3.1.0", "info": {"title": "Shop", "version": "1"},
        "servers": [{"url": "https://shop.example"}],
        "paths": {"/files/report%20{id}.json": get_op(true, Some("id")), "/files/{name}": get_op(false, Some("name"))}});
    let (spec, har) = write_case(data.path(), "space", "https://shop.example/files/report%201.json", doc);
    let (code, calls, errors) = drift_calls(data.path(), &spec, &har);
    assert_eq!(calls, [("/files/report%20{id}.json".to_string(), 1), ("/files/{name}".to_string(), 0)]);
    assert_eq!(errors, ["response_schema_mismatch GET /files/report%20{id}.json"]);
    assert_eq!(code, Some(2));
}

/// `--revised` and `--patch` that lead to one file, or an output that is a
/// file the command reads, is refused before anything is written (#779).
#[test]
fn spec_drift_refuses_outputs_that_would_overwrite_each_other_or_an_input() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    std::fs::copy(repo("samples/contract/shop.yaml"), dir.join("spec.yaml")).unwrap();
    std::fs::copy(repo("samples/contract/shop-traffic.har"), dir.join("traffic.har")).unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("old"), "kept").unwrap();
    std::fs::hard_link(dir.join("old"), dir.join("old-link")).unwrap();
    std::fs::hard_link(dir.join("spec.yaml"), dir.join("spec-link")).unwrap();
    let full = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let run = |revised: Option<&str>, patch: Option<&str>| {
        let mut args = vec!["spec-drift", "spec.yaml", "--har", "traffic.har", "--fail-on", "never"];
        args.extend(revised.into_iter().flat_map(|p| ["--revised", p]));
        args.extend(patch.into_iter().flat_map(|p| ["--patch", p]));
        Command::new(env!("CARGO_BIN_EXE_anvil"))
            .current_dir(dir)
            .arg("--data-dir")
            .arg(dir)
            .args(args)
            .env_remove("ANVIL_PASSPHRASE")
            .env_remove("ANVIL_PROFILE")
            .output()
            .unwrap()
    };
    // Every file here with its content, links followed.
    let files = || {
        let mut all: Vec<(String, Option<Vec<u8>>)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).ok()))
            .collect();
        all.sort();
        all
    };
    let result = full("result");
    let mut refused = vec![
        (Some("result"), Some("result"), "name the same file"),
        (Some("result"), Some("./sub/../result"), "name the same file"),
        (Some("result"), Some(result.as_str()), "name the same file"),
        (Some("old"), Some("old-link"), "name the same file"),
        (Some("spec.yaml"), None, "the same file as the spec"),
        (None, Some("spec-link"), "the same file as the spec"),
        (Some("result"), Some("./traffic.har"), "the same file as --har"),
    ];
    if cfg!(any(windows, target_os = "macos")) {
        refused.push((Some("result"), Some("RESULT"), "name the same file"));
        refused.push((Some("SPEC.yaml"), None, "the same file as the spec"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // A link to a file that is not there yet, one to the folder and one
        // to an input.
        symlink("result", dir.join("dangling")).unwrap();
        symlink(".", dir.join("here")).unwrap();
        symlink("traffic.har", dir.join("capture")).unwrap();
        refused.push((Some("result"), Some("dangling"), "name the same file"));
        refused.push((Some("here/result"), Some("result"), "name the same file"));
        refused.push((None, Some("capture"), "the same file as --har"));
    }
    let before = files();
    for (revised, patch, why) in refused {
        let out = run(revised, patch);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "{revised:?} {patch:?}: {err}");
        assert!(err.contains(why) && err.contains("nothing was written"), "{revised:?} {patch:?}: {err}");
        assert!(files() == before, "{revised:?} {patch:?} changed a file");
    }

    // Two files are written as before, also over earlier ones.
    for _ in 0..2 {
        let out = run(Some("result"), Some("sub/result"));
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(std::fs::read_to_string(dir.join("result")).unwrap().starts_with("openapi: 3.1.0"));
        let ops: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("sub/result")).unwrap()).unwrap();
        assert!(!ops.as_array().unwrap().is_empty());
    }
}

/// `--import` reports and revises the import's stored original from the
/// history of its collection, as the app does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spec_drift_of_an_import_reports_and_revises_its_original() {
    use anvil_app::App;
    use anvil_app::exec::SendOptions;
    use anvil_app::profiles::ProfileManager;
    use anvil_app::specs::SpecTarget;
    use anvil_domain::request::RequestSpec;
    use anvil_transport::recorder::EventCtx;
    const PASS: &str = "cli-drift-passphrase-1";
    anvil_fixtures::init();
    let f = anvil_fixtures::http::serve("127.0.0.1:0", None).await.unwrap();
    let base = f.url("");
    let doc = serde_json::json!({"openapi": "3.1.0", "info": {"title": "Fixture", "version": "1"},
        "servers": [{"url": base.trim_end_matches('/')}],
        "paths": {"/status/{code}": {"get": {"operationId": "status",
            "parameters": [{"name": "code", "in": "path", "required": true, "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "ok"}}}}}});
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let (import, want, revision) = {
        let (s, dek, _) = ProfileManager::new(&data).create_passphrase("ci", PASS, anvil_storage::KdfParams::testing()).unwrap();
        let h = anvil_storage::vault::read_header(&s.dir).unwrap();
        let app = App::open(s.dir, h, dek).unwrap();
        let options = anvil_import::ImportOptions::default();
        let done = app.spec_import(doc.to_string().as_bytes(), "fixture.json", &options, SpecTarget::NewWorkspace).unwrap();
        let missing = app.create_request(&done.workspace_id, None, "Missing", RequestSpec::http("GET", &f.url("/status/404"))).unwrap();
        let opts = SendOptions { record_history: true, ..Default::default() };
        let cancel = tokio_util::sync::CancellationToken::new();
        app.send(Some(missing.meta.id), &done.workspace_id, None, opts, EventCtx::none(), cancel).await.unwrap();
        let report = app.drift_report(&done.import_id, 500).unwrap();
        let ids: Vec<String> = report.suggestions.iter().filter(|s| s.recommended).map(|s| s.id.clone()).collect();
        let revision = app.drift_revise_exact(&done.import_id, &ids, 500).unwrap();
        // Through text, as the command prints it.
        let report: serde_json::Value = serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        (done.import_id.to_string(), report, revision)
    };
    assert!(!revision.json_patch.is_empty(), "{want}");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_anvil"))
            .arg("--data-dir")
            .arg(&data)
            .args(["spec-drift", "--allow-incomplete", "--fail-on", "never", "--import"])
            .args(args)
            .env("ANVIL_PASSPHRASE", PASS)
            .env_remove("ANVIL_PROFILE")
            .env_remove("ANVIL_DATA_DIR")
            .output()
            .unwrap()
    };
    let (revised, patch) = (root.path().join("revised.json"), root.path().join("patch.json"));
    let (r, p) = (revised.to_str().unwrap(), patch.to_str().unwrap());

    let out = run(&[&import]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.starts_with("fixture.json — Fixture"), "{text}");
    assert!(text.contains("returned 404, which is not a documented response"), "{text}");
    let out = run(&[&import, "--revised", r, "--patch", r]);
    assert_eq!(out.status.code(), Some(3));
    assert!(!revised.exists());
    let out = run(&[&import, "--format", "json", "--revised", r, "--patch", p]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(), want);
    assert_eq!(std::fs::read_to_string(&revised).unwrap(), revision.text);
    let ops: serde_json::Value = serde_json::from_slice(&std::fs::read(&patch).unwrap()).unwrap();
    assert_eq!(ops, serde_json::to_value(&revision.json_patch).unwrap());

    let out = run(&[&anvil_domain::Id::new().to_string()]);
    assert_eq!(out.status.code(), Some(3), "an unknown import is a local error");
}
