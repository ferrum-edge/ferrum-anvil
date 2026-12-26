mod common;

use anvil_domain::auth::AuthConfig;
use anvil_domain::request::Body;
use anvil_import::{Dialect, ImportOptions, detect};
use common::*;

const HAR: &str = "har/session.har";
const SECRETS: &[&str] =
    &["AKIA1234567890", "eyJhbGciOiJSUzI1NiJ9.payload.signature", "s%3Aabcdef", "live_key_42", "hunter2", "rt-123", "very-secret"];

fn by_name<'a>(r: &'a anvil_import::ImportResult, name: &str) -> &'a anvil_domain::workspace::RequestDefinition {
    r.requests.iter().find(|q| q.name == name).unwrap_or_else(|| panic!("no request {name}"))
}

#[test]
fn detects_har() {
    let d = detect(&fixture(HAR));
    assert_eq!(d.dialect, Dialect::Har);
    assert_eq!(d.declared_version.as_deref(), Some("1.2"));
}

#[test]
fn credentials_are_redacted_by_default() {
    let r = run(HAR, &opts());
    let me = &by_name(&r, "GET /v1/me").spec;
    assert_eq!(me.url, "https://api.example.com/v1/me");
    assert!(is_secret_ref(&param(me, "api_key").unwrap().value));
    assert_eq!(param(me, "lang").unwrap().value, "en");
    // The scheme word stays; only the credential is redacted (#696).
    let auth = &header(me, "Authorization").unwrap().value;
    assert!(auth.strip_prefix("Bearer ").is_some_and(is_secret_ref), "{auth}");
    assert!(is_secret_ref(&header(me, "Cookie").unwrap().value));
    assert!(is_secret_ref(&header(me, "X-Api-Key").unwrap().value));
    assert!(header(me, "Authorization").unwrap().sensitive);
    // HTTP/2 pseudo-headers and connection headers dropped.
    assert!(me.headers.iter().all(|h| !h.name.starts_with(':') && !h.name.eq_ignore_ascii_case("host")));
    assert!(has(&r, "har_headers_dropped"));

    let login = &by_name(&r, "POST /v1/login").spec;
    let body = json_body(login);
    assert_eq!(body["username"], "alice");
    assert!(body["password"].as_str().is_some_and(is_secret_ref));
    assert!(body["profile"]["refresh_token"].as_str().is_some_and(is_secret_ref));
    assert_eq!(body["profile"]["name"], "A");
    assert!(header(login, "Content-Length").is_none());

    match &by_name(&r, "POST /oauth/token").spec.body {
        Body::FormUrlEncoded { fields } => {
            assert_eq!(fields[1].value, "app");
            assert!(is_secret_ref(&fields[2].value));
        }
        other => panic!("{other:?}"),
    }
    // Every redaction is reported with its location.
    let pointers: Vec<&str> = r.report.redactions.iter().map(|x| x.pointer.as_str()).collect();
    assert!(pointers.contains(&"/log/entries/0/request/headers/3"));
    assert!(pointers.contains(&"/log/entries/1/request/postData/text/password"));
    // No secret value survives anywhere in the imported objects.
    let all = serde_json::to_string(&(&r.workspace, &r.folders, &r.requests, &r.environments)).unwrap();
    for s in SECRETS {
        assert!(!all.contains(s), "{s} leaked");
    }
    // Unscannable bodies are flagged honestly.
    assert!(has_at(&r, "body_not_scanned", "/log/entries/4/request/postData"));
}

#[test]
fn include_credentials_keeps_originals() {
    let r = run(HAR, &ImportOptions { include_credentials: true, ..opts() });
    let me = &by_name(&r, "GET /v1/me").spec;
    assert_eq!(header(me, "Authorization").unwrap().value, "Bearer eyJhbGciOiJSUzI1NiJ9.payload.signature");
    assert!(header(me, "Authorization").unwrap().sensitive, "kept values are still marked sensitive");
    assert_eq!(param(me, "api_key").unwrap().value, "AKIA1234567890");
    assert!(r.report.redactions.is_empty());
    assert_eq!(json_body(&by_name(&r, "POST /v1/login").spec)["password"], "hunter2");
}

#[test]
fn grouping_and_skips() {
    let r = run(HAR, &opts());
    let hosts: Vec<&str> = r.folders.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(hosts, vec!["api.example.com", "auth.example.com"]);
    assert_eq!(r.requests.len(), 4);
    assert!(has_at(&r, "har_non_http", "/log/entries/3/request/url"));
    assert_eq!(r.report.counts.skipped_operations, 1);
    // Recorded responses (Set-Cookie etc.) are not imported.
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("new-session"));
}

#[test]
fn deterministic() {
    assert_eq!(run(HAR, &opts()), run(HAR, &opts()));
}

fn har_get(url: &str) -> anvil_import::ImportResult {
    let doc = serde_json::json!({ "log": { "version": "1.2", "entries": [{ "request": {
        "method": "GET", "url": url, "headers": [], "queryString": []
    } }] } });
    anvil_import::import(doc.to_string().as_bytes(), &opts()).unwrap()
}

/// Userinfo moves to Basic auth with the password redacted; an `@` in the
/// query is not userinfo (the authority ends at `?`), so the host stays
/// (#511).
#[test]
fn url_userinfo_becomes_basic_auth_only_inside_the_authority() {
    let r = har_get("https://bob:pw-secret@example.test/x");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://example.test/x");
    assert!(
        matches!(&s.auth, AuthConfig::Basic { username, password } if is_auth_ref(username, "username") && password.is_pure_reference()),
        "the userinfo becomes Basic auth with the password redacted"
    );
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("pw-secret"));

    let r = har_get("https://example.test?next=a@b");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://example.test");
    assert!(matches!(s.auth, AuthConfig::Inherit), "an `@` in the query is not userinfo");
    assert_eq!(param(s, "next").unwrap().value, "a@b");
}

fn har_post(headers: serde_json::Value, mime: &str, text: &str) -> anvil_import::ImportResult {
    let doc = serde_json::json!({ "log": { "version": "1.2", "entries": [{ "request": {
        "method": "POST",
        "url": "https://example.test/x",
        "headers": headers,
        "postData": { "mimeType": mime, "text": text },
    } }] } });
    anvil_import::import(doc.to_string().as_bytes(), &opts()).unwrap()
}

fn content_types(r: &anvil_import::ImportResult) -> Vec<&str> {
    r.requests[0].spec.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("content-type")).map(|h| h.value.as_str()).collect()
}

#[test]
fn declared_post_data_media_type_is_kept() {
    for (mime, text, json) in [
        ("application/vnd.api+json", "{}", true),
        ("application/json; charset=utf-8", r#"{"a":1}"#, true),
        ("text/xml; charset=utf-8", "<root/>", false),
        ("text/xml", "<root/>", false),
        ("application/xml; charset=utf-8", "<root/>", false),
    ] {
        let r = har_post(serde_json::json!([]), mime, text);
        let s = &r.requests[0].spec;
        assert_eq!(matches!(s.body, Body::Json { .. }), json, "{mime}: {:?}", s.body);
        assert_eq!(matches!(s.body, Body::Xml { .. }), !json, "{mime}: {:?}", s.body);
        assert_eq!(content_types(&r), vec![mime]);
    }
    // Canonical types are inferred from the body variant.
    assert!(content_types(&har_post(serde_json::json!([]), "application/json", "{}")).is_empty());
    assert!(content_types(&har_post(serde_json::json!([]), "application/xml", "<root/>")).is_empty());
    // A recorded header keeps precedence and is not duplicated.
    let r = har_post(serde_json::json!([{ "name": "Content-Type", "value": "text/xml" }]), "text/xml; charset=utf-8", "<root/>");
    assert_eq!(content_types(&r), vec!["text/xml"]);
}

/// A HAR entry POSTing `body` as JSON to `url`.
fn json_post(url: &str, body: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "request": {
        "method": "POST",
        "url": url,
        "headers": [],
        "postData": { "mimeType": "application/json", "text": body.to_string() },
    } })
}

#[test]
fn bodies_are_scrubbed_after_the_redaction_list_is_full() {
    // The first body fills the report's list of redactions (10,000 entries);
    // the second one is still scrubbed, though its redaction is not listed.
    let bulk: Vec<serde_json::Value> = (0..10_000).map(|i| serde_json::json!({ "password": format!("bulk-secret-{i}") })).collect();
    let entries = vec![
        json_post("https://example.test/bulk", &serde_json::json!(bulk)),
        json_post("https://example.test/login", &serde_json::json!({ "password": "hunter2-late" })),
    ];
    let doc = serde_json::json!({ "log": { "version": "1.2", "entries": entries } });
    let r = anvil_import::import(doc.to_string().as_bytes(), &opts()).unwrap();
    assert_eq!(r.report.redactions.len(), 10_000);
    let login = by_name(&r, "POST /login");
    assert!(json_body(&login.spec)["password"].as_str().is_some_and(is_secret_ref));
    let all = serde_json::to_string(&r.requests).unwrap();
    assert!(!all.contains("hunter2-late") && !all.contains("bulk-secret-"), "a secret was kept");
}

fn har_entries(texts: &[&str], o: &ImportOptions) -> anvil_import::ImportResult {
    let entries: Vec<serde_json::Value> = texts
        .iter()
        .map(|t| {
            serde_json::json!({ "request": {
                "method": "POST",
                "url": "https://example.test/x",
                "headers": [],
                "postData": { "mimeType": "application/json", "text": t },
            } })
        })
        .collect();
    let doc = serde_json::json!({ "log": { "version": "1.2", "entries": entries } });
    anvil_import::import(doc.to_string().as_bytes(), o).unwrap()
}

#[test]
fn embedded_json_bodies_share_the_node_budget() {
    let o = ImportOptions { max_nodes: 64, ..opts() };
    // One body larger than the budget is kept as text, not parsed.
    let big = format!("[{}]", vec!["0"; 200].join(","));
    let r = har_entries(&[&big], &o);
    assert!(matches!(r.requests[0].spec.body, Body::Raw { .. }), "{:?}", r.requests[0].spec.body);
    assert!(has_at(&r, "body_not_scanned", "/log/entries/0/request/postData/text"));
    // Bodies that each fit draw from one import-wide budget.
    let half = format!("[{}]", vec!["0"; 40].join(","));
    let r = har_entries(&[&half, &half], &o);
    assert!(matches!(r.requests[0].spec.body, Body::Json { .. }));
    assert!(matches!(r.requests[1].spec.body, Body::Raw { .. }));
    assert!(has_at(&r, "body_not_scanned", "/log/entries/1/request/postData/text"));
}

#[test]
fn repeated_and_numeric_credential_members_are_redacted() {
    let r =
        har_post(serde_json::json!([]), "application/json", r#"{"password":"placeholder-secret","password":"{{password}}","pin":4321}"#);
    let all = serde_json::to_string(&r.requests).unwrap();
    assert!(!all.contains("placeholder-secret") && !all.contains("4321"), "{all}");
}

#[test]
fn a_wide_array_under_a_long_member_name_is_scanned_in_linear_time() {
    // On a pointer copied per element this is ~50 GB of copying.
    let key = "k".repeat(1 << 20);
    let mut items = vec!["0"; 50_000];
    items[49_999] = r#"{"password":"placeholder-secret"}"#;
    let text = format!(r#"{{"{key}":[{}]}}"#, items.join(","));
    let started = std::time::Instant::now();
    let r = har_post(serde_json::json!([]), "application/json", &text);
    assert!(started.elapsed() < std::time::Duration::from_secs(30), "{:?}", started.elapsed());
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("placeholder-secret"));
    assert!(r.report.redactions.iter().all(|x| x.pointer.len() < 2048));
}

#[test]
fn a_detected_json_body_over_the_budget_keeps_its_json_media_type() {
    let o = ImportOptions { max_nodes: 64, ..opts() };
    let big = format!("[{}]", vec!["0"; 200].join(","));
    let r = har_entries_mime(&[&big], "", &o);
    match &r.requests[0].spec.body {
        Body::Raw { content_type, .. } => assert_eq!(content_type.as_deref(), Some("application/json")),
        other => panic!("{other:?}"),
    }
}

fn har_entries_mime(texts: &[&str], mime: &str, o: &ImportOptions) -> anvil_import::ImportResult {
    let entries: Vec<serde_json::Value> = texts
        .iter()
        .map(|t| {
            serde_json::json!({ "request": {
                "method": "POST",
                "url": "https://example.test/x",
                "headers": [],
                "postData": { "mimeType": mime, "text": t },
            } })
        })
        .collect();
    let doc = serde_json::json!({ "log": { "version": "1.2", "entries": entries } });
    anvil_import::import(doc.to_string().as_bytes(), o).unwrap()
}

#[test]
fn form_text_follows_the_shared_rule() {
    for text in FORM_TEXT_KEPT {
        assert_form_text(&har_post(serde_json::json!([]), FORM_MEDIA, text), FORM_MEDIA, text);
    }
    // Fields that are sent as the same bytes, empty and repeated names too.
    let typed = "application/x-www-form-urlencoded; charset=UTF-8";
    let r = har_post(serde_json::json!([]), typed, "a=b+c&=v&a=&d=%C3%A9");
    match &r.requests[0].spec.body {
        Body::FormUrlEncoded { fields } => {
            let fields: Vec<_> = fields.iter().map(|f| (f.name.as_str(), f.value.as_str())).collect();
            assert_eq!(fields, [("a", "b c"), ("", "v"), ("a", ""), ("d", "\u{e9}")]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(content_types(&r), [typed]);
    assert!(codes(&r).is_empty(), "{:?}", codes(&r));
}

/// A credential in form text is found by the export's names, the user's extra
/// ones included: the text becomes fields, which is reported when that
/// changes it.
#[test]
fn a_credential_in_form_text_gives_fields() {
    let import = |text: &str, extra: &[String]| {
        let doc = serde_json::json!({ "log": { "version": "1.2", "entries": [{ "request": {
            "method": "POST", "url": "https://example.test/x", "headers": [], "postData": { "mimeType": FORM_MEDIA, "text": text }
        } }] } });
        anvil_import::import_with_redaction_names(doc.to_string().as_bytes(), &opts(), extra).unwrap()
    };
    for text in [
        "mail=a@b.example&password=placeholder-secret",
        "flag&%70assword=placeholder-secret",
        "w=%E9&%7B%7Bapi_key%7D%7D=placeholder-secret",
    ] {
        let r = import(text, &[]);
        assert!(
            matches!(&r.requests[0].spec.body, Body::FormUrlEncoded { fields } if fields[1].sensitive && is_secret_ref(&fields[1].value))
        );
        assert!(!serde_json::to_string(&r.requests).unwrap().contains("placeholder-secret"), "{text}");
        assert!(has_at(&r, "form_text_reencoded", "/log/entries/0/request/postData"), "{text}");
        assert!(!r.report.redactions.is_empty(), "{text}");
    }
    let r = import("user=ab&password=placeholder-secret", &[]);
    assert!(!has(&r, "form_text_reencoded"), "the fields give the same bytes back");
    let text = "mail=a@b.example&x-tenant=t1";
    assert_form_text(&import(text, &[]), FORM_MEDIA, text);
    for (text, extra) in [(text, vec!["X-Tenant".to_string()]), ("mail=a@b.example&code=c1", vec![])] {
        let r = import(text, &extra);
        assert!(matches!(&r.requests[0].spec.body, Body::FormUrlEncoded { .. }) && has(&r, "form_text_reencoded"), "{text}");
    }
}

/// Without text, only the decoded parameters are known: they stay fields.
#[test]
fn form_params_without_text_stay_fields() {
    let doc = serde_json::json!({ "log": { "version": "1.2", "entries": [{ "request": {
        "method": "POST", "url": "https://example.test/x", "headers": [],
        "postData": { "mimeType": FORM_MEDIA, "params": [{ "name": "a", "value": "x+y%20z" }, { "name": "", "value": "v" }, { "name": "token", "value": "placeholder-secret" }] }
    } }] } });
    let r = anvil_import::import(doc.to_string().as_bytes(), &opts()).unwrap();
    match &r.requests[0].spec.body {
        Body::FormUrlEncoded { fields } => {
            assert_eq!((fields[0].value.as_str(), fields[1].name.as_str(), fields[1].value.as_str()), ("x+y%20z", "", "v"));
            assert!(is_secret_ref(&fields[2].value) && fields[2].sensitive);
        }
        other => panic!("{other:?}"),
    }
}

fn har_form(text: &str, o: &ImportOptions) -> anvil_import::ImportResult {
    let doc = serde_json::json!({ "log": { "version": "1.2", "entries": [{ "request": {
        "method": "POST", "url": "https://example.test/x", "headers": [], "postData": { "mimeType": FORM_MEDIA, "text": text }
    } }] } });
    anvil_import::import(doc.to_string().as_bytes(), o).unwrap()
}

fn form_fields(r: &anvil_import::ImportResult) -> &[anvil_domain::request::KeyValue] {
    match &r.requests[0].spec.body {
        Body::FormUrlEncoded { fields } => fields,
        other => panic!("{other:?}"),
    }
}

/// Under one key, a placeholder stands for one password, also where the
/// stored or decoded texts are alike, and an import of the same text again
/// gives the same one.
#[test]
fn form_passwords_that_store_or_decode_alike_get_their_own_placeholders() {
    let texts = ["p%7B%7Bx%7D%7D", "p%257B%257Bx%257D%257D", "p{{x}}", "caf%E9", "caf%E8", "caf%EF%BF%BD", "p%7B%7By%7D%7D"];
    let placeholder = |value: &str| {
        let r = har_form(&format!("password={value}"), &opts());
        let field = &form_fields(&r)[0];
        assert!(is_secret_ref(&field.value) && field.sensitive, "{value}: {field:?}");
        field.value.clone()
    };
    let first: Vec<String> = texts.iter().map(|t| placeholder(t)).collect();
    let distinct: std::collections::BTreeSet<&String> = first.iter().collect();
    assert_eq!(distinct.len(), texts.len(), "{first:?}");
    assert_eq!(texts.iter().map(|t| placeholder(t)).collect::<Vec<_>>(), first, "stable across imports");
    // A value that decodes exactly is bound to its literal alone, however it
    // is written, as a decoded parameter is.
    let params = serde_json::json!({ "log": { "version": "1.2", "entries": [{ "request": {
        "method": "POST", "url": "https://example.test/x", "headers": [],
        "postData": { "mimeType": FORM_MEDIA, "params": [{ "name": "password", "value": "a b" }] }
    } }] } });
    let listed = anvil_import::import(params.to_string().as_bytes(), &opts()).unwrap();
    for value in ["a+b", "a%20b", "%61%20b"] {
        assert_eq!(placeholder(value), form_fields(&listed)[0].value, "{value}");
    }
}

/// A name whose escapes are kept is judged by what it decodes to, by the
/// export's rule too, and the field says so.
#[test]
fn an_escaped_name_keeps_the_export_sensitivity_of_its_decoded_name() {
    let r = har_form("%7B%7Btenant%7D%7D%2Dkey=private&%7B%7Ba%7D%7D=1", &opts());
    let fields = form_fields(&r);
    assert_eq!((fields[0].name.as_str(), fields[0].value.as_str(), fields[0].sensitive), ("%7B%7Btenant%7D%7D%2Dkey", "private", true));
    assert!(!fields[1].sensitive);
}

#[test]
fn a_bare_part_beside_a_credential_is_still_reported_as_not_scanned() {
    let r = har_form("opaque-secret&password=value", &opts());
    assert_eq!(form_fields(&r)[0].name, "opaque-secret");
    assert!(is_secret_ref(&form_fields(&r)[1].value));
    assert!(has(&r, "body_not_scanned") && has(&r, "form_text_reencoded"), "{:?}", codes(&r));
    assert!(!has(&har_form("a=b%20c&password=value", &opts()), "body_not_scanned"));
}

/// Form text that would become more fields than the node budget allows is not
/// imported, and not kept as text either.
#[test]
fn an_oversized_form_is_not_imported() {
    let o = ImportOptions { max_nodes: 300, ..opts() };
    for part in ["a&", "a=1&", "a=%20&"] {
        let r = har_form(&format!("{}code=tok-SENSITIVE", part.repeat(100)), &o);
        assert_eq!(r.requests[0].spec.body, Body::None, "{part}");
        assert!(has_at(&r, "form_field_limit", "/log/entries/0/request/postData"), "{part}");
        assert!(!serde_json::to_string(&(&r.requests, &r.report)).unwrap().contains("tok-SENSITIVE"), "{part}");
        assert_eq!(form_fields(&har_form(&format!("{}code=x", part.repeat(90)), &o)).len(), 91, "{part}");
    }
    // The budget is one for the whole import.
    let entry = |text: String| {
        serde_json::json!({ "request": { "method": "POST", "url": "https://example.test/x", "headers": [],
            "postData": { "mimeType": FORM_MEDIA, "text": text } } })
    };
    let text = format!("{}code=x", "a&".repeat(60));
    let doc = serde_json::json!({ "log": { "version": "1.2", "entries": [entry(text.clone()), entry(text)] } });
    let r = anvil_import::import(doc.to_string().as_bytes(), &o).unwrap();
    assert!(matches!(r.requests[0].spec.body, Body::FormUrlEncoded { .. }) && r.requests[1].spec.body == Body::None);
    // Text without a credential makes no fields.
    let kept = "a&".repeat(1000);
    assert_form_text(&har_form(&kept, &o), FORM_MEDIA, &kept);
}
