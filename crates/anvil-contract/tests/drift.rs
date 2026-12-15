//! Contract drift across dialects: observed traffic is routed and checked,
//! grouped into findings with suggestions, and applying the suggestions
//! resolves the drift they cover (the loop: observe, revise, check again).

use anvil_contract::drift::{DriftKind, SuggestionKind};
use anvil_contract::observe::{ObservedBody, ObservedResponse};
use anvil_contract::{DriftOptions, DriftReport, Observation, Spec, analyze, revise};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// A fixture with `\n` line endings whatever the checkout's (Windows checks
/// out CRLF): tests edit fixtures by string replacement.
fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap().replace("\r\n", "\n")
}

struct Obs(Observation);

impl Obs {
    fn new(id: &str, method: &str, url: &str) -> Obs {
        Obs(Observation {
            id: id.into(),
            at: None,
            method: method.into(),
            url: url.into(),
            operation_hint: None,
            request_content_type: None,
            request_bytes: 0,
            query: anvil_contract::observe::query_names(url),
            request_headers: vec!["x-tenant".into()],
            response: None,
            latency_ms: Some(20.0),
        })
    }
    fn json(mut self, status: u16, body: Value) -> Obs {
        let bytes = body.to_string().len() as u64;
        self.0.response = Some(ObservedResponse {
            status,
            content_type: Some("application/json".into()),
            headers: vec!["content-type".into(), "etag".into()],
            bytes: Some(bytes),
            body: ObservedBody::Json(body),
        });
        self
    }
    fn typed(mut self, status: u16, ct: &str, body: Value) -> Obs {
        self = self.json(status, body);
        self.0.response.as_mut().unwrap().content_type = Some(ct.into());
        self
    }
    fn empty(mut self, status: u16) -> Obs {
        self.0.response = Some(ObservedResponse { status, content_type: None, headers: vec![], bytes: Some(0), body: ObservedBody::Empty });
        self
    }
    fn other(mut self, status: u16, ct: &str) -> Obs {
        self.0.response = Some(ObservedResponse {
            status,
            content_type: Some(ct.into()),
            headers: vec!["etag".into()],
            bytes: Some(6),
            body: ObservedBody::Other,
        });
        self
    }
    fn latency(mut self, ms: f64) -> Obs {
        self.0.latency_ms = Some(ms);
        self
    }
    fn size(mut self, n: u64) -> Obs {
        self.0.response.as_mut().unwrap().bytes = Some(n);
        self
    }
    fn no_headers(mut self) -> Obs {
        self.0.request_headers.clear();
        if let Some(r) = self.0.response.as_mut() {
            r.headers.retain(|h| h != "etag");
        }
        self
    }
    fn body(mut self, ct: &str, n: u64) -> Obs {
        self.0.request_content_type = Some(ct.into());
        self.0.request_bytes = n;
        self
    }
}

const API: &str = "https://shop.example/api";

fn traffic() -> Vec<Observation> {
    vec![
        Obs::new("1", "GET", &format!("{API}/orders?limit=5&cursor=abc"))
            .json(200, json!([{"id": 1, "total": 10, "status": "open", "discount": 2.5}])),
        Obs::new("2", "GET", &format!("{API}/orders/7"))
            .json(200, json!({"id": 7, "total": 12.5, "status": "refunded", "note": null}))
            .latency(250.0)
            .size(3000),
        Obs::new("3", "GET", &format!("{API}/orders/8"))
            .typed(404, "application/problem+json", json!({"title": "no such order"}))
            .no_headers(),
        Obs::new("4", "GET", &format!("{API}/orders/9")).json(200, json!({"id": 9, "total": 3, "status": "open"})).no_headers(),
        Obs::new("5", "POST", &format!("{API}/orders"))
            .body("application/xml", 30)
            .json(201, json!({"id": 10, "total": 1, "status": "open"})),
        Obs::new("6", "GET", &format!("{API}/orders/10")).other(200, "text/html"),
        Obs::new("7", "GET", &format!("{API}/customers/42")).json(200, json!({"name": "Ada", "since": "2026-09-30"})),
        Obs::new("8", "PATCH", &format!("{API}/orders/3")).json(200, json!({"id": 3, "total": 1, "status": "paid"})),
        Obs::new("9", "DELETE", &format!("{API}/orders/3")).empty(204),
        Obs::new("10", "OPTIONS", &format!("{API}/orders")).empty(204),
        Obs::new("11", "GET", "https://staging.shop.example/api/orders").json(200, json!([])),
        Obs::new("12", "POST", &format!("{API}/orders")).body("application/json", 20).json(201, json!({"id": 11, "status": "open"})),
        Obs::new("13", "GET", &format!("{API}/orders")),
    ]
    .into_iter()
    .map(|o| o.0)
    .collect()
}

fn kinds(r: &DriftReport) -> BTreeSet<DriftKind> {
    r.findings.iter().map(|f| f.kind).collect()
}

fn find<'a>(r: &'a DriftReport, kind: DriftKind, needle: &str) -> &'a anvil_contract::DriftFinding {
    r.findings
        .iter()
        .find(|f| f.kind == kind && f.message.contains(needle))
        .unwrap_or_else(|| panic!("no {kind:?} with {needle:?} in {:#?}", r.findings))
}

#[test]
fn traffic_is_checked_the_same_way_in_every_dialect() {
    for f in ["shop-3.1.yaml", "shop-3.0.yaml", "shop-3.2.yaml", "shop-2.0.json"] {
        let spec = Spec::parse(fixture(f).as_bytes()).unwrap();
        let r = analyze(&spec, &traffic(), &DriftOptions::default());
        let swagger = f.contains("2.0");
        assert_eq!((r.observations, r.ignored, r.without_response), (13, 1, 1), "{f}");
        assert_eq!(r.matched, 10, "{f}: {:#?}", r.findings);

        find(&r, DriftKind::UndeclaredQueryParameter, "`cursor`");
        find(&r, DriftKind::SlowerThanDeclared, "100 ms budget in 1 of");
        find(&r, DriftKind::ResponseLargerThanDeclared, "2000-byte budget");
        find(&r, DriftKind::MissingRequiredParameter, "header parameter `X-Tenant`");
        find(&r, DriftKind::UndeclaredStatus, "GET /orders/{id} returned 404");
        find(&r, DriftKind::UndeclaredRequestContentType, "application/xml");
        find(&r, DriftKind::UndeclaredContentType, "was text/html");
        find(&r, DriftKind::UndeclaredPath, "GET /customers/{customerId}");
        find(&r, DriftKind::UndeclaredMethod, "PATCH is called on /orders/{id}");
        find(&r, DriftKind::DeprecatedOperationCalled, "DELETE /orders/{id}");
        find(&r, DriftKind::UndeclaredServer, "https://staging.shop.example");
        let schema: Vec<&str> =
            r.findings.iter().filter(|x| x.kind == DriftKind::ResponseSchemaMismatch).map(|x| x.message.as_str()).collect();
        for needle in [
            "`/total` is number, expected integer",
            "`/status` is not one of the declared values",
            "`/note` is null",
            "missing required property `total`",
        ] {
            assert!(schema.iter().any(|m| m.contains(needle)), "{f}: {needle} not in {schema:#?}");
        }
        if !swagger {
            find(&r, DriftKind::MissingResponseHeader, "`ETag`");
        }
        // No observed value leaks into a message, except the enum token in its suggestion.
        let text = serde_json::to_string(&r.findings).unwrap();
        for secret in ["no such order", "Ada", "abc"] {
            assert!(!text.contains(secret), "{f}: {secret}");
        }

        // Suggestions: additions are recommended, relaxations are not.
        let titles: Vec<(&str, SuggestionKind, bool)> = r.suggestions.iter().map(|s| (s.title.as_str(), s.kind, s.recommended)).collect();
        for (needle, kind) in [
            ("Document the 404 response of GET /orders/{id}", SuggestionKind::Addition),
            ("Document property `discount` of Order", SuggestionKind::Addition),
            ("Document query parameter `cursor`", SuggestionKind::Addition),
            ("Document GET /customers/{customerId}", SuggestionKind::Addition),
            ("Document PATCH /orders/{id}", SuggestionKind::Addition),
            ("Document text/html for the 200 response", SuggestionKind::Addition),
            ("Document the application/xml request body", SuggestionKind::Addition),
            ("Allow null at Order.note", SuggestionKind::Relaxation),
            ("Allow fractional numbers at Order.total", SuggestionKind::Relaxation),
            ("Add `refunded` to the values of Order.status", SuggestionKind::Relaxation),
            ("Make `total` optional in Order", SuggestionKind::Relaxation),
            ("Raise the latency budget of GET /orders/{id} to 250 ms", SuggestionKind::Relaxation),
        ] {
            let s = titles
                .iter()
                .find(|(t, _, _)| t.contains(needle))
                .unwrap_or_else(|| panic!("{f}: no suggestion {needle:?} in {titles:#?}"));
            assert_eq!((s.1, s.2), (kind, kind == SuggestionKind::Addition), "{f}: {needle}");
        }
        // Findings point at their own suggestions only.
        let null = r.suggestions.iter().find(|s| s.title.starts_with("Allow null")).unwrap();
        let note = r.findings.iter().find(|x| x.kind == DriftKind::ResponseSchemaMismatch && x.message.contains("`/note`")).unwrap();
        assert_eq!(note.suggestions, std::slice::from_ref(&null.id), "{f}");
        let s404 = r.suggestions.iter().find(|s| s.title.starts_with("Document the 404")).unwrap();
        assert!(find(&r, DriftKind::UndeclaredStatus, "404").suggestions.contains(&s404.id));
        // The inferred 404 schema keeps the shape only.
        assert!(s404.snippet.contains("title") && !s404.snippet.contains("no such order"), "{}", s404.snippet);
        if swagger {
            assert!(s404.ops.iter().any(|o| o.path.ends_with("/produces")), "{f}: 2.0 declares media types in produces");
        } else {
            assert!(s404.snippet.contains("application/problem+json"), "{}", s404.snippet);
        }
        // Coverage lists every operation, called or not.
        let get = r.operations.iter().find(|o| o.operation == "GET /orders/{id}").unwrap();
        assert_eq!(get.calls, 4);
        assert_eq!(get.budget.max_latency_ms, Some(100.0));
        assert_eq!(get.statuses.get("404"), Some(&1));
        assert!(r.undeclared.iter().any(|u| u.method == "GET" && u.path == "/customers/{customerId}" && u.calls == 1));
        // A fix is linked to the finding of its own category and place.
        let optional = r.suggestions.iter().find(|s| s.title.starts_with("Make `total` optional")).unwrap();
        assert_eq!(
            find(&r, DriftKind::ResponseSchemaMismatch, "required property `total`").suggestions,
            std::slice::from_ref(&optional.id),
            "{f}"
        );
        let size = r.suggestions.iter().find(|s| s.title == "Raise the response size budget of GET /orders/{id} to 5000 bytes").unwrap();
        assert!(!size.recommended);
        assert_eq!(find(&r, DriftKind::ResponseLargerThanDeclared, "2000-byte").suggestions, std::slice::from_ref(&size.id));
    }
}

/// A blank or whitespace-only HAR `mimeType` is no metadata: the captured
/// `Content-Type` header decides, for the response and for the request, the
/// same as when `mimeType` is omitted or names the header's type (#707).
#[test]
fn a_blank_har_mime_type_falls_back_to_the_content_type_header() {
    let doc = json!({"openapi": "3.1.0", "info": {"title": "Shop", "version": "1"}, "paths": {"/orders": {
        "get": {"responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}}},
        "post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
                 "responses": {"200": {"description": "OK"}}}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    // The headers and payloads stay fixed; only the `mimeType` metadata varies.
    let har = |response_mime: Option<&str>, request_mime: Option<&str>| {
        let mut content = json!({"size": 3, "text": "\"x\""});
        if let Some(m) = response_mime {
            content["mimeType"] = json!(m);
        }
        let mut post = json!({"text": "abc"});
        if let Some(m) = request_mime {
            post["mimeType"] = json!(m);
        }
        json!({"log": {"version": "1.2", "entries": [
            {"request": {"method": "GET", "url": "https://api.example.com/orders", "headers": []},
             "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}], "content": content}},
            {"request": {"method": "POST", "url": "https://api.example.com/orders", "bodySize": 3,
                         "headers": [{"name": "Content-Type", "value": "text/plain"}], "postData": post},
             "response": {"status": 200, "headers": [], "content": {"size": 0}}}
        ]}})
        .to_string()
    };
    for (response_mime, request_mime) in
        [(Some(""), Some("")), (Some("  "), Some(" \t")), (None, None), (Some("application/json"), Some("text/plain"))]
    {
        let case = format!("mimeType {response_mime:?} / {request_mime:?}");
        let obs = anvil_contract::observe::from_har(har(response_mime, request_mime).as_bytes()).unwrap().observations;
        assert_eq!(obs[0].response.as_ref().unwrap().content_type.as_deref(), Some("application/json"), "{case}");
        assert_eq!(obs[1].request_content_type.as_deref(), Some("text/plain"), "{case}");
        let r = analyze(&spec, &obs, &DriftOptions::default());
        let schema = r.findings.iter().find(|f| f.kind == DriftKind::ResponseSchemaMismatch);
        assert!(schema.is_some(), "{case}: the JSON string body must break the object schema: {:#?}", r.findings);
        let request = r.findings.iter().find(|f| f.kind == DriftKind::UndeclaredRequestContentType);
        assert!(request.is_some_and(|f| f.message.contains("text/plain")), "{case}: {:#?}", r.findings);
    }
    // Neither metadata nor a header: no media type.
    let bare = json!({"log": {"version": "1.2", "entries": [
        {"request": {"method": "POST", "url": "https://api.example.com/orders", "headers": [], "postData": {"mimeType": " ", "text": "abc"}},
         "response": {"status": 200, "headers": [{"name": "Content-Type", "value": ""}], "content": {"size": 3, "mimeType": "", "text": "abc"}}}
    ]}});
    let obs = anvil_contract::observe::from_har(bare.to_string().as_bytes()).unwrap().observations;
    assert_eq!(obs[0].request_content_type, None);
    assert_eq!(obs[0].response.as_ref().unwrap().content_type, None);
}

#[test]
fn a_body_without_a_media_type_or_an_empty_body_breaks_declared_json_content() {
    let at = |id: &str, o: Obs| -> Observation {
        let mut o = o.0;
        o.id = id.into();
        o
    };
    let no_ct = |id: &str| {
        let mut o = at(id, Obs::new(id, "GET", &format!("{API}/orders/7")).other(200, "x"));
        let r = o.response.as_mut().unwrap();
        r.content_type = None;
        r.headers.retain(|h| h != "content-type");
        o
    };
    for f in ["shop-3.1.yaml", "shop-3.0.yaml", "shop-3.2.yaml", "shop-2.0.json"] {
        let spec = Spec::parse(fixture(f).as_bytes()).unwrap();
        let r = analyze(&spec, &[no_ct("a")], &DriftOptions::default());
        let missing = find(&r, DriftKind::UndeclaredContentType, "body without a Content-Type");
        assert!(missing.message.contains("application/json"), "{f}: {}", missing.message);

        let r = analyze(&spec, &[at("b", Obs::new("b", "GET", &format!("{API}/orders/7")).empty(200))], &DriftOptions::default());
        find(&r, DriftKind::ResponseSchemaMismatch, "had an empty body");

        // A Content-Type that was sent but redacted is not missing; a HEAD
        // response and a 204 carry no body by definition.
        let mut redacted = no_ct("c");
        redacted.response.as_mut().unwrap().headers.push("content-type".into());
        let head = at("d", Obs::new("d", "HEAD", &format!("{API}/orders/7")).empty(200));
        let lower_head = at("d2", Obs::new("d2", "head", &format!("{API}/orders/7")).empty(200));
        let delete = at("e", Obs::new("e", "DELETE", &format!("{API}/orders/3")).empty(204));
        let mut name_redacted = no_ct("f");
        name_redacted.response.as_mut().unwrap().headers.push(format!("x-{}", anvil_domain::secret::REDACTED));
        let r = analyze(&spec, &[redacted, head, lower_head, delete, name_redacted], &DriftOptions::default());
        assert!(
            !r.findings.iter().any(|x| x.message.contains("Content-Type") || x.message.contains("empty body")),
            "{f}: {:#?}",
            r.findings
        );
    }

    // Statuses without content, against a `default` that declares JSON; and
    // the media type the server named decides whether empty is allowed.
    let doc = json!({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {"responses": {
        "default": {"description": "any", "content": {"application/json": {"schema": {"type": "object"}}}},
        "200": {"description": "ok", "content": {
            "application/json": {"schema": {"type": "object"}}, "text/plain": {"schema": {"type": "string"}}}}}}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let empty = |id: &str, status: u16, ct: Option<&str>| {
        let mut o = at(id, Obs::new(id, "GET", "/x").empty(status));
        o.response.as_mut().unwrap().content_type = ct.map(str::to_string);
        o
    };
    let r = analyze(&spec, &[empty("204", 204, None), empty("205", 205, None), empty("304", 304, None)], &DriftOptions::default());
    assert!(!r.findings.iter().any(|x| x.message.contains("empty body")), "{:#?}", r.findings);
    let r = analyze(&spec, &[empty("plain", 200, Some("text/plain"))], &DriftOptions::default());
    assert!(!r.findings.iter().any(|x| x.message.contains("empty body")), "{:#?}", r.findings);
    let r = analyze(&spec, &[empty("json", 200, Some("application/json"))], &DriftOptions::default());
    find(&r, DriftKind::ResponseSchemaMismatch, "had an empty body");
    let r = analyze(&spec, &[empty("unnamed", 200, None)], &DriftOptions::default());
    assert!(!r.findings.iter().any(|x| x.message.contains("empty body")), "text/plain may be empty: {:#?}", r.findings);
    let r = analyze(&spec, &[empty("default", 201, None)], &DriftOptions::default());
    find(&r, DriftKind::ResponseSchemaMismatch, "had an empty body");
    // A body that decodes to nothing (an empty gzip stream has wire bytes) is
    // empty; one cut short before any byte arrived is not.
    let mut gz = empty("gz", 200, Some("application/json"));
    gz.response.as_mut().unwrap().bytes = Some(20);
    find(&analyze(&spec, &[gz], &DriftOptions::default()), DriftKind::ResponseSchemaMismatch, "had an empty body");
    let mut cut = empty("cut", 200, Some("application/json"));
    cut.response.as_mut().unwrap().body = ObservedBody::Unavailable("the response was cut short before its body".into());
    let r = analyze(&spec, &[cut], &DriftOptions::default());
    assert!(!r.findings.iter().any(|x| x.message.contains("empty body")), "{:#?}", r.findings);
    assert_eq!(r.unchecked_bodies, 1);

    // No Content-Type and a body the capture neither kept nor sized: no
    // evidence there was a body.
    let mut no_size = empty("unsized", 200, None);
    let resp = no_size.response.as_mut().unwrap();
    resp.bytes = None;
    resp.body = ObservedBody::Unavailable("the archive does not include the body".into());
    let r = analyze(&spec, &[no_size], &DriftOptions::default());
    assert!(!r.findings.iter().any(|x| x.message.contains("Content-Type")), "{:#?}", r.findings);

    // A `$ref` to an unconstrained schema is unconstrained.
    let doc = json!({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {"responses": {
        "200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Any"}}}}}}}},
        "components": {"schemas": {"Any": {}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let r = analyze(&spec, &[empty("any", 200, Some("application/json"))], &DriftOptions::default());
    assert!(!r.findings.iter().any(|x| x.message.contains("empty body")), "{:#?}", r.findings);
    // ... but keywords beside the `$ref` (3.1) still constrain.
    let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {"responses": {
        "200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Any", "type": "object", "description": "d"}}}}}}}},
        "components": {"schemas": {"Any": {}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let r = analyze(&spec, &[empty("typed", 200, Some("application/json"))], &DriftOptions::default());
    find(&r, DriftKind::ResponseSchemaMismatch, "had an empty body");

    // CONNECT's successful answer carries no content (3.2 additionalOperations).
    let doc = json!({"openapi": "3.2.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"additionalOperations": {"CONNECT": {"responses": {
        "default": {"description": "any", "content": {"application/json": {"schema": {"type": "object"}}}}}}}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let connect = at("connect", Obs::new("connect", "CONNECT", "/x").empty(200));
    let r = analyze(&spec, &[connect], &DriftOptions::default());
    assert_eq!(r.matched, 1, "{:#?}", r);
    assert!(!r.findings.iter().any(|x| x.message.contains("empty body")), "{:#?}", r.findings);

    // A HAR body exported as "" with a positive size was not kept: not empty.
    let har = json!({"log": {"version": "1.2", "entries": [
        {"startedDateTime": "2026-09-30T10:00:00Z", "time": 31,
         "request": {"method": "GET", "url": "https://shop.example/x", "headers": []},
         "response": {"status": 200, "headers": [], "content": {"size": 40, "mimeType": "application/json", "text": ""}}}
    ]}});
    let obs = anvil_contract::observe::from_har(har.to_string().as_bytes()).unwrap().observations;
    assert!(matches!(obs[0].response.as_ref().unwrap().body, ObservedBody::Unavailable(_)));
}

/// A declaration several operations or statuses share (a Path Item
/// parameter, a `components.responses` entry, a `2XX` range) gives one
/// finding per operation and status that showed the difference, each
/// counting its own calls, in either capture order (#709).
#[test]
fn shared_declarations_report_the_operation_and_status_that_showed_them() {
    let doc = json!({"openapi": "3.1.0", "info": {"title": "Shop", "version": "1"},
        "paths": {"/orders": {
            "parameters": [{"name": "limit", "in": "query", "required": true, "schema": {"type": "integer"}}],
            "get": {"responses": {"200": {"$ref": "#/components/responses/Order"}}},
            "post": {"responses": {"200": {"$ref": "#/components/responses/Order"}}},
            "put": {"responses": {"2XX": {"description": "ok", "content": {"application/json": {"schema": {"type": "object"}}}}}}}},
        "components": {"responses": {"Order": {"description": "ok",
            "headers": {"X-Request-Id": {"required": true, "schema": {"type": "string"}}},
            "content": {"application/json": {"schema": {"type": "object"}}}}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let call = |id: &str, method: &str| Obs::new(id, method, "https://api.example.com/orders").typed(200, "text/plain", json!("x")).0;
    let get = [call("g1", "GET"), call("g2", "GET")];
    let post = call("p1", "POST");
    for order in [vec![get[0].clone(), get[1].clone(), post.clone()], vec![post.clone(), get[0].clone(), get[1].clone()]] {
        let r = analyze(&spec, &order, &DriftOptions::default());
        for kind in [DriftKind::MissingRequiredParameter, DriftKind::MissingResponseHeader, DriftKind::UndeclaredContentType] {
            let mut of_kind: Vec<(&str, usize, Vec<String>)> = r
                .findings
                .iter()
                .filter(|f| f.kind == kind)
                .map(|f| (f.operation.as_deref().unwrap_or(""), f.count, f.observations.clone()))
                .collect();
            of_kind.sort();
            assert_eq!(
                of_kind,
                [("GET /orders", 2, vec!["g1".to_string(), "g2".into()]), ("POST /orders", 1, vec!["p1".to_string()])],
                "{kind:?}: {:#?}",
                r.findings
            );
            for f in r.findings.iter().filter(|f| f.kind == kind) {
                assert!(f.message.contains(f.operation.as_deref().unwrap()), "{}", f.message);
            }
        }
        // The media type is suggested once, on the shared response.
        let documents = r.suggestions.iter().filter(|s| s.title.starts_with("Document text/plain")).count();
        assert_eq!(documents, 1, "{:#?}", titles_of(&r));
        for f in r.findings.iter().filter(|f| f.kind == DriftKind::UndeclaredContentType) {
            assert_eq!(f.suggestions.len(), 1, "{f:#?}");
        }
    }

    // One `2XX` response: each observed status is its own finding.
    let put = |id: &str, status: u16| Obs::new(id, "PUT", "https://api.example.com/orders?limit=1").json(status, json!([])).0;
    let r = analyze(&spec, &[put("a", 200), put("b", 201), put("c", 201)], &DriftOptions::default());
    let mut schema: Vec<(usize, Vec<String>, bool)> = r
        .findings
        .iter()
        .filter(|f| f.kind == DriftKind::ResponseSchemaMismatch)
        .map(|f| (f.count, f.observations.clone(), f.message.contains("The 201 response")))
        .collect();
    schema.sort();
    assert_eq!(schema, [(1, vec!["a".to_string()], false), (2, vec!["b".to_string(), "c".into()], true)], "{:#?}", r.findings);
}

/// An object query parameter is sent under its keys when exploded:
/// `filter[state]=open` for `deepObject`, `state=open` for `form` with
/// `explode`, and under its own name otherwise (`filter=state,open`). Each
/// is the declared parameter, not an undeclared one, and satisfies
/// `required` (#708).
#[test]
fn exploded_object_query_parameters_are_their_declared_parameter() {
    let spec_for = |param: Value| {
        let doc = json!({"openapi": "3.1.0", "info": {"title": "Shop", "version": "1"}, "paths": {"/orders": {"get": {
            "parameters": [param, {"name": "limit", "in": "query", "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}}}}}});
        Spec::parse(doc.to_string().as_bytes()).unwrap()
    };
    let object = json!({"type": "object", "properties": {"state": {"type": "string"}}});
    let filter = |style: &str, explode: Option<bool>, schema: &Value| {
        let mut p = json!({"name": "filter", "in": "query", "required": true, "style": style, "schema": schema});
        if let Some(e) = explode {
            p["explode"] = json!(e);
        }
        p
    };
    let deep = filter("deepObject", Some(true), &object);
    let form = filter("form", Some(true), &object);
    let form_default = filter("form", None, &object);
    let flat = filter("form", Some(false), &object);
    let mut by_ref = spec_for(filter("deepObject", Some(true), &json!({"$ref": "#/components/schemas/Filter"}))).root;
    by_ref["components"] = json!({"schemas": {"Filter": object}});
    let by_ref = Spec::parse(by_ref.to_string().as_bytes()).unwrap();
    let call = |q: &str| Obs::new(q, "GET", &format!("https://api.example.com/orders?{q}")).json(200, json!({})).0;
    let quiet = |spec: &Spec, q: &str| {
        let r = analyze(spec, &[call(q)], &DriftOptions::default());
        assert!(
            !r.findings.iter().any(|f| matches!(f.kind, DriftKind::UndeclaredQueryParameter | DriftKind::MissingRequiredParameter)),
            "{q}: {:#?}",
            r.findings
        );
        assert!(!titles_of(&r).iter().any(|t| t.contains("query parameter")), "{q}: {:?}", titles_of(&r));
    };
    quiet(&spec_for(deep.clone()), "filter%5Bstate%5D=open");
    quiet(&spec_for(deep.clone()), "filter[state]=open&limit=5");
    quiet(&by_ref, "filter[state]=open");
    quiet(&spec_for(form.clone()), "state=open");
    quiet(&spec_for(form_default), "state=open&limit=5");
    quiet(&spec_for(flat.clone()), "filter=state,open");
    // A free-form exploded object takes any key, and so does one that
    // declares what its other keys may be.
    quiet(&spec_for(filter("form", Some(true), &json!({"type": "object"}))), "anything=1");
    let open = json!({"type": "object", "properties": {"state": {"type": "string"}}, "additionalProperties": {"type": "string"}});
    quiet(&spec_for(filter("form", Some(true), &open)), "region=west");
    // An object declared in `allOf` parts.
    let mut parts = spec_for(filter("form", Some(true), &json!({"allOf": [{"$ref": "#/components/schemas/Filter"}]}))).root;
    parts["components"] = json!({"schemas": {"Filter": object}});
    let parts = Spec::parse(parts.to_string().as_bytes()).unwrap();
    quiet(&parts, "state=open");
    let mut deep_parts = spec_for(filter("deepObject", None, &json!({"allOf": [{"$ref": "#/components/schemas/Filter"}]}))).root;
    deep_parts["components"] = json!({"schemas": {"Filter": object}});
    quiet(&Spec::parse(deep_parts.to_string().as_bytes()).unwrap(), "filter[state]=open");
    // ... or one of several alternatives, nested.
    let mut alternatives =
        spec_for(filter("form", Some(true), &json!({"anyOf": [{"allOf": [{"$ref": "#/components/schemas/Filter"}]}, {"type": "null"}]})))
            .root;
    alternatives["components"] = json!({"schemas": {"Filter": object}});
    quiet(&Spec::parse(alternatives.to_string().as_bytes()).unwrap(), "state=open");
    // Keys a declared pattern admits, and only those when others are closed.
    let patterned = json!({"type": "object", "patternProperties": {"^filter_": {"type": "string"}}, "additionalProperties": false});
    quiet(&spec_for(filter("form", Some(true), &patterned)), "filter_state=open");
    let r = analyze(&spec_for(filter("form", Some(true), &patterned)), &[call("debug=true")], &DriftOptions::default());
    find(&r, DriftKind::MissingRequiredParameter, "parameter `filter`");
    find(&r, DriftKind::UndeclaredQueryParameter, "`debug`");
    // Keywords beside a `$ref` count, and an object known only by its
    // `additionalProperties` is an object.
    let mut siblings =
        spec_for(filter("form", Some(true), &json!({"$ref": "#/components/schemas/Filter", "properties": {"region": {"type": "string"}}})))
            .root;
    siblings["components"] = json!({"schemas": {"Filter": object}});
    quiet(&Spec::parse(siblings.to_string().as_bytes()).unwrap(), "region=west&state=open");
    quiet(&spec_for(filter("deepObject", None, &json!({"additionalProperties": {"type": "string"}}))), "filter[state]=open");
    // ... composition beside a `$ref` too.
    let mut composed = spec_for(filter(
        "form",
        Some(true),
        &json!({"$ref": "#/components/schemas/Filter", "allOf": [{"properties": {"region": {"type": "string"}}}]}),
    ))
    .root;
    composed["components"] = json!({"schemas": {"Filter": object}});
    quiet(&Spec::parse(composed.to_string().as_bytes()).unwrap(), "region=west&state=open");
    // A part reached both at the depth limit and nearer the root is read
    // where it is nearest, whichever comes first in the document.
    let region = json!({"$ref": "#/components/schemas/Region"});
    let chain = json!({"allOf": [{"allOf": [{"allOf": [region]}]}]});
    // ... and a part referenced 15 times takes one place among the parts.
    for members in [json!([region, chain]), json!([chain, region]), json!(vec![region.clone(); 15])] {
        let mut nested = spec_for(filter("form", Some(true), &json!({"allOf": members}))).root;
        nested["components"] = json!({"schemas": {"Region": {"allOf": [{"properties": {"region": {"type": "string"}}}]}}});
        quiet(&Spec::parse(nested.to_string().as_bytes()).unwrap(), "region=west");
    }
    // A `description` beside a `$ref` takes no place among the parts.
    let mut members = vec![json!({}); 14];
    members.push(json!({"properties": {"state": {"type": "string"}}, "additionalProperties": false}));
    let mut wide =
        spec_for(filter("form", Some(true), &json!({"$ref": "#/components/schemas/Wide", "description": "Which orders to list"}))).root;
    wide["components"] = json!({"schemas": {"Wide": {"type": "object", "allOf": members}}});
    let wide = Spec::parse(wide.to_string().as_bytes()).unwrap();
    quiet(&wide, "state=open");
    let r = analyze(&wide, &[call("state=open&debug=true")], &DriftOptions::default());
    find(&r, DriftKind::UndeclaredQueryParameter, "`debug`");
    // A part that forbids other keys does, whatever another part allows.
    let closed_part = json!({"allOf": [{"type": "object", "additionalProperties": {"type": "string"}},
        {"properties": {"state": {"type": "string"}}, "additionalProperties": false}]});
    quiet(&spec_for(filter("form", Some(true), &closed_part)), "state=open");
    let r = analyze(&spec_for(filter("form", Some(true), &closed_part)), &[call("debug=true")], &DriftOptions::default());
    find(&r, DriftKind::MissingRequiredParameter, "parameter `filter`");
    find(&r, DriftKind::UndeclaredQueryParameter, "`debug`");
    // A pattern the regex engine cannot compile admits no key.
    let lookahead = json!({"type": "object", "patternProperties": {"^filter_(?!internal$).*": {}}, "additionalProperties": false});
    let r = analyze(&spec_for(filter("form", Some(true), &lookahead)), &[call("debug=true")], &DriftOptions::default());
    find(&r, DriftKind::UndeclaredQueryParameter, "`debug`");
    // ... also when other keys are not forbidden: the object declares its
    // keys by pattern, so it is not free-form.
    let lookahead_open = json!({"type": "object", "patternProperties": {"^filter_(?!internal$).*": {}}});
    let r = analyze(&spec_for(filter("form", Some(true), &lookahead_open)), &[call("debug=true")], &DriftOptions::default());
    find(&r, DriftKind::UndeclaredQueryParameter, "`debug`");
    // An ordinary Unicode class compiles, as it does in schema validation.
    let word = json!({"type": "object", "patternProperties": {"^\\w+$": {}}});
    quiet(&spec_for(filter("form", Some(true), &word)), "state_1=open");
    let r = analyze(&spec_for(filter("form", Some(true), &word)), &[call("a-b=1")], &DriftOptions::default());
    find(&r, DriftKind::UndeclaredQueryParameter, "`a-b`");
    // 3.0 ignores keywords beside a `$ref`.
    let mut legacy =
        spec_for(filter("form", Some(true), &json!({"$ref": "#/components/schemas/Filter", "properties": {"region": {"type": "string"}}})))
            .root;
    legacy["openapi"] = json!("3.0.3");
    legacy["components"] = json!({"schemas": {"Filter": object}});
    let legacy = Spec::parse(legacy.to_string().as_bytes()).unwrap();
    quiet(&legacy, "state=open");
    let r = analyze(&legacy, &[call("region=west&state=open")], &DriftOptions::default());
    find(&r, DriftKind::UndeclaredQueryParameter, "`region`");
    // A HAR that keeps the name as encoded in the URL.
    let har = json!({"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": "https://api.example.com/orders?filter%5Bstate%5D=open", "headers": [],
                     "queryString": [{"name": "filter%5Bstate%5D", "value": "open"}]},
         "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
                      "content": {"size": 2, "mimeType": "application/json", "text": "{}"}}}
    ]}});
    let obs = anvil_contract::observe::from_har(har.to_string().as_bytes()).unwrap().observations;
    assert_eq!(obs[0].query, ["filter[state]"]);
    // A name the HAR already decoded is not decoded again.
    let decoded = json!({"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": "https://api.example.com/orders?rate%2520code=1", "headers": [],
                     "queryString": [{"name": "rate%20code", "value": "1"}]},
         "response": {"status": 200, "headers": [], "content": {"size": 0}}}
    ]}});
    let once = anvil_contract::observe::from_har(decoded.to_string().as_bytes()).unwrap().observations;
    assert_eq!(once[0].query, ["rate%20code"]);
    let r = analyze(&spec_for(deep.clone()), &obs, &DriftOptions::default());
    assert!(
        !r.findings.iter().any(|f| matches!(f.kind, DriftKind::UndeclaredQueryParameter | DriftKind::MissingRequiredParameter)),
        "{:#?}",
        r.findings
    );

    // A genuinely absent object is still missing; an unrelated key is still
    // undeclared, and so is a key that is not the object's.
    for (spec, q, undeclared) in [
        (spec_for(deep.clone()), "limit=5", None),
        (spec_for(deep.clone()), "other=1", Some("other")),
        (spec_for(deep.clone()), "filter[]=1", Some("filter[]")),
        (spec_for(form.clone()), "status=open", Some("status")),
        (spec_for(flat), "state=open", Some("state")),
        // A closed free-form object has no keys; another parameter's name is
        // never a free-form object's key.
        (spec_for(filter("form", Some(true), &json!({"type": "object", "additionalProperties": false}))), "anything=1", Some("anything")),
        (spec_for(filter("form", Some(true), &json!({"type": "object"}))), "limit=5", None),
    ] {
        let r = analyze(&spec, &[call(q)], &DriftOptions::default());
        find(&r, DriftKind::MissingRequiredParameter, "parameter `filter`");
        match undeclared {
            Some(name) => {
                find(&r, DriftKind::UndeclaredQueryParameter, &format!("`{name}`"));
            }
            None => assert!(!r.findings.iter().any(|f| f.kind == DriftKind::UndeclaredQueryParameter), "{q}: {:#?}", r.findings),
        }
    }
}

/// The `patternProperties` patterns an exploded object query parameter is
/// matched with are bounded: a schema read through many parts is read
/// once, at most 128 patterns are read for an operation's query
/// parameters (each one's distinct patterns counted) and 256 compiled per
/// analysis (each once, however many
/// parameters share it).
/// Past a bound, the parameter is matched by its name only, with a note
/// (#708).
#[test]
fn query_object_patterns_are_bounded() {
    let patterns = |prefix: &str, n: usize| -> Value {
        let map: serde_json::Map<String, Value> = (0..n).map(|i| (format!("^{prefix}{i}_"), json!({}))).collect();
        json!({"type": "object", "patternProperties": map, "additionalProperties": false})
    };
    let op = |schema: Value| {
        json!({"get": {"parameters": [{"name": "filter", "in": "query", "style": "form", "explode": true, "schema": schema}],
            "responses": {"200": {"description": "OK"}}}})
    };
    let fits = json!({"$ref": "#/components/schemas/Fits"});
    let mut paths = serde_json::Map::new();
    // 128 patterns, through a part repeated 15 times.
    paths.insert("/fits".into(), op(json!({"allOf": vec![fits.clone(); 15]})));
    // The same 128 in 50 more operations: compiled once.
    for i in 0..50 {
        paths.insert(format!("/shared{i}"), op(fits.clone()));
    }
    // One more than a parameter may have.
    paths.insert("/many".into(), op(patterns("m", 129)));
    // 128 more each: the second would pass 256 in all.
    paths.insert("/own0".into(), op(patterns("oa", 128)));
    paths.insert("/own1".into(), op(patterns("ob", 128)));
    // Two parameters of one operation, 100 each: the second would pass 128.
    paths.insert(
        "/two".into(),
        json!({"get": {"parameters": [
            {"name": "filter", "in": "query", "style": "form", "explode": true, "schema": patterns("pa", 100)},
            {"name": "sort", "in": "query", "style": "form", "explode": true, "schema": patterns("pb", 100)}],
            "responses": {"200": {"description": "OK"}}}}),
    );
    let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": paths,
        "components": {"schemas": {"Fits": patterns("f", 128)}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let call = |path: &str, q: &str| Obs::new(path, "GET", &format!("https://api.example.com{path}?{q}")).json(200, json!({})).0;
    let undeclared = |r: &DriftReport| -> Vec<String> {
        r.findings.iter().filter(|f| f.kind == DriftKind::UndeclaredQueryParameter).map(|f| f.message.clone()).collect()
    };
    let spent = |r: &DriftReport| r.notes.iter().any(|n| n.contains("matched by their names only"));
    let all_reported = |r: &DriftReport| !r.notes.iter().any(|n| n.contains("look like values"));

    let mut shared = vec![call("/fits", "f0_x=1&f127_y=2")];
    shared.extend((0..50).map(|i| call(&format!("/shared{i}"), "f64_z=1")));
    let r = analyze(&spec, &shared, &DriftOptions::default());
    assert!(undeclared(&r).is_empty(), "{:#?}", r.findings);
    assert!(!spent(&r), "{:#?}", r.notes);

    let start = std::time::Instant::now();
    let mut all = shared;
    all.push(call("/many", "m0_x=1"));
    all.push(call("/own0", "oa127_z=1"));
    all.push(call("/own1", "ob0_z=1"));
    let r = analyze(&spec, &all, &DriftOptions::default());
    assert!(start.elapsed() < std::time::Duration::from_secs(30), "{:?}", start.elapsed());
    assert!(spent(&r), "{:#?}", r.notes);
    assert!(all_reported(&r), "{:#?}", r.notes);
    let found = undeclared(&r);
    assert_eq!(found.len(), 2, "{found:#?}");
    find(&r, DriftKind::UndeclaredQueryParameter, "`m0_x`");
    find(&r, DriftKind::UndeclaredQueryParameter, "`ob0_z`");

    let r = analyze(&spec, &[call("/two", "pa5_x=1&pb5_x=1")], &DriftOptions::default());
    assert!(spent(&r) && all_reported(&r), "{:#?}", r.notes);
    let found = undeclared(&r);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("`pa5_x`") || found[0].contains("`pb5_x`"), "{found:#?}");
}

#[test]
fn applying_the_suggestions_resolves_the_drift_they_cover() {
    for f in ["shop-3.1.yaml", "shop-3.0.yaml", "shop-3.2.yaml", "shop-2.0.json"] {
        let spec = Spec::parse(fixture(f).as_bytes()).unwrap();
        let r = analyze(&spec, &traffic(), &DriftOptions::default());
        let all: Vec<String> = r.suggestions.iter().map(|s| s.id.clone()).collect();
        let rev = revise(&spec, &r, &all);
        assert!(rev.skipped.is_empty(), "{f}: {:?}", rev.skipped);
        // The revision parses in the original syntax, and so does its JSON Patch.
        // A CRLF copy of the description revises to the same document.
        let crlf = Spec::parse(fixture(f).replace('\n', "\r\n").as_bytes()).unwrap();
        let crlf_report = analyze(&crlf, &traffic(), &DriftOptions::default());
        let crlf_ids: Vec<String> = crlf_report.suggestions.iter().map(|s| s.id.clone()).collect();
        assert_eq!(revise(&crlf, &crlf_report, &crlf_ids).json_patch, rev.json_patch, "{f}");
        // Suggestion ids name the change on this description: another source text, other ids.
        assert!(crlf_ids.iter().all(|id| !all.contains(id)), "{f}");
        let revised = Spec::parse(rev.text.as_bytes()).unwrap_or_else(|e| panic!("{f}: {e}\n{}", rev.text));
        assert_eq!(revised.syntax, spec.syntax);
        assert!(!rev.json_patch.is_empty());
        // Every declared-contract gap is gone; what is left is the client's or
        // the API's to fix, not the description's.
        let again = analyze(&revised, &traffic(), &DriftOptions::default());
        let mut left = kinds(&again);
        for k in [DriftKind::MissingRequiredParameter, DriftKind::MissingResponseHeader, DriftKind::DeprecatedOperationCalled] {
            left.remove(&k);
        }
        if f.contains("2.0") {
            // Swagger 2.0 has one host: another server cannot be declared.
            left.remove(&DriftKind::UndeclaredServer);
        }
        assert!(left.is_empty(), "{f}: still {left:?}\n{:#?}", again.findings);
        // The lint of the revision still loads and runs.
        let lint = anvil_contract::lint(&revised, &anvil_contract::RuleSet::recommended(), &Default::default());
        assert!(lint.spec.operations >= 6, "{f}: {}", lint.spec.operations);
    }
}

#[test]
fn only_recommended_suggestions_leave_relaxations_open() {
    let spec = Spec::parse(fixture("shop-3.1.yaml").as_bytes()).unwrap();
    let r = analyze(&spec, &traffic(), &DriftOptions::default());
    let recommended: Vec<String> = r.suggestions.iter().filter(|s| s.recommended).map(|s| s.id.clone()).collect();
    let rev = revise(&spec, &r, &recommended);
    let again = analyze(&Spec::parse(rev.text.as_bytes()).unwrap(), &traffic(), &DriftOptions::default());
    let k = kinds(&again);
    assert!(k.contains(&DriftKind::ResponseSchemaMismatch) && k.contains(&DriftKind::SlowerThanDeclared));
    assert!(!k.contains(&DriftKind::UndeclaredStatus) && !k.contains(&DriftKind::UndeclaredPath));
    // An unknown id is reported, not applied.
    let rev = revise(&spec, &r, &["nope".to_string()]);
    assert_eq!(rev.skipped, ["nope"]);
    assert_eq!(rev.json_patch, Vec::<Value>::new());
    // The digest names the revision: same choice, same digest.
    let a = revise(&spec, &r, &recommended);
    assert_eq!(a.digest, revise(&spec, &r, &recommended).digest);
    assert_ne!(a.digest, revise(&spec, &r, &recommended[1..]).digest);
    assert_ne!(a.digest, rev.digest);
}

fn titles_of(r: &DriftReport) -> Vec<String> {
    r.suggestions.iter().map(|s| s.title.clone()).collect()
}

const STRICT: &str = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": "https://api.example/v1"}],
  "paths": {"/accounts/{id}": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {
    "type": "object", "additionalProperties": false, "required": ["id"],
    "properties": {"id": {"type": "string"}, "prefs": {"type": "object"},
      "limits": {"type": "object", "additionalProperties": {"type": "object", "required": ["max"], "properties": {"max": {"type": "integer"}}}}}}}}}}}}}}"#;

#[test]
fn observed_values_never_reach_findings_suggestions_or_revisions() {
    // A token-shaped segment, assembled at run time so secret scanners do
    // not flag the fixture.
    let jwt = ["eyJhbGciOi", "JIUzI1NiJ9", ".", "eyJzdWIiOi", "JqYW5lIn0", ".", "c2lnbmF0dXJl"].concat();
    let obs: Vec<Observation> = vec![
        // Undeclared paths with a token, an email and a mixed-case id in them.
        Obs::new("1", "GET", &format!("https://gw.example/Tenant-XY/v1/sessions/{jwt}?x9f3k2a8b1=1&page=2")).json(200, json!({})),
        Obs::new("2", "GET", "https://api.example/v1/users/jane.doe@example.com/devices/AbCdEf").json(
            200,
            // A map keyed by emails, under an undeclared status.
            json!({"jane.doe@example.com": {"seen": 3}, "john@example.com": {"seen": 1}}),
        ),
        // Undeclared keys that look like data, a map, a free-form object.
        Obs::new("3", "GET", "https://api.example/v1/accounts/1").json(
            200,
            json!({"id": "1", "jane.doe@example.com": true, "token_9f8e7d6c": 1,
                   "prefs": {"acct-771234": true}, "limits": {"u_998877": {"max": 1.5}, "x": {}}}),
        ),
        Obs::new("4", "PROPFIND", "https://api.example/v1/accounts/2").json(207, json!({"k@example.com": 1})),
        Obs::new("5", "GET /x HTTP/1.1", "https://api.example/v1/accounts/3").empty(204),
    ]
    .into_iter()
    .map(|o| o.0)
    .collect();
    for text in [STRICT.to_string(), STRICT.replace("3.1.0", "3.2.0")] {
        let spec32 = Spec::parse(text.as_bytes()).unwrap();
        let r = analyze(&spec32, &obs, &DriftOptions::default());
        let all: Vec<String> = r.suggestions.iter().map(|s| s.id.clone()).collect();
        let rev = revise(&spec32, &r, &all);
        let everything = format!(
            "{}\n{}\n{}\n{}\n{}",
            serde_json::to_string(&r.findings).unwrap(),
            serde_json::to_string(&r.suggestions).unwrap(),
            serde_json::to_string(&r.undeclared).unwrap(),
            serde_json::to_string(&r.notes).unwrap(),
            rev.text
        );
        for secret in ["eyJ", "jane", "john", "example.com", "AbCdEf", "Tenant", "XY", "9f8e7d6c", "771234", "998877", "x9f3k2a8b1", "k@"] {
            assert!(!everything.contains(secret), "{secret} leaked:\n{everything}");
        }
        // Map keys become `*`; the undeclared keys that are names are named.
        find(&r, DriftKind::ResponseSchemaMismatch, "`/limits/*/max` is number");
        find(&r, DriftKind::ResponseSchemaMismatch, "the body has undeclared properties");
        assert!(r.undeclared.iter().any(|u| u.path == "/sessions/{sessionId}"), "{:#?}", r.undeclared);
        let sessions = r.suggestions.iter().find(|s| s.title == "Document GET /sessions/{sessionId}").unwrap();
        assert!(sessions.detail.contains("The prefix /{id}/v1 is not a declared server path"), "{}", sessions.detail);
        assert!(titles_of(&r).contains(&"Declare the server https://gw.example".to_string()), "{:#?}", titles_of(&r));
        assert!(titles_of(&r).contains(&"Make `max` optional in the 200 response of GET /accounts/{id}.limits.*".to_string()));
        assert!(r.undeclared.iter().any(|u| u.path == "/users/{userId}/devices/{deviceId}"), "{:#?}", r.undeclared);
        assert!(r.undeclared.iter().any(|u| u.method == "(invalid method)"), "{:#?}", r.undeclared);
        let titles: Vec<&str> = r.suggestions.iter().map(|s| s.title.as_str()).collect();
        assert!(!titles.iter().any(|t| t.contains("Document property")), "{titles:#?}");
        assert!(titles.contains(&"Document GET /sessions/{sessionId}"), "{titles:#?}");
        let propfind = titles.iter().any(|t| t.starts_with("Document PROPFIND"));
        let is32 = text.contains("3.2.0");
        assert_eq!(propfind, is32, "{titles:#?}");
        if is32 {
            let s = r.suggestions.iter().find(|s| s.title.starts_with("Document PROPFIND")).unwrap();
            assert!(s.ops[0].path.ends_with("/additionalOperations/PROPFIND"), "{:?}", s.ops);
        } else {
            find(&r, DriftKind::UndeclaredMethod, "PROPFIND is called");
        }
        assert!(!titles.iter().any(|t| t.contains("(invalid method)")), "{titles:#?}");
        // The inferred map is `additionalProperties`, not properties named by emails.
        let users = r.suggestions.iter().find(|s| s.title.starts_with("Document GET /users")).unwrap();
        assert!(users.snippet.contains("additionalProperties"), "{}", users.snippet);
    }
}

#[test]
fn making_every_required_property_optional_drops_required() {
    let text = r#"{"swagger": "2.0", "info": {"title": "t", "version": "1"}, "paths": {"/a": {"get": {"produces": ["application/json"],
      "responses": {"200": {"description": "ok", "schema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "integer"}, "e": {"type": "string", "enum": ["a"]}}}}}}}}}"#;
    let spec = Spec::parse(text.as_bytes()).unwrap();
    let obs = vec![Obs::new("1", "GET", "/a").json(200, json!({"e": null})).0];
    let r = analyze(&spec, &obs, &DriftOptions::default());
    let all: Vec<String> = r.suggestions.iter().map(|s| s.id.clone()).collect();
    let rev = revise(&spec, &r, &all);
    let doc: Value = serde_json::from_str(&rev.text).unwrap();
    let schema = &doc["paths"]["/a"]["get"]["responses"]["200"]["schema"];
    assert!(schema.get("required").is_none(), "{schema}");
    assert_eq!(schema["properties"]["e"], json!({"type": "string", "enum": ["a", null], "x-nullable": true}));
    let again = analyze(&Spec::parse(rev.text.as_bytes()).unwrap(), &obs, &DriftOptions::default());
    assert!(again.findings.is_empty(), "{:#?}", again.findings);
}

#[test]
fn a_description_without_budgets_gets_a_budget_suggestion() {
    let text = fixture("shop-3.1.yaml").replace("x-anvil-expectations:\n  max_latency_ms: 500\n", "");
    let spec = Spec::parse(text.as_bytes()).unwrap();
    let obs: Vec<Observation> = (0..20)
        .map(|i| Obs::new(&i.to_string(), "GET", &format!("{API}/orders")).json(200, json!([])).latency(10.0 + i as f64).0)
        .collect();
    let r = analyze(&spec, &obs, &DriftOptions::default());
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    let s = r.suggestions.iter().find(|s| s.title.starts_with("Declare a")).unwrap();
    assert_eq!(s.title, "Declare a 50 ms latency budget for GET /orders");
    assert!(!s.recommended);
    let list = r.operations.iter().find(|o| o.operation == "GET /orders").unwrap();
    assert_eq!(list.latency_ms.unwrap().p95, 28.0);
}

#[test]
fn har_captures_are_checked_too() {
    let har = json!({"log": {"version": "1.2", "entries": [
        {"startedDateTime": "2026-09-30T10:00:00Z", "time": 31,
         "request": {"method": "GET", "url": "https://shop.example/api/orders/1", "headers": [{"name": "X-Tenant", "value": "t"}]},
         "response": {"status": 200, "headers": [{"name": "ETag", "value": "x"}], "content": {"size": 40, "mimeType": "application/json", "text": "{\"id\":1,\"total\":2,\"status\":\"open\",\"extra\":true}"}}}
    ]}});
    let obs = anvil_contract::observe::from_har(har.to_string().as_bytes()).unwrap().observations;
    let spec = Spec::parse(fixture("shop-3.1.yaml").as_bytes()).unwrap();
    let r = analyze(&spec, &obs, &DriftOptions::default());
    assert_eq!(r.matched, 1);
    assert!(r.findings.is_empty(), "additional properties are allowed: {:#?}", r.findings);
    assert!(r.suggestions.iter().any(|s| s.title == "Document property `extra` of Order"));
    assert!(r.from.is_some());
}

/// Declared paths that differ only in empty segments (`/items` and
/// `/items/`, `/a/b` and `/a//b`) are distinct operations: traffic to one is
/// counted, checked and suggested against that one only (#581).
#[test]
fn har_traffic_reaches_the_operation_whose_empty_segments_match() {
    for (plain, other) in [("/items", "/items/"), ("/a/b", "/a//b")] {
        let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {
            plain: {"get": {"responses": {"200": {"description": "ok"}}}},
            other: {"get": {"responses": {"202": {"description": "accepted"}}}}
        }});
        let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
        let har = |path: &str, status: u16| {
            let entry = json!({"startedDateTime": "2026-09-30T10:00:00Z", "time": 5,
                "request": {"method": "GET", "url": format!("https://example.test{path}"), "headers": []},
                "response": {"status": status, "headers": [], "content": {"size": 0, "mimeType": ""}}});
            let har = json!({"log": {"version": "1.2", "entries": [entry]}});
            anvil_contract::observe::from_har(har.to_string().as_bytes()).unwrap().observations
        };
        let coverage = |r: &DriftReport, path: &str| {
            let op = r.operations.iter().find(|o| o.path == path).unwrap_or_else(|| panic!("{path}: {:#?}", r.operations));
            (op.calls, op.statuses.clone())
        };
        let statuses = |code: &str| -> std::collections::BTreeMap<String, usize> { [(code.to_string(), 1)].into_iter().collect() };

        // Each spelling reaches its own operation, with no status finding.
        for (sent, code, idle) in [(other, "202", plain), (plain, "200", other)] {
            let r = analyze(&spec, &har(sent, code.parse().unwrap()), &DriftOptions::default());
            assert_eq!(r.matched, 1, "{sent}");
            assert_eq!(coverage(&r, sent), (1, statuses(code)), "{sent}");
            assert_eq!(coverage(&r, idle), (0, Default::default()), "{sent}");
            assert!(r.findings.is_empty(), "{sent}: {:#?}", r.findings);
            assert!(!r.suggestions.iter().any(|s| s.title.starts_with("Document the")), "{sent}: {:#?}", r.suggestions);
        }

        // A status the matching operation does not declare is charged to it alone.
        let r = analyze(&spec, &har(other, 200), &DriftOptions::default());
        assert_eq!(coverage(&r, other), (1, statuses("200")));
        assert_eq!(coverage(&r, plain).0, 0);
        let undeclared: Vec<_> = r.findings.iter().filter(|f| f.kind == DriftKind::UndeclaredStatus).collect();
        assert_eq!(undeclared.len(), 1, "{:#?}", r.findings);
        assert!(undeclared[0].message.contains(&format!("GET {other} ")), "{:#?}", undeclared[0]);
        let titles: Vec<&str> = r.suggestions.iter().map(|s| s.title.as_str()).collect();
        assert!(titles.contains(&format!("Document the 200 response of GET {other}").as_str()), "{titles:?}");
        assert!(!titles.iter().any(|t| t.ends_with(&format!("of GET {plain}"))), "{titles:?}");
    }
}

#[test]
fn many_operations_and_observations_stay_fast() {
    let mut paths = serde_json::Map::new();
    for i in 0..20_000 {
        paths.insert(
            format!("/r{i}/{{id}}"),
            json!({"get": {"operationId": format!("g{i}"), "responses": {"200": {"description": "ok",
            "content": {"application/json": {"schema": {"type": "object", "properties": {"a": {"type": "integer"}}}}}}}}}),
        );
    }
    let doc =
        json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": "https://x.example/v1"}], "paths": paths});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let obs: Vec<Observation> = (0..1_000)
        .map(|i| {
            let items: Vec<Value> = (0..200).map(|k| json!({"a": k, "b": format!("x{k}")})).collect();
            Obs::new(&i.to_string(), "GET", &format!("https://x.example/v1/r{}/{i}", i * 13 % 20_000))
                .json(200, json!({"a": 1.5, "list": items}))
                .0
        })
        .collect();
    let start = std::time::Instant::now();
    let r = analyze(&spec, &obs, &DriftOptions::default());
    assert!(start.elapsed() < std::time::Duration::from_secs(60), "{:?}", start.elapsed());
    assert_eq!(r.matched, 1_000);
    assert!(r.findings.iter().any(|f| f.kind == DriftKind::ResponseSchemaMismatch));
}

#[test]
fn a_suggestion_applies_whole_or_not_at_all() {
    let spec = Spec::parse(fixture("shop-2.0.json").as_bytes()).unwrap();
    let r = analyze(&spec, &traffic(), &DriftOptions::default());
    let all: Vec<String> = r.suggestions.iter().map(|s| s.id.clone()).collect();
    // A suggestion whose last op fails leaves no trace, whichever position it has.
    for victim in [0, r.suggestions.len() / 2, r.suggestions.len() - 1] {
        let mut broken = r.clone();
        broken.suggestions[victim].ops.push(anvil_contract::patch::PatchOp::remove("/no/such/member"));
        let rev = revise(&spec, &broken, &all);
        let without: Vec<String> = all.iter().filter(|id| **id != all[victim]).cloned().collect();
        let expected = revise(&spec, &r, &without);
        assert_eq!(rev.skipped, [all[victim].clone()]);
        assert_eq!(rev.text, expected.text, "victim {victim}");
        assert_eq!(rev.digest, expected.digest, "the digest is of the text");
        assert_eq!(rev.applied, expected.applied);
    }
}

#[test]
fn hostile_traffic_is_capped() {
    let spec = Spec::parse(fixture("shop-3.1.yaml").as_bytes()).unwrap();
    let mut obs: Vec<Observation> = vec![];
    // 200 distinct query names on a declared operation.
    let q: Vec<String> = (0..200).map(|i| format!("p{i}")).collect();
    obs.push(Obs::new("q", "GET", &format!("{API}/orders?{}", q.join("&"))).json(200, json!([])).0);
    // 700 distinct undeclared endpoints and 80 undeclared servers.
    for i in 0..700 {
        let word: String = [i / 676, i / 26 % 26, i % 26].iter().map(|d| (b'a' + *d as u8) as char).collect();
        obs.push(Obs::new(&format!("e{i}"), "GET", &format!("{API}/x{word}/y")).0);
    }
    for i in 0..80 {
        obs.push(Obs::new(&format!("s{i}"), "GET", &format!("https://h{i}.other.example/api/orders")).0);
    }
    let r = analyze(&spec, &obs, &DriftOptions::default());
    let queries = r.suggestions.iter().filter(|s| s.title.starts_with("Document query parameter")).count();
    assert_eq!(queries, 50);
    assert_eq!(r.undeclared.len(), 500);
    assert_eq!(r.findings.iter().filter(|f| f.kind == DriftKind::UndeclaredServer).count(), 50);
    for n in ["query parameters are reported per operation", "undeclared endpoints are reported", "undeclared servers are reported"] {
        assert!(r.notes.iter().any(|x| x.contains(n)), "{n}: {:#?}", r.notes);
    }
}

#[test]
fn wide_recursive_schemas_are_refused_before_body_validation() {
    // Every property of a 10,000-property schema is the schema again; each
    // body has 10,000 keys two levels deep. Structural recursion compiles
    // once; such bodies are then skipped before validation.
    let props: serde_json::Map<String, Value> = (0..10_000).map(|i| (format!("p{i}"), json!({"$ref": "#/components/schemas/S"}))).collect();
    let required: Vec<String> = (0..10_000).map(|i| format!("p{i}")).collect();
    let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/s": {"get": {"responses": {"200": {"description": "ok",
        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/S"}}}}}}}},
        "components": {"schemas": {"S": {"type": "object", "properties": props, "required": required}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let inner: serde_json::Map<String, Value> = (0..100).map(|i| (format!("p{i}"), json!({}))).collect();
    let body: serde_json::Map<String, Value> = (0..100).map(|i| (format!("p{i}"), Value::Object(inner.clone()))).collect();
    let obs: Vec<Observation> = (0..20).map(|i| Obs::new(&i.to_string(), "GET", "/s").json(200, Value::Object(body.clone())).0).collect();
    let start = std::time::Instant::now();
    let r = analyze(&spec, &obs, &DriftOptions::default());
    assert!(start.elapsed() < std::time::Duration::from_secs(30), "{:?}", start.elapsed());
    assert!(r.notes.iter().any(|n| n.contains("work limit") && n.contains("not checked")), "{:#?}", r.notes);
    assert!(!r.findings.iter().any(|f| f.kind == DriftKind::ResponseSchemaMismatch));
    assert_eq!(r.unchecked_bodies, 20, "every skipped body is counted");
}

/// A one-operation 3.0 description whose 200 response is `schema`.
fn pet_spec(schema: Value) -> Spec {
    let doc = json!({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/pets/{id}": {"get": {
        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
        "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}}}}},
        "components": {"schemas": {"Pet": {"type": "object", "required": ["id", "name"],
            "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}}}});
    Spec::parse(doc.to_string().as_bytes()).unwrap()
}

fn unavailable(why: &str) -> Observation {
    let mut o = Obs::new("u", "GET", "/pets/1").json(200, json!({})).0;
    o.response.as_mut().unwrap().body = ObservedBody::Unavailable(why.into());
    o
}

#[test]
fn bodies_that_could_not_be_checked_are_counted() {
    let invalid = || Obs::new("1", "GET", "/pets/1").json(200, json!({"id": "not-an-int", "name": 42})).0;

    // Checked: the mismatch is found and nothing is left unchecked.
    let r = analyze(&pet_spec(json!({"$ref": "#/components/schemas/Pet"})), &[invalid()], &DriftOptions::default());
    assert!(r.findings.iter().any(|f| f.kind == DriftKind::ResponseSchemaMismatch), "{:#?}", r.findings);
    assert_eq!(r.unchecked_bodies, 0);

    // A schema in another file cannot be compiled: the body is not checked,
    // and the report says so in a field, not only in a note.
    let r = analyze(&pet_spec(json!({"$ref": "./pet.yaml"})), &[invalid(), invalid()], &DriftOptions::default());
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    assert_eq!(r.unchecked_bodies, 2, "{:#?}", r.notes);

    // A body that was not kept (history set to keep none) or not captured.
    let schema = || pet_spec(json!({"$ref": "#/components/schemas/Pet"}));
    let r = analyze(&schema(), &[unavailable("history keeps no response bodies")], &DriftOptions::default());
    assert_eq!(r.unchecked_bodies, 1);
    assert!(r.notes.iter().any(|n| n.contains("history keeps no response bodies")), "{:#?}", r.notes);
    // Nor with its media type unknown (redacted, or not recorded).
    let mut o = unavailable("response media type or content coding was redacted");
    o.response.as_mut().unwrap().content_type = None;
    assert_eq!(analyze(&schema(), &[o], &DriftOptions::default()).unchecked_bodies, 1);

    // A response without a schema has nothing to check the body against.
    let doc = json!({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/pets/{id}": {"get": {
        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
        "responses": {"200": {"description": "ok", "content": {"application/json": {}}}}}}}});
    let r = analyze(
        &Spec::parse(doc.to_string().as_bytes()).unwrap(),
        &[unavailable("history keeps no response bodies")],
        &DriftOptions::default(),
    );
    assert_eq!(r.unchecked_bodies, 0);
}

#[test]
fn unavailable_non_json_bodies_with_schemas_are_not_counted_unchecked() {
    let spec_for = |media_type: &str, schema: Value| {
        let doc = json!({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/pets/{id}": {"get": {
            "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "ok", "content": {media_type: {"schema": schema}}}}}}}});
        Spec::parse(doc.to_string().as_bytes()).unwrap()
    };
    let obs_for = |ct: Option<&str>| {
        let mut o = unavailable("history keeps no response bodies");
        o.response.as_mut().unwrap().content_type = ct.map(str::to_string);
        o
    };

    // Non-JSON media types are never schema-checked by drift, so an
    // unavailable body must not increment `unchecked_bodies` or emit the note.
    for ct in ["text/plain", "application/xml"] {
        let spec = spec_for(ct, json!({"type": "string"}));
        let r = analyze(&spec, &[obs_for(Some(ct))], &DriftOptions::default());
        assert_eq!(r.unchecked_bodies, 0, "{ct}: {:#?}", r.notes);
        assert!(r.notes.is_empty(), "{ct}: {:#?}", r.notes);
        // Same when Content-Type is missing/redacted and the response only
        // declares a non-JSON media type.
        let r = analyze(&spec, &[obs_for(None)], &DriftOptions::default());
        assert_eq!(r.unchecked_bodies, 0, "{ct} (no ct): {:#?}", r.notes);
    }

    // By contrast, an unavailable JSON (or `*/*`) body with a schema is counted.
    for ct in ["application/json", "*/*"] {
        let spec = spec_for(ct, json!({"type": "string"}));
        let r = analyze(&spec, &[obs_for(Some("application/json"))], &DriftOptions::default());
        assert_eq!(r.unchecked_bodies, 1, "{ct}: {:#?}", r.notes);
        assert!(r.notes.iter().any(|n| n.contains("history keeps no response bodies")), "{ct}: {:#?}", r.notes);
        let r = analyze(&spec, &[obs_for(None)], &DriftOptions::default());
        assert_eq!(r.unchecked_bodies, 1, "{ct} (no ct): {:#?}", r.notes);
    }
}

#[test]
fn a_body_sent_as_json_that_is_not_json_is_a_schema_mismatch() {
    let spec = pet_spec(json!({"$ref": "#/components/schemas/Pet"}));
    let r = analyze(&spec, &[unavailable(anvil_contract::observe::BODY_NOT_JSON)], &DriftOptions::default());
    let f = find(&r, DriftKind::ResponseSchemaMismatch, "not valid JSON");
    assert_eq!(f.severity, anvil_contract::ruleset::Severity::Error);
    assert_eq!(r.unchecked_bodies, 0, "invalid traffic is a finding, not a limit of the analysis");
    // As read from a HAR capture.
    let har = json!({"log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:9/pets/1", "headers": []},
        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": 28, "mimeType": "application/json", "text": "<html>502 Bad Gateway</html>"}}}]}});
    let obs = anvil_contract::observe::from_har(har.to_string().as_bytes()).unwrap().observations;
    let r = analyze(&spec, &obs, &DriftOptions::default());
    find(&r, DriftKind::ResponseSchemaMismatch, "not valid JSON");

    // Valid JSON nested deeper than the parser goes is a limit, not invalid.
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let mut b = anvil_contract::observe::BodyBudget::default();
    let mut o = unavailable("x");
    o.response.as_mut().unwrap().body = anvil_contract::observe::body_of(Some("application/json"), deep.as_bytes(), true, &mut b);
    let r = analyze(&spec, &[o], &DriftOptions::default());
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    assert_eq!(r.unchecked_bodies, 1);
}

#[test]
fn a_har_body_the_archive_sized_but_did_not_keep_is_unchecked() {
    let spec = pet_spec(json!({"$ref": "#/components/schemas/Pet"}));
    for (encoding, text) in [(json!(null), ""), (json!("base64"), ""), (json!("base64"), "\n")] {
        let har = json!({"log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:9/pets/1", "headers": []},
            "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 120, "mimeType": "application/json", "text": text, "encoding": encoding}}}]}});
        let obs = anvil_contract::observe::from_har(har.to_string().as_bytes()).unwrap().observations;
        let r = analyze(&spec, &obs, &DriftOptions::default());
        assert_eq!(r.unchecked_bodies, 1, "{encoding}: {:#?}", r.notes);
    }
    // An empty `mimeType` falls back to the Content-Type header.
    let har = json!({"log": {"entries": [{"request": {"method": "GET", "url": "http://127.0.0.1:9/pets/1", "headers": []},
        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": 6, "mimeType": "", "text": "<html>"}}}]}});
    let obs = anvil_contract::observe::from_har(har.to_string().as_bytes()).unwrap().observations;
    find(&analyze(&spec, &obs, &DriftOptions::default()), DriftKind::ResponseSchemaMismatch, "not valid JSON");
    // A number serde_json cannot represent is a limit, not invalid JSON.
    let mut b = anvil_contract::observe::BodyBudget::default();
    let body = anvil_contract::observe::body_of(Some("application/json"), br#"{"id":1e400,"name":"x"}"#, true, &mut b);
    assert!(matches!(&body, ObservedBody::Unavailable(why) if why != anvil_contract::observe::BODY_NOT_JSON), "{body:?}");
}

#[test]
fn large_acyclic_required_lists_report_a_bounded_generic_difference() {
    let props: serde_json::Map<String, Value> = (0..10_000).map(|i| (format!("p{i}"), json!({"type":"object"}))).collect();
    let required: Vec<String> = (0..10_000).map(|i| format!("p{i}")).collect();
    let doc = json!({"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/s":{"get":{"responses":{
        "200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","properties":props,"required":required}}}}
    }}}}});
    let spec = Spec::parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
    let body: serde_json::Map<String, Value> = (0..1_000).map(|i| (format!("p{i}"), json!({}))).collect();
    let r = analyze(&spec, &[Obs::new("wide", "GET", "/s").json(200, Value::Object(body)).0], &DriftOptions::default());
    assert!(r.notes.iter().any(|n| n.contains("without details")), "{:?}", r.notes);
    assert!(r.findings.iter().any(|f| f.kind == DriftKind::ResponseSchemaMismatch));
}

#[test]
fn large_schema_error_payloads_report_a_bounded_generic_mismatch() {
    let doc = json!({"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{
        "/s":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{
            "schema":{"type":"array","items":{"not":{"type":"object","description":"x".repeat(256 * 1024)}}}
        }}}}}}}
    });
    let spec = Spec::parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
    let report = analyze(&spec, &[Obs::new("payload", "GET", "/s").json(200, json!(vec![json!({}); 128])).0], &DriftOptions::default());
    assert!(report.notes.iter().any(|n| n.contains("without details")), "{:?}", report.notes);
    assert!(report.findings.iter().any(|f| f.kind == DriftKind::ResponseSchemaMismatch), "{:?}", report.findings);
}

#[test]
fn repeated_long_instance_paths_report_a_bounded_generic_mismatch() {
    let doc = json!({"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{
        "/s":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{
            "schema":{"type":"object","additionalProperties":{"items":{"type":"string"}}}
        }}}}}}}
    });
    let spec = Spec::parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
    let body = json!({("k".repeat(512 * 1024)): vec![0; 4_096]});
    let report = analyze(&spec, &[Obs::new("long-path", "GET", "/s").json(200, body).0], &DriftOptions::default());
    assert!(report.notes.iter().any(|n| n.contains("without details")), "{:?}", report.notes);
    assert!(report.findings.iter().any(|f| f.kind == DriftKind::ResponseSchemaMismatch), "{:?}", report.findings);

    let doc = json!({"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{
        "/s":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{
            "schema":{"type":"object","additionalProperties":{"items":{"allOf":vec![json!({"type":"string"}); 80]}}}
        }}}}}}}
    });
    let spec = Spec::parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
    let body = json!({("k".repeat(22_500)): vec![0; 360]});
    let report = analyze(&spec, &[Obs::new("many-paths", "GET", "/s").json(200, body).0], &DriftOptions::default());
    assert!(report.notes.iter().any(|n| n.contains("without details")), "{:?}", report.notes);
    assert!(report.findings.iter().any(|f| f.kind == DriftKind::ResponseSchemaMismatch), "{:?}", report.findings);
}

#[test]
fn null_and_fraction_on_the_same_field_both_hold() {
    let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/n": {"get": {"responses": {"200": {"description": "ok",
        "content": {"application/json": {"schema": {"type": "object", "properties": {
            "n": {"type": "integer"}, "k": {"const": "a"}, "e": {"type": "string", "enum": ["a"]},
            "ke": {"enum": ["a", "b"], "const": "a"}}}}}}}}}}});
    for version in ["3.1.0", "3.0.3"] {
        let mut d = doc.clone();
        d["openapi"] = json!(version);
        if version == "3.0.3" {
            d["paths"]["/n"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
                .as_object_mut()
                .unwrap()
                .remove("k");
        }
        let spec = Spec::parse(d.to_string().as_bytes()).unwrap();
        let obs: Vec<Observation> = [json!({"n": null, "k": null, "e": null, "ke": null}), json!({"n": 2.5, "e": "b", "ke": "a"})]
            .into_iter()
            .enumerate()
            .map(|(i, b)| Obs::new(&i.to_string(), "GET", "/n").json(200, b).0)
            .collect();
        let r = analyze(&spec, &obs, &DriftOptions::default());
        let ids: Vec<String> = r.suggestions.iter().map(|s| s.id.clone()).collect();
        // In report order and in reverse, every suggestion applies and all of them hold.
        for order in [ids.clone(), ids.iter().rev().cloned().collect()] {
            let mut reordered = r.clone();
            reordered.suggestions.sort_by_key(|s| order.iter().position(|id| *id == s.id));
            let rev = revise(&spec, &reordered, &ids);
            assert!(rev.skipped.is_empty(), "{version}: {:?}", rev.skipped);
            let again = analyze(&Spec::parse(rev.text.as_bytes()).unwrap(), &obs, &DriftOptions::default());
            assert!(again.findings.is_empty(), "{version}: {:#?}\n{}", again.findings, rev.text);
            if version == "3.1.0" {
                // `enum` and `const` together: null joins what both allowed, not the wider enum.
                let doc: Value = serde_json::from_str(&rev.text).unwrap();
                let ke = &doc["paths"]["/n"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["ke"];
                assert_eq!(ke, &json!({"enum": ["a", null]}), "{}", rev.text);
            }
        }
    }
}

#[test]
fn many_failing_suggestions_do_not_copy_the_document() {
    // A large description and 2,000 suggestions that each fail on their
    // last op: each is undone without copying the document.
    let mut paths = serde_json::Map::new();
    for i in 0..20_000 {
        paths.insert(format!("/r{i}"), json!({"get": {"responses": {"200": {"description": "ok"}}}}));
    }
    let doc = json!({"swagger": "2.0", "info": {"title": "t", "version": "1"}, "produces": "application/json", "paths": paths});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let obs: Vec<Observation> = (0..2_000).map(|i| Obs::new(&i.to_string(), "GET", &format!("/r{i}")).empty(404).0).collect();
    let r = analyze(&spec, &obs, &DriftOptions::default());
    assert_eq!(r.suggestions.len(), 2_000);
    let ids: Vec<String> = r.suggestions.iter().map(|s| s.id.clone()).collect();
    let mut broken = r.clone();
    for s in &mut broken.suggestions {
        s.ops.push(anvil_contract::patch::PatchOp::remove("/no/such"));
    }
    let start = std::time::Instant::now();
    let rev = revise(&spec, &broken, &ids);
    assert!(start.elapsed() < std::time::Duration::from_secs(20), "{:?}", start.elapsed());
    assert_eq!(rev.skipped.len(), 2_000);
    assert!(rev.json_patch.is_empty());
    // Unbroken, they all apply (a single `produces` value becomes a list).
    let rev = revise(&spec, &r, &ids);
    assert!(rev.skipped.is_empty(), "{:?}", rev.skipped);
}

#[test]
fn redacted_header_and_query_names_cannot_prove_required_names_were_missing() {
    let doc = json!({"openapi":"3.1.0", "info":{"title":"t","version":"1"},
    "paths":{"/a":{"get":{
        "parameters":[{"name":"X-Trace-Id","in":"header","required":true,"schema":{"type":"string"}},
            {"name":"trace","in":"query","required":true,"schema":{"type":"string"}}],
        "responses":{"200":{"description":"ok","headers":{"X-Trace-Id":{"required":true,"schema":{"type":"string"}}}}}
    }}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let mut obs = Obs::new("redacted", "GET", "/a").empty(200).0;
    let marker = anvil_domain::secret::REDACTED;
    obs.query = vec![marker.into()];
    obs.request_headers = vec![format!("x-{marker}-id")];
    obs.response.as_mut().unwrap().headers = vec![format!("x-{marker}-id")];
    let report = analyze(&spec, &[obs.clone()], &DriftOptions::default());
    assert!(
        !report.findings.iter().any(|f| matches!(f.kind, DriftKind::MissingRequiredParameter | DriftKind::MissingResponseHeader)),
        "{:?}",
        report.findings
    );
    assert!(report.notes.iter().any(|n| n.contains("redacted")), "{:?}", report.notes);
    obs.query.clear();
    obs.request_headers.clear();
    obs.response.as_mut().unwrap().headers.clear();
    let report = analyze(&spec, &[obs], &DriftOptions::default());
    for kind in [DriftKind::MissingRequiredParameter, DriftKind::MissingResponseHeader] {
        assert!(report.findings.iter().any(|f| f.kind == kind), "{kind:?}: {:?}", report.findings);
    }
}

#[test]
fn redacted_routes_are_unknown_but_redacted_query_values_still_route() {
    let spec = Spec::parse(br#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},"servers":[{"url":"https://api.test"}],"paths":{"/health":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#).unwrap();
    let marker = anvil_domain::secret::REDACTED;
    for url in [
        format!("https://api.test/{marker}"),
        format!("https://{marker}.test/health"),
        "https://api.test/%E2%80%B9redacted%E2%80%BA".into(),
    ] {
        let obs = Obs::new("redacted", "GET", &url).empty(200).0;
        let report = analyze(&spec, &[obs], &DriftOptions::default());
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(report.suggestions.is_empty());
        assert!(report.notes.iter().any(|n| n.contains("routing not checked")));
    }
    let obs = Obs::new("method", &marker.to_ascii_uppercase(), "https://api.test/health").empty(200).0;
    let report = analyze(&spec, &[obs], &DriftOptions::default());
    assert!(report.findings.is_empty() && report.suggestions.is_empty());
    assert!(report.notes.iter().any(|n| n.contains("routing not checked")));
    let obs = Obs::new("query", "GET", &format!("https://api.test/health?token={marker}")).empty(503).0;
    let report = analyze(&spec, &[obs], &DriftOptions::default());
    assert_eq!(report.matched, 1);
    assert!(report.findings.iter().any(|f| f.kind == DriftKind::UndeclaredStatus));
}

#[test]
fn paths_sharing_a_path_item_share_its_budget_findings() {
    // `/a` and `/b` reference one Path Item: one operation object, one
    // response size budget, and one finding over the calls to both paths.
    let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
        "paths": {"/a": {"$ref": "#/components/pathItems/P"}, "/b": {"$ref": "#/components/pathItems/P"}, "/c": {"$ref": "#/components/pathItems/P"}},
        "components": {"pathItems": {"P": {"get": {"x-anvil-expectations": {"max_response_bytes": 1000},
            "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {}}}}}}}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    // `/c` is never called: it must not turn the finding into "0 call(s)".
    let obs =
        vec![Obs::new("1", "GET", "/a").json(200, json!({})).size(5000).0, Obs::new("2", "GET", "/b").json(200, json!({})).size(3000).0];
    let r = analyze(&spec, &obs, &DriftOptions::default());
    let f = find(&r, DriftKind::ResponseLargerThanDeclared, "1000-byte budget");
    assert_eq!(f.message, "GET /a returned more than its 1000-byte budget in 2 call(s) (largest 5000 bytes)");
    let raise: Vec<_> = r.suggestions.iter().filter(|s| s.title.starts_with("Raise the response size budget")).collect();
    assert_eq!(raise.len(), 1, "{raise:#?}");
    assert_eq!(raise[0].title, "Raise the response size budget of GET /a to 5000 bytes");
    assert_eq!(raise[0].ops.len(), 1);
    assert_eq!(raise[0].ops[0].path, "/components/pathItems/P/get/x-anvil-expectations/max_response_bytes");
    assert_eq!(raise[0].ops[0].value, Some(json!(5000)));
}

#[test]
fn paths_sharing_a_path_item_merge_what_they_observed() {
    // `/a` and `/b` reference one Path Item, so one undeclared 404 of its
    // `get` gets one suggestion, inferred from the bodies of both paths.
    let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
        "paths": {"/a": {"$ref": "#/components/pathItems/P"}, "/b": {"$ref": "#/components/pathItems/P"}},
        "components": {"pathItems": {"P": {"get": {
            "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {}}}}}}}}}});
    let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
    let obs = vec![
        Obs::new("1", "GET", "/a?x=1").json(404, json!({"code": 1})).0,
        Obs::new("2", "GET", "/b?y=1").json(404, json!({"message": "gone"})).0,
        Obs::new("3", "GET", "/a").typed(200, "application/xml", json!({"id": 1})).0,
        Obs::new("4", "GET", "/b").typed(200, "application/xml", json!({"name": "n"})).0,
    ];
    let r = analyze(&spec, &obs, &DriftOptions::default());

    let documents: Vec<_> = r.suggestions.iter().filter(|s| s.title.starts_with("Document the 404 response")).collect();
    assert_eq!(documents.len(), 1, "{documents:#?}");
    assert_eq!(documents[0].title, "Document the 404 response of GET /a");
    assert_eq!(documents[0].ops[0].path, "/components/pathItems/P/get/responses/404");
    let schema = documents[0].ops[0].value.as_ref().unwrap().pointer("/content/application~1json/schema").unwrap();
    let names: BTreeSet<&str> = schema["properties"].as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(names, BTreeSet::from(["code", "message"]), "{schema}");
    assert!(schema.get("required").is_none(), "each property was seen in one of the two bodies: {schema}");

    let media: Vec<_> = r.suggestions.iter().filter(|s| s.title.starts_with("Document application/xml")).collect();
    assert_eq!(media.len(), 1, "{media:#?}");
    let schema = media[0].ops[0].value.as_ref().unwrap().pointer("/schema").unwrap();
    let names: BTreeSet<&str> = schema["properties"].as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(names, BTreeSet::from(["id", "name"]), "{schema}");

    // Query parameters of both paths are suggested on the shared operation.
    for q in ["x", "y"] {
        let s = r.suggestions.iter().find(|s| s.title.starts_with(&format!("Document query parameter `{q}`"))).unwrap();
        assert_eq!(s.ops[0].path, "/components/pathItems/P/get/parameters/-");
    }
}
