//! Postman collection v2.0/v2.1 and environment/globals exports.
//!
//! Scripts (`event` pre-request/test) are never executed or imported: the
//! report lists each one by its metadata (location, event, size), not its
//! body. Auth helpers become Anvil auth
//! configs whose secrets are `{{placeholders}}` (literal credentials are
//! redacted unless `include_credentials`). File references (form-data
//! files, binary bodies) are reported, never read.

use crate::builder::Builder;
use crate::common::{
    TakenUrl, apply_userinfo, auth_credential, body_from_text, check_dynamic_vars, dedupe_content_type, env_var, form_text_body,
    header_content_type, is_form_media, listed_query_param, maybe_redact, quarantine_url, redact_raw_query, scrub_body,
    scrub_graphql_variables, split_query, take_userinfo, warn_query_conversions,
};
use crate::report::{Message, ScriptOwner};
use crate::util::{is_credential_name, ptr, sanitize_var, scalar_text, str_of};
use crate::{Dialect, ImportError};
use anvil_domain::Id;
use anvil_domain::auth::{AuthConfig, KeyLocation, OAuth2Config, OAuthClientAuth, OAuthGrant};
use anvil_domain::request::{Body, KeyValue, MultipartContent, MultipartPart, RequestSpec};
use anvil_domain::secret::SensitiveValue;
use anvil_domain::settings::SettingsOverrides;
use anvil_domain::workspace::Variable;
use serde_json::{Map, Value};

const MAX_FOLDER_DEPTH: usize = 64;

fn description(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Object(o)) => o.get("content").and_then(Value::as_str).unwrap_or("").to_string(),
        _ => String::new(),
    }
}

pub(crate) fn import_collection(root: &Value, dialect: Dialect, b: &mut Builder) -> Result<(), ImportError> {
    let info = root.get("info").cloned().unwrap_or(Value::Null);
    let name = str_of(&info, "name").unwrap_or("Postman collection").to_string();
    b.title = Some(name.clone());
    b.workspace.name = name.clone();
    b.workspace.description = description(info.get("description"));
    if dialect == Dialect::PostmanV20 {
        b.report.warn(
            "postman_v20",
            "/info/schema",
            "Postman collection v2.0: imported with the v2.1 mapping (auth parameters accept both shapes)",
        );
    }
    reserve_variable_keys(b, root, 0);
    crate::common::reserve_implicit_names(b, root);
    b.workspace.variables = variables(b, root.get("variable"), "/variable");
    b.workspace.auth = match root.get("auth") {
        Some(a) => auth(b, a, "/auth"),
        None => AuthConfig::None,
    };
    events(b, root.get("event"), "/event", ScriptOwner::Collection);
    let inherited = inherit_behavior(b, &Map::new(), root.get("protocolProfileBehavior"), "/protocolProfileBehavior");
    if let Some(items) = root.get("item").and_then(Value::as_array) {
        walk_items(b, items, "/item", None, &inherited, 0);
    } else {
        return Err(ImportError::Invalid { dialect, pointer: "/item".into(), message: "collection has no `item` array".into() });
    }
    Ok(())
}

/// Reserve the collection's and every folder's variable names before any
/// placeholder is made, so a placeholder never names one of them.
fn reserve_variable_keys(b: &mut Builder, node: &Value, depth: usize) {
    for var in node.get("variable").and_then(Value::as_array).into_iter().flatten() {
        if let Some(key) = str_of(var, "key").or_else(|| str_of(var, "id")) {
            b.env_names.reserve(key);
        }
    }
    if depth < MAX_FOLDER_DEPTH {
        for item in node.get("item").and_then(Value::as_array).into_iter().flatten() {
            reserve_variable_keys(b, item, depth + 1);
        }
    }
}

/// `inherited` is the `protocolProfileBehavior` the collection and the
/// enclosing folders set, merged key by key (the nearest wins): Postman
/// applies it to every request under them (#695).
fn walk_items(b: &mut Builder, items: &[Value], base: &str, parent: Option<Id>, inherited: &Map<String, Value>, depth: usize) {
    for (i, it) in items.iter().enumerate() {
        let at = format!("{base}/{i}");
        let name = str_of(it, "name").unwrap_or("").to_string();
        if let Some(children) = it.get("item").and_then(Value::as_array) {
            if depth >= MAX_FOLDER_DEPTH {
                b.report.warn(
                    "folder_depth_limit",
                    &at,
                    Message::new("folders nested deeper than ").num(MAX_FOLDER_DEPTH).text(" levels were not imported"),
                );
                continue;
            }
            let key = format!("pm:{at}");
            let fid = b.folder(parent, &key, if name.is_empty() { "Folder" } else { &name });
            let vars = variables(b, it.get("variable"), &ptr(&at, "variable"));
            let fauth = it.get("auth").map(|a| auth(b, a, &ptr(&at, "auth")));
            if let Some(f) = b.folder_mut(fid) {
                f.description = description(it.get("description"));
                f.variables = vars;
                if let Some(a) = fauth {
                    f.auth = a;
                }
            }
            events(b, it.get("event"), &ptr(&at, "event"), ScriptOwner::Folder);
            let inherited = inherit_behavior(b, inherited, it.get("protocolProfileBehavior"), &ptr(&at, "protocolProfileBehavior"));
            walk_items(b, children, &ptr(&at, "item"), Some(fid), &inherited, depth + 1);
        } else if it.get("request").is_some() {
            if !b.admit(&at) {
                continue;
            }
            request(b, it, &at, parent, inherited, &name);
        } else {
            b.report.warn("empty_item", &at, "item has neither `request` nor `item`; skipped");
        }
    }
}

fn request(b: &mut Builder, it: &Value, at: &str, folder: Option<Id>, inherited: &Map<String, Value>, name: &str) {
    // An empty id is no id: the item is known by its position.
    let key = str_of(it, "id").filter(|id| !id.is_empty()).map(|id| format!("postman:{id}")).unwrap_or_else(|| format!("postman:{at}"));
    let rptr = ptr(at, "request");
    let req = &it["request"];
    let (method, url_v, header_v, body_v, auth_v, desc) = match req {
        Value::String(u) => ("GET".to_string(), Value::String(u.clone()), None, None, None, String::new()),
        _ => (
            str_of(req, "method").unwrap_or("GET").to_ascii_uppercase(),
            req.get("url").cloned().unwrap_or(Value::String(String::new())),
            req.get("header"),
            req.get("body"),
            req.get("auth"),
            description(req.get("description")),
        ),
    };
    let (url, params, userinfo) = url(b, &url_v, &ptr(&rptr, "url"));
    let mut spec = RequestSpec::http(&method, &url);
    spec.params = params;
    spec.headers = headers(b, header_v, &ptr(&rptr, "header"));
    let ct = header_content_type(&spec.headers);
    spec.body = match body_v {
        Some(bv) => body(b, bv, &ptr(&rptr, "body"), ct.as_deref()),
        None => Body::None,
    };
    dedupe_content_type(&mut spec.headers, &spec.body);
    spec.auth = match auth_v {
        Some(a) => auth(b, a, &ptr(&rptr, "auth")),
        None => AuthConfig::Inherit,
    };
    apply_userinfo(b, &mut spec.auth, userinfo, &ptr(&rptr, "url"));
    for k in ["proxy", "certificate"] {
        if req.get(k).is_some() {
            b.report.unsupported(
                "request_setting",
                &ptr(&rptr, k),
                Message::new("per-request `").text(k).text("` settings are not imported; use a proxy/TLS profile"),
            );
        }
    }
    let merged = inherit_behavior(b, inherited, it.get("protocolProfileBehavior"), &ptr(at, "protocolProfileBehavior"));
    spec.settings = behavior(&merged);
    events(b, it.get("event"), &ptr(at, "event"), ScriptOwner::Request);
    if let Some(r) = it.get("response").and_then(Value::as_array).filter(|r| !r.is_empty()) {
        b.report.unsupported(
            "saved_responses",
            &ptr(at, "response"),
            Message::new("").num(r.len()).text(" saved example response(s) are not imported"),
        );
    }
    let r = b.add_request(folder, name, &key, spec, at);
    r.description = desc;
}

/// `inherited` with the settings of the `protocolProfileBehavior` object `v`
/// (at `at`) that map ([`behavior`]) merged over it key by key. Each key of `v` is reported once, at its own
/// pointer: a TLS-verification bypass or credential forwarding is listed as
/// inactive and never applied (DATA-008), an unknown key as unsupported.
fn inherit_behavior(b: &mut Builder, inherited: &Map<String, Value>, v: Option<&Value>, at: &str) -> Map<String, Value> {
    let mut merged = inherited.clone();
    let Some(m) = v.and_then(Value::as_object) else { return merged };
    for (k, val) in m {
        let p = ptr(at, k);
        match (k.as_str(), val) {
            ("strictSSL", Value::Bool(false)) => b.report.inactive(
                &p,
                "tls.verify",
                "false",
                "TLS certificate verification bypass is never imported as an active setting; use an explicit TLS profile if you really need it",
            ),
            ("followAuthorizationHeader", Value::Bool(true)) => b.report.inactive(
                &p,
                "redirects.forward_credentials_cross_origin",
                "true",
                "forwarding credentials across redirects is never imported as an active setting",
            ),
            ("strictSSL" | "disableBodyPruning" | "followOriginalHttpMethod" | "followAuthorizationHeader", _)
            | ("followRedirects" | "disableCookies", Value::Bool(_))
            | ("maxRedirects", Value::Number(_)) => {}
            // The key is not echoed (it can be anything, a credential
            // included); the pointer locates it.
            _ => b.report.unsupported("request_setting", &p, "this Postman setting is not imported"),
        }
        // Only the settings that map are carried down (scalars), so an
        // unknown or large value is not copied into every request below.
        if matches!((k.as_str(), val), ("followRedirects" | "disableCookies", Value::Bool(_)) | ("maxRedirects", Value::Number(_))) {
            merged.insert(k.clone(), val.clone());
        }
    }
    merged
}

/// A request's effective `protocolProfileBehavior` ([`inherit_behavior`]) →
/// settings. TLS-verification bypass is never applied (DATA-008).
fn behavior(m: &Map<String, Value>) -> SettingsOverrides {
    let mut s = SettingsOverrides::default();
    if let Some(Value::Bool(f)) = m.get("followRedirects") {
        s.redirects.get_or_insert_with(Default::default).follow = *f;
    }
    if let Some(Value::Number(n)) = m.get("maxRedirects") {
        s.redirects.get_or_insert_with(Default::default).max = n.as_u64().unwrap_or(10).min(255) as u8;
    }
    if let Some(Value::Bool(d)) = m.get("disableCookies") {
        s.cookies = Some(!*d);
    }
    s
}

fn events(b: &mut Builder, v: Option<&Value>, at: &str, owner: ScriptOwner) {
    let Some(list) = v.and_then(Value::as_array) else { return };
    for (i, e) in list.iter().enumerate() {
        let p = format!("{at}/{i}");
        let listen = str_of(e, "listen").unwrap_or("event");
        let script = e.get("script").cloned().unwrap_or(Value::Null);
        let src = match script.get("exec") {
            Some(Value::Array(lines)) => lines.iter().map(scalar_text).collect::<Vec<_>>().join("\n"),
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        if let Some(external) = str_of(&script, "src") {
            b.report.external_ref(external, &ptr(&p, "script"));
        }
        if src.trim().is_empty() {
            continue;
        }
        let lang = str_of(&script, "type").unwrap_or("text/javascript");
        b.report.script(&p, owner, listen, lang, &src);
    }
}

/// Collection/folder variables. Credential-like literals follow the
/// credential policy: without `include_credentials` they are dropped and
/// listed as required variables (so `{{name}}` references fail validation
/// until the user supplies them).
fn variables(b: &mut Builder, v: Option<&Value>, at: &str) -> Vec<Variable> {
    let Some(list) = v.and_then(Value::as_array) else { return vec![] };
    let mut out = vec![];
    for (i, var) in list.iter().enumerate() {
        let p = format!("{at}/{i}");
        let Some(key) = str_of(var, "key").or_else(|| str_of(var, "id")) else { continue };
        let value = var.get("value").map(scalar_text).unwrap_or_default();
        let secret = str_of(var, "type") == Some("secret") || is_credential_name(key);
        if let Some(v) = env_var(b, key, &value, secret, var.get("disabled").and_then(Value::as_bool) != Some(true), &p) {
            out.push(Variable { description: description(var.get("description")), ..v });
        }
    }
    out
}

fn headers(b: &mut Builder, v: Option<&Value>, at: &str) -> Vec<KeyValue> {
    let mut out = vec![];
    match v {
        Some(Value::Array(list)) => {
            for (i, h) in list.iter().enumerate() {
                let p = format!("{at}/{i}");
                let name = str_of(h, "key").unwrap_or("").to_string();
                if name.is_empty() {
                    continue;
                }
                let raw = h.get("value").map(scalar_text).unwrap_or_default();
                check_dynamic_vars(b, &raw, &p);
                let (value, sensitive) = maybe_redact(b, &name, &raw, &p, "header");
                out.push(KeyValue {
                    name,
                    value,
                    enabled: h.get("disabled").and_then(Value::as_bool) != Some(true),
                    description: description(h.get("description")),
                    sensitive,
                });
            }
        }
        Some(Value::String(s)) => {
            for (i, line) in s.lines().enumerate() {
                let Some((k, val)) = line.split_once(':') else { continue };
                let p = format!("{at}#line{i}");
                let (value, sensitive) = maybe_redact(b, k.trim(), val.trim(), &p, "header");
                out.push(KeyValue { name: k.trim().into(), value, enabled: true, description: String::new(), sensitive });
            }
        }
        _ => {}
    }
    out
}

/// URL: `raw` wins; otherwise rebuilt from parts. Query parameters come from
/// the `query` array (keeping disabled entries; [`listed_query_param`]) or
/// the raw query string. Path variables (`:id`) are substituted from
/// `url.variable` or become `{{id}}` placeholders. URL userinfo is removed
/// and returned for [`apply_userinfo`].
fn url(b: &mut Builder, v: &Value, at: &str) -> (String, Vec<KeyValue>, Option<crate::common::Userinfo>) {
    let (raw, query_list, path_vars) = match v {
        Value::String(s) => (s.clone(), None, None),
        Value::Object(_) => {
            let raw = str_of(v, "raw").map(str::to_string).unwrap_or_else(|| rebuild_url(v));
            (raw, v.get("query").and_then(Value::as_array).cloned(), v.get("variable").and_then(Value::as_array).cloned())
        }
        _ => (String::new(), None, None),
    };
    check_dynamic_vars(b, &raw, &ptr(at, "raw"));
    let (raw, userinfo) = match take_userinfo(&raw, b.template_syntax) {
        TakenUrl::Plain(raw) => (raw, None),
        TakenUrl::Userinfo(raw, userinfo) => (raw, Some(userinfo)),
        // Quarantined whole, query included; the `query` list repeats that
        // query, so it adds no parameters.
        TakenUrl::Ambiguous => return (quarantine_url(b, &raw, &ptr(at, "raw")), vec![], None),
    };
    let (base, raw_pairs) = split_query(&raw);
    if query_list.is_none() {
        warn_query_conversions(b, !raw_pairs.is_empty(), &raw, &ptr(at, "raw"));
    }
    let mut verbatim_credentials = vec![];
    let base = if raw_pairs.is_empty() && query_list.is_some() {
        base.split('?').next().unwrap_or("").to_string()
    } else if raw_pairs.is_empty() && base.contains('?') {
        // A raw query that is not a plain list of pairs stays verbatim, less
        // its credential-named pairs, which become sensitive parameters.
        let (url, credentials) = redact_raw_query(b, &base, &ptr(at, "raw"), "query");
        verbatim_credentials = credentials;
        url
    } else {
        base
    };
    let mut params = vec![];
    match query_list {
        Some(list) => {
            for (i, q) in list.iter().enumerate() {
                let p = format!("{}/{i}", ptr(at, "query"));
                let Some(k) = str_of(q, "key") else { continue };
                let raw_v = q.get("value").map(scalar_text).unwrap_or_default();
                let (name, value, sensitive) = listed_query_param(b, k, &raw_v, &p);
                if k.contains('+') || raw_v.contains('+') {
                    b.report.warn(
                        "query_plus_sent_encoded",
                        &p,
                        "a '+' in this query name or value is kept as a plus and sent as %2B, where Postman sends it as is (servers \
                         that read '+' as a space would see a plus): edit the parameter if a space was meant",
                    );
                }
                params.push(KeyValue {
                    name,
                    value,
                    enabled: q.get("disabled").and_then(Value::as_bool) != Some(true),
                    description: description(q.get("description")),
                    sensitive,
                });
            }
        }
        None => {
            for (i, (k, v)) in raw_pairs.into_iter().enumerate() {
                let p = format!("{}#query{i}", ptr(at, "raw"));
                let (value, sensitive) = maybe_redact(b, &k, &v, &p, "query");
                params.push(KeyValue { name: k, value, enabled: true, description: String::new(), sensitive });
            }
        }
    }
    params.extend(verbatim_credentials);
    let url = substitute_path_vars(b, &base, path_vars.as_deref().unwrap_or(&[]), &ptr(at, "variable"));
    (url, params, userinfo)
}

fn rebuild_url(v: &Value) -> String {
    let join = |x: Option<&Value>, sep: &str| -> String {
        match x {
            Some(Value::Array(a)) => a
                .iter()
                .map(|s| s.as_str().map(str::to_string).unwrap_or_else(|| str_of(s, "value").unwrap_or("").to_string()))
                .collect::<Vec<_>>()
                .join(sep),
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        }
    };
    let mut out = String::new();
    if let Some(p) = str_of(v, "protocol") {
        out.push_str(&format!("{p}://"));
    }
    out.push_str(&join(v.get("host"), "."));
    if let Some(port) = v.get("port").map(scalar_text).filter(|s| !s.is_empty()) {
        out.push_str(&format!(":{port}"));
    }
    let path = join(v.get("path"), "/");
    if !path.is_empty() {
        out.push('/');
        out.push_str(path.trim_start_matches('/'));
    }
    out
}

fn substitute_path_vars(b: &mut Builder, url: &str, vars: &[Value], at: &str) -> String {
    let path_start = match url.find("://") {
        Some(i) => url[i + 3..].find('/').map(|j| i + 3 + j),
        None => url.find('/'),
    };
    let Some(start) = path_start else { return url.to_string() };
    let (head, path) = url.split_at(start);
    let segs: Vec<String> = path
        .split('/')
        .map(|seg| {
            let Some(name) = seg.strip_prefix(':').filter(|n| !n.is_empty()) else { return seg.to_string() };
            let found = vars.iter().position(|v| str_of(v, "key") == Some(name));
            let val = found.and_then(|i| vars[i].get("value")).map(scalar_text).unwrap_or_default();
            if val.is_empty() {
                let var = sanitize_var(name);
                b.report.require_var(&var, is_credential_name(name), "Postman path variable without a value", at);
                format!("{{{{{var}}}}}")
            } else {
                // A credential-named path variable (`:api_key`,
                // `:webhook_token`) follows the credential policy.
                let pointer = found.map_or_else(|| at.to_string(), |i| format!("{at}/{i}"));
                crate::common::maybe_redact_path(b, name, &val, &pointer, "path variable").0
            }
        })
        .collect();
    format!("{head}{}", segs.join("/"))
}

fn body(b: &mut Builder, v: &Value, at: &str, header_ct: Option<&str>) -> Body {
    if v.get("disabled").and_then(Value::as_bool) == Some(true) {
        b.report.unsupported("disabled_body", at, "the body was disabled in Postman; it is not imported");
        return Body::None;
    }
    match str_of(v, "mode").unwrap_or("") {
        "raw" => {
            let text = v.get("raw").map(scalar_text).unwrap_or_default();
            check_dynamic_vars(b, &text, &ptr(at, "raw"));
            let lang = v.pointer("/options/raw/language").and_then(Value::as_str).unwrap_or("text");
            let mime = header_ct.map(str::to_string).or_else(|| {
                Some(
                    match lang {
                        "json" => "application/json",
                        "xml" => "application/xml",
                        "html" => "text/html",
                        "javascript" => "application/javascript",
                        _ => "text/plain",
                    }
                    .to_string(),
                )
            });
            if let Some(m) = mime.as_deref().filter(|m| is_form_media(m)) {
                let at = ptr(at, "raw");
                return form_text_body(b, m, text, &at, &format!("{at}#field")).0;
            }
            let (mut body, _) = body_from_text(mime.as_deref(), text);
            scrub_body(b, &mut body, &ptr(at, "raw"));
            body
        }
        "urlencoded" => {
            let mut fields = vec![];
            for (i, f) in v.get("urlencoded").and_then(Value::as_array).into_iter().flatten().enumerate() {
                let p = format!("{}/{i}", ptr(at, "urlencoded"));
                let k = str_of(f, "key").unwrap_or("").to_string();
                let raw = f.get("value").map(scalar_text).unwrap_or_default();
                let (value, sensitive) = maybe_redact(b, &k, &raw, &p, "form field");
                fields.push(KeyValue {
                    name: k,
                    value,
                    enabled: f.get("disabled").and_then(Value::as_bool) != Some(true),
                    description: description(f.get("description")),
                    sensitive,
                });
            }
            Body::FormUrlEncoded { fields }
        }
        "formdata" => {
            let mut parts = vec![];
            for (i, f) in v.get("formdata").and_then(Value::as_array).into_iter().flatten().enumerate() {
                let p = format!("{}/{i}", ptr(at, "formdata"));
                let k = str_of(f, "key").unwrap_or("").to_string();
                let enabled = f.get("disabled").and_then(Value::as_bool) != Some(true);
                let content_type = str_of(f, "contentType").map(str::to_string);
                if str_of(f, "type") == Some("file") {
                    file_refs(b, f.get("src"), &p);
                    parts.push(MultipartPart {
                        name: k,
                        enabled: false,
                        content: MultipartContent::Text { value: String::new() },
                        content_type,
                    });
                    continue;
                }
                let raw = f.get("value").map(scalar_text).unwrap_or_default();
                let (value, _) = maybe_redact(b, &k, &raw, &p, "form field");
                parts.push(MultipartPart { name: k, enabled, content: MultipartContent::Text { value }, content_type });
            }
            Body::Multipart { parts }
        }
        "file" => {
            file_refs(b, v.pointer("/file/src"), &ptr(at, "file"));
            Body::None
        }
        "graphql" => {
            let g = v.get("graphql");
            let query = g.and_then(|g| str_of(g, "query")).unwrap_or("").to_string();
            let variables = g.and_then(|g| g.get("variables")).cloned();
            let variables = scrub_graphql_variables(b, variables, &ptr(at, "graphql/variables"));
            Body::GraphQl { query, variables, operation_name: None }
        }
        "" => Body::None,
        _ => {
            b.report.unsupported("body_mode", at, "this Postman body mode is not supported");
            Body::None
        }
    }
}

fn file_refs(b: &mut Builder, src: Option<&Value>, at: &str) {
    let paths: Vec<String> = match src {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => vec![],
    };
    b.report.warn(
        "file_part_requires_attachment",
        at,
        "file content is not part of the collection: attach the file before sending (imported disabled)",
    );
    for p in paths {
        b.report.external_ref(&p, at);
    }
}

/// Read an auth parameter in either the v2.1 array form
/// (`[{key, value}]`) or the v2.0 object form (`{key: value}`).
fn param(a: &Value, ty: &str, key: &str) -> Option<String> {
    match a.get(ty)? {
        Value::Array(list) => list.iter().find(|p| str_of(p, "key") == Some(key)).and_then(|p| p.get("value")).map(scalar_text),
        Value::Object(m) => m.get(key).map(scalar_text),
        _ => None,
    }
}

/// An auth config. Its credential placeholders are bound to the literals
/// they replace ([`crate::common::literal_name`]), never named after the
/// owner, which can repeat a credential.
fn auth(b: &mut Builder, a: &Value, at: &str) -> AuthConfig {
    let ty = str_of(a, "type").unwrap_or("noauth");
    let p = |k: &str| param(a, ty, k).unwrap_or_default();
    let fp = |k: &str| ptr(&ptr(at, ty), k);
    match ty {
        "noauth" => AuthConfig::None,
        "inherit" => AuthConfig::Inherit,
        "basic" => {
            let username = p("username");
            let password = auth_credential(b, &p("password"), "password", &fp("password"), "Basic auth password");
            AuthConfig::Basic { username, password }
        }
        "bearer" => {
            AuthConfig::Bearer { token: auth_credential(b, &p("token"), "token", &fp("token"), "bearer token"), prefix: "Bearer".into() }
        }
        "apikey" => {
            let name = param(a, ty, "key").unwrap_or_else(|| "X-API-Key".into());
            let location = match p("in").as_str() {
                "query" => KeyLocation::Query,
                _ => KeyLocation::Header,
            };
            AuthConfig::ApiKey { name, value: auth_credential(b, &p("value"), "api_key", &fp("value"), "API key"), location }
        }
        "oauth2" => {
            let access = p("accessToken");
            if crate::util::has_literal_secret(&access, b.template_syntax) {
                b.report.redacted(&fp("accessToken"), "cached OAuth 2 access token", "(dropped)");
            }
            let grant = match p("grant_type").as_str() {
                "client_credentials" => Some(OAuthGrant::ClientCredentials),
                "authorization_code_with_pkce" => Some(OAuthGrant::AuthorizationCodePkce),
                "authorization_code" | "" => {
                    b.report.warn("oauth2_pkce_upgrade", at, "authorization-code grant is imported as authorization code with PKCE (S256)");
                    Some(OAuthGrant::AuthorizationCodePkce)
                }
                _ => None,
            };
            let Some(grant) = grant else {
                b.report.unsupported(
                    "oauth2_grant_unsupported",
                    at,
                    "this OAuth 2 grant is not supported; imported as a bearer-token placeholder",
                );
                return AuthConfig::Bearer { token: auth_credential(b, "", "token", at, "bearer token"), prefix: "Bearer".into() };
            };
            let client_secret = if grant == OAuthGrant::ClientCredentials || !p("clientSecret").is_empty() {
                auth_credential(b, &p("clientSecret"), "client_secret", &fp("clientSecret"), "OAuth 2 client secret")
            } else {
                SensitiveValue::default()
            };
            AuthConfig::OAuth2 {
                config: OAuth2Config {
                    grant,
                    token_url: crate::common::endpoint_url(b, &p("accessTokenUrl"), &fp("accessTokenUrl"), "OAuth 2 token URL"),
                    authorization_url: crate::common::endpoint_url(b, &p("authUrl"), &fp("authUrl"), "OAuth 2 authorization URL"),
                    client_id: p("clientId"),
                    client_secret,
                    scope: p("scope"),
                    audience: p("audience"),
                    client_auth: if p("client_authentication") == "body" {
                        OAuthClientAuth::RequestBody
                    } else {
                        OAuthClientAuth::BasicHeader
                    },
                    token_cache_id: None,
                    refresh_skew_secs: 30,
                },
            }
        }
        _ => {
            b.report.unsupported(
                "auth_unsupported",
                at,
                "this Postman auth type is not supported; the request is imported without credentials (auth: none)",
            );
            AuthConfig::None
        }
    }
}

pub(crate) fn import_environment(root: &Value, b: &mut Builder) -> Result<(), ImportError> {
    let name = str_of(root, "name").unwrap_or("Postman environment").to_string();
    let globals = str_of(root, "_postman_variable_scope") == Some("globals");
    b.title = Some(name.clone());
    b.workspace.name = name.clone();
    let mut vars = vec![];
    for (i, v) in root.get("values").and_then(Value::as_array).into_iter().flatten().enumerate() {
        let p = format!("/values/{i}");
        let Some(key) = str_of(v, "key") else { continue };
        let value = v.get("value").map(scalar_text).unwrap_or_default();
        let secret = str_of(v, "type") == Some("secret") || is_credential_name(key);
        let enabled = v.get("enabled").and_then(Value::as_bool) != Some(false);
        if let Some(var) = env_var(b, key, &value, secret, enabled, &p) {
            vars.push(var);
        }
    }
    if globals {
        b.workspace.variables = vars;
    } else {
        let id = b.add_environment("postman:env", &name, vars);
        b.workspace.active_environment_id = Some(id);
    }
    Ok(())
}
