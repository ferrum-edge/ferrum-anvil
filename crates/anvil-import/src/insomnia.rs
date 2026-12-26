//! Insomnia v4 JSON exports and v5 YAML collection/environment files.
//!
//! Request groups become folders; the base environment becomes workspace
//! variables and sub-environments become environments (nested data is
//! flattened to dotted names). Nunjucks `{{ _.var }}` references become
//! Anvil `{{var}}`; `{% uuid %}` / `{% now %}` tags map to dynamic
//! variables; other template tags are reported and left in place. Scripts
//! and unit tests are listed in the report by their metadata (not their
//! bodies), never executed.

use crate::builder::Builder;
use crate::common::{
    TakenUrl, apply_userinfo, auth_credential, body_from_text, dedupe_content_type, env_var, form_text_body, header_content_type,
    keep_declared_content_type, listed_query_param, maybe_redact, parse_embedded_json, quarantine_url, redact_raw_query, render_json,
    scrub_body, scrub_graphql_variables, scrub_json, scrub_stored_json, take_userinfo,
};
use crate::report::{Message, ScriptOwner};
use crate::util::{is_credential_name, ptr, sanitize_var, scalar_text, str_of};
use crate::{Dialect, ImportError};
use anvil_domain::Id;
use anvil_domain::auth::{AuthConfig, KeyLocation, OAuth2Config, OAuthClientAuth, OAuthGrant};
use anvil_domain::request::{Body, KeyValue, MultipartContent, MultipartPart, RequestSpec};
use anvil_domain::secret::{SensitiveValue, TemplateSyntax};
use anvil_domain::settings::SettingsOverrides;
use anvil_domain::workspace::Variable;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

const MAX_DEPTH: usize = 64;

/// Convert Insomnia/Nunjucks templating to Anvil `{{var}}` syntax.
pub(crate) fn template(b: &mut Builder, s: &str, at: &str) -> String {
    if !s.contains("{{") && !s.contains("{%") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let next_var = rest.find("{{");
        let next_tag = rest.find("{%");
        let (i, is_tag) = match (next_var, next_tag) {
            (Some(v), Some(t)) if t < v => (t, true),
            (Some(v), _) => (v, false),
            (None, Some(t)) => (t, true),
            (None, None) => break,
        };
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        let close = if is_tag { "%}" } else { "}}" };
        let Some(end) = after.find(close) else {
            out.push_str(&rest[i..]);
            rest = "";
            break;
        };
        let inner = after[..end].trim();
        rest = &after[end + 2..];
        if is_tag {
            let mut words = inner.split_whitespace();
            let tag = words.next().unwrap_or("");
            let arg = words.next().unwrap_or("").trim_matches(|c| c == '\'' || c == '"');
            let mapped = match (tag, arg) {
                ("uuid", _) => Some("{{$uuid}}"),
                ("now", "millis" | "ms") => Some("{{$timestampMs}}"),
                ("now", "unix" | "seconds" | "s") => Some("{{$timestamp}}"),
                ("now", _) => Some("{{$isoTimestamp}}"),
                _ => None,
            };
            match mapped {
                Some(m) => out.push_str(m),
                None => {
                    b.report.unsupported("template_tag", at, "an Insomnia template tag has no Anvil equivalent; replace it before sending");
                    out.push_str(&format!("{{%{}%}}", &after[..end]));
                }
            }
        } else {
            let expr = inner.strip_prefix("_.").unwrap_or(inner);
            if expr.contains('|') || expr.contains('(') || expr.contains(' ') {
                b.report.unsupported("template_expression", at, "a Nunjucks expression is not supported; left as written");
                out.push_str(&format!("{{{{{}}}}}", &after[..end]));
            } else {
                let expr = expr.strip_prefix("_['").and_then(|e| e.strip_suffix("']")).unwrap_or(expr);
                out.push_str(&format!("{{{{{expr}}}}}"));
            }
        }
    }
    out.push_str(rest);
    out
}

fn sort_key(v: &Value) -> f64 {
    v.get("metaSortKey").or_else(|| v.pointer("/meta/sortKey")).and_then(Value::as_f64).unwrap_or(0.0)
}

/// One flattened environment value: scalar text, or a JSON array (or an
/// object nested too deep) stored as its JSON text.
enum Flat {
    Text(String),
    Json(Value),
}

/// Flatten nested environment data (`{api: {host: x}}` → `api.host`).
fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, Flat)>, depth: usize) {
    match v {
        Value::Object(m) if depth < 16 => {
            for (k, x) in m {
                let name = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flatten(&name, x, out, depth + 1);
            }
        }
        Value::Array(_) | Value::Object(_) => out.push((prefix.to_string(), Flat::Json(v.clone()))),
        other => out.push((prefix.to_string(), Flat::Text(scalar_text(other)))),
    }
}

/// Environment variables from Insomnia environment data. A JSON-valued
/// variable holds its JSON text; unless credentials are included, every
/// scalar under a credential-named member in it becomes a placeholder
/// ([`scrub_stored_json`]), as the same member of a nested object (a
/// credential-named variable) is redacted. Placeholder names are shared by
/// every environment of the import and never take a variable name of any of
/// them ([`reserve_env_names`]), so no environment layer shadows another's
/// placeholder.
fn env_vars(b: &mut Builder, data: Option<&Value>, at: &str) -> Vec<Variable> {
    let mut flat = vec![];
    if let Some(d) = data {
        flatten("", d, &mut flat, 0);
    }
    for (k, _) in &flat {
        b.env_names.reserve(k);
    }
    let mut out = vec![];
    for (k, item) in flat {
        let p = ptr(at, &k);
        let text = match item {
            Flat::Text(t) => t,
            Flat::Json(mut v) => {
                let text = v.to_string();
                if !b.opts.include_credentials && scrub_stored_json(b, &mut v, &k, &p) {
                    render_json(&v, false, &text).unwrap_or(text)
                } else {
                    text
                }
            }
        };
        let v = template(b, &text, &p);
        if let Some(var) = env_var(b, &k, &v, is_credential_name(&k), true, &p) {
            out.push(var);
        }
    }
    out
}

/// The variable names environment data flattens to ([`flatten`]).
fn flat_names(prefix: &str, v: &Value, out: &mut Vec<String>, depth: usize) {
    match v {
        Value::Object(m) if depth < 16 => {
            for (k, x) in m {
                let name = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flat_names(&name, x, out, depth + 1);
            }
        }
        _ => out.push(prefix.to_string()),
    }
}

/// Reserve the variable names of environment data (a base, sub- or folder
/// environment) before any placeholder is made, so a placeholder of one
/// environment never takes a variable name of another.
fn reserve_env_names(b: &mut Builder, data: Option<&Value>) {
    let mut names = vec![];
    if let Some(d) = data {
        flat_names("", d, &mut names, 0);
    }
    for n in names {
        b.env_names.reserve(&n);
    }
}

/// [`reserve_env_names`] for every folder environment of a v5 collection.
fn reserve_v5_folder_env_names(b: &mut Builder, items: &[Value], depth: usize) {
    if depth > MAX_DEPTH {
        return;
    }
    for it in items {
        if let Some(children) = it.get("children").and_then(Value::as_array) {
            reserve_env_names(b, it.get("environment"));
            reserve_v5_folder_env_names(b, children, depth + 1);
        }
    }
}

// ---------------------------------------------------------------- v4 ----

pub(crate) fn import_v4(root: &Value, b: &mut Builder) -> Result<(), ImportError> {
    b.template_syntax = TemplateSyntax::Nunjucks;
    let Some(resources) = root.get("resources").and_then(Value::as_array) else {
        return Err(ImportError::Invalid {
            dialect: Dialect::InsomniaV4,
            pointer: "/resources".into(),
            message: "missing `resources` array".into(),
        });
    };
    let mut seen = Visited { handled: vec![false; resources.len()], walked: HashSet::new() };
    // Every environment's variable names and every path parameter name are
    // reserved before any placeholder is made ([`reserve_env_names`],
    // [`crate::common::reserve_implicit_names`]).
    crate::common::reserve_implicit_names(b, root);
    for r in resources {
        match str_of(r, "_type") {
            Some("environment") => reserve_env_names(b, r.get("data")),
            Some("request_group") => reserve_env_names(b, r.get("environment")),
            _ => {}
        }
    }
    // Resources point at their parent by id. A repeated id among resources
    // that can be parents would give children several parents (or make a
    // group its own ancestor) and repeat subtrees, so it is refused; a
    // repeated id of any other resource only skips the later copy.
    let mut ids: HashMap<&str, usize> = HashMap::new();
    for (i, r) in resources.iter().enumerate() {
        let Some(id) = str_of(r, "_id").filter(|id| !id.is_empty()) else { continue };
        match ids.get(id) {
            None => {
                ids.insert(id, i);
            }
            Some(&first) if can_be_parent(r) || can_be_parent(&resources[first]) => {
                return Err(ImportError::Invalid {
                    dialect: Dialect::InsomniaV4,
                    pointer: format!("/resources/{i}/_id"),
                    message: format!(
                        "resource id is already used by /resources/{first}; workspaces, request groups and environments need unique ids"
                    ),
                });
            }
            Some(&first) => {
                b.report.warn(
                    "duplicate_resource_id",
                    &format!("/resources/{i}"),
                    Message::new("the resource id is already used by /resources/").num(first).text("; this copy is skipped"),
                );
                seen.handled[i] = true;
            }
        }
    }
    // Resources without a parent id are never anyone's children: an empty id
    // is not looked up as a parent.
    let mut by_parent: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, r) in resources.iter().enumerate() {
        if let Some(pid) = str_of(r, "parentId").filter(|p| !p.is_empty()) {
            by_parent.entry(pid).or_default().push(i);
        }
    }
    b.workspace.auth = AuthConfig::None;
    let workspaces: Vec<usize> = (0..resources.len()).filter(|i| str_of(&resources[*i], "_type") == Some("workspace")).collect();
    let multi = workspaces.len() > 1;
    if multi {
        b.report.warn(
            "multiple_workspaces",
            "/resources",
            Message::new("the export contains ").num(workspaces.len()).text(" workspaces; each becomes a top-level folder"),
        );
    }
    for &w in &workspaces {
        seen.handled[w] = true;
        let ws = &resources[w];
        let wid = str_of(ws, "_id").unwrap_or("").to_string();
        let name = str_of(ws, "name").unwrap_or("Insomnia workspace").to_string();
        let parent = if multi {
            Some(b.folder(None, &format!("insomnia:{wid}"), &name))
        } else {
            b.title = Some(name.clone());
            b.workspace.name = name.clone();
            b.workspace.description = str_of(ws, "description").unwrap_or("").to_string();
            None
        };
        // Environments: base (child of the workspace) and sub-environments.
        let envs: Vec<usize> = children_of(&by_parent, &wid)
            .iter()
            .copied()
            .filter(|i| !seen.handled[*i] && str_of(&resources[*i], "_type") == Some("environment"))
            .collect();
        for (n, &e) in envs.iter().enumerate() {
            seen.handled[e] = true;
            let base = &resources[e];
            let bp = format!("/resources/{e}/data");
            let vars = env_vars(b, base.get("data"), &bp);
            if n == 0 && !multi {
                b.workspace.variables = vars;
            } else {
                b.report.warn(
                    "extra_base_environment",
                    &format!("/resources/{e}"),
                    "additional base environment imported as an environment",
                );
                b.add_environment(
                    &format!("insomnia:{}", str_of(base, "_id").unwrap_or("")),
                    str_of(base, "name").unwrap_or("Environment"),
                    vars,
                );
            }
            let bid = str_of(base, "_id").unwrap_or("");
            let mut subs: Vec<usize> = children_of(&by_parent, bid).iter().copied().filter(|s| !seen.handled[*s]).collect();
            subs.sort_by(|a, c| sort_key(&resources[*a]).total_cmp(&sort_key(&resources[*c])));
            for s in subs {
                seen.handled[s] = true;
                let sub = &resources[s];
                let sp = format!("/resources/{s}/data");
                let vars = env_vars(b, sub.get("data"), &sp);
                let id = b.add_environment(
                    &format!("insomnia:{}", str_of(sub, "_id").unwrap_or("")),
                    str_of(sub, "name").unwrap_or("Environment"),
                    vars,
                );
                if b.workspace.active_environment_id.is_none() {
                    b.workspace.active_environment_id = Some(id);
                }
                if sub.get("isPrivate").and_then(Value::as_bool) == Some(true) {
                    b.report.warn(
                        "private_environment",
                        &format!("/resources/{s}"),
                        "private environment imported; review it before sharing the workspace",
                    );
                }
            }
        }
        walk_v4(b, resources, &by_parent, &wid, parent, &mut seen, 0);
    }
    for (i, r) in resources.iter().enumerate() {
        if seen.handled[i] {
            continue;
        }
        let ty = str_of(r, "_type").unwrap_or("unknown");
        let p = format!("/resources/{i}");
        match ty {
            "unit_test" => {
                if let Some(code) = str_of(r, "code") {
                    b.report.script(&p, ScriptOwner::TestSuite, "unit_test", "text/javascript", code);
                }
            }
            "unit_test_suite" => {}
            "cookie_jar" => b.report.unsupported("cookie_jar", &p, "cookie jars are not imported (they may contain session credentials)"),
            "api_spec" => b.report.unsupported(
                "embedded_spec",
                &p,
                "embedded API spec is not imported here; import the spec file with the OpenAPI importer",
            ),
            "grpc_request" | "websocket_request" | "websocket_payload" | "proto_file" | "proto_directory" => {
                if ty.ends_with("_request") {
                    b.report.counts.operations_found += 1;
                    b.skipped();
                }
                let word = ["grpc_request", "websocket_request", "websocket_payload", "proto_file", "proto_directory"]
                    .into_iter()
                    .find(|t| *t == ty)
                    .unwrap_or("these");
                b.report.unsupported(
                    "insomnia_resource",
                    &p,
                    Message::new("Insomnia '").text(word).text("' resources are not imported yet"),
                )
            }
            "request" | "request_group" | "environment" => {
                let word = ["request", "request_group", "environment"].into_iter().find(|t| *t == ty).unwrap_or("resource");
                b.report.warn("orphan_resource", &p, Message::new(word).text(" is not reachable from a workspace; skipped"));
                if ty == "request" {
                    b.report.counts.operations_found += 1;
                    b.skipped();
                }
            }
            _ => b.report.unsupported("insomnia_resource", &p, "this Insomnia resource type is not imported"),
        }
    }
    Ok(())
}

/// Resources that other resources name as their parent.
fn can_be_parent(r: &Value) -> bool {
    matches!(str_of(r, "_type"), Some("workspace" | "request_group" | "environment"))
}

/// The children of parent id `pid`; an empty id has none.
fn children_of<'m>(by_parent: &'m HashMap<&str, Vec<usize>>, pid: &str) -> &'m [usize] {
    if pid.is_empty() {
        return &[];
    }
    by_parent.get(pid).map(Vec::as_slice).unwrap_or_default()
}

/// What the v4 walk has already done: each resource is imported at most
/// once and each parent's children are listed at most once.
struct Visited {
    handled: Vec<bool>,
    walked: HashSet<String>,
}

fn walk_v4(
    b: &mut Builder,
    res: &[Value],
    by_parent: &HashMap<&str, Vec<usize>>,
    pid: &str,
    folder: Option<Id>,
    seen: &mut Visited,
    depth: usize,
) {
    if pid.is_empty() || !seen.walked.insert(pid.to_string()) {
        return;
    }
    if depth > MAX_DEPTH {
        b.report.warn(
            "folder_depth_limit",
            "/resources",
            Message::new("request groups nested deeper than ").num(MAX_DEPTH).text(" levels were not imported"),
        );
        return;
    }
    let mut kids: Vec<usize> = children_of(by_parent, pid).iter().copied().filter(|i| !seen.handled[*i]).collect();
    kids.sort_by(|a, c| sort_key(&res[*a]).total_cmp(&sort_key(&res[*c])).then(a.cmp(c)));
    for i in kids {
        // Every resource is visited at most once, so the walk is linear in
        // the number of resources whatever the parent links say.
        if seen.handled[i] {
            continue;
        }
        let r = &res[i];
        let at = format!("/resources/{i}");
        match str_of(r, "_type") {
            Some("request_group") => {
                seen.handled[i] = true;
                let id = str_of(r, "_id").unwrap_or("").to_string();
                let name = str_of(r, "name").unwrap_or("Folder").to_string();
                let fid =
                    group(b, r, &at, folder, &id, &name, r.get("environment"), r.get("preRequestScript"), r.get("afterResponseScript"));
                // A group without an id is nobody's parent (see `children_of`).
                walk_v4(b, res, by_parent, &id, Some(fid), seen, depth + 1);
            }
            Some("request") => {
                seen.handled[i] = true;
                if !b.admit(&at) {
                    continue;
                }
                // An empty id is no id: the request is known by its position.
                let key = format!("insomnia:{}", str_of(r, "_id").filter(|id| !id.is_empty()).unwrap_or(&at));
                let settings = v4_settings(b, r, &at);
                let scripts = [("prerequest", r.get("preRequestScript")), ("after_response", r.get("afterResponseScript"))];
                request(b, r, &at, folder, &key, settings, &scripts);
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn group(
    b: &mut Builder,
    r: &Value,
    at: &str,
    parent: Option<Id>,
    id: &str,
    name: &str,
    env: Option<&Value>,
    pre: Option<&Value>,
    post: Option<&Value>,
) -> Id {
    let fid = b.folder(parent, &format!("insomnia:{id}"), name);
    let vars = env_vars(b, env, &ptr(at, "environment"));
    let auth = r.get("authentication").map(|a| auth(b, a, &ptr(at, "authentication")));
    for (ev, s) in [("prerequest", pre), ("after_response", post)] {
        if let Some(src) = s.and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
            b.report.script(at, ScriptOwner::Folder, ev, "text/javascript", src);
        }
    }
    if r.get("headers").and_then(Value::as_array).is_some_and(|h| !h.is_empty()) {
        b.report.unsupported("folder_headers", &ptr(at, "headers"), "folder-level headers are not supported; add them to the requests");
    }
    let desc = str_of(r, "description").or_else(|| r.pointer("/meta/description").and_then(Value::as_str)).unwrap_or("").to_string();
    if let Some(f) = b.folder_mut(fid) {
        f.variables = vars;
        f.description = desc;
        if let Some(a) = auth {
            f.auth = a;
        }
    }
    fid
}

fn v4_settings(b: &mut Builder, r: &Value, at: &str) -> SettingsOverrides {
    let mut s = SettingsOverrides::default();
    match str_of(r, "settingFollowRedirects") {
        Some("on") => s.redirects = Some(anvil_domain::settings::RedirectPolicy { follow: true, ..Default::default() }),
        Some("off") => s.redirects = Some(anvil_domain::settings::RedirectPolicy { follow: false, ..Default::default() }),
        _ => {}
    }
    if r.get("settingSendCookies").and_then(Value::as_bool) == Some(false) {
        s.cookies = Some(false);
    }
    if r.get("settingEncodeUrl").and_then(Value::as_bool) == Some(false) {
        b.report.unsupported("encode_url_off", at, "disabling URL encoding is not supported; Anvil percent-encodes query values");
    }
    if r.get("settingDisableRenderRequestBody").and_then(Value::as_bool) == Some(true) {
        b.report.unsupported("render_body_off", at, "Anvil always resolves {{variables}} in bodies; the body is interpolated when sent");
    }
    s
}

// ---------------------------------------------------------------- v5 ----

pub(crate) fn import_v5(root: &Value, b: &mut Builder) -> Result<(), ImportError> {
    b.template_syntax = TemplateSyntax::Nunjucks;
    let ty = str_of(root, "type").unwrap_or("");
    let name = str_of(root, "name").unwrap_or("Insomnia collection").to_string();
    b.title = Some(name.clone());
    b.workspace.name = name;
    b.workspace.auth = AuthConfig::None;
    if let Some(d) = root.pointer("/meta/description").and_then(Value::as_str) {
        b.workspace.description = d.to_string();
    }
    if !ty.starts_with("collection.") && !ty.starts_with("environment.") && !ty.starts_with("spec.") {
        return Err(ImportError::UnsupportedDialect {
            dialect: Dialect::InsomniaV5,
            message: format!("Insomnia document type '{ty}' is not supported"),
        });
    }
    if root.get("spec").is_some() {
        b.report.unsupported(
            "embedded_spec",
            "/spec",
            "embedded API spec is not imported here; import the spec file with the OpenAPI importer",
        );
    }
    if root.get("cookieJar").is_some() {
        b.report.unsupported("cookie_jar", "/cookieJar", "cookie jars are not imported (they may contain session credentials)");
    }
    if let Some(envs) = root.get("environments") {
        reserve_env_names(b, envs.get("data"));
        for sub in envs.get("subEnvironments").and_then(Value::as_array).into_iter().flatten() {
            reserve_env_names(b, sub.get("data"));
        }
    }
    if let Some(items) = root.get("collection").and_then(Value::as_array) {
        reserve_v5_folder_env_names(b, items, 0);
    }
    crate::common::reserve_implicit_names(b, root);
    if let Some(envs) = root.get("environments") {
        let base_vars = env_vars(b, envs.get("data"), "/environments/data");
        b.workspace.variables = base_vars;
        for (i, sub) in envs.get("subEnvironments").and_then(Value::as_array).into_iter().flatten().enumerate() {
            let p = format!("/environments/subEnvironments/{i}");
            let vars = env_vars(b, sub.get("data"), &ptr(&p, "data"));
            let key = sub.pointer("/meta/id").and_then(Value::as_str).map(str::to_string).unwrap_or(p.clone());
            let id = b.add_environment(&format!("insomnia:{key}"), str_of(sub, "name").unwrap_or("Environment"), vars);
            if b.workspace.active_environment_id.is_none() {
                b.workspace.active_environment_id = Some(id);
            }
            if sub.get("isPrivate").and_then(Value::as_bool) == Some(true) {
                b.report.warn("private_environment", &p, "private environment imported; review it before sharing the workspace");
            }
        }
    }
    if let Some(items) = root.get("collection").and_then(Value::as_array) {
        walk_v5(b, items, "/collection", None, 0);
    }
    Ok(())
}

fn walk_v5(b: &mut Builder, items: &[Value], base: &str, folder: Option<Id>, depth: usize) {
    if depth > MAX_DEPTH {
        b.report.warn(
            "folder_depth_limit",
            base,
            Message::new("folders nested deeper than ").num(MAX_DEPTH).text(" levels were not imported"),
        );
        return;
    }
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by(|a, c| sort_key(&items[*a]).total_cmp(&sort_key(&items[*c])).then(a.cmp(c)));
    for i in order {
        let it = &items[i];
        let at = format!("{base}/{i}");
        let id = it.pointer("/meta/id").and_then(Value::as_str).unwrap_or("").to_string();
        let name = str_of(it, "name").unwrap_or("").to_string();
        if let Some(children) = it.get("children").and_then(Value::as_array) {
            let key = if id.is_empty() { at.clone() } else { id.clone() };
            let pre = it.pointer("/scripts/preRequest");
            let post = it.pointer("/scripts/afterResponse");
            let fid = group(b, it, &at, folder, &key, if name.is_empty() { "Folder" } else { &name }, it.get("environment"), pre, post);
            walk_v5(b, children, &ptr(&at, "children"), Some(fid), depth + 1);
        } else if it.get("url").is_some() || it.get("method").is_some() {
            if id.starts_with("greq_") || id.starts_with("ws-req_") {
                b.report.counts.operations_found += 1;
                b.skipped();
                b.report.unsupported("insomnia_resource", &at, "gRPC/WebSocket requests are not imported yet");
                continue;
            }
            if !b.admit(&at) {
                continue;
            }
            let key = format!("insomnia:{}", if id.is_empty() { at.clone() } else { id });
            let settings = v5_settings(b, it.get("settings"), &ptr(&at, "settings"));
            let scripts = [("prerequest", it.pointer("/scripts/preRequest")), ("after_response", it.pointer("/scripts/afterResponse"))];
            request(b, it, &at, folder, &key, settings, &scripts);
        } else {
            b.report.warn("empty_item", &at, "collection item is neither a folder nor a request; skipped");
        }
    }
}

fn v5_settings(b: &mut Builder, s: Option<&Value>, at: &str) -> SettingsOverrides {
    let mut out = SettingsOverrides::default();
    let Some(s) = s else { return out };
    match str_of(s, "followRedirects") {
        Some("on") => out.redirects = Some(anvil_domain::settings::RedirectPolicy { follow: true, ..Default::default() }),
        Some("off") => out.redirects = Some(anvil_domain::settings::RedirectPolicy { follow: false, ..Default::default() }),
        _ => {}
    }
    if s.pointer("/cookies/send").and_then(Value::as_bool) == Some(false) {
        out.cookies = Some(false);
    }
    if s.get("encodeUrl").and_then(Value::as_bool) == Some(false) {
        b.report.unsupported("encode_url_off", at, "disabling URL encoding is not supported; Anvil percent-encodes query values");
    }
    if s.get("renderRequestBody").and_then(Value::as_bool) == Some(false) {
        b.report.unsupported("render_body_off", at, "Anvil always resolves {{variables}} in bodies; the body is interpolated when sent");
    }
    out
}

// ------------------------------------------------------------ shared ----

fn kv_list(b: &mut Builder, v: Option<&Value>, at: &str, what: &str) -> Vec<KeyValue> {
    let mut out = vec![];
    for (i, h) in v.and_then(Value::as_array).into_iter().flatten().enumerate() {
        let p = format!("{at}/{i}");
        let name = template(b, str_of(h, "name").unwrap_or(""), &p);
        let raw = template(b, &h.get("value").map(scalar_text).unwrap_or_default(), &p);
        // Insomnia sends a form field without a name (`=value`, `=`).
        if name.is_empty() && what != "form field" {
            continue;
        }
        let (value, sensitive) = maybe_redact(b, &name, &raw, &p, what);
        out.push(KeyValue {
            name,
            value,
            enabled: h.get("disabled").and_then(Value::as_bool) != Some(true),
            description: str_of(h, "description").unwrap_or("").to_string(),
            sensitive,
        });
    }
    out
}

/// Query `parameters`. Insomnia sends a value's `%XX` escapes as written,
/// so a value with escapes is stored decoded only when the engine's one
/// encoding sends the same bytes ([`listed_query_param`]).
fn query_params(b: &mut Builder, v: Option<&Value>, at: &str) -> Vec<KeyValue> {
    let mut out = vec![];
    for (i, h) in v.and_then(Value::as_array).into_iter().flatten().enumerate() {
        let p = format!("{at}/{i}");
        let raw_name = template(b, str_of(h, "name").unwrap_or(""), &p);
        if raw_name.is_empty() {
            continue;
        }
        let raw_value = template(b, &h.get("value").map(scalar_text).unwrap_or_default(), &p);
        let (name, value, sensitive) = listed_query_param(b, &raw_name, &raw_value, &p);
        out.push(KeyValue {
            name,
            value,
            enabled: h.get("disabled").and_then(Value::as_bool) != Some(true),
            description: str_of(h, "description").unwrap_or("").to_string(),
            sensitive,
        });
    }
    out
}

fn request(
    b: &mut Builder,
    r: &Value,
    at: &str,
    folder: Option<Id>,
    key: &str,
    settings: SettingsOverrides,
    scripts: &[(&str, Option<&Value>)],
) {
    let name = str_of(r, "name").unwrap_or("").to_string();
    let method = str_of(r, "method").unwrap_or("GET").to_ascii_uppercase();
    // Userinfo is never kept in the URL (the engine refuses it); an
    // ambiguous URL is quarantined whole. The URL as written is judged first,
    // so a quarantined URL's expressions reach no template diagnostic unless
    // the user included credentials (the report redacts them either way).
    let source_url = str_of(r, "url").unwrap_or("");
    let quarantined = matches!(take_userinfo(source_url, b.template_syntax), TakenUrl::Ambiguous);
    let templated = if quarantined && !b.opts.include_credentials { String::new() } else { template(b, source_url, &ptr(at, "url")) };
    let (raw_url, userinfo) = match if quarantined { TakenUrl::Ambiguous } else { take_userinfo(&templated, b.template_syntax) } {
        TakenUrl::Plain(url) => (Some(url), None),
        TakenUrl::Userinfo(url, userinfo) => (Some(url), Some(userinfo)),
        TakenUrl::Ambiguous => (None, None),
    };
    let (url, mut params) = match raw_url {
        Some(raw_url) => {
            let url = path_params(b, &raw_url, r.get("pathParameters"), &ptr(at, "pathParameters"));
            // A query written into the URL itself is kept verbatim, less its
            // credential-named pairs, which become sensitive parameters.
            if url.contains('?') { redact_raw_query(b, &url, &ptr(at, "url"), "query") } else { (url, vec![]) }
        }
        // Bound to the URL as the source wrote it (`templated` is empty unless
        // credentials are included, when it is the URL kept as written).
        None => (quarantine_url(b, if b.opts.include_credentials { templated.as_str() } else { source_url }, &ptr(at, "url")), vec![]),
    };
    params.extend(query_params(b, r.get("parameters"), &ptr(at, "parameters")));
    let mut spec = RequestSpec::http(&method, &url);
    spec.params = params;
    spec.headers = kv_list(b, r.get("headers"), &ptr(at, "headers"), "header");
    let ct = header_content_type(&spec.headers);
    let mut declared = None;
    spec.body = body(b, r.get("body"), &ptr(at, "body"), ct.as_deref(), &mut declared);
    keep_declared_content_type(&mut spec.headers, declared);
    dedupe_content_type(&mut spec.headers, &spec.body);
    spec.auth = match r.get("authentication") {
        Some(a) => auth(b, a, &ptr(at, "authentication")),
        None => AuthConfig::Inherit,
    };
    apply_userinfo(b, &mut spec.auth, userinfo, &ptr(at, "url"));
    spec.settings = settings;
    for (ev, s) in scripts {
        if let Some(src) = s.and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
            b.report.script(at, ScriptOwner::Request, ev, "text/javascript", src);
        }
    }
    let desc = str_of(r, "description").or_else(|| r.pointer("/meta/description").and_then(Value::as_str)).unwrap_or("").to_string();
    let req = b.add_request(folder, &name, key, spec, at);
    req.description = desc;
}

/// Resolve `:name` path segments the way Insomnia does: only a whole path
/// segment matches, by exact name (the first declaration wins), and literal
/// values are percent-encoded like `encodeURIComponent` so delimiters stay
/// data. `{{variable}}` references in a value are kept as references. The
/// query and fragment are left untouched.
fn path_params(b: &mut Builder, url: &str, params: Option<&Value>, at: &str) -> String {
    let Some(list) = params.and_then(Value::as_array).filter(|l| !l.is_empty()) else { return url.to_string() };
    let (path, tail) = url.split_at(path_end(url));
    let mut resolved: Vec<(String, String)> = vec![];
    let segments: Vec<String> = path
        .split('/')
        .map(|seg| {
            let Some(name) = seg.strip_prefix(':').filter(|n| !n.is_empty()) else { return seg.to_string() };
            if let Some((_, rep)) = resolved.iter().find(|(n, _)| n == name) {
                return rep.clone();
            }
            let Some(p) = list.iter().find(|p| str_of(p, "name") == Some(name)) else { return seg.to_string() };
            let val = p.get("value").map(scalar_text).unwrap_or_default();
            let rep = if val.is_empty() {
                let v = sanitize_var(name);
                b.report.require_var(&v, is_credential_name(name), "Insomnia path parameter without a value", at);
                format!("{{{{{v}}}}}")
            } else {
                // A credential-named path parameter (`:api_key`) follows the
                // credential policy; its placeholder stays a reference.
                let val = template(b, &val, at);
                encode_path_value(&crate::common::maybe_redact_path(b, name, &val, at, "path parameter").0)
            };
            resolved.push((name.to_string(), rep.clone()));
            rep
        })
        .collect();
    format!("{}{tail}", segments.join("/"))
}

/// Byte offset of the first `?` or `#` outside `{{…}}` / `{%…%}`.
fn path_end(url: &str) -> usize {
    let bytes = url.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"{{") || bytes[i..].starts_with(b"{%") {
            depth += 1;
            i += 2;
        } else if depth > 0 && (bytes[i..].starts_with(b"}}") || bytes[i..].starts_with(b"%}")) {
            depth -= 1;
            i += 2;
        } else if depth == 0 && matches!(bytes[i], b'?' | b'#') {
            return i;
        } else {
            i += 1;
        }
    }
    url.len()
}

/// `encodeURIComponent` for the literal parts of a path parameter value;
/// `{{…}}` references and `{%…%}` tags are copied verbatim.
fn encode_path_value(s: &str) -> String {
    const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'!')
        .remove(b'~')
        .remove(b'*')
        .remove(b'\'')
        .remove(b'(')
        .remove(b')');
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("{{").into_iter().chain(rest.find("{%")).min() {
        let close = if rest[i..].starts_with("{{") { "}}" } else { "%}" };
        let Some(end) = rest[i + 2..].find(close).map(|e| i + 2 + e + 2) else { break };
        out.extend(utf8_percent_encode(&rest[..i], COMPONENT));
        out.push_str(&rest[i..end]);
        rest = &rest[end..];
    }
    out.extend(utf8_percent_encode(rest, COMPONENT));
    out
}

/// `declared` receives the body's media type when the body variant cannot
/// carry it (a vendor `+json` type, `text/xml`, parameters).
fn body(b: &mut Builder, v: Option<&Value>, at: &str, header_ct: Option<&str>, declared: &mut Option<String>) -> Body {
    let Some(v) = v.filter(|v| v.as_object().is_some_and(|m| !m.is_empty())) else { return Body::None };
    let mime = str_of(v, "mimeType").map(str::to_string).or_else(|| header_ct.map(str::to_string));
    let essence = mime.as_deref().map(crate::util::media_essence).unwrap_or_default();
    let text = template(b, str_of(v, "text").unwrap_or(""), &ptr(at, "text"));
    match essence.as_str() {
        "application/x-www-form-urlencoded" => {
            // Insomnia sends `params`, and never the text, for exactly this
            // `mimeType`. For any other spelling (parameters, or only a
            // header) it sends the text, and never `params`. What it would
            // not send is imported when there is nothing else, and reported.
            let sends_params = str_of(v, "mimeType") == Some("application/x-www-form-urlencoded");
            let use_params = v.get("params").is_some() && (sends_params || text.is_empty());
            let unsent = if use_params {
                !sends_params && v.get("params").and_then(Value::as_array).is_some_and(|p| !p.is_empty())
            } else {
                sends_params && !text.is_empty()
            };
            if unsent {
                b.report.warn(
                    "insomnia_form_not_sent",
                    at,
                    "Insomnia sends an empty body for this form: it reads the parameter list only for the exact type \
                     application/x-www-form-urlencoded, and the text only for other types. The form is imported and Anvil sends it: remove \
                     it if no body is meant",
                );
            }
            if use_params {
                Body::FormUrlEncoded { fields: kv_list(b, v.get("params"), &ptr(at, "params"), "form field") }
            } else {
                let mime = mime.unwrap_or_default();
                let at = ptr(at, "text");
                let (body, ct) = form_text_body(b, &mime, text, &at, &format!("{at}#field"));
                *declared = ct;
                body
            }
        }
        "multipart/form-data" => {
            let mut parts = vec![];
            for (i, p) in v.get("params").and_then(Value::as_array).into_iter().flatten().enumerate() {
                let pp = format!("{}/{i}", ptr(at, "params"));
                let name = template(b, str_of(p, "name").unwrap_or(""), &pp);
                if str_of(p, "type") == Some("file") {
                    b.report.warn(
                        "file_part_requires_attachment",
                        &pp,
                        "file content is not part of the export: attach the file before sending (imported disabled)",
                    );
                    if let Some(f) = str_of(p, "fileName").filter(|f| !f.is_empty()) {
                        b.report.external_ref(f, &pp);
                    }
                    parts.push(MultipartPart {
                        name,
                        enabled: false,
                        content: MultipartContent::Text { value: String::new() },
                        content_type: None,
                    });
                    continue;
                }
                let raw = template(b, &p.get("value").map(scalar_text).unwrap_or_default(), &pp);
                let (value, _) = maybe_redact(b, &name, &raw, &pp, "form field");
                parts.push(MultipartPart {
                    name,
                    enabled: p.get("disabled").and_then(Value::as_bool) != Some(true),
                    content: MultipartContent::Text { value },
                    content_type: None,
                });
            }
            Body::Multipart { parts }
        }
        "application/graphql" => {
            // The text is a JSON envelope (`query`, `variables`,
            // `operationName`) or a bare GraphQL query. An envelope is parsed
            // under the import's embedded-document budget and taken by value.
            let bare = || Body::GraphQl { query: text.clone(), variables: String::new(), operation_name: None };
            // A JSON envelope starts with an array or an object key; a GraphQL
            // query (`{ field }`, `query { … }`) never does.
            let json_looking = {
                let t = text.trim_start();
                t.starts_with('[') || t.strip_prefix('{').is_some_and(|r| matches!(r.trim_start().chars().next(), Some('"' | '}')))
            };
            let mut envelope = match parse_embedded_json(b, &text) {
                Ok(parsed) => match parsed.value {
                    Value::Object(m) if m.get("query").is_some_and(Value::is_string) => m,
                    mut other => {
                        // JSON, but not an envelope with a query: kept as the
                        // JSON it is, with the credential policy applied.
                        if !b.opts.include_credentials {
                            scrub_json(b, &mut other, &ptr(at, "text"));
                        }
                        b.report.warn(
                            "graphql_envelope_without_query",
                            &ptr(at, "text"),
                            "the GraphQL body is JSON without a `query` string; imported as a raw JSON body",
                        );
                        let text = crate::common::render_json(&other, false, &text).unwrap_or_default();
                        return Body::Raw { text, content_type: Some("application/json".into()) };
                    }
                },
                // Not parsed (over the budget, too deep, malformed): an
                // envelope is kept as raw JSON text, unscanned; anything else
                // is the query itself.
                Err(e) if json_looking => {
                    let message = match e {
                        ImportError::LimitExceeded { limit, .. } => Message::new("the GraphQL JSON body exceeds an import limit (")
                            .num(limit)
                            .text("); imported as a raw JSON body and not scanned for credentials"),
                        _ => Message::new(
                            "the GraphQL JSON body could not be parsed; imported as a raw JSON body and not scanned for credentials",
                        ),
                    };
                    b.report.warn("body_not_scanned", &ptr(at, "text"), message);
                    return Body::Raw { text, content_type: Some("application/json".into()) };
                }
                Err(_) => return bare(),
            };
            let query = match envelope.remove("query") {
                Some(Value::String(q)) => q,
                _ => String::new(),
            };
            let variables = scrub_graphql_variables(b, envelope.remove("variables"), &ptr(at, "text/variables"));
            let operation_name = envelope.get("operationName").and_then(Value::as_str).map(str::to_string);
            Body::GraphQl { query, variables, operation_name }
        }
        _ if str_of(v, "fileName").is_some_and(|f| !f.is_empty()) => {
            let f = str_of(v, "fileName").unwrap_or("");
            b.report.external_ref(f, at);
            b.report.warn(
                "binary_body_requires_attachment",
                at,
                "binary file body is not part of the export: attach the file before sending",
            );
            Body::None
        }
        "" if text.is_empty() => Body::None,
        _ => {
            let (mut body, ct) = body_from_text(mime.as_deref(), text);
            scrub_body(b, &mut body, &ptr(at, "text"));
            *declared = ct;
            body
        }
    }
}

/// An auth config. Its credential placeholders are bound to the literals
/// they replace ([`crate::common::literal_name`]), never named after the
/// owner, which can repeat a credential.
fn auth(b: &mut Builder, a: &Value, at: &str) -> AuthConfig {
    let Some(m) = a.as_object() else { return AuthConfig::Inherit };
    if m.is_empty() {
        return AuthConfig::Inherit;
    }
    if a.get("disabled").and_then(Value::as_bool) == Some(true) {
        return AuthConfig::None;
    }
    let ty = str_of(a, "type").unwrap_or("none");
    let get = |b: &mut Builder, k: &str| template(b, &a.get(k).map(scalar_text).unwrap_or_default(), &ptr(at, k));
    match ty {
        "none" => AuthConfig::None,
        "inherit" => AuthConfig::Inherit,
        "basic" => {
            let username = get(b, "username");
            let pw = get(b, "password");
            AuthConfig::Basic { username, password: auth_credential(b, &pw, "password", &ptr(at, "password"), "Basic auth password") }
        }
        "bearer" => {
            let t = get(b, "token");
            let prefix = str_of(a, "prefix").filter(|p| !p.is_empty()).unwrap_or("Bearer").to_string();
            AuthConfig::Bearer { token: auth_credential(b, &t, "token", &ptr(at, "token"), "bearer token"), prefix }
        }
        "apikey" => {
            let name = get(b, "key");
            let val = get(b, "value");
            let location = match str_of(a, "addTo") {
                Some("queryParams") => KeyLocation::Query,
                Some("cookie") => KeyLocation::Cookie,
                _ => KeyLocation::Header,
            };
            AuthConfig::ApiKey { name, value: auth_credential(b, &val, "api_key", &ptr(at, "value"), "API key"), location }
        }
        "oauth2" => {
            let grant = match str_of(a, "grantType") {
                Some("client_credentials") => Some(OAuthGrant::ClientCredentials),
                Some("authorization_code") => {
                    if a.get("usePkce").and_then(Value::as_bool) != Some(true) {
                        b.report.warn(
                            "oauth2_pkce_upgrade",
                            at,
                            "authorization-code grant is imported as authorization code with PKCE (S256)",
                        );
                    }
                    Some(OAuthGrant::AuthorizationCodePkce)
                }
                Some("refresh_token") => Some(OAuthGrant::RefreshToken),
                _ => None,
            };
            for k in ["accessToken", "refreshToken", "identityToken"] {
                if a.get(k).and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty()) {
                    b.report.redacted(&ptr(at, k), format!("cached OAuth 2 {k}"), "(dropped)");
                }
            }
            let Some(grant) = grant else {
                b.report.unsupported(
                    "oauth2_grant_unsupported",
                    at,
                    "this OAuth 2 grant is not supported; imported as a bearer-token placeholder",
                );
                return AuthConfig::Bearer { token: auth_credential(b, "", "token", at, "bearer token"), prefix: "Bearer".into() };
            };
            let secret_raw = get(b, "clientSecret");
            let client_secret = if grant == OAuthGrant::ClientCredentials || !secret_raw.is_empty() {
                auth_credential(b, &secret_raw, "client_secret", &ptr(at, "clientSecret"), "OAuth 2 client secret")
            } else {
                SensitiveValue::default()
            };
            AuthConfig::OAuth2 {
                config: OAuth2Config {
                    grant,
                    token_url: {
                        let url = get(b, "accessTokenUrl");
                        crate::common::endpoint_url(b, &url, &ptr(at, "accessTokenUrl"), "OAuth 2 token URL")
                    },
                    authorization_url: {
                        let url = get(b, "authorizationUrl");
                        crate::common::endpoint_url(b, &url, &ptr(at, "authorizationUrl"), "OAuth 2 authorization URL")
                    },
                    client_id: get(b, "clientId"),
                    client_secret,
                    scope: get(b, "scope"),
                    audience: get(b, "audience"),
                    client_auth: if a.get("credentialsInBody").and_then(Value::as_bool) == Some(true) {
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
                "this Insomnia auth type is not supported; the request is imported without credentials (auth: none)",
            );
            AuthConfig::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ImportOptions;

    #[test]
    fn templates() {
        let o = ImportOptions::default();
        let mut b = Builder::new(&o, "x");
        assert_eq!(template(&mut b, "{{ _.baseUrl }}/a/{{ id }}", "/"), "{{baseUrl}}/a/{{id}}");
        assert_eq!(template(&mut b, "{% uuid 'v4' %}-{% now 'millis' %}", "/"), "{{$uuid}}-{{$timestampMs}}");
        assert_eq!(template(&mut b, "{% response 'body', 'req_1', '$.id' %}", "/t"), "{% response 'body', 'req_1', '$.id' %}");
        assert!(b.report.has_code("template_tag"));
    }
}
