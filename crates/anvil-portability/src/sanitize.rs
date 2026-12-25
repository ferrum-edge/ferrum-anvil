//! Moves sensitive literals out of the object graph before export.
//!
//! Every `SensitiveValue::Template` literal (auth passwords, tokens, private
//! keys…), every *secret* variable value, and every header, query or form
//! field with a literal value that is flagged `sensitive` or whose name is a
//! credential name ([`sensitive_name`]) is replaced by a `{{placeholder}}`
//! reference. So is the value of such a pair in a body kept as URL-encoded
//! form text, whose other text is not touched. The originals are returned so encrypted bundles can carry them
//! in the authenticated vault and restore them on import. `objects.json`
//! therefore never contains secret material, in any export mode.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Extracted {
    /// JSON Pointer into `objects.json`.
    pub pointer: String,
    /// Placeholder variable name written in place of the value.
    pub placeholder: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContentWarning {
    pub pointer: String,
    pub reason: String,
}

/// Whether a field or variable named `name` holds a secret for export:
/// any name the engine, the importer or the user's extra redaction names
/// (`extra`) treat as a credential
/// ([`anvil_domain::credential_names::is_export_secret_name`]).
pub fn sensitive_name(name: &str, extra: &[String]) -> bool {
    anvil_domain::credential_names::is_export_secret_name(name, extra)
}

/// Whether `s` carries no literal text: empty, or exactly one `{{name}}`
/// reference spanning the whole (trimmed) value, judged by the strictest
/// syntax ([`anvil_domain::secret::TemplateSyntax::Nunjucks`]) since an
/// export cannot tell where a value came from: a quoted string, a number,
/// `-` or another operator, a filter or a dynamic helper (`{{$guid}}`,
/// `{{$randomFrom a|b}}`) is literal text.
fn is_pure_reference(s: &str) -> bool {
    use anvil_domain::secret::{TemplateKind, TemplateSyntax, classify_template_value};
    matches!(classify_template_value(s, TemplateSyntax::Nunjucks), TemplateKind::Empty | TemplateKind::Reference)
}

/// Whether a variable's text is a JSON object or array (an imported
/// environment value) holding literal material under a credential-named
/// member: a string that is not a pure reference, or a number or boolean,
/// anywhere beneath such a member. Text that does not parse is not one.
fn json_text_has_credential_member(text: &str, extra: &[String]) -> bool {
    fn literal_under(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::String(s) => !is_pure_reference(s),
            serde_json::Value::Number(_) | serde_json::Value::Bool(_) => true,
            serde_json::Value::Array(a) => a.iter().any(literal_under),
            serde_json::Value::Object(m) => m.values().any(literal_under),
            serde_json::Value::Null => false,
        }
    }
    fn walk(v: &serde_json::Value, extra: &[String]) -> bool {
        match v {
            serde_json::Value::Object(m) => m.iter().any(|(k, x)| if sensitive_name(k, extra) { literal_under(x) } else { walk(x, extra) }),
            serde_json::Value::Array(a) => a.iter().any(|x| walk(x, extra)),
            _ => false,
        }
    }
    let t = text.trim_start();
    if !(t.starts_with('[') || t.starts_with('{')) {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(t).is_ok_and(|v| walk(&v, extra))
}

fn escape_ptr(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn placeholder_name(hint: &str) -> String {
    let mut out: String = hint.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect();
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    let out = out.trim_matches('_').to_string();
    if out.is_empty() { "secret_value".into() } else { format!("secret_{out}") }
}

/// Patterns that suggest credentials inside free text (bodies, URLs).
fn looks_like_credential(s: &str) -> Option<&'static str> {
    use std::sync::OnceLock;
    static RE: OnceLock<Vec<(regex::Regex, &'static str)>> = OnceLock::new();
    let res = RE.get_or_init(|| {
        vec![
            (regex::Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}").unwrap(), "looks like a JWT"),
            (regex::Regex::new(r"(?i)bearer\s+[A-Za-z0-9._~+/-]{16,}").unwrap(), "contains a bearer token"),
            (regex::Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(), "looks like an AWS access key id"),
            (regex::Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(), "contains a private key"),
            (
                regex::Regex::new(r#"(?i)"(password|passwd|secret|token|api_?key)"\s*:\s*"[^"{]{3,}""#).unwrap(),
                "contains a credential-named JSON field",
            ),
        ]
    });
    if has_url_password(s) {
        return Some("contains a password in the URL");
    }
    res.iter().find(|(r, _)| r.is_match(s)).map(|(_, why)| *why)
}

/// Whether a URL field holds credential material by the importers' rule
/// ([`anvil_domain::secret::url_userinfo`], strict syntax): a userinfo that
/// is not empty or exactly variable references, or a template before the end
/// of the authority beside an `@` anywhere (ambiguous).
fn url_field_has_credential(url: &str) -> bool {
    use anvil_domain::secret::{TemplateSyntax, UrlUserinfo, is_plain_userinfo, url_userinfo};
    match url_userinfo(url, TemplateSyntax::Nunjucks) {
        UrlUserinfo::None => false,
        UrlUserinfo::Ambiguous => true,
        UrlUserinfo::Userinfo { start, at } => {
            let userinfo = &url[start..at];
            !userinfo.trim().is_empty() && !is_plain_userinfo(userinfo, TemplateSyntax::Nunjucks)
        }
    }
}

/// The query (and fragment) parameters of a URL field whose value is
/// literal and whose name is a credential name ([`sensitive_name`]) or a
/// template (it may resolve to one), as the KeyValue rule treats a `params`
/// entry. The query is what follows the first `?` before the first `#`, the
/// fragment what follows that `#`, and each is split on `&` only, as the
/// engine's redactor reads a URL, so a `?` or `#`-free value is checked
/// whole. A value is literal unless it is blank both form-decoded (`+` as a
/// space) and percent-decoded (`+` kept, as a request target and the
/// importers keep it), or, in a templated field (one the template resolver
/// resolves: `values` gives what its variables can supply, and a reference's
/// value is never read as part of the URL, see
/// [`credential_query_params_of`]), exactly one variable reference as the
/// resolver sees it, before
/// any decoding, that decoding leaves unchanged: escaped braces
/// (`%7B%7Bx%7D%7D`) are literal text, as the importers treat them. In a
/// field used as written (a gateway profile's `console_url`) every value is
/// literal and a name is only its decoded text. A name matches when its form
/// decoding or its percent decoding (as the redactor reads it) is a
/// credential name. A fragment is never sent, but it is part of the exported
/// text (`#access_token=…`). The URL is read both as stored and as a URL
/// parser reads it ([`parser_spelling`]), since a browser or HTTP client
/// gets the parsed one. Each parameter is described by [`param_label`], so
/// no text of the URL reaches the readable warning; each label once, in the
/// order they appear.
fn credential_query_params(url: &str, extra: &[String], values: Option<&TemplateValues>) -> Vec<&'static str> {
    let mut labels = Vec::new();
    for spelling in [Some(url.to_string()), parser_spelling(url, values.is_some())].into_iter().flatten() {
        for label in credential_query_params_of(&spelling, extra, values) {
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
    }
    labels
}

/// `url` as the WHATWG URL parser (`url::Url::parse`, and a browser) reads
/// it, when that differs from the stored text: ASCII tabs and line breaks
/// removed, and leading and trailing C0 controls and spaces trimmed. In a
/// `templated` field each `{{…}}` reference (as the resolver reads one in
/// the stored text) is kept as written: the resolver looks its name up
/// before the URL is parsed. The resolver has then already read every other
/// brace as literal text, so a brace outside those references is written
/// `%7B` or `%7D`, a literal brace to every later reading: removing a tab
/// never joins `{\t{name}}` into a reference the resolver did not see.
fn parser_spelling(url: &str, templated: bool) -> Option<String> {
    let line_break = |c: char| matches!(c, '\t' | '\n' | '\r');
    let trimmed = url.trim_matches(|c: char| c <= ' ');
    // The stored text in pieces, each a reference (kept as written) or not.
    let mut pieces = Vec::new();
    let mut rest = trimmed;
    while let Some(open) = rest.find("{{").filter(|_| templated) {
        let Some(close) = rest[open + 2..].find("}}").map(|c| open + 2 + c + 2) else { break };
        pieces.push((&rest[..open], false));
        pieces.push((&rest[open..close], true));
        rest = &rest[close..];
    }
    pieces.push((rest, false));
    if trimmed.len() == url.len() && !pieces.iter().any(|(text, reference)| !reference && text.contains(line_break)) {
        return None;
    }
    let mut parsed = String::with_capacity(url.len());
    for (text, reference) in pieces {
        if reference {
            parsed.push_str(text);
            continue;
        }
        for c in text.chars().filter(|c| !line_break(*c)) {
            match c {
                '{' if templated => parsed.push_str("%7B"),
                '}' if templated => parsed.push_str("%7D"),
                c => parsed.push(c),
            }
        }
    }
    Some(parsed)
}

/// A fixed description of a credential-named query parameter whose
/// (decoded) name is `name`: the standard name itself when it is exactly one
/// of the known credential names, so a readable warning still says which
/// one; otherwise a generic label, since a name matched by a fragment or by
/// the user's extra names, or a templated name, may itself carry credential
/// material.
fn param_label(name: &str) -> &'static str {
    use anvil_domain::credential_names::{
        ENGINE_SENSITIVE_HEADERS, ENGINE_SENSITIVE_NAME_PARTS, IMPORT_CREDENTIAL_EXACT, IMPORT_CREDENTIAL_HEADERS, IMPORT_CREDENTIAL_PARTS,
        OAUTH_SECRET_FORM_FIELDS,
    };
    const COMMON_QUERY_NAMES: &[&str] = &["access_token", "id_token", "auth_token", "api_token", "x-amz-signature", "x-amz-credential"];
    let n = name.trim().to_ascii_lowercase();
    [
        ENGINE_SENSITIVE_HEADERS,
        ENGINE_SENSITIVE_NAME_PARTS,
        IMPORT_CREDENTIAL_EXACT,
        IMPORT_CREDENTIAL_HEADERS,
        IMPORT_CREDENTIAL_PARTS,
        OAUTH_SECRET_FORM_FIELDS,
        COMMON_QUERY_NAMES,
    ]
    .into_iter()
    .flatten()
    .find(|known| **known == n)
    .copied()
    .unwrap_or(OTHER_PARAM)
}

/// The label of a credential-named parameter whose name is not shown.
const OTHER_PARAM: &str = "(another credential-named parameter, name not shown)";

/// [`credential_query_params`] for one spelling of the URL. In a templated
/// field (`values` given), the query, the fragment and each parameter are
/// read from the URL's literal text, with each reference's own text kept out
/// of that reading (its `?`, `#`, `&` and `=` read as `-`, so a reference
/// stays as literal or as plain as it was), since a template can supply
/// those characters only through its value. A template whose value may
/// hold one ([`TemplateValues::may_supply_syntax`]) can begin a query, a
/// fragment, a parameter or a value anywhere after it, so any literal text
/// after it (other than whitespace) may be a credential value: the URL then
/// counts a parameter whose name is not shown.
fn credential_query_params_of(url: &str, extra: &[String], values: Option<&TemplateValues>) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = Vec::new();
    let mut note = |label: &'static str| {
        if !names.contains(&label) {
            names.push(label);
        }
    };
    let read: std::borrow::Cow<'_, str> = match values {
        Some(values) if url.contains("{{") => {
            let (masked, text_after_syntax) = mask_references(url, values);
            if text_after_syntax {
                note(OTHER_PARAM);
            }
            std::borrow::Cow::Owned(masked)
        }
        _ => std::borrow::Cow::Borrowed(url),
    };
    let (base, fragment) = match read.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (read.as_ref(), None),
    };
    let query = base.split_once('?').map(|(_, q)| q);
    for pair in query.into_iter().chain(fragment).flat_map(|list| list.split('&')) {
        // Masking keeps every byte where it was, so the pair's own text is
        // at the same place in `url`: a value is classified from it (a
        // reference by the name the resolver looks up), the URL's syntax
        // from the masked reading.
        let at = pair.as_ptr() as usize - read.as_ptr() as usize;
        if let Some(label) = credential_pair(pair, &url[at..at + pair.len()], extra, values) {
            note(label);
        }
    }
    names
}

/// The characters through which a template's value can change how a URL's
/// literal text is read: where the query, the fragment, a parameter or a
/// value begins.
const URL_SYNTAX: [char; 4] = ['?', '#', '&', '='];

/// `url` with the `?`, `#`, `&` and `=` inside each `{{…}}` reference (as
/// the resolver reads one: the first `}}` closes it; an unterminated `{{` is
/// literal text) read as `-`, and whether the URL must be withheld: literal
/// text other than whitespace follows a reference that may supply URL
/// syntax, or a dynamic helper's own text (a `$randomFrom` choice, sent as
/// written) holds URL syntax. Linear.
fn mask_references(url: &str, values: &TemplateValues) -> (String, bool) {
    let mut out = String::with_capacity(url.len());
    let (mut armed, mut text_after) = (false, false);
    let mut rest = url;
    while let Some(open) = rest.find("{{") {
        let literal = &rest[..open];
        text_after |= armed && !literal.trim().is_empty();
        out.push_str(literal);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            rest = &rest[open..];
            break;
        };
        let expr = after[..close].trim();
        // A helper's own text is the URL's text: a `$randomFrom` choice
        // that holds URL syntax may carry a whole assignment of its own,
        // and after a reference that may supply URL syntax, any helper
        // given text of its own (a `$randomFrom` choice) may be a value.
        let helper_text = expr.strip_prefix('$').is_some_and(|h| h.trim().contains(char::is_whitespace));
        text_after |= (armed && helper_text) || (expr.starts_with('$') && expr.contains(URL_SYNTAX));
        armed |= values.may_supply_syntax(expr);
        out.push_str("{{");
        out.extend(after[..close].chars().map(|c| if URL_SYNTAX.contains(&c) { '-' } else { c }));
        out.push_str("}}");
        rest = &after[close + 2..];
    }
    text_after |= armed && !rest.trim().is_empty();
    out.push_str(rest);
    (out, text_after)
}

/// What the variables a bundle defines can put into a templated URL. A
/// reference can change how the URL's literal text is read only if its value
/// holds a `?`, `#`, `&` or `=`; this records which names may have such a
/// value. The sender resolves a name from one definition chosen by scope,
/// environment and order; the export does not repeat that choice but takes
/// every definition of the name anywhere in the graph, in any workspace,
/// environment or folder, enabled or not, under its name as stored and
/// trimmed, and follows each `{{alias}}` in it the same way, to any depth. A
/// name may supply URL syntax when one of its definitions holds one of those
/// characters (a `$randomFrom` choice that holds one included), or is a vault
/// secret whose value the export does not read, or refers to a name that
/// may; so may a response extraction's variable and a dataset's sensitive
/// column, which a run sets. A name with no definition here fails to resolve
/// when sent, so it supplies nothing. This over-approximates the sender, so a
/// URL may be withheld that would never carry a credential.
#[derive(Debug, Default)]
pub struct TemplateValues {
    /// The names the graph defines a variable of, as stored and trimmed.
    defined: HashSet<String>,
    /// The names that may supply URL syntax.
    syntax: HashSet<String>,
    /// No value is known: every variable may (a history record's URL, whose
    /// values at the time are not known).
    unknown: bool,
}

impl TemplateValues {
    /// The variables of `objects.json` as the export holds it, before
    /// anything is extracted: every object with a `name` and a `value` that
    /// is a sensitive value (`{"kind": "template", "value": …}`, or a vault
    /// secret), wherever it is; every response extraction's `variable`; and
    /// every dataset's `sensitive_columns`.
    pub fn of(v: &serde_json::Value) -> TemplateValues {
        let mut definitions: Vec<(&str, Option<&str>)> = Vec::new();
        let mut set_by_runs: Vec<&str> = Vec::new();
        collect_definitions(v, &mut definitions, &mut set_by_runs);
        fn mark(values: &mut TemplateValues, name: &str, queue: &mut Vec<String>) {
            for key in [name, name.trim()] {
                if values.syntax.insert(key.to_string()) {
                    queue.push(key.to_string());
                }
            }
        }
        let mut values = TemplateValues::default();
        // The names whose definitions refer to each name.
        let mut referred_by: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut queue: Vec<String> = Vec::new();
        for (name, _) in &definitions {
            values.defined.insert(name.to_string());
            values.defined.insert(name.trim().to_string());
        }
        for name in &set_by_runs {
            mark(&mut values, name, &mut queue);
        }
        for (name, value) in &definitions {
            let Some(text) = value else {
                mark(&mut values, name, &mut queue);
                continue;
            };
            if text.contains(URL_SYNTAX) {
                mark(&mut values, name, &mut queue);
            }
            for expr in references(text).filter(|e| !e.starts_with('$')) {
                referred_by.entry(expr).or_default().push(*name);
            }
        }
        while let Some(name) = queue.pop() {
            for referrer in referred_by.get(name.as_str()).into_iter().flatten() {
                mark(&mut values, referrer, &mut queue);
            }
        }
        values
    }

    /// No variable's value is known: every variable may supply URL syntax.
    pub fn unknown() -> TemplateValues {
        TemplateValues { defined: HashSet::new(), syntax: HashSet::new(), unknown: true }
    }

    /// Whether the reference `expr` (trimmed, as the resolver reads it) may
    /// expand to text that holds URL syntax: a dynamic helper whose own
    /// text holds one (only `$randomFrom` repeats its text), or a variable
    /// that may ([`TemplateValues`]).
    pub fn may_supply_syntax(&self, expr: &str) -> bool {
        match expr.strip_prefix('$') {
            Some(helper) => helper.contains(URL_SYNTAX),
            None => self.unknown || self.syntax.contains(expr),
        }
    }
}

/// The variables in `v` (see [`TemplateValues::of`]): each name with its
/// text, `None` for a value that is not text here (a vault secret); and
/// each name a run sets (a response extraction's variable, a dataset's
/// sensitive column).
fn collect_definitions<'v>(v: &'v serde_json::Value, out: &mut Vec<(&'v str, Option<&'v str>)>, extracted: &mut Vec<&'v str>) {
    match v {
        serde_json::Value::Object(map) => {
            if let (Some(serde_json::Value::String(name)), Some(value @ serde_json::Value::Object(sensitive))) =
                (map.get("name"), map.get("value"))
                && sensitive.contains_key("kind")
            {
                let text = (sensitive.get("kind").and_then(|k| k.as_str()) == Some("template"))
                    .then(|| value.get("value").and_then(|t| t.as_str()))
                    .flatten();
                out.push((name, text));
            }
            if let Some(serde_json::Value::String(name)) = map.get("variable") {
                extracted.push(name);
            }
            if let Some(serde_json::Value::Array(columns)) = map.get("sensitive_columns") {
                extracted.extend(columns.iter().filter_map(|c| c.as_str()));
            }
            map.values().for_each(|x| collect_definitions(x, out, extracted));
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_definitions(x, out, extracted)),
        _ => {}
    }
}

/// The expressions of the `{{…}}` references in `text`, trimmed, as the
/// resolver reads them (the first `}}` closes one).
fn references(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        let open = rest.find("{{")?;
        let after = &rest[open + 2..];
        let close = after.find("}}")?;
        rest = &after[close + 2..];
        Some(after[..close].trim())
    })
}

/// The label of `pair` (`name=value`) when it carries a literal value under a
/// credential name (see [`credential_query_params`]).
/// `pair` is the pair as the URL's syntax is read (in a templated field,
/// each reference's URL syntax masked), `original` the same bytes as
/// written, from which the value is classified.
fn credential_pair(pair: &str, original: &str, extra: &[String], values: Option<&TemplateValues>) -> Option<&'static str> {
    if pair.is_empty() {
        return None;
    }
    let (raw_name, raw_value) = match pair.find('=') {
        Some(eq) => (&pair[..eq], &original[eq + 1..]),
        None => (pair, ""),
    };
    if !value_is_literal(raw_value, values) {
        return None;
    }
    name_label(raw_name, extra, values.is_some())
}

/// Whether a parameter value carries literal text (see
/// [`credential_query_params`]): not blank (form- and percent-decoded) and,
/// in a `templated` field, not exactly one reference. (A redaction marker is
/// literal text here: only history the engine redacted carries one that
/// stands for a withheld value, [`history_url_has_credential`].)
///
/// Its cost is the run of whitespace and `%XX` escapes it begins with plus,
/// when that run ends at a `{{`, that template and the whitespace after it;
/// the whole value is decoded only when it holds nothing else.
fn value_is_literal(raw_value: &str, values: Option<&TemplateValues>) -> bool {
    let templated = values.is_some();
    let b = raw_value.as_bytes();
    // The leading run of whitespace and percent escapes.
    let mut lead = 0;
    while lead < b.len() {
        if b[lead] == b'%' && b.get(lead + 1).is_some_and(u8::is_ascii_hexdigit) && b.get(lead + 2).is_some_and(u8::is_ascii_hexdigit) {
            lead += 3;
        } else if let Some(c) = raw_value[lead..].chars().next().filter(|c| c.is_whitespace()) {
            lead += c.len_utf8();
        } else {
            break;
        }
    }
    if lead == b.len() {
        // Nothing but whitespace and escapes ('+' is not among them, so both
        // decodings agree): literal unless they decode to whitespace.
        return !percent_encoding::percent_decode_str(raw_value).decode_utf8_lossy().trim().is_empty();
    }
    // Something else follows: not blank. In a templated field, exactly one
    // reference (whitespace around it allowed) that decoding leaves as it
    // is carries nothing.
    if !templated || !raw_value[lead..].starts_with("{{") {
        return true;
    }
    let Some(close) = raw_value[lead + 2..].find("}}").map(|c| lead + 2 + c + 2) else { return true };
    if !raw_value[close..].chars().all(char::is_whitespace) {
        return true;
    }
    // Only the text around the reference is URL-decoded: the resolver reads
    // the reference as written (a `+` or `%20` in its name included) before
    // the URL is parsed.
    let around = format!("{}{}", &raw_value[..lead], &raw_value[close..]);
    if form_decoded(&around) != around {
        return true;
    }
    // A reference in the strictest syntax, or one to a variable the bundle
    // defines under any name the resolver looks up (`{{api-key}}`), with
    // nothing but whitespace around it.
    let expr = raw_value[lead + 2..close - 2].trim();
    let defined = raw_value[..lead].trim().is_empty() && !expr.starts_with('$') && values.is_some_and(|v| v.defined.contains(expr));
    !(is_pure_reference(raw_value) || defined)
}

/// The label of a parameter name that is a credential name, or, in a
/// `templated` field, holds a template (it may resolve to one).
fn name_label(raw_name: &str, extra: &[String], templated: bool) -> Option<&'static str> {
    if raw_name.is_empty() {
        return None;
    }
    let form = form_decoded(raw_name);
    let percent = percent_encoding::percent_decode_str(raw_name).decode_utf8_lossy();
    let name = if sensitive_name(&percent, extra) && !sensitive_name(&form, extra) { percent.into_owned() } else { form };
    if (templated && raw_name.contains("{{")) || sensitive_name(&name, extra) {
        Some(if raw_name.contains("{{") { OTHER_PARAM } else { param_label(&name) })
    } else {
        None
    }
}

/// An exported history record with every URL that carries a credential by
/// the export's rule withheld (a literal value under a credential-named
/// query or fragment parameter, or a userinfo), and how many URLs were; or
/// `None` when none does, so an unchanged record is never copied. A
/// structured URL field (`url`, any `*_url`, `proxy`, `endpoint`,
/// `location`) is judged whole, as written or with a template (a local
/// preparation failure stores the request's URL as written, which need not
/// be absolute), and becomes [`anvil_domain::secret::REDACTED`]; so does the
/// value of a header entry (`{"name": …, "value": …}`) that holds a URL
/// reference, which may be relative, carrying one: `Location`,
/// `Content-Location` and `Referer` judged whole, each `<…>` target and
/// `anchor` of a `Link` (a quoted one unescaped), and the URL of a
/// `Refresh` (each counted); so is the value of a diagnostic finding's URL
/// evidence (`{"key": …, "value": …}` under
/// [`anvil_domain::diagnostics::URL_EVIDENCE_KEYS`], which may be relative),
/// with each copy of it in that finding's other text. In any
/// other string each embedded `scheme://…` URL (up to whitespace, `"`, `<`
/// or `>`) is judged and replaced. The engine redacted the record when it
/// was stored, by its own (narrower) name rule and the redaction names of
/// that time; the export rule is applied again here, to records stored
/// before too. A structured URL field that still holds a template (a
/// request that failed before it was sent keeps its URL as written) is
/// withheld whatever it reads as: what its templates resolved to when it
/// was recorded is not known, and today's variables need not be those.
pub fn redact_history_record(record: &serde_json::Value, extra: &[String]) -> Option<(serde_json::Value, usize)> {
    let mut path = Vec::new();
    let mut edits = Vec::new();
    let context = HistoryContext { extra };
    let withheld = history_edits(record, None, &context, Copies::default(), &mut path, &mut edits);
    if edits.is_empty() {
        return None;
    }
    let mut copy = record.clone();
    for (path, text) in edits {
        let mut at = &mut copy;
        for step in &path {
            at = match step {
                Step::Key(k) => &mut at[k.as_str()],
                Step::Index(i) => &mut at[*i],
            };
        }
        *at = serde_json::Value::String(text);
    }
    Some((copy, withheld))
}

/// `record` without the digest of the request body as sent: a bundle does not
/// carry that body, only the request it came from.
pub fn without_body_digest(mut record: std::borrow::Cow<'_, serde_json::Value>) -> std::borrow::Cow<'_, serde_json::Value> {
    if record.pointer("/prepared/body_sha256").is_some()
        && let Some(prepared) = record.to_mut().get_mut("prepared").and_then(serde_json::Value::as_object_mut)
    {
        prepared.remove("body_sha256");
    }
    record
}

/// What [`history_edits`] judges a record by: the extra redaction names.
struct HistoryContext<'a> {
    extra: &'a [String],
}

/// The withheld URL evidence values of the diagnostic finding a part of a
/// history record is in, which its prose may quote, with one matcher built
/// for them per finding (a part with no finding of its own borrows its
/// parent's).
#[derive(Clone, Copy, Default)]
struct Copies<'c> {
    /// Whether the finding has any such value.
    any: bool,
    /// The values, when they have a matcher.
    patterns: &'c [String],
    /// Their matcher (all occurrences, overlapping ones too); `None` with
    /// values when they are past [`COPY_PATTERN_BYTES`] (then none is copied)
    /// or it could not be built, and then every string of the finding other
    /// than a typed field is withheld whole.
    matcher: Option<&'c aho_corasick::AhoCorasick>,
    /// The length of the shortest value.
    shortest: usize,
}

/// The most bytes of URL evidence values one finding's matcher is built
/// for: the matcher's temporary memory grows with them. A finding past it
/// gets no matcher ([`Copies::spans`]).
const COPY_PATTERN_BYTES: usize = 1 << 20;

/// The keys of a diagnostic finding whose values are typed (an enum, a
/// machine code or evidence key), which never quote evidence and are kept
/// as they are when a finding's prose is withheld whole.
const TYPED_FINDING_KEYS: [&str; 8] = ["code", "rule_id", "scope", "confidence", "severity", "source", "key", "owner"];

impl Copies<'_> {
    /// Where the copies occur in `text`, the value of member `key`, as
    /// spans: every occurrence of every copy, overlapping or not, so that
    /// neither a copy that is a prefix of another (a problem report's `type`
    /// and `instance` on one path) nor one that begins inside another and
    /// runs past it leaves part of either behind. A finding with no matcher
    /// (its values past [`COPY_PATTERN_BYTES`]), or a string with more
    /// occurrences than a few per byte, is withheld whole, other than a typed
    /// field ([`TYPED_FINDING_KEYS`]); a string shorter than every copy holds
    /// none. The spans kept are disjoint, so they take no more memory than
    /// the copies that fit in `text`.
    fn spans(&self, text: &str, key: Option<&str>, out: &mut Vec<(usize, usize)>) {
        if !self.any || text.len() < self.shortest {
            return;
        }
        let whole = |out: &mut Vec<(usize, usize)>| {
            if !key.is_some_and(|k| TYPED_FINDING_KEYS.contains(&k)) {
                out.push((0, text.len()));
            }
        };
        let Some(m) = self.matcher else { return whole(out) };
        // Occurrences come in order of their end: each is merged with the
        // ones it overlaps as it comes, so only disjoint spans are kept.
        let limit = 4 * text.len() + 64;
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (n, f) in m.find_overlapping_iter(text).enumerate() {
            if n == limit {
                return whole(out);
            }
            let (mut start, end) = (f.start(), f.end());
            while let Some(&(s, e)) = merged.last().filter(|(_, e)| start < *e) {
                start = start.min(s);
                debug_assert!(e <= end);
                merged.pop();
            }
            merged.push((start, end));
        }
        out.extend(merged);
    }
}

/// `text` with each span of `spans` (in any order, overlapping or not)
/// withheld: overlapping spans are withheld together, as one.
fn withhold_spans(text: &str, mut spans: Vec<(usize, usize)>) -> String {
    spans.sort_unstable();
    let mut out = String::new();
    let mut at = 0;
    let mut spans = spans.into_iter().peekable();
    while let Some((start, mut end)) = spans.next() {
        while let Some(&(_, next_end)) = spans.peek().filter(|(next, _)| *next < end) {
            end = end.max(next_end);
            spans.next();
        }
        out.push_str(&text[at..start.max(at)]);
        out.push_str(anvil_domain::secret::REDACTED);
        at = at.max(end);
    }
    out.push_str(&text[at..]);
    out
}

/// One step into a JSON value.
#[derive(Clone)]
enum Step {
    Key(String),
    Index(usize),
}

/// Whether the history URL `t` carries a credential by the export's rule.
/// A value the engine already withheld (exactly its redaction marker, as
/// written or percent-encoded, which the URL serializer may have done)
/// carries nothing: only here, in history the engine redacted, is the
/// marker taken as such. A scheme-relative reference (`//user:pass@host/…`)
/// begins with its authority; any other reference without a scheme begins
/// with one only where the field may hold a host without a scheme
/// (`schemeless_host`: a request URL as written, a URL evidence value),
/// not in a header's relative reference (`people@example.test/settings`
/// is a path).
fn history_url_has_credential(t: &str, extra: &[String], schemeless_host: bool) -> bool {
    let unmarked = without_redaction_markers(t);
    let t = unmarked.as_ref();
    let has_scheme = |u: &str| {
        let scheme = u.find("://").map_or("", |at| &u[..at]);
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    };
    let userinfo = |u: &str| {
        if joined_userinfo(u) {
            return true;
        }
        if u.starts_with("//") {
            url_field_has_credential(u) || url_field_has_credential(&format!("http:{u}"))
        } else if has_scheme(u) {
            url_field_has_credential(u)
        } else {
            schemeless_host && (url_field_has_credential(u) || url_field_has_credential(&format!("http://{u}")))
        }
    };
    userinfo(t)
        || parser_spelling(t, true).is_some_and(|p| userinfo(&p))
        || !credential_query_params(t, extra, None).is_empty()
        || !credential_query_params(t, extra, Some(&TemplateValues::unknown())).is_empty()
}

/// Whether `u`, read as the engine reads a redirect's `Location` (the URL
/// parser joins it to the request's URL, skipping extra `/` and `\` before
/// an http or https authority: `https:///user:pw@host`, `\\user:pw@host`,
/// or `https:user:pw@host` from an http request), has a userinfo. The
/// request's URL is not known here, so `u` is joined to an http and to an
/// https URL, and either reading counts. A reference that begins with three
/// or more of `/` and `\` is read from its authority too: that parser
/// refuses it, but a browser reads it so. A relative path
/// (`people@example.test/settings`) stays a path.
fn joined_userinfo(u: &str) -> bool {
    let has_userinfo = |j: url::Url| !j.username().is_empty() || j.password().is_some();
    let joined = ["http://base.invalid/", "https://base.invalid/"]
        .into_iter()
        .any(|base| url::Url::parse(base).ok().and_then(|b| b.join(u).ok()).is_some_and(has_userinfo));
    let after_slashes = u.trim_start_matches(['/', '\\']);
    joined || (u.len() - after_slashes.len() > 2 && url_field_has_credential(&format!("http://{after_slashes}")))
}

/// `t` with each redaction marker the engine may have written into a
/// history URL (as written, or percent-encoded in either case) taken out.
fn without_redaction_markers(t: &str) -> std::borrow::Cow<'_, str> {
    let marker = anvil_domain::secret::REDACTED;
    let encoded = percent_encoding::utf8_percent_encode(marker, percent_encoding::NON_ALPHANUMERIC).to_string();
    let forms = [marker.to_string(), encoded.clone(), encoded.to_ascii_lowercase()];
    if !forms.iter().any(|f| t.contains(f.as_str())) {
        return std::borrow::Cow::Borrowed(t);
    }
    let mut out = t.to_string();
    for f in &forms {
        out = out.replace(f.as_str(), "");
    }
    std::borrow::Cow::Owned(out)
}

/// How many URL references (relative or not) the header `name: value` of a
/// history record holds that carry a credential by the export's rule: the
/// whole value of a `Location`, `Content-Location` or `Referer`, each `<…>`
/// target and each `anchor` parameter of a `Link` (RFC 8288 §3.2), the URL
/// of a `Refresh` ([`refresh_url`]).
fn history_header_credentials(name: &str, value: &str, extra: &[String]) -> usize {
    use std::sync::LazyLock;
    // Each `<` begins a candidate target, which runs to the next `>` or
    // `<` (a URI reference holds neither): read without the quote state, a
    // `<` in a quoted parameter only adds a candidate, and a real target
    // after it is still read from its own `<`.
    static LINK: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"<([^<>]*)").unwrap());
    // Each `;anchor=` begins a candidate anchor, read on its own (also one
    // inside another parameter's quoted value, which only adds a
    // candidate), so a quoted parameter before a real anchor never takes
    // its start.
    static ANCHOR: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i);\s*anchor\s*=\s*").unwrap());
    let name = name.trim();
    let judged = |u: &str| usize::from(history_url_has_credential(u.trim(), extra, false));
    if ["location", "content-location", "referer"].iter().any(|h| name.eq_ignore_ascii_case(h)) {
        judged(value)
    } else if name.eq_ignore_ascii_case("link") {
        let targets: usize = LINK.captures_iter(value).map(|c| judged(&c[1])).sum();
        let anchors: usize = ANCHOR.find_iter(value).map(|m| judged(&anchor_value(&value[m.end()..]))).sum();
        targets + anchors
    } else if name.eq_ignore_ascii_case("refresh") {
        judged(refresh_url(value))
    } else {
        0
    }
}

/// The `anchor` value `rest` begins with: a quoted string as it means it (to
/// its closing quote, each quoted pair `\x` the character it escapes), or a
/// token up to `;`, `,` or whitespace. A quoted string ends at the first
/// unescaped quote, so reading every candidate takes one pass in all.
fn anchor_value(rest: &str) -> std::borrow::Cow<'_, str> {
    let Some(quoted) = rest.strip_prefix('"') else {
        let end = rest.find(|c: char| c == ';' || c == ',' || c.is_whitespace()).unwrap_or(rest.len());
        return std::borrow::Cow::Borrowed(&rest[..end]);
    };
    let mut out = String::new();
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => out.extend(chars.next()),
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

/// The URL of a `Refresh` value as the HTML Standard reads it: past the
/// delay and a `;` or `,`, an optional `url=`, then a URL that runs to the
/// end, or, when it opens with a quote, to that same quote (another kind
/// of quote is part of it).
fn refresh_url(value: &str) -> &str {
    let s = value.trim_start().trim_start_matches(|c: char| c.is_ascii_digit() || c == '.').trim_start();
    let s = s.strip_prefix([';', ',']).unwrap_or(s).trim_start();
    let s = match s.get(..3) {
        Some(u) if u.eq_ignore_ascii_case("url") && s[3..].trim_start().starts_with('=') => s[3..].trim_start()[1..].trim_start(),
        _ => s,
    };
    match s.chars().next() {
        Some(q @ ('\'' | '"')) => {
            let rest = &s[1..];
            rest.find(q).map_or(rest, |end| &rest[..end])
        }
        _ => s.trim_end(),
    }
}

/// The edits [`redact_history_record`] makes in `v`, the value of member
/// `key` at `path`, each the path of a string and its new text; returns how
/// many URLs they withhold. `copies` are the withheld URL evidence values of
/// the diagnostic finding `v` is in, which its prose (an explanation, a
/// remediation step) may quote: each copy is withheld too. A string's copies
/// and its URLs that carry a credential are both found in its original text
/// and withheld together, so withholding a copy never changes how a URL
/// around it is read.
fn history_edits(
    v: &serde_json::Value,
    key: Option<&str>,
    context: &HistoryContext<'_>,
    copies: Copies<'_>,
    path: &mut Vec<Step>,
    edits: &mut Vec<(Vec<Step>, String)>,
) -> usize {
    use std::sync::LazyLock;
    static URL: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?i)[a-z][a-z0-9+.\-]*://[^\s"<>]+"#).unwrap());
    /// The most URL starts after the first one run is judged from.
    const MAX_URL_STARTS: usize = 16;
    match v {
        serde_json::Value::String(text) => {
            let extra = context.extra;
            let url_field = key.is_some_and(|k| matches!(k, "url" | "proxy" | "endpoint" | "location") || k.ends_with("_url"));
            if url_field && (text.contains("{{") || history_url_has_credential(text, extra, true)) {
                edits.push((path.clone(), anvil_domain::secret::REDACTED.to_string()));
                return 1;
            }
            let mut spans = Vec::new();
            copies.spans(text, key, &mut spans);
            let mut withheld = 0;
            for url in URL.find_iter(text) {
                // A run may hold more than one URL (`…?q=1,https://…`): it is
                // judged from its own start and from each later URL start in
                // it, each to the run's end, so a later URL's query is never
                // read as an earlier one's value. Past a few starts the run
                // is withheld whole, so the scan stays linear.
                let run = url.as_str();
                let later: Vec<usize> = later_url_starts(run).take(MAX_URL_STARTS + 1).collect();
                if later.len() > MAX_URL_STARTS {
                    withheld += 1;
                    spans.push((url.start(), url.end()));
                    continue;
                }
                for at in std::iter::once(0).chain(later) {
                    if history_url_has_credential(&run[at..], extra, false) {
                        withheld += 1;
                        spans.push((url.start() + at, url.end()));
                    }
                }
            }
            if !spans.is_empty() {
                edits.push((path.clone(), withhold_spans(text, spans)));
            }
            withheld
        }
        serde_json::Value::Array(items) => {
            let mut withheld = 0;
            for (i, x) in items.iter().enumerate() {
                path.push(Step::Index(i));
                withheld += history_edits(x, key, context, copies, path, edits);
                path.pop();
            }
            withheld
        }
        serde_json::Value::Object(map) => {
            let extra = context.extra;
            // A diagnostic finding's URL evidence (`{"key": …, "value": …}`
            // under a key the engine reads as a URL, which may be relative)
            // is judged whole, and its copies in the finding's prose with it.
            let url_evidence = |e| withheld_url_evidence(e, extra);
            // A finding's own withheld evidence values (with any of a finding
            // it is in) get one matcher, built here; any other part borrows
            // its parent's.
            // Borrowed until they are known to fit the matcher's bound.
            let own: Vec<&str> = match map.get("evidence") {
                Some(serde_json::Value::Array(evidence)) => evidence.iter().filter_map(url_evidence).filter(|v| !v.is_empty()).collect(),
                _ => Vec::new(),
            };
            let (matcher, patterns);
            let copies = if own.is_empty() {
                copies
            } else {
                let shortest = own.iter().map(|v| v.len()).chain(copies.any.then_some(copies.shortest)).min().unwrap_or(0);
                let bytes = own.iter().map(|v| v.len()).chain(copies.patterns.iter().map(String::len)).fold(0usize, usize::saturating_add);
                if (copies.any && copies.matcher.is_none()) || bytes > COPY_PATTERN_BYTES {
                    Copies { any: true, patterns: &[], matcher: None, shortest }
                } else {
                    let mut all: Vec<String> = own.iter().map(|v| v.to_string()).collect();
                    all.extend(copies.patterns.iter().cloned());
                    matcher = aho_corasick::AhoCorasick::builder().match_kind(aho_corasick::MatchKind::Standard).build(&all).ok();
                    patterns = all;
                    Copies { any: true, patterns: &patterns, matcher: matcher.as_ref(), shortest }
                }
            };
            let header = match (map.get("name"), map.get("value")) {
                (Some(serde_json::Value::String(name)), Some(serde_json::Value::String(value))) => {
                    history_header_credentials(name, value, extra)
                }
                _ => usize::from(url_evidence(v).is_some()),
            };
            if header > 0 {
                path.push(Step::Key("value".into()));
                edits.push((path.clone(), anvil_domain::secret::REDACTED.to_string()));
                path.pop();
            }
            let mut withheld = header;
            for (k, x) in map {
                // A header or evidence value withheld whole is not read again.
                if header > 0 && k == "value" {
                    continue;
                }
                path.push(Step::Key(k.clone()));
                withheld += history_edits(x, Some(k.as_str()), context, copies, path, edits);
                path.pop();
            }
            withheld
        }
        _ => 0,
    }
}

/// Where each URL after the first begins in `run`, a URL up to whitespace,
/// `"`, `<` or `>` that may hold more (`…?q=1,https://…`): at each later
/// `://`, the scheme before it (letters, digits, `+`, `.` and `-` from its
/// first letter). Each scheme is read back only to the previous `://`'s
/// `:` or `/`, so finding them all takes one pass.
fn later_url_starts(run: &str) -> impl Iterator<Item = usize> + '_ {
    let scheme_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-');
    let bytes = run.as_bytes();
    run.match_indices("://").skip(1).filter_map(move |(colon, _)| {
        let mut start = colon;
        while start > 0 && scheme_char(bytes[start - 1]) {
            start -= 1;
        }
        (start..colon).find(|&i| bytes[i].is_ascii_alphabetic())
    })
}

/// The value of a diagnostic finding's URL evidence item `e`
/// (`{"key": …, "value": …}` under a key the engine reads as a URL, which
/// may be relative) when it carries a credential by the export's rule.
fn withheld_url_evidence<'v>(e: &'v serde_json::Value, extra: &[String]) -> Option<&'v str> {
    match (e.get("key"), e.get("value")) {
        (Some(serde_json::Value::String(k)), Some(serde_json::Value::String(value)))
            if anvil_domain::diagnostics::URL_EVIDENCE_KEYS.contains(&k.as_str())
                && history_url_has_credential(value.trim(), extra, true) =>
        {
            Some(value)
        }
        _ => None,
    }
}

/// `s` decoded as one `application/x-www-form-urlencoded` component, whole:
/// each `+` a space and each `%XX` its byte (an `&` or `=` in it, such as
/// one inside a template, is part of it).
fn form_decoded(s: &str) -> String {
    percent_encoding::percent_decode_str(&s.replace('+', " ")).decode_utf8_lossy().into_owned()
}

/// Whether free text `s` holds a URL with credentials: at every `://`
/// (whose scheme may end in a reference, `{{scheme}}://`), any `@` before the
/// end of the text or (until a `{{` has been seen, since a spaced reference
/// or an expression may hold it) the next whitespace, unless the text before
/// that `@` is exactly variable references
/// ([`anvil_domain::secret::is_plain_userinfo`], Insomnia's strict syntax).
/// Quotes and an embedded `://` neither end nor restart the scan (a literal
/// user name may hold an apostrophe, and a password expression a `://`), and
/// `/`, `?` and `#` do not stop it, so an `@` in a path or query is flagged
/// too: over-warning is preferred to missing a credential. A URL whose whole
/// authority is one reference (`https://{{host}}/x?email=a@b`) is skipped.
///
/// Linear: a prefix holding an `@` is never plain, so a second `@` is
/// flagged without checking, and a scan that flags nothing covers every
/// later `://` it passed (their scans would end at the same place and see
/// no `@` it did not), so the search resumes where it ended.
fn has_url_password(s: &str) -> bool {
    use anvil_domain::secret::{TemplateSyntax, authority_is_one_reference, is_plain_userinfo};
    let mut from = 0;
    while let Some(found) = s[from..].find("://") {
        let start = from + found;
        from = start + 3;
        if !s[..start].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '}') {
            continue;
        }
        let rest = &s[from..];
        if authority_is_one_reference(rest) {
            continue;
        }
        let bytes = rest.as_bytes();
        let mut seen_template = false;
        let mut first_at = None;
        let mut end = bytes.len();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i..].starts_with(b"{{") {
                seen_template = true;
                i += 2;
                continue;
            }
            let c = bytes[i];
            if !seen_template && c.is_ascii_whitespace() {
                end = i;
                break;
            }
            if c == b'@' {
                if first_at.is_some() {
                    return true;
                }
                first_at = Some(i);
            }
            i += 1;
        }
        if first_at.is_some_and(|at| !is_plain_userinfo(&rest[..at], TemplateSyntax::Nunjucks)) {
            return true;
        }
        from += end;
    }
    false
}

pub struct Sanitized {
    pub extracted: Vec<Extracted>,
    pub warnings: Vec<ContentWarning>,
    /// Names a new placeholder must not take: the graph's variable names and
    /// `{{references}}`, and the placeholders already allocated.
    reserved: HashSet<String>,
    /// The placeholder allocated for each (base name, value).
    by_value: HashMap<(String, String), String>,
    /// The next numeric suffix to try for each base name.
    next: HashMap<String, usize>,
    /// What each variable the graph defines can put into a templated URL.
    values: TemplateValues,
}

impl Sanitized {
    /// A placeholder name for `value` under `hint`: the same name for the
    /// same value (one variable fills them all), another (`_2`, `_3`, ...)
    /// for a different value, so a share-safely recipient can supply each,
    /// and never a name the graph already uses for a variable or reference.
    fn placeholder_for(&mut self, hint: &str, value: &str) -> String {
        let base = placeholder_name(hint);
        let key = (base, value.to_string());
        if let Some(name) = self.by_value.get(&key) {
            return name.clone();
        }
        let base = &key.0;
        let mut n = self.next.get(base).copied().unwrap_or(1);
        let name = loop {
            let candidate = if n == 1 { base.clone() } else { format!("{base}_{n}") };
            n += 1;
            if self.reserved.insert(candidate.clone()) {
                break candidate;
            }
        };
        self.next.insert(base.clone(), n);
        self.by_value.insert(key, name.clone());
        name
    }
}

/// The names `v` already uses: every variable's name, every response
/// extraction's variable, every sensitive dataset column, and every
/// `{{name}}` reference (as the resolver reads it: the first `}}` closes
/// it). A dataset's other columns live only in its attachment and are not
/// seen here.
fn used_names(v: &serde_json::Value, out: &mut HashSet<String>) {
    match v {
        serde_json::Value::Object(map) => {
            if map.contains_key("secret")
                && let Some(n) = map.get("name").and_then(|n| n.as_str())
            {
                out.insert(n.trim().to_string());
            }
            if let Some(n) = map.get("variable").and_then(|n| n.as_str()) {
                out.insert(n.trim().to_string());
            }
            if let Some(columns) = map.get("sensitive_columns").and_then(|c| c.as_array()) {
                out.extend(columns.iter().filter_map(|c| c.as_str()).map(|c| c.trim().to_string()));
            }
            for child in map.values() {
                used_names(child, out);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| used_names(x, out)),
        serde_json::Value::String(text) => {
            let mut rest = text.as_str();
            while let Some(open) = rest.find("{{") {
                let after = &rest[open + 2..];
                let Some(close) = after.find("}}") else { break };
                out.insert(after[..close].trim().to_string());
                rest = &after[close + 2..];
            }
        }
        _ => {}
    }
}

/// Walk `objects.json` and replace sensitive literals in place. `extra` is
/// the user's extra redaction names (`AppSettings::redaction_names`), always
/// treated as credential names.
pub fn sanitize(v: &mut serde_json::Value, extra: &[String]) -> Sanitized {
    let mut reserved = HashSet::new();
    used_names(v, &mut reserved);
    let values = TemplateValues::of(v);
    let mut s = Sanitized { extracted: vec![], warnings: vec![], reserved, by_value: HashMap::new(), next: HashMap::new(), values };
    walk(v, String::new(), "", extra, &mut s);
    s
}

fn walk(v: &mut serde_json::Value, ptr: String, key: &str, extra: &[String], s: &mut Sanitized) {
    match v {
        serde_json::Value::Object(map) => {
            // Basic auth whose password is empty carries its credential in the
            // user name (a URL's `https://<token>@host/`): a literal user name
            // is extracted like a secret field.
            let token_user = map.get("type").and_then(|t| t.as_str()) == Some("basic")
                && map.get("password").and_then(|p| p.get("value")).and_then(|v| v.as_str()).is_some_and(|v| v.trim().is_empty())
                && map.get("username").and_then(|u| u.as_str()).is_some_and(|u| !is_pure_reference(u));
            if token_user {
                let user = map["username"].as_str().unwrap_or("").to_string();
                let ph = s.placeholder_for("username", &user);
                s.extracted.push(Extracted { pointer: format!("{ptr}/username"), placeholder: ph.clone(), value: user });
                map.insert("username".into(), serde_json::Value::String(format!("{{{{{ph}}}}}")));
            }
            // SensitiveValue::Template  => {"kind":"template","value": "..."}
            let is_template = map.get("kind").and_then(|k| k.as_str()) == Some("template")
                && map.len() == 2
                && map.get("value").map(|x| x.is_string()).unwrap_or(false);
            if is_template {
                let val = map["value"].as_str().unwrap_or("").to_string();
                // TLS and proxy profile secrets (a proxy password, a PKCS#12
                // password, a key or bundle) are used as written, never
                // resolved: reference-shaped text there is the literal.
                let verbatim = ptr.starts_with("/proxy_profiles/") || ptr.starts_with("/tls_profiles/");
                let literal = if verbatim { !val.is_empty() } else { !is_pure_reference(&val) };
                if literal {
                    let ph = s.placeholder_for(key, &val);
                    s.extracted.push(Extracted { pointer: format!("{ptr}/value"), placeholder: ph.clone(), value: val });
                    map.insert("value".into(), serde_json::Value::String(format!("{{{{{ph}}}}}")));
                }
                return;
            }
            // Variable => {"name", "value": SensitiveValue, "secret": bool, ...}
            let is_variable =
                map.contains_key("name") && map.contains_key("secret") && map.get("value").map(|x| x.is_object()).unwrap_or(false);
            if is_variable {
                let secret = map.get("secret").and_then(|b| b.as_bool()).unwrap_or(false);
                let name = map.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
                if let Some(val) = map.get_mut("value") {
                    let is_tpl = val.get("kind").and_then(|k| k.as_str()) == Some("template");
                    let text = val.get("value").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    if secret && is_tpl && !is_pure_reference(&text) {
                        s.extracted.push(Extracted { pointer: format!("{ptr}/value/value"), placeholder: String::new(), value: text });
                        val["value"] = serde_json::Value::String(String::new());
                    } else if !secret
                        && is_tpl
                        && (sensitive_name(&name, extra)
                            || looks_like_credential(&text).is_some()
                            || json_text_has_credential_member(&text, extra))
                        && !text.is_empty()
                        && !is_pure_reference(&text)
                    {
                        s.warnings.push(ContentWarning {
                            pointer: ptr.clone(),
                            reason: format!("variable '{name}' looks sensitive but is not marked secret; it is exported as-is"),
                        });
                    }
                }
                return;
            }
            // KeyValue => {"name": .., "value": "<string>", "enabled": ..}
            let is_kv = map.contains_key("name") && map.get("value").map(|x| x.is_string()).unwrap_or(false) && map.contains_key("enabled");
            if is_kv {
                let name = map.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
                let flagged = map.get("sensitive").and_then(|b| b.as_bool()).unwrap_or(false);
                let val = map["value"].as_str().unwrap_or("").to_string();
                // A templated name may resolve to a credential name in some
                // scope: its literal value is extracted too.
                let templated = name.contains("{{");
                // Fields used as written, never resolved: an HBONE proxy
                // profile's extra headers and a header or trailer
                // assertion's expected value. Text shaped like a reference
                // there is the literal itself.
                let verbatim = key == "extra_headers" || map.contains_key("comparison");
                let literal = if verbatim { !val.trim().is_empty() } else { !is_pure_reference(&val) };
                if (flagged || templated || sensitive_name(&name, extra)) && literal {
                    let ph = s.placeholder_for(&name, &val);
                    s.extracted.push(Extracted { pointer: format!("{ptr}/value"), placeholder: ph.clone(), value: val });
                    map.insert("value".into(), serde_json::Value::String(format!("{{{{{ph}}}}}")));
                } else if let Some(why) = looks_like_credential(&val) {
                    s.warnings.push(ContentWarning { pointer: ptr.clone(), reason: format!("'{name}' {why}") });
                }
                return;
            }
            extract_form_text(map, &ptr, extra, s);
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                let child_ptr = format!("{ptr}/{}", escape_ptr(&k));
                // A URL whose userinfo is not exactly references, or whose
                // authority mixes a template with an `@` (the importers'
                // rule, which quarantines such a URL or keeps it as written
                // under include_credentials), is extracted whole: no part of
                // it can be trusted to be free of a credential.
                // An OAuth endpoint (`token_url`, `authorization_url`) or any
                // other `*_url` field gets the same rule.
                // So is one whose query carries a literal value under a
                // credential name (`?api_key=…`, `?access_token=…`), as a
                // `params` entry of that name would be extracted.
                let url_text = map.get(&k).and_then(|x| x.as_str()).filter(|_| k == "url" || k.ends_with("_url"));
                let userinfo = url_text
                    .is_some_and(|t| url_field_has_credential(t) || parser_spelling(t, true).is_some_and(|p| url_field_has_credential(&p)));
                // The request URL, OAuth endpoints and a MASQUE proxy are
                // resolved as templates; any other `*_url` (a gateway
                // profile's `console_url`) is used as written.
                let templated = matches!(k.as_str(), "url" | "token_url" | "authorization_url" | "proxy_url");
                let values = templated.then_some(&s.values);
                let query = url_text.map(|t| credential_query_params(t, extra, values)).unwrap_or_default();
                if let Some(text) = url_text.filter(|_| userinfo || !query.is_empty()) {
                    let text = text.to_string();
                    let ph = s.placeholder_for(&k, &text);
                    let mut reasons = Vec::new();
                    if userinfo {
                        reasons.push("contains a password in the URL (or a template beside an '@' in its authority)".to_string());
                    }
                    if !query.is_empty() {
                        let quoted: Vec<String> =
                            query.iter().map(|n| if *n == OTHER_PARAM { n.to_string() } else { format!("'{n}'") }).collect();
                        let noun = if quoted.len() == 1 { "parameter" } else { "parameters" };
                        reasons.push(format!("carries a literal value in the credential-named query {noun} {}", quoted.join(", ")));
                    }
                    let what = reasons.join(" and ");
                    // Opening any bundle removes a gateway profile's
                    // diagnostic reference lookup, this URL with it.
                    let after = if child_ptr.starts_with("/integrations/") && child_ptr.contains("/detail/") {
                        "an import removes the gateway profile's diagnostic reference lookup, this URL with it; configure the lookup again on the target"
                    } else {
                        "restored by an encrypted-transfer import; a share-safely recipient must re-enter it"
                    };
                    s.warnings.push(ContentWarning {
                        pointer: child_ptr.clone(),
                        reason: format!("{k} {what}; the whole URL is exported as {{{{{ph}}}}}, {after}"),
                    });
                    s.extracted.push(Extracted { pointer: child_ptr, placeholder: ph.clone(), value: text });
                    map.insert(k, serde_json::Value::String(format!("{{{{{ph}}}}}")));
                    continue;
                }
                // Free-text fields are scanned, not modified.
                if let Some(serde_json::Value::String(text)) = map.get(&k) {
                    if matches!(k.as_str(), "text" | "url" | "query" | "envelope" | "variables" | "extra_json")
                        && let Some(why) = looks_like_credential(text)
                    {
                        s.warnings
                            .push(ContentWarning { pointer: child_ptr.clone(), reason: format!("{k} {why}; {FREE_TEXT_REMEDIATION}") });
                    }
                    continue;
                }
                if let Some(child) = map.get_mut(&k) {
                    walk(child, child_ptr, &k, extra, s);
                }
            }
        }
        serde_json::Value::Array(a) => {
            for (i, x) in a.iter_mut().enumerate() {
                walk(x, format!("{ptr}/{i}"), key, extra, s);
            }
        }
        _ => {}
    }
}

/// Where a request spec holds the text of a raw body.
const BODY_TEXT: &str = "/body/text";

/// Replace the literal value of each credential-named pair in the raw body
/// of the request spec `spec` when it is URL-encoded form text, by the body's
/// own media type or a `Content-Type` header. The names are judged now, so a
/// redaction name added after the text was stored counts. Pairs are read as
/// those of a URL's query are ([`credential_pair`]); every other byte stays.
/// A value is taken out as written, still encoded, and is recorded once per
/// placeholder.
fn extract_form_text(spec: &mut serde_json::Map<String, serde_json::Value>, ptr: &str, extra: &[String], s: &mut Sanitized) {
    let is_form = |media_type: Option<&serde_json::Value>| {
        media_type
            .and_then(|m| m.as_str())
            .and_then(|m| m.split(';').next())
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
    };
    let form_header = spec.get("headers").and_then(|h| h.as_array()).is_some_and(|headers| {
        headers.iter().any(|h| {
            h.get("name").and_then(|n| n.as_str()).is_some_and(|n| n.trim().eq_ignore_ascii_case("content-type")) && is_form(h.get("value"))
        })
    });
    let Some(body) = spec.get_mut("body").filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("raw")) else { return };
    if !form_header && !is_form(body.get("content_type")) {
        return;
    }
    let Some(serde_json::Value::String(text)) = body.get_mut("text") else { return };
    let (read, _) = mask_references(text, &s.values);
    let mut out = String::with_capacity(text.len());
    let mut recorded: HashSet<String> = HashSet::new();
    let mut at = 0;
    for (n, pair) in read.split('&').enumerate() {
        if n > 0 {
            out.push('&');
        }
        // Masking keeps every byte where it was.
        let original = &text[at..at + pair.len()];
        at += pair.len() + 1;
        let credential = credential_pair(pair, original, extra, Some(&s.values)).is_some();
        let Some(eq) = pair.find('=').filter(|_| credential) else {
            out.push_str(original);
            continue;
        };
        let value = &original[eq + 1..];
        let ph = s.placeholder_for(&form_decoded(&original[..eq]), value);
        out.push_str(&original[..=eq]);
        out.push_str(&placeholder_text(&ph));
        if recorded.insert(ph.clone()) {
            s.extracted.push(Extracted { pointer: format!("{ptr}{BODY_TEXT}"), placeholder: ph, value: value.to_string() });
        }
    }
    if !recorded.is_empty() {
        *text = out;
    }
}

/// The form text [`extract_form_text`] wrote, with the values of `extracted`
/// back in place. `None` when a placeholder is listed twice or is not the
/// whole value of any pair.
fn restore_form_text(text: &str, extracted: &[Extracted]) -> Option<String> {
    let values: HashMap<String, &str> = extracted.iter().map(|e| (placeholder_text(&e.placeholder), e.value.as_str())).collect();
    if values.len() != extracted.len() || values.contains_key("") {
        return None;
    }
    let mut used: HashSet<&str> = HashSet::new();
    let mut out = String::with_capacity(text.len());
    for (n, pair) in text.split('&').enumerate() {
        if n > 0 {
            out.push('&');
        }
        match pair.rsplit_once('=').and_then(|(name, held)| Some((name, held, values.get(held)?))) {
            Some((name, held, value)) => {
                used.insert(held);
                out.push_str(name);
                out.push('=');
                out.push_str(value);
            }
            None => out.push_str(pair),
        }
    }
    (used.len() == values.len()).then_some(out)
}

/// What a free-text credential warning advises. Free text is never
/// extracted, so it stays readable in every bundle mode: encrypted transfer
/// seals only the vault (secrets and extracted values), not the objects.
const FREE_TEXT_REMEDIATION: &str = "it is exported as written and stays readable in share-safely and encrypted-transfer \
     bundles alike (encrypted transfer seals only vault secrets and extracted fields) — remove it, or move it into a secret \
     variable or a sensitive header/parameter; only a full backup encrypts it";

/// Text [`sanitize`] writes in place of an extracted value: `{{placeholder}}`,
/// or an empty string for a secret variable.
fn placeholder_text(placeholder: &str) -> String {
    if placeholder.is_empty() { String::new() } else { format!("{{{{{placeholder}}}}}") }
}

/// Put extracted values back (after decrypting an encrypted bundle).
///
/// Each value goes back only to the exact pointer it was taken from, and
/// only while that field still holds the text [`sanitize`] wrote there. A
/// pointer that is missing, or whose field holds anything else (as a field
/// already restored by an earlier value usually does), refuses the whole
/// restore and leaves `v` unchanged. A raw body's form text may hold several,
/// each as the whole value of a pair ([`extract_form_text`]).
pub fn restore(v: &mut serde_json::Value, extracted: &[Extracted]) -> Result<(), String> {
    let mut restored = v.clone();
    for field in extracted.chunk_by(|a, b| a.pointer == b.pointer) {
        let pointer = &field[0].pointer;
        let Some(held) = restored.pointer_mut(pointer) else {
            return Err(format!("encrypted vault refers to {pointer} which does not exist in the bundle"));
        };
        let value = match (held.as_str(), field) {
            (Some(text), [e]) if text == placeholder_text(&e.placeholder) => Some(e.value.clone()),
            (Some(text), _) if pointer.ends_with(BODY_TEXT) => restore_form_text(text, field),
            _ => None,
        };
        let Some(value) = value else {
            return Err(format!("encrypted vault refers to {pointer}, which does not hold its placeholder"));
        };
        *held = serde_json::Value::String(value);
    }
    *v = restored;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Form text loses only the values under names that are credential names
    /// now; every other byte stays, and a restore gives the exact text.
    #[test]
    fn form_text_is_extracted_pair_by_pair_and_restored_exactly() {
        let text = "mail=a@b.example&&flag&x%2Dtenant=%6cit+1&code=lit-2&code=lit-3&otp=lit-2&otp={{t}}&otp=&a==lit-4&pin=lit=5&pin={{a&b}}lit-6&e=%e9";
        let raw = |content_type: &str| serde_json::json!({"type": "raw", "text": text, "content_type": content_type});
        let form = "Application/x-www-form-urlencoded; charset=iso-8859-1";
        let header = |value: &str| serde_json::json!([{"name": "content-type", "value": value, "enabled": true}]);
        let mut v = serde_json::json!({"requests": [
            {"spec": {"headers": [], "body": raw(form)}},
            {"spec": {"headers": header(form), "body": raw("text/plain")}},
            {"spec": {"headers": [], "body": raw("text/plain")}},
        ]});
        let original = v.clone();
        let s = sanitize(&mut v, &["X-Tenant".to_string()]);
        let expected = "mail=a@b.example&&flag&x%2Dtenant={{secret_x_tenant}}&code={{secret_code}}&code={{secret_code_2}}&otp={{secret_otp}}\
                        &otp={{t}}&otp=&a==lit-4&pin={{secret_pin}}&pin={{secret_pin_2}}&e=%e9";
        assert_eq!(v["requests"][0]["spec"]["body"]["text"], expected);
        assert_eq!(v["requests"][1]["spec"]["body"]["text"], expected, "by its header");
        assert_eq!(v["requests"][2], original["requests"][2], "other text is not read as a form");
        assert_eq!(s.extracted[0].value, "%6cit+1", "as written");
        let mut restored = v.clone();
        restore(&mut restored, &s.extracted).unwrap();
        assert_eq!(restored, original);

        // Not a placeholder the text holds as a value, or one listed twice.
        let one =
            |placeholder: &str| Extracted { pointer: s.extracted[0].pointer.clone(), placeholder: placeholder.into(), value: "x".into() };
        for refused in [vec![one("other")], vec![one("")], vec![one("secret_code"), one("secret_code")]] {
            let mut held = v.clone();
            assert!(restore(&mut held, &refused).is_err(), "{refused:?}");
            assert_eq!(held, v);
        }
    }

    #[test]
    fn replaces_literals_keeps_references_and_restores() {
        let mut v = serde_json::json!({
            "requests": [{
                "spec": {
                    "auth": {"type": "basic", "username": "bob", "password": {"kind": "template", "value": "hunter2"}},
                    "headers": [
                        {"name": "X-API-Key", "value": "k-123", "enabled": true},
                        {"name": "Authorization", "value": "{{token}}", "enabled": true},
                        {"name": "Accept", "value": "application/json", "enabled": true}
                    ]
                }
            }],
            "environments": [{"variables": [
                {"name": "host", "value": {"kind": "template", "value": "api.example.com"}, "secret": false, "enabled": true},
                {"name": "db_pw", "value": {"kind": "template", "value": "s3cr3t"}, "secret": true, "enabled": true}
            ]}]
        });
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let text = v.to_string();
        for leaked in ["hunter2", "k-123", "s3cr3t"] {
            assert!(!text.contains(leaked), "{leaked} leaked");
        }
        assert!(text.contains("{{token}}"), "pure references stay");
        assert!(text.contains("api.example.com"), "non-secret variables stay");
        assert_eq!(s.extracted.len(), 3);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    #[test]
    fn credential_query_parameters_decide_a_url_field() {
        // Every variable these URLs name has a value that supplies no URL
        // syntax: a reference's value never begins a query or a parameter.
        let plain = TemplateValues::default();
        let names = |url: &str| credential_query_params(url, &["x-tenant".to_string(), "x+key".to_string()], Some(&plain));
        assert_eq!(names("https://a.example/x?access_token=t1&api_key=k1&page=2"), ["access_token", "api_key"]);
        assert_eq!(names("https://a.example/x?api%5Fkey=k1&api_key=k2"), ["api_key"], "decoded, each once");
        assert_eq!(names("https://a.example/x?q=1#access_token=t1"), ["access_token"], "a fragment is exported text too");
        // A name that is not exactly a known credential name is not shown: it
        // may hold credential material itself.
        assert_eq!(names("https://a.example/x?x-tenant=t1"), [OTHER_PARAM], "extra redaction names");
        assert_eq!(names("https://a.example/x?{{name}}=v1"), [OTHER_PARAM], "a templated name may resolve to one");
        assert_eq!(names("https://a.example/x?apikey_S3CR3T=S3CR3T&Api_Key=k1"), [OTHER_PARAM, "api_key"]);
        // A URL parser drops tabs and line breaks, so a browser or client
        // reads the name they interrupt: the parsed spelling is checked too.
        assert_eq!(names("https://a.example/x?pass\tword=k1"), ["password"]);
        assert_eq!(names("https://a.example/x?sec\r\nret=k1#x"), ["secret"]);
        assert_eq!(credential_query_params("https://console.example/x?pass\nwd=k1", &[], None), ["passwd"]);
        // Removing a tab never makes a reference the resolver did not see:
        // `{\t{k1}}` is sent as the literal text `{{k1}}`, under the name a
        // parser reads.
        assert_eq!(names("https://a.example/x?pass\tword={\t{k1}}"), ["password"]);
        assert_eq!(names("https://a.example/x?pass\tword={{k1}\n}"), ["password"]);
        assert_eq!(names("https://a.example/x?pass\tword={\t{{key}}"), ["password"]);
        assert!(names("https://a.example/x?pass\tword={{key}}").is_empty(), "a reference is kept as written");
        // So in a userinfo, which only the parsed spelling has here.
        let split = "https:/\t/{\t{pw}}@a.example/{{p}}";
        assert!(!url_field_has_credential(split));
        assert_eq!(parser_spelling(split, true).as_deref(), Some("https://%7B%7Bpw%7D%7D@a.example/{{p}}"));
        assert!(url_field_has_credential("https://%7B%7Bpw%7D%7D@a.example/") && !url_field_has_credential("https://{{pw}}@a.example/"));
        assert_eq!(parser_spelling("https://a.example/{x}\t", false).as_deref(), Some("https://a.example/{x}"));
        // Escaped braces are literal text to the resolver: a credential.
        assert_eq!(names("https://a.example/x?api_key=%7B%7Bkey%7D%7D"), ["api_key"]);
        assert_eq!(names("https://a.example/x?api_key={{key}}%20"), ["api_key"]);
        // A `?` or a `#`-free value is checked whole.
        assert_eq!(names("https://a.example/x?api_key={{key}}?k-123"), ["api_key"]);
        assert_eq!(names("https://a.example/x?q=1#access_token={{t}}?k-123"), ["access_token"]);
        assert_eq!(names("https://a.example/x?state=?&api_key=k-1"), ["api_key"]);
        // A `+` in a name is a space to a form decoder and a `+` to the
        // redactor: either spelling matches.
        assert_eq!(names("https://a.example/x?x+key=k-1"), [OTHER_PARAM]);
        // In a request URL the query and its parameters are read from the
        // literal text: a reference's own `?`, `&`, `#` or `=` is not one.
        assert_eq!(names("{{base}}?api_key=k1"), ["api_key"]);
        assert_eq!(names("https://{{host}}/x?q={{v}}&pwd=k1"), ["pwd"]);
        assert!(names("{{base}}&api_key=k1").is_empty(), "with no `?`, `&api_key=` is part of the path");
        assert!(names("https://a.example/x?page={{p}}api_key=k1").is_empty(), "`p` supplies no `&`: one value of `page`");
        assert!(names("https://a.example/x?page=1&{{auth}}k1").is_empty(), "`auth` supplies no `=`: a name without a value");
        assert_eq!(mask_references("x?q={{a?b=c}}&p#{{ k&#}}", &plain).0, "x?q={{a-b-c}}&p#{{ k--}}");
        assert_eq!(names("https://a.example/x?{{a#b}}=k1"), [OTHER_PARAM], "a templated name may resolve to one");
        assert_eq!(names("https://a.example/x?page=1&{{name}}=k1#x"), [OTHER_PARAM]);
        assert!(names("https://a.example/x?{{name}}={{v}}&q=2").is_empty());
        assert!(names("https://a.example/x?api_key={{k}}#frag").is_empty());
        for url in [
            "https://a.example/x?{{auth}}&page=2",
            "https://a.example/x?{{auth}}{{more}}",
            "https://a.example/x?file={{name}}.png",
            "https://a.example/files/{{name}}.png",
            "{{base}}users",
            "https://{{sub}}.example.com",
            "https://api.example.test/items&token=summary?page={{page}}",
            "https://api.example.test/items&token=summary#{{f}}",
            "https://{{host}}/oauth/token?grant_type=client_credentials&client_id={{id}}",
            "{{base}}?page=2",
            "{{auth_url}}?response_type=code&client_id={{id}}&scope=openid",
            "{{base}}/items/{{id}}?expand=owner&api_key={{key}}",
            "https://a.example/x?api_key={{key}}#api_key={{key}}",
        ] {
            assert!(names(url).is_empty(), "{url}: {:?}", names(url));
        }
        // A reference whose value may supply URL syntax makes any literal
        // text after it a possible value.
        let unknown = TemplateValues {
            defined: HashSet::new(),
            syntax: ["base", "auth", "a", "b", "x", "p"].map(String::from).into(),
            unknown: false,
        };
        let names_unknown = |url: &str| credential_query_params(url, &[], Some(&unknown));
        for url in ["{{base}}&api_key=k1", "{{base}}k1", "https://a.example/x?page=1&{{auth}}k1", "{{base}}/items", "x{{a}} {{b}}y"] {
            assert_eq!(names_unknown(url), [OTHER_PARAM], "{url}");
        }
        for url in ["{{base}}", "https://a.example/x?q={{a}}  {{b}} ", "https://a.example/{{p}}", "https://a.example/x?q={{$uuid}}k1"] {
            assert!(names_unknown(url).is_empty(), "{url}: {:?}", names_unknown(url));
        }
        assert_eq!(names_unknown("https://a.example/x?q={{$randomFrom a|b&api_key=}}k1"), [OTHER_PARAM]);
        // A `$randomFrom` choice is sent as written: one holding URL syntax
        // may be a whole assignment, wherever the helper is.
        assert_eq!(names("https://a.example/x?q=1&{{$randomFrom x|access_token=k1}}"), [OTHER_PARAM]);
        assert!(names("https://a.example/x?q={{$randomFrom a|b}}").is_empty());
        assert_eq!(names("https://a.example/x?api_key={{$randomFrom k1|k2}}"), ["api_key"]);
        // A single reference to a variable the bundle defines is no literal,
        // whatever its name (the resolver looks the name up as written).
        let hyphen = TemplateValues { defined: ["api-key".to_string()].into(), syntax: HashSet::new(), unknown: false };
        assert!(credential_query_params("https://a.example/x?api_key={{ api-key }}", &[], Some(&hyphen)).is_empty());
        assert_eq!(credential_query_params("https://a.example/x?api_key={{api-key}}", &[], Some(&plain)), ["api_key"]);
        assert_eq!(credential_query_params("https://a.example/x?api_key=%20{{api-key}}", &[], Some(&hyphen)), ["api_key"]);
        assert_eq!(credential_query_params("https://a.example/x?api_key={{$api-key}}", &[], Some(&hyphen)), ["api_key"]);
        // In a field used as written, as in history, `{{` is text.
        assert!(credential_query_params("{{base}}&api_key=k1", &[], None).is_empty(), "as written, there is no query");
        // In an object, a value that reads as the redaction marker is the
        // user's text like any other (nothing redacted it); only history the
        // engine redacted carries the marker for a withheld value.
        for marked in ["https://a.example/x?token=‹redacted›", "https://a.example/x?token=%E2%80%B9redacted%E2%80%BA"] {
            assert_eq!(names(marked), ["token"], "{marked}");
            assert!(!history_url_has_credential(marked, &[], true), "{marked}");
        }
        assert!(history_url_has_credential("https://a.example/x?token=k1%E2%80%B9redacted%E2%80%BA", &[], true));
        // Literal pluses are not blank: a request target keeps them.
        assert_eq!(names("https://a.example/x?api_key=+++"), ["api_key"]);
        assert_eq!(names("https://a.example/x?api_key=%2B"), ["api_key"]);
        // A field used as written resolves no reference: it is literal text.
        let as_written = |url: &str| credential_query_params(url, &[], None);
        assert_eq!(as_written("https://console.example/x?api_key={{key}}"), ["api_key"]);
        assert!(as_written("https://console.example/x?{{name}}=v1&api_key=&api_key=%20").is_empty());
        // Many references in one URL take one pass.
        let started = std::time::Instant::now();
        let url = format!("{{{{base}}}}?a={}", "{{x}}=".repeat(40_000));
        assert_eq!(credential_query_params(&url, &[], Some(&unknown)), [OTHER_PARAM]);
        let url = format!("{{{{base}}}}?{}&api_key=k1", "{{x}}?".repeat(40_000));
        assert_eq!(credential_query_params(&url, &[], Some(&plain)), ["api_key"]);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        // Many distinct names are collected in one pass, each label once.
        let many: Vec<String> = (0..20_000).map(|i| format!("access_token_{i}=v")).collect();
        let url = format!("https://a.example/x?{}&access_token=w", many.join("&"));
        assert_eq!(credential_query_params(&url, &[], Some(&plain)), [OTHER_PARAM, "access_token"]);
        for url in [
            "https://a.example/x",
            "https://a.example/x?page=2&q=search",
            "https://a.example/x?api_key=",
            "https://a.example/x?api_key={{key}}",
            "https://a.example/x?api_key=%20",
            "https://a.example/x?api_key={{ key }}#api_key={{key}}",
            "https://a.example/x?api_key",
        ] {
            assert!(names(url).is_empty(), "{url}: {:?}", names(url));
        }
        let mut v = serde_json::json!({"requests": [{"spec": {
            "url": "https://a.example/x?api_key=k-123",
            "auth": {"type": "oauth2", "token_url": "https://idp.example/token?client_secret=cs-456"}
        }}], "integrations": [{"kind": "ferrum_gateway", "console_url": "https://console.example/ui?api_key={{key}}"}]});
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let text = v.to_string();
        assert!(!text.contains("k-123") && !text.contains("cs-456"), "{text}");
        assert_eq!(s.extracted.len(), 3, "a console link is used as written: its reference-shaped value is literal");
        assert!(!text.contains("api_key={{key}}"), "{text}");
        assert!(
            s.warnings.iter().any(|w| w
                .reason
                .starts_with("token_url carries a literal value in the credential-named query parameter 'client_secret';"))
        );
        assert!(s.extracted.iter().any(|e| e.pointer == "/integrations/0/console_url"), "{:?}", s.extracted);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    /// A reference's value can change how a URL's literal text is read only
    /// through a `?`, `#`, `&` or `=`. Every definition of a name anywhere in
    /// the graph counts, enabled or not, through its aliases to any depth; a
    /// vault secret, a response extraction's variable and a dataset's
    /// sensitive column may give any text; a name with no definition fails
    /// to resolve. Literal text after such a reference
    /// withholds the URL whole.
    #[test]
    fn a_variable_that_may_supply_url_syntax_withholds_the_text_after_it() {
        let var = |name: &str, value: &str, enabled: bool| serde_json::json!({"name": name, "value": {"kind": "template", "value": value}, "secret": false, "enabled": enabled});
        let vault = |name: &str| serde_json::json!({"name": name, "value": {"kind": "secret", "secret": "00000000-0000-0000-0000-000000000001"}, "secret": true, "enabled": true});
        let oauth = |token_url: &str| serde_json::json!({"kind": "o_auth2", "config": {"token_url": token_url, "authorization_url": ""}});
        let mut alias_chain: Vec<serde_json::Value> =
            (1..40).map(|i| var(&format!("a{i}"), &format!("{{{{a{}}}}}", i + 1), true)).collect();
        alias_chain.push(var("a40", "https://a.example/x?api_key=", true));
        let mut v = serde_json::json!({
            "workspaces": [{"id": "w", "variables": alias_chain, "auth": oauth("{{nested_open}}PLAINSYNTAXSECRET1")}],
            "environments": [
                {"id": "e1", "workspace_id": "w", "variables": [var("prefix", "https://a.example/x?access_token=", true), var("host", "https://a.example", true)]},
                {"id": "e2", "workspace_id": "w", "variables": [var("prefix", "https://a.example/x", true), var(" padded ", "https://a.example/?pwd=", true), var("padded", "https://a.example", true)]},
            ],
            "folders": [
                {"id": "sealed", "workspace_id": "w", "import_root": true, "use_workspace_scope": false, "variables": []},
                {"id": "open", "workspace_id": "w", "parent_id": "sealed", "import_root": true, "use_workspace_scope": true,
                 "variables": [var("nested_open", "https://a.example/x?client_secret=", true), var("off", "https://a.example/x?pwd=", false), vault("vaulted")]},
            ],
            "scenarios": [{"id": "s", "workspace_id": "w", "steps": [{"extract": [{"variable": "captured", "from": "body"}]}]}],
            "datasets": [{"id": "d", "workspace_id": "w", "name": "rows", "sensitive_columns": ["column"]}],
            "requests": [
                {"id": "r1", "workspace_id": "w", "spec": {"url": "{{prefix}}PLAINSYNTAXSECRET2"}},
                {"id": "r2", "workspace_id": "w", "spec": {"url": "{{a1}}PLAINSYNTAXSECRET3"}},
                {"id": "r3", "workspace_id": "w", "spec": {"url": "{{vaulted}}PLAINSYNTAXSECRET4"}},
                {"id": "r4", "workspace_id": "w", "spec": {"url": "{{column}}PLAINSYNTAXSECRET5"}},
                {"id": "r5", "workspace_id": "w", "spec": {"url": "{{off}}PLAINSYNTAXSECRET6"}},
                {"id": "r6", "workspace_id": "w", "spec": {"url": "{{padded}}PLAINSYNTAXSECRET7"}},
                {"id": "r7", "workspace_id": "w", "spec": {"url": "{{captured}}PLAINSYNTAXSECRET8"}},
                {"id": "r8", "workspace_id": "w", "spec": {"url": "{{prefix}}access_tok{{host}}PLAINSYNTAXSECRET9"}},
                {"id": "r9", "workspace_id": "w", "spec": {"url": "{{host}}/readable-1?page={{prefix}}"}},
                {"id": "r10", "workspace_id": "w", "spec": {"url": "{{host}}/readable-2?q={{$uuid}}&page=2"}},
                {"id": "r11", "workspace_id": "w", "spec": {"url": "{{prefix}}{{a1}} "}},
                {"id": "r12", "workspace_id": "w", "spec": {"url": "{{undefined}}/readable-3"}},
            ],
            "revisions": [{"request_id": "r2", "spec": {"url": "{{a1}}PLAINSYNTAXSECRET10"}}],
        });
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let text = v.to_string();
        assert!(!text.contains("PLAINSYNTAXSECRET"), "{text}");
        for url in [
            "{{host}}/readable-1?page={{prefix}}",
            "{{host}}/readable-2?q={{$uuid}}&page=2",
            "{{prefix}}{{a1}} ",
            "{{undefined}}/readable-3",
        ] {
            assert!(text.contains(&serde_json::to_string(url).unwrap()), "{url}: {text}");
        }
        assert!(s.warnings.iter().any(|w| w.pointer == "/requests/0/spec/url" && w.reason.contains(OTHER_PARAM)), "{:?}", s.warnings);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);

        // The analysis is linear: a long alias chain, many environments and
        // folders each defining many names, and a URL with many references.
        let started = std::time::Instant::now();
        let chain: Vec<serde_json::Value> = (0..20_000).map(|i| var(&format!("c{i}"), &format!("x{{{{c{}}}}}", i + 1), true)).collect();
        let environments: Vec<serde_json::Value> = (0..2_000)
            .map(|i| serde_json::json!({"id": format!("e{i}"), "workspace_id": "w", "variables": [var(&format!("n{i}"), "https://a.example", true), var("c20000", "y", true)]}))
            .collect();
        let url = format!("{}/readable", (0..2_000).map(|i| format!("{{{{n{i}}}}}")).collect::<String>());
        let mut big = serde_json::json!({
            "workspaces": [{"id": "w", "variables": chain}],
            "environments": environments,
            "requests": [{"id": "r", "workspace_id": "w", "spec": {"url": url.clone()}}, {"id": "r2", "workspace_id": "w", "spec": {"url": "{{c0}}/readable"}}],
        });
        sanitize(&mut big, &[]);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert_eq!(big["requests"][0]["spec"]["url"], url.as_str());
        assert_eq!(big["requests"][1]["spec"]["url"], "{{c0}}/readable");
    }

    #[test]
    fn history_urls_with_a_credential_are_withheld() {
        let mut record = serde_json::json!({
            "prepared": {"url": "https://a.example/x?pwd=h-1&page=2"},
            "attempts": [{"note": "redirected to https://b.example/ok?q=1, then to https://u:h-2@c.example/ and back"}],
            "kept": "https://a.example/x?token=‹redacted›",
            "fragment": ["see https://d.example/cb#access_token=h-3"],
        });
        let unchanged = serde_json::json!({"prepared": {"url": "https://a.example/x?page=2"}});
        assert!(redact_history_record(&unchanged, &[]).is_none(), "an unchanged record is not copied");
        let (redacted, withheld) = redact_history_record(&record, &[]).unwrap();
        assert_eq!(withheld, 3);
        record = redacted;
        let text = record.to_string();
        assert!(!text.contains("h-1") && !text.contains("h-2") && !text.contains("h-3"), "{text}");
        assert!(text.contains("https://b.example/ok?q=1") && text.contains("https://a.example/x?token=‹redacted›"), "{text}");
        assert_eq!(record["prepared"]["url"], anvil_domain::secret::REDACTED);
        // A finding's URL evidence, relative ones included, is judged whole,
        // and its copies in the finding's prose are withheld with it.
        let finding = serde_json::json!({"findings": [{
            "explanation": "The report names instance /orders/7?pwd=h-4.",
            "evidence": [
                {"source": "body_structure", "key": "body.problem.instance", "value": "/orders/7?pwd=h-4"},
                {"source": "body_structure", "key": "body.problem.type", "value": "/problems/out-of-stock"},
            ],
            "remediation": [{"text": "quote the problem report's instance \"/orders/7?pwd=h-4\"", "owner": "caller"}],
        }]});
        let (redacted, withheld) = redact_history_record(&finding, &[]).unwrap();
        assert_eq!(withheld, 1);
        let text = redacted.to_string();
        assert!(!text.contains("h-4"), "{text}");
        assert_eq!(redacted["findings"][0]["evidence"][0]["value"], anvil_domain::secret::REDACTED);
        assert_eq!(redacted["findings"][0]["evidence"][1]["value"], "/problems/out-of-stock");
        // A quoted `Link` anchor is read unescaped.
        let link = serde_json::json!({"headers": [{"name": "Link", "value": r#"</a>; rel=x; anchor="/doc?p\wd=h-5""#}]});
        let (redacted, withheld) = redact_history_record(&link, &[]).unwrap();
        assert_eq!((redacted["headers"][0]["value"].as_str(), withheld), (Some(anvil_domain::secret::REDACTED), 1));
        // A relative evidence URL quoted inside a longer absolute URL: the
        // copy and the URL are found in the original text and withheld
        // together, so the URL's later credential cannot stay readable.
        let quoted = serde_json::json!({"findings": [{
            "explanation": "See https://api.example.com/orders/7?pwd=h-6&token=h-7 for details.",
            "evidence": [{"source": "body_structure", "key": "body.problem.instance", "value": "/orders/7?pwd=h-6"}],
        }]});
        let (redacted, withheld) = redact_history_record(&quoted, &[]).unwrap();
        let text = redacted.to_string();
        assert!(!text.contains("h-6") && !text.contains("h-7"), "{text}");
        assert_eq!(redacted["findings"][0]["explanation"], "See ‹redacted› for details.");
        assert_eq!(withheld, 2, "the evidence and the URL that holds its copy");
        // A scheme-relative reference begins with its authority.
        let relative = serde_json::json!({"headers": [{"name": "Location", "value": "//u:h-8@c.example/next"}]});
        let (redacted, _) = redact_history_record(&relative, &[]).unwrap();
        assert_eq!(redacted["headers"][0]["value"], anvil_domain::secret::REDACTED);
        assert!(!history_url_has_credential("//c.example/next?page=2", &[], false));
        // A header's relative reference with an `@` in its path has no
        // authority; a URL field or evidence value may be a host without a
        // scheme.
        assert!(!history_url_has_credential("people@example.test/settings", &[], false));
        assert!(history_url_has_credential("people@example.test/settings", &[], true));
        assert!(history_url_has_credential("//people:pw@example.test/settings", &[], false));
        // The redirect handler's parser skips extra slashes and backslashes
        // before an http or https authority, and reads `https:` with no
        // slash from an http request as one; a browser reads `///` so too.
        for reference in [
            "https:///people:pw@example.test/settings",
            "http:\\\\people:pw@example.test/",
            "///people:pw@example.test/",
            "\\\\people:pw@example.test/",
            "https:people:pw@example.test/",
            "https:/\\/people@example.test/",
        ] {
            assert!(history_url_has_credential(reference, &[], false), "{reference}");
        }
        for path in ["/people@example.test/settings", "./people:pw@example.test", "?next=people@example.test", "mailto:people@example.test"]
        {
            assert!(!history_url_has_credential(path, &[], false), "{path}");
        }
        // One finding with many withheld evidence URLs, each quoted in its
        // own evidence item and in the prose: one matcher, linear time.
        let evidence: Vec<serde_json::Value> = (0..20_000)
            .map(|i| serde_json::json!({"source": "body_structure", "key": "body.problem.instance", "value": format!("/o/{i}?pwd=v{i}")}))
            .collect();
        let prose = (0..20_000).map(|i| format!("/o/{i}?pwd=v{i}")).collect::<Vec<_>>().join(" ");
        let big = serde_json::json!({"findings": [{"explanation": prose, "evidence": evidence}]});
        let started = std::time::Instant::now();
        let (redacted, withheld) = redact_history_record(&big, &[]).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert_eq!(withheld, 20_000);
        assert!(!redacted.to_string().contains("?pwd=v"));
    }

    #[test]
    fn each_url_joined_into_one_run_of_prose_is_read_from_its_own_start() {
        let text = |t: &str| serde_json::json!({"outcome": {"summary": t}});
        for (prose, kept) in [
            ("see https://a.example/x?q=1,https://b.example/y?token=h-1 now", "see https://a.example/x?q=1,‹redacted› now"),
            // The scheme begins at its first letter.
            ("see https://a.example/x?q=1https://b.example/y?token=h-1", "see https://a.example/x?q=1‹redacted›"),
            // A URL as an earlier one's credential value: the earlier one.
            ("see https://a.example/x?token=https://c.example/z", "see ‹redacted›"),
        ] {
            let (redacted, _) = redact_history_record(&text(prose), &[]).unwrap_or_else(|| panic!("{prose}"));
            assert_eq!(redacted["outcome"]["summary"], kept, "{prose}");
        }
        assert!(redact_history_record(&text("see https://a.example/x?q=1,https://b.example/y?page=2"), &[]).is_none());
        // Past a few starts in one run, it is withheld whole, in bounded time.
        let many = format!("https://a.example/?q={}", ",https://b.example/".repeat(100_000));
        let started = std::time::Instant::now();
        let (redacted, withheld) = redact_history_record(&text(&many), &[]).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert_eq!((redacted["outcome"]["summary"].as_str(), withheld), (Some(anvil_domain::secret::REDACTED), 1));
    }

    #[test]
    fn a_link_target_after_a_quoted_angle_bracket_is_read_from_its_own() {
        // A `<` in a quoted title, then query text, then a real relative
        // target with a credential: the target is read from its own `<`.
        let link = serde_json::json!({"headers": [{"name": "Link", "value": r#"</a>; title="<?q#x", </o?pwd=h-1>; rel=next"#}]});
        let (redacted, withheld) = redact_history_record(&link, &[]).unwrap();
        assert_eq!((redacted["headers"][0]["value"].as_str(), withheld), (Some(anvil_domain::secret::REDACTED), 1));
        let plain = serde_json::json!({"headers": [{"name": "Link", "value": r#"</a>; title="<?q#x", </o?page=2>; rel=next"#}]});
        assert!(redact_history_record(&plain, &[]).is_none());
        // A quoted parameter that holds `;anchor=` (its closing quote read as
        // an opening one) never takes the start of the real anchor after it.
        for value in [r#"</a>; title="see ;anchor=", </b>; anchor="/doc?pwd=h-2""#, r#"</a>; title="x;anchor=", </b>; anchor=/doc?pwd=h-3"#]
        {
            let link = serde_json::json!({"headers": [{"name": "Link", "value": value}]});
            let (redacted, withheld) = redact_history_record(&link, &[]).unwrap_or_else(|| panic!("{value}"));
            // (A candidate read from inside the quoted parameter may be
            // counted too.)
            assert_eq!(redacted["headers"][0]["value"], anvil_domain::secret::REDACTED, "{value}");
            assert!(withheld >= 1, "{value}");
        }
        let plain =
            serde_json::json!({"headers": [{"name": "Link", "value": r#"</a>; title="see ;anchor=", </b>; anchor="/doc?page=2""#}]});
        assert!(redact_history_record(&plain, &[]).is_none());
        // Many candidates take one pass.
        let many = format!("</a>; title=\"{}", ";anchor=x".repeat(100_000));
        let started = std::time::Instant::now();
        assert!(redact_history_record(&serde_json::json!({"headers": [{"name": "Link", "value": many}]}), &[]).is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn overlapping_copies_of_evidence_are_withheld_whole() {
        // A copy that begins inside another and runs past it, and one that
        // is a prefix of another: no part of any is left.
        let finding = serde_json::json!({"findings": [{
            "explanation": "Seen: /o/7?pwd=h-1/t?token=h-2 and /p?pwd=h-3&token=h-4.",
            "severity": "error",
            "evidence": [
                {"source": "body_content", "key": "body.problem.instance", "value": "/o/7?pwd=h-1"},
                {"source": "body_content", "key": "body.problem.type", "value": "h-1/t?token=h-2"},
                {"source": "body_content", "key": "body.problem.type", "value": "/p?pwd=h-3"},
                {"source": "body_content", "key": "body.problem.instance", "value": "/p?pwd=h-3&token=h-4"},
            ],
        }]});
        let (redacted, _) = redact_history_record(&finding, &[]).unwrap();
        let text = redacted.to_string();
        assert!((1..=4).all(|i| !text.contains(&format!("h-{i}"))), "{text}");
        assert_eq!(redacted["findings"][0]["explanation"], "Seen: ‹redacted› and ‹redacted›.");
    }

    #[test]
    fn a_finding_with_evidence_past_the_matcher_bound_withholds_its_prose_and_keeps_typed_fields() {
        // Evidence values past the bound, together, get no matcher: the
        // finding's prose is withheld whole and its typed fields kept (as
        // long as a value, so not left out for being shorter than every
        // copy), in bounded time.
        let values: Vec<String> = (0..COPY_PATTERN_BYTES / 10).map(|i| format!("/o/{i}?pwd=v{i}")).collect();
        assert!(values.iter().map(String::len).sum::<usize>() > COPY_PATTERN_BYTES);
        let evidence: Vec<serde_json::Value> =
            values.iter().map(|v| serde_json::json!({"source": "body_content", "key": "body.problem.instance", "value": v})).collect();
        let finding = serde_json::json!({"findings": [{
            "code": "server.problem.reported", "rule_id": "server.problem.reported", "severity": "error", "owner": "api_owner",
            "explanation": "Instance /o/5?pwd=v5 failed.",
            "alternatives": ["none"],
            "evidence": evidence,
            "remediation": [{"text": "fetch /o/7?pwd=v7 again", "owner": "caller"}],
        }]});
        let started = std::time::Instant::now();
        let (redacted, withheld) = redact_history_record(&finding, &[]).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert_eq!(withheld, values.len());
        let f = &redacted["findings"][0];
        assert!(!redacted.to_string().contains("?pwd=v"));
        assert_eq!(f["explanation"], anvil_domain::secret::REDACTED);
        assert_eq!(f["remediation"][0]["text"], anvil_domain::secret::REDACTED);
        assert_eq!(f["alternatives"][0], "none", "shorter than every copy: holds none");
        for (k, v) in
            [("code", "server.problem.reported"), ("rule_id", "server.problem.reported"), ("severity", "error"), ("owner", "api_owner")]
        {
            assert_eq!(f[k], v);
        }
        assert_eq!(f["evidence"][0]["key"], "body.problem.instance");
        assert_eq!(f["evidence"][0]["source"], "body_content");
        assert_eq!(f["remediation"][0]["owner"], "caller");
        // One value past the bound, with a copy in long prose: the same.
        let long = format!("/o?pwd={}", "x".repeat(COPY_PATTERN_BYTES));
        let finding = serde_json::json!({"findings": [{
            "code": "server.problem.reported", "severity": "error",
            "explanation": format!("{} {long} {}", "a".repeat(1 << 20), "b".repeat(1 << 20)),
            "evidence": [{"source": "body_content", "key": "body.problem.instance", "value": long}],
        }]});
        let started = std::time::Instant::now();
        let (redacted, withheld) = redact_history_record(&finding, &[]).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert_eq!(withheld, 1);
        let f = &redacted["findings"][0];
        assert_eq!(
            (f["explanation"].as_str(), f["evidence"][0]["value"].as_str()),
            (Some(anvil_domain::secret::REDACTED), Some(anvil_domain::secret::REDACTED))
        );
        assert_eq!((f["code"].as_str(), f["severity"].as_str()), (Some("server.problem.reported"), Some("error")));
    }

    #[test]
    fn values_are_restored_only_over_their_placeholders() {
        let mut v = serde_json::json!({
            "requests": [{
                "spec": {
                    "url": "https://api.example.com/",
                    "auth": {"type": "basic", "username": "bob", "password": {"kind": "template", "value": "hunter2"}}
                }
            }],
            "environments": [{"variables": [
                {"name": "db_pw", "value": {"kind": "template", "value": "s3cr3t"}, "secret": true, "enabled": true}
            ]}]
        });
        let s = sanitize(&mut v, &[]);
        assert_eq!(s.extracted.len(), 2);
        let sanitized = v.clone();
        let pw = s.extracted.iter().position(|e| e.placeholder == "secret_password").unwrap();
        let with = |pointer: &str, placeholder: &str| {
            let mut e = s.extracted.clone();
            e[pw] = Extracted { pointer: pointer.into(), placeholder: placeholder.into(), value: "hunter2".into() };
            e
        };
        let refused = [
            // Another field, whatever placeholder is claimed for it.
            with("/requests/0/spec/url", "secret_password"),
            with("/requests/0/spec/auth/username", ""),
            // Not a string, or not there at all.
            with("/requests/0/spec/auth", "secret_password"),
            with("", ""),
            with("/requests/1/spec/auth/password/value", "secret_password"),
            // The right field under another placeholder.
            with("/requests/0/spec/auth/password/value", "secret_other"),
            with("/requests/0/spec/auth/password/value", ""),
            // The same field twice.
            vec![s.extracted[pw].clone(), s.extracted[pw].clone()],
        ];
        for extracted in refused {
            let mut target = sanitized.clone();
            assert!(restore(&mut target, &extracted).is_err(), "{extracted:?}");
            assert_eq!(target, sanitized, "a refused restore changed nothing: {extracted:?}");
        }
        restore(&mut v, &s.extracted).unwrap();
        assert!(v.to_string().contains("hunter2") && v.to_string().contains("s3cr3t"));
    }

    /// GHSA-8fmc-h49v-mh7f: every name the engine or the importer treats as
    /// a credential, and the user's extra redaction names, is extracted from
    /// headers, query parameters and form fields; ordinary names are not.
    #[test]
    fn every_credential_name_anvil_knows_is_extracted() {
        use anvil_domain::credential_names as cn;
        let extra = vec!["X-Customer-Ssn".to_string()];
        let mut names: Vec<String> = [
            cn::ENGINE_SENSITIVE_HEADERS,
            cn::ENGINE_SENSITIVE_NAME_PARTS,
            cn::IMPORT_CREDENTIAL_HEADERS,
            cn::IMPORT_CREDENTIAL_PARTS,
            cn::IMPORT_CREDENTIAL_EXACT,
            cn::OAUTH_SECRET_FORM_FIELDS,
        ]
        .concat()
        .iter()
        .map(|n| n.to_string())
        .collect();
        names.extend(
            [
                "Ocp-Apim-Subscription-Key",
                "X-Functions-Key",
                "DPoP",
                "X-Master-Key",
                "Subscription-Key",
                "X-Auth-Key",
                "DD-Application-Key",
            ]
            .map(String::from),
        );
        names.extend(
            ["tenant_key", "aws_access_key_id", "X-Auth-User", "key", "sig", "pwd", "pass", "otp", "pin", "x-customer-ssn"]
                .map(String::from),
        );
        let kv = |n: &str, i: usize, place: &str| serde_json::json!({"name": n, "value": format!("lit-{place}-{i}-zq"), "enabled": true});
        let fields = |place: &str| names.iter().enumerate().map(|(i, n)| kv(n, i, place)).collect::<Vec<_>>();
        let ordinary = ["Accept", "Content-Type", "X-Request-Id", "page", "limit"];
        let kept = |place: &str| {
            ordinary
                .iter()
                .map(|n| serde_json::json!({"name": n, "value": format!("plain-{place}-{n}"), "enabled": true}))
                .collect::<Vec<_>>()
        };
        let mut headers = fields("h");
        headers.extend(kept("h"));
        let mut query = fields("q");
        query.extend(kept("q"));
        let mut form = fields("f");
        form.extend(kept("f"));
        let mut v = serde_json::json!({"requests": [{"spec": {
            "headers": headers,
            "query": query,
            "body": {"type": "form", "fields": form}
        }}]});
        let original = v.clone();
        let s = sanitize(&mut v, &extra);
        let text = v.to_string();
        assert!(!text.contains("lit-"), "a credential-named literal stayed: {text}");
        assert_eq!(s.extracted.len(), names.len() * 3);
        for place in ["h", "q", "f"] {
            for n in ordinary {
                assert!(text.contains(&format!("plain-{place}-{n}")), "{n} was extracted");
            }
        }
        // Without the extra name, its literal stays (it is no built-in name).
        let mut without = original.clone();
        let s_without = sanitize(&mut without, &[]);
        assert_eq!(s_without.extracted.len(), (names.len() - 1) * 3, "x-customer-ssn is only an extra name");
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    #[test]
    fn only_a_whole_value_reference_is_left_in_place() {
        for pure in ["", "  ", "{{token}}", " {{ token }} "] {
            assert!(is_pure_reference(pure), "{pure:?}");
        }
        for literal in [
            "{{tenant}}-live-key-123456}}",
            "{{tenant}}-live-key",
            "live-{{tenant}}",
            "{{a}}{{b}}",
            "{{$randomFrom live-key-a|live-key-b}}",
            "{{$guid}}",
            "{{api key}}",
            "{{ 'quoted-literal' }}",
            "{{ 571571571 }}",
            "{{}}",
            "{{$}}",
            "{{unterminated",
        ] {
            assert!(!is_pure_reference(literal), "{literal:?}");
        }
        let mut v = serde_json::json!({"headers": [
            {"name": "X-Functions-Key", "value": "{{tenant}}-live-key-123456}}", "enabled": true},
            {"name": "X-Functions-Key", "value": "{{$randomFrom live-key-a|live-key-b}}", "enabled": true},
            {"name": "{{header_name}}", "value": "templated-name-literal", "enabled": true},
            {"name": "{{header_name}}", "value": "{{header_value}}", "enabled": true},
            {"name": "X-Functions-Key", "value": "{{function_key}}", "enabled": true}
        ]});
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let text = v.to_string();
        for leaked in ["live-key", "templated-name-literal"] {
            assert!(!text.contains(leaked), "{leaked}: {text}");
        }
        assert!(text.contains("{{header_value}}") && text.contains("{{function_key}}"), "whole references stay: {text}");
        assert_eq!(s.extracted.len(), 3);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    #[test]
    fn different_values_under_one_name_get_their_own_placeholders() {
        let kv = |n: &str, v: &str| serde_json::json!({"name": n, "value": v, "enabled": true});
        let mut v = serde_json::json!({"requests": [
            {"headers": [kv("X-Master-Key", "tenant-a"), kv("x_master_key", "tenant-b")]},
            {"headers": [kv("X-Master-Key", "tenant-a")], "params": [kv("sig", "s1"), kv("sig", "s2")]}
        ]});
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let names: Vec<&str> = s.extracted.iter().map(|e| e.placeholder.as_str()).collect();
        assert_eq!(names, ["secret_x_master_key", "secret_x_master_key_2", "secret_x_master_key", "secret_sig", "secret_sig_2"]);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    #[test]
    fn placeholders_never_take_a_name_the_graph_already_uses() {
        let kv = |n: &str, v: &str| serde_json::json!({"name": n, "value": v, "enabled": true});
        let mut v = serde_json::json!({
            "environments": [{"variables": [
                {"name": "secret_x_master_key_2", "value": {"kind": "template", "value": "catalog-filter"}, "secret": false, "enabled": true}
            ]}],
            "datasets": [{"sensitive_columns": ["secret_x_master_key_5"]}],
            "extractions": [{"variable": "secret_x_master_key_4", "from": {"kind": "status"}}],
            "requests": [
                {"headers": [kv("X-Label", "{{secret_x_master_key_2}}"), kv("X-Other", "{{ secret_x_master_key_3 }}")]},
                {"headers": [kv("X-Master-Key", "tenant-a"), kv("X-Master-Key", "tenant-b"), kv("X-Master-Key", "tenant-c")]}
            ]
        });
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let names: Vec<&str> = s.extracted.iter().map(|e| e.placeholder.as_str()).collect();
        assert_eq!(names, ["secret_x_master_key", "secret_x_master_key_6", "secret_x_master_key_7"]);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    #[test]
    fn many_distinct_values_under_one_name_are_allocated_in_linear_time() {
        let fields: Vec<serde_json::Value> =
            (0..20_000).map(|i| serde_json::json!({"name": "X-Master-Key", "value": format!("v{i}"), "enabled": true})).collect();
        let mut v = serde_json::json!({"headers": fields});
        let s = sanitize(&mut v, &[]);
        assert_eq!(s.extracted.len(), 20_000);
        assert_eq!(s.extracted.last().unwrap().placeholder, "secret_x_master_key_20000");
    }

    #[test]
    fn values_used_as_written_are_extracted_even_when_shaped_like_a_reference() {
        let mut v = serde_json::json!({
            "proxy_profiles": [{"hbone": {"extra_headers": [
                {"name": "X-Master-Key", "value": "{{hb-live-5724}}", "enabled": true, "sensitive": true}
            ]}}],
            "requests": [{"spec": {
                "headers": [{"name": "X-Master-Key", "value": "{{master_key}}", "enabled": true}],
                "assertions": [{"type": "header", "name": "X-Master-Key", "comparison": "equals", "value": "{{hb-live-5724}}", "enabled": true}]
            }}]
        });
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let text = v.to_string();
        assert!(!text.contains("hb-live-5724"), "{text}");
        assert!(text.contains("{{master_key}}"), "a reference in a resolved field stays: {text}");
        assert_eq!(s.extracted.len(), 2);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    #[test]
    fn profile_secrets_are_extracted_even_when_shaped_like_a_reference() {
        let tpl = |v: &str| serde_json::json!({"kind": "template", "value": v});
        let mut v = serde_json::json!({
            "proxy_profiles": [{"username": "svc", "password": tpl("{{proxy-live-5724}}")}],
            "tls_profiles": [{"client_identity": {"format": "pkcs12", "bundle_b64": tpl("{{$guid}}"), "password": tpl("{{p12-live-5724}}")}}],
            "requests": [{"spec": {"auth": {"type": "basic", "username": "bob", "password": tpl("{{basic_password}}")}}}]
        });
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let text = v.to_string();
        for leaked in ["proxy-live-5724", "p12-live-5724", "$guid"] {
            assert!(!text.contains(leaked), "{leaked}: {text}");
        }
        assert!(text.contains("{{basic_password}}"), "a reference in a resolved field stays: {text}");
        assert_eq!(s.extracted.len(), 3);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    /// GHSA-c236-7r9g-c9p2: a URL password with literal material is warned
    /// about (free text is never rewritten): a mixed or spaced reference, a
    /// helper with arguments, a brace or an `@` in it. A password that is
    /// one whole reference, a port and an `@` in the query are not.
    #[test]
    fn url_userinfo_passwords_are_warned() {
        let spec = |url: &str| serde_json::json!({"requests": [{"spec": {"url": url}}]});
        for loud in [
            "https://admin:tok-SENSITIVE-pw1@api.example.com/v1",
            "https://user:{{tenant}}-tok-SENSITIVE-pw2@host.example/",
            "https://user:{{ tenant }}-tok-SENSITIVE-pw3@host.example/",
            "https://user:{{$randomFrom tok-SENSITIVE-pw4 x}}@host.example/",
            "https://user:p{w-tok-SENSITIVE-pw5@host.example/",
            "https://admin:p@tok-SENSITIVE-pw6@api.example.com/v1",
            // Review of #573: a user name holding `@` (sol F2) and a
            // templated scheme (sol F3).
            "https://alice@example.org:tok-SENSITIVE-pw7@api.example.test/",
            "{{scheme}}://admin:tok-SENSITIVE-pw8@api.example.test/",
            // Review round 3 of #573: quoted, numeric and helper expressions
            // are literal.
            "https://admin:{{ 'tok-SENSITIVE-pw10' }}@api.example.test/",
            "https://admin:{{ 571571571 }}@api.example.test/",
            "https://admin:{{$guid}}@api.example.test/",
            // Review of #575: a quoted `}}` with a delimiter after it, and an
            // expression that closes only in the query.
            "https://admin:{{ 'tok-SENSITIVE-pw11}}/s' | urlencode }}@api.example.test/",
            "https://admin:{{ 'tok-SENSITIVE-pw12}}?s' | urlencode }}@api.example.test/",
            "https://user:tok-SENSITIVE-pw13{{ss@api.example.test/v1?q={{x}}",
            // Round 2 of #575: any userinfo that is not exactly references,
            // past the 4 KiB the earlier scan allowed, and a credential URL
            // inside an expression.
            "https://admin:{{password}}@api.example.com/v1",
            "https://tok-SENSITIVE-pw14@api.example.com/",
            "https://{{ 'https://admin:tok-SENSITIVE-pw15@api.example.test' | replace('https://', '') }}/v1",
            // Round 3 of #575: an apostrophe in a literal user name, and a
            // `://` inside a password expression, end no scan.
            "https://o'brien:tok-SENSITIVE-pw19@api.example.test/",
            "https://admin:{{ 'a://b' }}tok-SENSITIVE-pw20@api.example.test/",
            "https://admin:{{ \"tok-SENSITIVE-pw21://x\" }}@api.example.test/",
        ] {
            let mut v = spec(loud);
            let s = sanitize(&mut v, &[]);
            assert_eq!(s.warnings.len(), 1, "a literal URL password was not flagged");
            assert!(s.warnings[0].reason.contains("password in the URL"));
            assert_eq!(s.warnings[0].pointer, "/requests/0/spec/url");
        }
        let long = format!("https://admin:{{{{{}'tok-SENSITIVE-pw16/x'|urlencode}}}}@api.example.test/v1", " ".repeat(8192));
        let mut v = spec(&long);
        assert_eq!(sanitize(&mut v, &[]).warnings.len(), 1, "a long password expression was not flagged");
        // Over-warning is preferred to missing a credential: an `@` in a query
        // is flagged too.
        let mut v = spec("https://api.example.com:8443/v1?email=a:b@c.example");
        assert_eq!(sanitize(&mut v, &[]).warnings.len(), 1);
        for quiet in [
            "https://{{host}}/v1?email=a@b",
            "https://{{user}}:{{password}}@api.example.com/v1",
            "https://{{ user }}:{{ password }}@api.example.com/v1",
            "https://{{api_token}}@api.example.com/v1",
            "https://api.example.com/v1?q=a",
        ] {
            let mut v = spec(quiet);
            assert!(sanitize(&mut v, &[]).warnings.is_empty(), "a URL without a literal password was flagged");
        }
    }

    /// Final gate of #575 (dsf F1): a request URL kept as written with
    /// include_credentials (a quarantined URL, or any userinfo that is not
    /// exactly references) is extracted whole and restored; a URL without
    /// one is left alone, and free text is still only warned about.
    #[test]
    fn a_credential_url_is_extracted_whole_and_restored() {
        for url in [
            "https://api.{{region}}.example.test/v1?to=a:tok-SENSITIVE-pw24@b",
            "https://admin:{{ 'tok-SENSITIVE-pw25/x' }}@api.example.test/v1",
            "https://admin:tok-SENSITIVE-pw26@api.example.test/v1",
        ] {
            let mut v = serde_json::json!({"requests": [{"spec": {"url": url}}]});
            let before = v.clone();
            let s = sanitize(&mut v, &[]);
            assert!(!v.to_string().contains("tok-SENSITIVE"), "a credential URL stayed readable");
            assert_eq!(v["requests"][0]["spec"]["url"], "{{secret_url}}");
            assert_eq!(s.extracted.len(), 1);
            assert_eq!(s.extracted[0].pointer, "/requests/0/spec/url");
            assert_eq!(s.warnings.len(), 1);
            restore(&mut v, &s.extracted).unwrap();
            assert_eq!(v, before);
        }
        for url in
            ["https://{{host}}/v1?email=a@b", "https://{{user}}:{{password}}@api.example.test/", "https://api.example.test/v1?email=a@b"]
        {
            let mut v = serde_json::json!({"requests": [{"spec": {"url": url}}]});
            let s = sanitize(&mut v, &[]);
            assert!(s.extracted.is_empty(), "a URL without a credential was extracted");
            assert_eq!(v["requests"][0]["spec"]["url"], url);
        }
    }

    /// Round 3 of #575 (sol F2, dsf F2): a URL credential in a body is warned
    /// about whatever the password expression holds (spaces, quotes, a
    /// delimiter), as main did.
    #[test]
    fn url_credentials_in_body_text_are_warned() {
        for text in [
            "GET https://admin:{{ tenant }}-tok-SENSITIVE-pw17@api.example.test/v1",
            "GET https://admin:{{ 'tok-SENSITIVE-pw18/x' | urlencode }}@api.example.test/ trailing",
            "see \"https://admin:{{ 571571571 }}@api.example.test/\" here",
            "curl 'https://o'brien:tok-SENSITIVE-pw22@api.example.test/'",
            "GET https://admin:{{ 'x://y' }}-tok-SENSITIVE-pw23@api.example.test/v1",
        ] {
            let mut v =
                serde_json::json!({"requests": [{"spec": {"url": "https://api.example.test/", "body": {"type": "raw", "text": text}}}]});
            let s = sanitize(&mut v, &[]);
            assert_eq!(s.warnings.len(), 1, "a URL credential in body text was not flagged");
            assert_eq!(s.warnings[0].pointer, "/requests/0/spec/body/text");
        }
    }

    /// Review of #573, sol F5: unterminated references do not make the URL
    /// scan quadratic (this input took minutes before).
    #[test]
    fn url_password_scan_is_linear_in_unterminated_references() {
        let text = format!("https://{}", "{".repeat(4 << 20));
        assert!(!has_url_password(&text));
        let text = format!("https://user:{}tok-SENSITIVE-pw9@host.example/", "{{".repeat(1 << 20));
        assert!(has_url_password(&text));
        // Many `://` and many `@`: each byte is scanned a bounded number of
        // times.
        let text = "a://{{".repeat(1 << 18);
        assert!(!has_url_password(&text));
        let text = format!("https://{{{{u}}}}{}", "a://b ".repeat(1 << 18));
        assert!(!has_url_password(&text));
        let text = format!("https://{}", "@".repeat(1 << 20));
        assert!(has_url_password(&text));
    }

    /// Review of #575, sol F3 / dsf F1: Basic auth whose password is empty
    /// carries its credential in the user name (a URL's `<token>@host`); a
    /// literal one is extracted and restored, a reference stays.
    #[test]
    fn a_token_user_name_with_an_empty_password_is_extracted() {
        let basic = |user: &str, password: &str| serde_json::json!({"type": "basic", "username": user, "password": {"kind": "template", "value": password}});
        let mut v = serde_json::json!({"requests": [
            {"spec": {"auth": basic("tok-SENSITIVE-un1", "")}},
            {"spec": {"auth": basic("{{username}}", "")}},
            {"spec": {"auth": basic("svc", "{{password}}")}}
        ]});
        let original = v.clone();
        let s = sanitize(&mut v, &[]);
        let text = v.to_string();
        assert!(!text.contains("tok-SENSITIVE-un1"), "a token user name stayed readable");
        assert!(text.contains("{{username}}") && text.contains("\"svc\""), "a reference or a user with a password changed");
        assert_eq!(s.extracted.len(), 1);
        restore(&mut v, &s.extracted).unwrap();
        assert_eq!(v, original);
    }

    #[test]
    fn free_text_credentials_are_warned_not_modified() {
        let mut v = serde_json::json!({"requests": [{"spec": {"body": {"type": "json", "text": "{\"password\":\"abc123\"}"}}}]});
        let s = sanitize(&mut v, &[]);
        assert_eq!(s.warnings.len(), 1);
        assert!(!s.warnings[0].reason.contains("use encrypted transfer"), "{}", s.warnings[0].reason);
        assert!(s.warnings[0].reason.contains("encrypted-transfer"), "{}", s.warnings[0].reason);
        assert!(v.to_string().contains("abc123"));
    }
}
