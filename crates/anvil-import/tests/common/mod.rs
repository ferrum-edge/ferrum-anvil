#![allow(dead_code)]

use anvil_domain::Timestamp;
use anvil_domain::request::{Body, KeyValue, RequestSpec};
use anvil_domain::workspace::RequestDefinition;
use anvil_import::{ImportOptions, ImportResult, import};

pub fn fixture(path: &str) -> Vec<u8> {
    let p = format!("{}/tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

/// The credential key tests name placeholders with (the app derives one from
/// the profile's data key).
pub fn test_key() -> anvil_import::CredentialKey {
    anvil_import::CredentialKey::from_bytes([7; 32])
}

pub fn opts() -> ImportOptions {
    ImportOptions {
        imported_at: Some(Timestamp::from_ymd_hms(2026, 1, 2, 3, 4, 5).unwrap()),
        credential_key: Some(test_key()),
        ..Default::default()
    }
}

pub fn run(path: &str, o: &ImportOptions) -> ImportResult {
    import(&fixture(path), o).unwrap_or_else(|e| panic!("import {path}: {e}"))
}

pub fn req<'a>(r: &'a ImportResult, key: &str) -> &'a RequestDefinition {
    r.requests
        .iter()
        .find(|q| q.spec.source.as_ref().is_some_and(|s| s.operation_key == key))
        .unwrap_or_else(|| panic!("no request with key {key}; have {:?}", keys(r)))
}

pub fn keys(r: &ImportResult) -> Vec<String> {
    r.requests.iter().filter_map(|q| q.spec.source.as_ref().map(|s| s.operation_key.clone())).collect()
}

pub fn header<'a>(s: &'a RequestSpec, name: &str) -> Option<&'a KeyValue> {
    s.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name))
}

pub fn param<'a>(s: &'a RequestSpec, name: &str) -> Option<&'a KeyValue> {
    s.params.iter().find(|h| h.name == name)
}

pub fn json_body(s: &RequestSpec) -> serde_json::Value {
    match &s.body {
        Body::Json { text } => serde_json::from_str(text).unwrap_or_else(|e| panic!("body is not JSON ({e}): {text}")),
        other => panic!("expected a JSON body, got {other:?}"),
    }
}

pub fn codes(r: &ImportResult) -> Vec<String> {
    r.report.warnings.iter().chain(r.report.unsupported.iter()).map(|f| f.code.clone()).collect()
}

pub fn has(r: &ImportResult, code: &str) -> bool {
    codes(r).iter().any(|c| c == code)
}

pub fn has_at(r: &ImportResult, code: &str, pointer_part: &str) -> bool {
    r.report.warnings.iter().chain(r.report.unsupported.iter()).any(|f| f.code == code && f.pointer.contains(pointer_part))
}

/// `text` with the unquoted placeholder written for each named JSON member
/// (`"pin": {{secret_<16 hex>}}`) replaced by the given value, as the
/// engine's resolver substitutes it, parsed as JSON.
pub fn substituted(text: &str, members: &[(&str, &str)]) -> serde_json::Value {
    let mut t = text.to_string();
    for (member, v) in members {
        let key = format!("\"{member}\":");
        let after = t.find(&key).unwrap_or_else(|| panic!("no member {member}: {t}")) + key.len();
        let start = after + (t[after..].len() - t[after..].trim_start().len());
        assert!(t[start..].starts_with("{{"), "{member} is not an unquoted placeholder: {t}");
        let end = start + t[start..].find("}}").expect("a closed placeholder") + 2;
        t.replace_range(start..end, v);
    }
    serde_json::from_str(&t).unwrap_or_else(|e| panic!("not JSON after substitution ({e}): {t}"))
}

/// Whether `text` is exactly the placeholder an auth secret `field` gets:
/// `{{auth_<16 hex digits>_<field>}}`, possibly with a `_n` suffix.
pub fn is_auth_ref(text: &str, field: &str) -> bool {
    let Some(inner) = text.strip_prefix("{{auth_").and_then(|t| t.strip_suffix("}}")) else { return false };
    let Some((digest, rest)) = inner.split_at_checked(16) else { return false };
    digest.bytes().all(|b| b.is_ascii_hexdigit())
        && rest.strip_prefix('_').and_then(|r| r.strip_prefix(field)).is_some_and(|tail| {
            tail.is_empty() || tail.strip_prefix('_').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// The text of a template value.
pub fn template_of(v: &anvil_domain::secret::SensitiveValue) -> &str {
    match v {
        anvil_domain::secret::SensitiveValue::Template { value } => value,
        anvil_domain::secret::SensitiveValue::Secret { .. } => "",
    }
}

/// Whether `text` is a quarantined URL's placeholder, `{{url_<16 hex digits>}}`
/// (bound to the URL's text).
pub fn is_quarantined(text: &str) -> bool {
    text.strip_prefix("{{url_")
        .and_then(|t| t.strip_suffix("}}"))
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether `text` is exactly the placeholder a redacted header, query, form,
/// body, path or environment value gets: `{{secret_<16 hex digits>}}`.
pub fn is_secret_ref(text: &str) -> bool {
    text.strip_prefix("{{secret_")
        .and_then(|t| t.strip_suffix("}}"))
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub const FORM_MEDIA: &str = "application/x-www-form-urlencoded";
/// Insomnia sends the text of a form only for a type that is not exactly
/// [`FORM_MEDIA`].
pub const FORM_MEDIA_TYPED: &str = "application/x-www-form-urlencoded; charset=utf-8";

/// URL-encoded form text that fields would send differently: `%20`,
/// lower-case and needless escapes, a field without `=`, empty segments, an
/// escape that is not UTF-8, an escaped reference and a variable.
pub const FORM_TEXT_KEPT: &[&str] =
    &["a=b%20c&d=e+f", "l=%c3%a9", "mail=a@b.example", "x=1&flag&x=2", "a=1&&b=", "word=caf%E9", "q=%7B%7Bid%7D%7D", "a={{id}}&b=1"];

/// The first request's body is exactly `text`, as form text of the type
/// `mime`, and nothing says that it is sent differently.
pub fn assert_form_text(r: &ImportResult, mime: &str, text: &str) {
    match &r.requests[0].spec.body {
        Body::Raw { text: kept, content_type } => {
            assert_eq!(kept, text);
            assert_eq!(content_type.as_deref(), Some(mime), "{text}");
        }
        other => panic!("{text}: {other:?}"),
    }
    assert!(!has(r, "form_text_reencoded"), "{text}");
    // Only text without a name cannot be checked by name.
    assert_eq!(has(r, "body_not_scanned"), text.split('&').any(|p| !p.is_empty() && !p.contains('=')), "{text}");
}
