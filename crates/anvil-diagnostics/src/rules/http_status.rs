//! Generic HTTP status meaning. These findings state what the status means
//! and — explicitly — that the status alone does not identify which
//! component (gateway, WAF, application, intermediary) produced it.
//!
//! An RFC 9457 problem report in the body is quoted as evidence and in the
//! explanation, because its type, title and detail often separate causes the
//! status cannot (a 503 for draining, a full admission queue or a handler
//! deadline). It never changes the code, confidence, scope or owner: any
//! server on the path can send one.

use super::Ctx;
use crate::Draft;
use crate::facts::ProblemDetails;
use anvil_domain::diagnostics::{Confidence, EvidenceSource as E, Owner, Remediation, Severity, SourceScope};

/// What the explanation says of a `Retry-After` header: that it is there,
/// never its value.
pub const RETRY_AFTER_SENTENCE: &str =
    "The response carries a Retry-After header (how long to wait before retrying); the evidence has its value.";

/// What the explanation says of an `Allow` header: that it is there, never
/// its value.
pub const ALLOW_SENTENCE: &str = "The response carries an Allow header (the methods the resource allows); the evidence has its value.";

/// What the explanation says of an `Allow` header whose every field is
/// empty: that the resource allows no method. Emptiness holds no server
/// text.
pub const ALLOW_EMPTY_SENTENCE: &str = "The response carries an empty Allow header: the resource allows no method.";

pub fn rules(ctx: &Ctx<'_>, out: &mut Vec<Draft>) {
    let Some(r) = ctx.input.response else { return };
    if matches!(ctx.input.protocol, anvil_domain::request::Protocol::Grpc) {
        return; // gRPC semantics are evaluated from grpc-status
    }
    let s = r.status;
    if s < 400 {
        return;
    }
    let idx = ctx.attempt_index();
    let code = match s {
        401 => "http.unauthorized",
        403 => "http.forbidden",
        404 => "http.not_found",
        405 => "http.method_not_allowed",
        407 => "http.proxy_auth_required",
        408 => "http.request_timeout",
        413 => "http.payload_too_large",
        415 => "http.unsupported_media_type",
        429 => "http.too_many_requests",
        400..=499 => "http.client_error",
        502 => "http.bad_gateway",
        503 => "http.service_unavailable",
        504 => "http.gateway_timeout",
        _ => "http.server_error",
    };
    let owner = if s < 500 { Owner::Caller } else { Owner::Unknown };
    let sev = Severity::Error;
    let mut d = Draft::new(code, "http.status", Confidence::Confirmed, SourceScope::Unknown, owner, sev)
        .ev_at(E::HttpStatus, "status", s.to_string(), idx)
        .var("status", s.to_string())
        .var("reason", r.reason.clone().unwrap_or_default())
        .var("host", ctx.target_host());
    // Version 2: quotes an RFC 9457 problem report.
    // Version 3: names a Retry-After or Allow header without restating it.
    d.rule_version = 3;
    for h in ["www-authenticate", "retry-after", "allow", "x-ratelimit-remaining", "ratelimit-remaining"] {
        for v in r.header_values(h) {
            d = d.ev_at(E::HttpHeader, &format!("header.{h}"), v.to_string(), idx);
        }
    }
    // A header's value is the server's text: the explanation only says the
    // header is there, in Anvil's own fixed words, so no part of the value
    // can read as Anvil's explanation, and none needs redacting from it.
    // The evidence carries each value as received (redacted like the
    // record's headers).
    d = d.var("retry_after", if r.header_values("retry-after").is_empty() { String::new() } else { RETRY_AFTER_SENTENCE.into() });
    // An empty `Allow` means no method is allowed (RFC 9110, section
    // 10.2.1); that it is empty is no text of the server's. Only HTTP's
    // optional whitespace (space, tab; section 5.6.3) counts as empty: a
    // field of other whitespace is malformed text, left to the evidence.
    let allow = r.header_values("allow");
    let allow = if allow.is_empty() {
        String::new()
    } else if allow.iter().all(|v| v.trim_matches([' ', '\t']).is_empty()) {
        ALLOW_EMPTY_SENTENCE.into()
    } else {
        ALLOW_SENTENCE.into()
    };
    d = d.var("allow", allow);
    if let Some(e) = &ctx.body.json_error {
        d = d.ev_at(E::BodyContent, "body.error", e.clone(), idx);
    }
    d = match &ctx.body.problem {
        Some(p) => problem(d, p, s, idx),
        None => d.var("problem", String::new()),
    };
    out.push(d);
}

/// Quotes an RFC 9457 problem report: evidence, a sentence for `{problem}`,
/// what it does not prove, and who to give its identifiers to.
fn problem(mut d: Draft, p: &ProblemDetails, status: u16, idx: u32) -> Draft {
    for (key, value) in [
        ("body.problem.type", &p.type_uri),
        ("body.problem.title", &p.title),
        ("body.problem.detail", &p.detail),
        ("body.problem.instance", &p.instance),
    ] {
        if let Some(v) = value {
            d = d.ev_at(E::BodyContent, key, v.clone(), idx);
        }
    }
    if let Some(n) = p.status {
        d = d.ev_at(E::BodyContent, "body.problem.status", n.to_string(), idx);
    }
    if !p.withheld.is_empty() {
        d = d.ev_at(E::BodyContent, "body.problem.withheld", p.withheld.join(", "), idx);
    }
    // RFC 9457 §3.1.1: an absent type means `about:blank`, which adds
    // nothing beyond the status. `type` and `instance` are URI references:
    // one that is not is evidence only, never part of the wording.
    let named_type = p.type_uri.as_deref().filter(|t| !t.eq_ignore_ascii_case("about:blank") && is_uri_reference(t));
    let instance = p.instance.as_deref().filter(|i| is_uri_reference(i));
    let mut sentence = String::from("The body is an RFC 9457 problem report");
    if let Some(t) = named_type {
        sentence.push_str(&format!(" of type {}", quoted(t)));
    }
    if let Some(t) = &p.title {
        sentence.push_str(&format!(", titled {}", quoted(t)));
    }
    if let Some(t) = &p.detail {
        sentence.push_str(&format!(", with detail {}", quoted(t)));
    }
    // A quoted text that already ends a sentence ends this one too.
    let last_quoted = p.detail.as_deref().or(p.title.as_deref()).or(named_type).unwrap_or("");
    if !(sentence.ends_with('"') && last_quoted.ends_with(['.', '!', '?'])) {
        sentence.push('.');
    }
    if !p.withheld.is_empty() {
        let (members, subject) = match p.withheld.as_slice() {
            [one] => (format!("{one} member is"), "it is"),
            many => (format!("{} members are", many.join(", ")), "each is"),
        };
        sentence.push_str(&format!(
            " Its {members} not quoted: {subject} too long or carries control or invisible formatting characters; the response body has the text."
        ));
    }
    if let Some(n) = p.status.filter(|n| *n != status) {
        sentence.push_str(&format!(" It states status {n}, but the response status is {status}."));
        d = d
            .alt(format!(
                "An intermediary changed the status: the problem report states {n} (RFC 9457 requires the generator to send the same status)."
            ))
            .alt("The server that wrote the problem report sent a status that does not match it.");
    }
    d = d.var("problem", sentence).not_proven(
        "That the problem report is accurate, or which component on the path wrote it: any server can send application/problem+json.",
    );
    let ids = match (named_type, instance) {
        (Some(t), Some(i)) => Some(format!("type {} and instance {}", quoted(t), quoted(i))),
        (Some(t), None) => Some(format!("type {}", quoted(t))),
        (None, Some(i)) => Some(format!("instance {}", quoted(i))),
        (None, None) => None,
    };
    if let Some(ids) = ids {
        d.extra_remediation.push(Remediation {
            text: format!("When you ask the API's owner about this response, quote the problem report's {ids}: they name the condition the server reported."),
            owner: Owner::Caller,
        });
    }
    d
}

/// Whether `s` can be an RFC 3986 URI reference: no whitespace, quotes,
/// angle brackets or other characters a URI never contains unencoded.
fn is_uri_reference(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}'))
}

/// `s` as a JSON string: in double quotes, with any quote or backslash in it
/// escaped, so the response's text cannot end the quotation and continue as
/// Anvil's own words.
fn quoted(s: &str) -> String {
    serde_json::Value::from(s).to_string()
}
