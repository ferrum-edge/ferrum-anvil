//! Redaction for evidence, history, logs and safe-share exports.
//!
//! Two layers: (1) known-sensitive names (headers, query parameters, cookie
//! and JSON field names, plus any request field the user marked sensitive)
//! and (2) exact-value scrubbing of every secret value resolved during the
//! execution, including its canonical percent-encoded forms, its lowercase
//! hex (as a session transcript's hex preview shows it) and, for a secret
//! substituted into a hex- or base64-encoded session payload, the bytes it
//! decodes to, and for one that is part of a URL's host or port, the address
//! the URL was parsed to. In JSON a secret is replaced in the text as it was
//! written, before the text is decoded. URL components are percent-decoded before they are compared,
//! so an encoded secret is replaced whole rather than left in a reversible
//! form, and a finished URL that still reveals a secret once decoded (a
//! secret split across components) keeps only its scheme and authority.
//! Arbitrary content can still contain secrets Anvil cannot recognize;
//! exports show a preview for that reason.

use crate::vars::Resolver;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use anvil_domain::diagnostics::DiagnosticFinding;
use anvil_domain::execution::{ExecutionRecord, FailureKind, HeaderEntry, Phase, TransportFailure};
use anvil_domain::outcome::ProtocolStatus;
use anvil_domain::request::PayloadEncoding;
use anvil_domain::secret::REDACTED;
use base64::Engine as _;
use std::ops::Range;

/// Shorter values (and shorter forms of what a secret decodes to) are not
/// exact-value scrubbed: they would shred ordinary text. Name-based
/// redaction still applies to them.
pub const MIN_SECRET_LEN: usize = 4;

/// Bound on secret matches scrubbed from one retained response body; a body
/// with more is withheld whole rather than scanned on.
const MAX_BODY_MATCHES: usize = 1 << 20;

/// Bound work for many overlapping secrets in a repetitive value. Past this
/// budget the entire value is withheld, never a partly scrubbed prefix.
const MAX_SECRET_MATCHES: usize = 4_096;

/// Occurrences of one secret registered per decoded field (the first ones,
/// which a transcript preview shows).
const MAX_DECODED_WINDOWS: usize = 64;

/// Percent-decoding rounds applied to one URL component (covers values that
/// were encoded more than once).
const MAX_DECODE_ROUNDS: usize = 3;

/// Stands in for a parser's message that quotes only part of a secret value.
const PARSER_MESSAGE_WITHHELD: &str =
    "the value is not valid here; the parser's message is left out because it quotes part of a secret variable's value";

/// Headers whose values are URLs (and so may carry encoded query values).
/// `Link` and `Refresh` embed URLs in a larger value and are handled apart.
const URL_HEADERS: &[&str] = &["location", "content-location", "referer"];

use anvil_domain::diagnostics::URL_EVIDENCE_KEYS as URL_EVIDENCE;

/// Derived, non-raw-header diagnostic evidence keys under the `header.`
/// namespace (for example, catalog-known challenge scheme names extracted from
/// `WWW-Authenticate`). Excluded from raw-header name-based redaction so a
/// sensitive substring in the key name does not mask the derived metadata;
/// values are still scrubbed with [`Redactor::metadata_text`].
///
/// Kept as an explicit allowlist rather than skipping dotted names, because
/// `.` is a valid RFC 9110 header token character (`tchar`) and a real dotted
/// header such as `x.auth-token` must still be redacted as a header.
const DERIVED_HEADER_EVIDENCE: &[&str] = &["header.www-authenticate.schemes"];

// The engine's credential names live in `anvil_domain::credential_names`,
// which the bundle export sanitizer reads too.
use anvil_domain::credential_names::{ENGINE_SENSITIVE_HEADERS as SENSITIVE_HEADERS, ENGINE_SENSITIVE_NAME_PARTS as SENSITIVE_NAME_PARTS};

pub fn is_sensitive_name(name: &str, extra: &[String]) -> bool {
    let n = name.to_ascii_lowercase();
    if SENSITIVE_HEADERS.contains(&n.as_str()) || extra.iter().any(|e| e.eq_ignore_ascii_case(&n)) {
        return true;
    }
    SENSITIVE_NAME_PARTS.iter().any(|p| n == *p || n.contains(p) && n.len() <= 48)
}

/// Whether a configured header or form field name marks a credential that must not follow
/// a redirect to another origin. Broader than [`is_sensitive_name`], which
/// decides redaction: no length limit, and names ending in `-key` / `_key`
/// (`X-Master-Key`, `Subscription-Key`, ...) count too.
pub fn is_credential_name(name: &str, extra: &[String]) -> bool {
    let n = name.to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&n.as_str())
        || extra.iter().any(|e| e.eq_ignore_ascii_case(&n))
        || SENSITIVE_NAME_PARTS.iter().any(|p| n.contains(p))
        || n.ends_with("-key")
        || n.ends_with("_key")
}

#[derive(Clone, Default)]
pub struct Redactor {
    /// Secret values, longest first (compared against decoded URL components).
    secrets: Vec<String>,
    /// Every form of each secret value in [`secret_forms`] (the value, its
    /// lowercase hex, its canonical percent encodings, its JSON, Rust and XML
    /// escaping, and its multipart part-name quoting), longest first
    /// (scrubbed from arbitrary text).
    matcher: Option<AhoCorasick>,
    /// The same patterns compared ignoring ASCII case, for fields a protocol
    /// normalizes (header names, content codings are lowercased).
    any_case: Option<AhoCorasick>,
    /// The patterns, lowercased, kept only when `any_case` cannot be built,
    /// so case-insensitive redaction degrades to a slower pass instead of
    /// silently becoming case-sensitive.
    any_case_fallback: Vec<String>,
    /// Patterns retained only when the matcher cannot be built, so redaction
    /// degrades to a slower replacement pass instead of silently failing.
    fallback_patterns: Vec<String>,
    extra_names: Vec<String>,
    /// Auth parameters (a username or API key name) that took a secret
    /// variable (`Resolver::hidden_parameters`). Where Anvil writes them in a
    /// known place (a header, query or cookie name, the WS-Security
    /// username) they are hidden whatever their length; other text keeps the
    /// `MIN_SECRET_LEN` rule.
    hidden: Vec<String>,
}

impl Redactor {
    pub fn new(secrets: Vec<String>, extra_names: Vec<String>) -> Self {
        let mut r = Redactor {
            secrets,
            matcher: None,
            any_case: None,
            any_case_fallback: vec![],
            fallback_patterns: vec![],
            extra_names,
            hidden: vec![],
        };
        r.secrets.retain(|s| s.len() >= MIN_SECRET_LEN);
        r.reindex();
        r
    }

    /// The redactor for one execution: every secret value the resolver
    /// substituted or saw in a sensitive field, the configured names, and the
    /// names of the request fields marked sensitive.
    pub fn for_execution(r: &Resolver, names: &[String]) -> Self {
        let mut all = names.to_vec();
        for n in r.sensitive_names.lock().iter() {
            if !all.iter().any(|x| x.eq_ignore_ascii_case(n)) {
                all.push(n.clone());
            }
        }
        let mut secrets = r.used_secrets.lock().clone();
        secrets.extend(r.decoded_secrets.lock().iter().cloned());
        let mut redactor = Redactor::new(secrets, all);
        redactor.hide_parameters(&r.hidden_parameters.lock());
        redactor
    }

    /// Take in auth parameters to hide where Anvil writes them (the
    /// `hidden` field).
    /// A value is kept as resolved and, when that differs, trimmed.
    fn hide_parameters(&mut self, values: &[String]) {
        for v in values {
            for form in [v.as_str(), v.trim()] {
                if !form.is_empty() && !self.hidden.iter().any(|h| h == form) {
                    self.hidden.push(form.to_string());
                }
            }
        }
    }

    /// Whether a structured component Anvil writes or reads back (a header,
    /// query or cookie name or value, a URL path segment or bare query part)
    /// is a hidden auth parameter, whatever its length: equal to one as
    /// written or in any of its decodings ([`decoded_forms`]), ignoring ASCII
    /// case (HTTP/2 and HTTP/3 lowercase names), compared both exactly and
    /// with surrounding whitespace trimmed from both sides.
    pub(crate) fn hides_parameter(&self, component: &str) -> bool {
        if self.hidden.is_empty() {
            return false;
        }
        let forms = decoded_forms(component);
        self.hidden.iter().any(|h| {
            let trimmed = h.trim();
            forms.iter().any(|f| f.eq_ignore_ascii_case(h) || (!trimmed.is_empty() && f.trim().eq_ignore_ascii_case(trimmed)))
        })
    }

    /// The one test for a structured component: it hides a secret
    /// ([`Redactor::hides_secret`]) or is a hidden auth parameter
    /// ([`Redactor::hides_parameter`]).
    pub(crate) fn hides_component(&self, component: &str) -> bool {
        self.hides_secret(component) || self.hides_parameter(component)
    }

    /// A request body as previewed, before any secret value is replaced: a
    /// hidden auth parameter is withheld where the generated WS-Security
    /// header writes it (`wsse:Username`, XML-escaped), whatever its length.
    /// It runs first, so a secret replaced in the surrounding markup (a
    /// password that is literally `wsse`) cannot hide the element from it.
    ///
    /// `body` can be a window that ends inside the element (a long username
    /// past the captured bytes, or the preview's cut): while any parameter is
    /// hidden, a last `wsse:Username` without a complete closing tag loses
    /// all its content, to the end, whatever that content is (it can end in
    /// part of the closing tag or a code point the window split). The
    /// preview cuts inside it, so `redact_then_cut` sees the change cross
    /// its cut and ends the preview with the marker where the content
    /// starts. An element that closes is withheld only when its whole
    /// content is a hidden value.
    pub(crate) fn hide_written_parameters(&self, body: &str) -> String {
        const OPEN: &str = "<wsse:Username>";
        const CLOSE: &str = "</wsse:Username>";
        let mut out = body.to_string();
        if self.hidden.is_empty() {
            return out;
        }
        let escaped: Vec<String> = self.hidden.iter().map(|h| anvil_auth::wsse::xml_escape(h.as_str())).collect();
        for h in &escaped {
            let written = format!("{OPEN}{h}{CLOSE}");
            if out.contains(&written) {
                out = out.replace(&written, &format!("{OPEN}{REDACTED}{CLOSE}"));
            }
        }
        if let Some(open) = out.rfind(OPEN) {
            let start = open + OPEN.len();
            let content = &out[start..];
            if !content.contains(CLOSE) {
                out.truncate(start);
            }
        }
        out
    }

    /// Take in what the resolver has seen since this redactor was built:
    /// secret values substituted by templates resolved later (a session's
    /// messages, metadata or payloads), what those in an encoded payload
    /// decode to, and request fields marked sensitive.
    pub fn refresh_used_secrets(&mut self, r: &Resolver) {
        let before = self.secrets.len();
        let decoded = r.decoded_secrets.lock().clone();
        for s in r.used_secrets.lock().iter().chain(decoded.iter()) {
            if s.len() >= MIN_SECRET_LEN && !self.secrets.contains(s) {
                self.secrets.push(s.clone());
            }
        }
        if self.secrets.len() != before {
            self.reindex();
        }
        for n in r.sensitive_names.lock().iter() {
            if !self.extra_names.iter().any(|x| x.eq_ignore_ascii_case(n)) {
                self.extra_names.push(n.clone());
            }
        }
        self.hide_parameters(&r.hidden_parameters.lock());
    }

    /// The patterns [`Redactor::reindex`] builds its matchers from.
    #[cfg(test)]
    fn fallback_patterns_for_test(&self) -> Vec<String> {
        let mut patterns: Vec<String> = self.secrets.iter().map(String::as_str).flat_map(secret_forms).collect();
        sort_longest_first(&mut patterns);
        patterns
    }

    /// Longest first so overlapping values are fully covered.
    fn reindex(&mut self) {
        sort_longest_first(&mut self.secrets);
        let mut patterns: Vec<String> = self.secrets.iter().map(String::as_str).flat_map(secret_forms).collect();
        sort_longest_first(&mut patterns);
        self.any_case = if patterns.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .kind(Some(AhoCorasickKind::ContiguousNFA))
                .match_kind(MatchKind::Standard)
                .ascii_case_insensitive(true)
                .build(&patterns)
                .ok()
        };
        self.any_case_fallback = if self.any_case.is_none() { patterns.iter().map(|p| p.to_ascii_lowercase()).collect() } else { vec![] };
        self.matcher = if patterns.is_empty() {
            self.fallback_patterns.clear();
            None
        } else {
            match AhoCorasickBuilder::new().kind(Some(AhoCorasickKind::ContiguousNFA)).match_kind(MatchKind::Standard).build(&patterns) {
                Ok(matcher) => {
                    self.fallback_patterns.clear();
                    Some(matcher)
                }
                Err(_) => {
                    self.fallback_patterns = patterns;
                    None
                }
            }
        };
    }

    /// Take in another redactor's secret values and names (the exchanges of
    /// an MCP session each have their own).
    pub(crate) fn absorb(&mut self, other: &Redactor) {
        let before = self.secrets.len();
        for s in &other.secrets {
            if !self.secrets.contains(s) {
                self.secrets.push(s.clone());
            }
        }
        if self.secrets.len() != before {
            self.reindex();
        }
        for n in &other.extra_names {
            if !self.extra_names.iter().any(|x| x.eq_ignore_ascii_case(n)) {
                self.extra_names.push(n.clone());
            }
        }
        self.hide_parameters(&other.hidden);
    }

    pub fn add_secret(&mut self, s: &str) {
        if s.len() >= MIN_SECRET_LEN && !self.secrets.iter().any(|x| x == s) {
            self.secrets.push(s.to_string());
            self.reindex();
        }
    }

    /// Add multiple secret values and rebuild matchers once.
    pub fn add_secrets<I: IntoIterator<Item = String>>(&mut self, secrets: I) {
        let before = self.secrets.len();
        for s in secrets {
            if s.len() >= MIN_SECRET_LEN && !self.secrets.iter().any(|x| x == &s) {
                self.secrets.push(s);
            }
        }
        if self.secrets.len() != before {
            self.reindex();
        }
    }

    /// Mark an additional header, parameter or field name as sensitive.
    pub fn add_name(&mut self, name: &str) {
        if !self.extra_names.iter().any(|x| x.eq_ignore_ascii_case(name)) {
            self.extra_names.push(name.to_string());
        }
    }

    /// Scrub raw secret values, their canonical percent encodings and JSON,
    /// Rust and XML string escapes from arbitrary text.
    ///
    /// Limits: only the raw value, the encodings in [`encoded_forms`], its
    /// lowercase hex, the value's JSON string escaping (as rendered in JSON
    /// diagnostics), its Rust escaping (as a `{:?}`-formatted message quotes
    /// it), its XML escaping (as a generated WS-Security header writes it)
    /// and its multipart part-name quoting are recognized. A secret encoded
    /// any other way (partly or doubly percent-encoded, base64, numeric
    /// character references), split by other content, or shorter than 4
    /// characters passes through, and names are
    /// not consulted. Use [`Redactor::url`], [`Redactor::header`] or
    /// [`Redactor::json_text`] where the structure is known.
    pub fn text(&self, s: &str) -> String {
        let Some(matcher) = &self.matcher else {
            return if self.fallback_patterns.is_empty() { s.to_string() } else { fallback_redact(s, &self.fallback_patterns) };
        };
        replace_matches(matcher, s)
    }

    /// [`Redactor::text`] ignoring ASCII case, for text a protocol may have
    /// case-folded after the secret was sent: header names, content codings,
    /// and messages that quote them.
    pub fn text_any_case(&self, s: &str) -> String {
        match &self.any_case {
            Some(m) => replace_matches(m, s),
            None if self.any_case_fallback.is_empty() => s.to_string(),
            None => replace_ranges(s, fallback_ranges(&s.to_ascii_lowercase(), &self.any_case_fallback)),
        }
    }

    /// Metadata with a known reversibly encoded value is withheld when its
    /// original structural role is unavailable (for example, a late-learned
    /// extraction in an assertion's observed value).
    pub(crate) fn metadata_text(&self, s: &str) -> String {
        if self.hides_secret(s) { REDACTED.to_string() } else { self.text_any_case(s) }
    }

    /// True when a component, once percent-decoded (and with `+` read as a
    /// space), contains a secret value ignoring ASCII case. Raw occurrences are scrubbed by
    /// [`Redactor::text`] before components are examined.
    pub(crate) fn hides_secret(&self, component: &str) -> bool {
        if self.secrets.is_empty() || !component.contains(['%', '+']) {
            return false;
        }
        let mut layer: Vec<u8> = component.as_bytes().to_vec();
        for _ in 0..MAX_DECODE_ROUNDS {
            let decoded: Vec<u8> = percent_encoding::percent_decode(&layer).collect();
            let plus: Vec<u8> = layer.iter().map(|&b| if b == b'+' { b' ' } else { b }).collect();
            let form: Vec<u8> = percent_encoding::percent_decode(&plus).collect();
            if self.secrets.iter().any(|s| contains_bytes(&decoded, s.as_bytes()) || contains_bytes(&form, s.as_bytes())) {
                return true;
            }
            if decoded == layer {
                break;
            }
            layer = decoded;
        }
        false
    }

    /// True when a secret can be read from `s` directly or after undoing up to
    /// [`MAX_DECODE_ROUNDS`] layers of percent-encoding, with `+` read either
    /// way at every layer.
    fn reveals_secret(&self, s: &str) -> bool {
        if self.secrets.is_empty() {
            return false;
        }
        // Nothing to decode: only a raw occurrence can reveal a secret.
        if !s.contains(['%', '+']) {
            return self.secrets.iter().any(|x| contains_bytes(s.as_bytes(), x.as_bytes()));
        }
        let mut layers: Vec<Vec<u8>> = vec![s.as_bytes().to_vec()];
        for round in 0..=MAX_DECODE_ROUNDS {
            if layers.iter().any(|l| self.secrets.iter().any(|x| contains_bytes(l, x.as_bytes()))) {
                return true;
            }
            if round == MAX_DECODE_ROUNDS {
                break;
            }
            let mut next: Vec<Vec<u8>> = Vec::new();
            for l in &layers {
                let plus: Vec<u8> = l.iter().map(|&b| if b == b'+' { b' ' } else { b }).collect();
                let plain: Vec<u8> = percent_encoding::percent_decode(l).collect();
                let form: Vec<u8> = percent_encoding::percent_decode(&plus).collect();
                for d in [plain, form] {
                    if !next.contains(&d) {
                        next.push(d);
                    }
                }
            }
            layers = next;
        }
        false
    }

    /// Whether `scrubbed` text (its known values already replaced) still
    /// holds [`MIN_SECRET_LEN`] or more consecutive bytes of a secret value,
    /// ignoring ASCII case. A parser splits or decodes the text it reads, so
    /// its message can quote a piece of a value that is not found whole.
    fn shows_part(&self, scrubbed: &str) -> bool {
        if self.secrets.is_empty() {
            return false;
        }
        let pieces = |s: &str| -> Vec<[u8; MIN_SECRET_LEN]> {
            s.to_ascii_lowercase().as_bytes().windows(MIN_SECRET_LEN).filter_map(|w| w.try_into().ok()).collect()
        };
        let mut shown = pieces(&scrubbed.replace(REDACTED, " "));
        shown.sort_unstable();
        self.secrets.iter().any(|s| pieces(s).iter().any(|p| shown.binary_search(p).is_ok()))
    }

    /// A header value with its credential redacted. A header with a
    /// sensitive name keeps only the parts that describe its credential (the
    /// scheme word of an `Authorization`-like header, cookie names and
    /// `Set-Cookie` attributes), and those are scrubbed of every known secret
    /// value first: a server can echo a credential it received into any of
    /// them. Scrubbing the whole value before it is split also replaces a
    /// secret that spans a `;`, `=` or space whole.
    pub fn header(&self, name: &str, value: &str) -> String {
        let sensitive = is_sensitive_name(name, &self.extra_names);
        // Structured redaction must see original query names and userinfo.
        // Scrubbing `token` or a URL prefix first can conceal that structure.
        if !sensitive && URL_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) {
            return self.url(value);
        }
        if !sensitive && (name.eq_ignore_ascii_case("link") || name.eq_ignore_ascii_case("refresh")) {
            let scrubbed = self.text_any_case(value);
            if !same_delimiters(value, &scrubbed, b":/?#&=@<>;\"'") {
                return REDACTED.to_string();
            }
            let structured = if name.eq_ignore_ascii_case("link") { self.link(value) } else { self.refresh(value) };
            return self.text_any_case(&structured);
        }
        let scrubbed = self.text_any_case(value);
        // Inspect encoded cookie names and Path/Domain values while their
        // original names still identify the structure. If that inspection
        // and a crossing raw match interact, withhold the whole value.
        let prepared = if sensitive && name.eq_ignore_ascii_case("set-cookie") {
            value.split_once('=').map(|(key, rest)| {
                let key = if self.hides_component(key.trim()) { REDACTED } else { key };
                match rest.split_once(';') {
                    Some((credential, attrs)) => format!("{key}={credential};{}", self.set_cookie_attrs(attrs)),
                    None => format!("{key}={rest}"),
                }
            })
        } else if sensitive && name.eq_ignore_ascii_case("cookie") {
            Some(
                value
                    .split(';')
                    .map(|part| match part.split_once('=') {
                        Some((key, rest)) if self.hides_component(key.trim()) => format!("{REDACTED}={rest}"),
                        _ => part.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(";"),
            )
        } else {
            None
        };
        let scrubbed = match prepared.filter(|prepared| prepared != value) {
            Some(_) if !same_delimiters(value, &scrubbed, b";=") => return REDACTED.to_string(),
            Some(prepared) => self.text_any_case(&prepared),
            None => scrubbed,
        };
        let value = scrubbed.as_str();
        if sensitive {
            let value = self.text(value);
            let value = value.as_str();
            // Keep the scheme word for Authorization-like headers (e.g. "Bearer").
            let lower = name.to_ascii_lowercase();
            if (lower == "authorization" || lower == "proxy-authorization")
                && let Some((scheme, _)) = value.split_once(' ')
            {
                return format!("{scheme} {REDACTED}");
            }
            if lower == "cookie" {
                return value
                    .split(';')
                    .map(|c| match c.split_once('=') {
                        Some((k, _)) => {
                            let name = k.trim();
                            if self.hides_component(name) { format!("{REDACTED}={REDACTED}") } else { format!("{name}={REDACTED}") }
                        }
                        None => REDACTED.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
            }
            if lower == "set-cookie" {
                return match value.split_once('=') {
                    Some((k, rest)) => {
                        let name = k.trim();
                        let name = if self.hides_component(name) { REDACTED } else { name };
                        let attrs = rest.split_once(';').map(|(_, a)| format!(";{}", self.set_cookie_attrs(a))).unwrap_or_default();
                        format!("{name}={REDACTED}{attrs}")
                    }
                    None => REDACTED.to_string(),
                };
            }
            return REDACTED.to_string();
        }
        self.text(value)
    }

    fn set_cookie_attrs(&self, attrs: &str) -> String {
        attrs
            .split(';')
            .map(|attr| match attr.split_once('=') {
                Some((name, value))
                    if matches!(name.trim().to_ascii_lowercase().as_str(), "path" | "domain") && self.hides_component(value.trim()) =>
                {
                    format!("{name}={REDACTED}")
                }
                _ => attr.to_string(),
            })
            .collect::<Vec<_>>()
            .join(";")
    }

    /// `Link` (RFC 8288): every `<URI-reference>` is redacted as a URL, and so
    /// is the value of an `anchor` parameter, which is a URI reference too.
    fn link(&self, value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        let mut rest = value;
        while let Some(start) = rest.find('<') {
            let Some(len) = rest[start + 1..].find('>') else { break };
            out.push_str(&self.link_params(&rest[..start]));
            out.push('<');
            out.push_str(&self.url(&rest[start + 1..start + 1 + len]));
            out.push('>');
            rest = &rest[start + 2 + len..];
        }
        out.push_str(&self.link_params(rest));
        out
    }

    /// The parameters between `Link` URI references with every `anchor`
    /// value (quoted or not) redacted as a URL.
    fn link_params(&self, params: &str) -> String {
        let mut out = String::with_capacity(params.len());
        let mut rest = params;
        while let Some(at) = anchor_value_start(rest) {
            out.push_str(&rest[..at]);
            let value = &rest[at..];
            let (redacted, after) = match value.strip_prefix('"') {
                Some(quoted) => match quoted.find('"') {
                    Some(end) => (format!("\"{}\"", self.url(&quoted[..end])), &quoted[end + 1..]),
                    None => (format!("\"{}", self.url(quoted)), ""),
                },
                None => {
                    let end = value.find([';', ',']).unwrap_or(value.len());
                    (self.url(&value[..end]), &value[end..])
                }
            };
            out.push_str(&redacted);
            rest = after;
        }
        out.push_str(rest);
        out
    }

    /// `Refresh` (`5; url=https://…`): the target after `url=` is redacted as
    /// a URL, keeping surrounding quotes.
    fn refresh(&self, value: &str) -> String {
        let Some(at) = value.to_ascii_lowercase().find("url=") else { return self.url(value) };
        let (head, target) = value.split_at(at + 4);
        let quote = target.chars().next().filter(|c| matches!(*c, '"' | '\'') && target.len() > 1 && target.ends_with(*c));
        if let Some(q) = quote {
            return format!("{head}{q}{}{q}", self.url(&target[1..target.len() - 1]));
        }
        format!("{head}{}", self.url(target))
    }

    /// An inferred note of a prepared request with its values redacted. An
    /// auth fact's `htu` (the DPoP target URI) is a URL whose path can carry a
    /// secret, so it is redacted as a URL.
    pub fn inferred(&self, line: &str) -> String {
        let scrubbed = self.text_any_case(line);
        match line.strip_prefix("auth ").and_then(|l| l.split_once(": ")) {
            Some((k, v)) if k.ends_with(".htu") => {
                let prefix = format!("auth {k}: ");
                if !scrubbed.starts_with(&prefix) || !same_delimiters(line, &scrubbed, b" :/?#&=@") {
                    return REDACTED.to_string();
                }
                self.text_any_case(&format!("auth {k}: {}", self.url(v)))
            }
            _ => self.metadata_text(line),
        }
    }

    /// A diagnostic finding with its values redacted. URL-valued evidence is
    /// redacted as a URL, and so are its copies in the explanation and the
    /// remediation steps. Other text
    /// can quote response metadata (header values, the reason phrase), so a
    /// reversibly encoded secret in it is withheld like in the metadata.
    ///
    /// Header evidence (`header.<name>`) is redacted as that header is in the
    /// record ([`Redactor::headers`]: a header name the user marks sensitive
    /// and a hidden auth parameter, however short, mask it too), and is
    /// withheld whole when its captured value hides a secret once decoded,
    /// judged before a literal match can break that secret up. Keys in
    /// [`DERIVED_HEADER_EVIDENCE`] carry derived, non-raw-header metadata
    /// (such as `header.www-authenticate.schemes`) and bypass raw-header
    /// name-based masking, falling through to [`Redactor::metadata_text`] so
    /// known secrets are still scrubbed.
    pub fn finding(&self, f: &mut DiagnosticFinding) {
        f.title = self.metadata_text(&f.title);
        // (original, redacted) for each URL-valued evidence item that changed.
        let mut urls: Vec<(String, String)> = Vec::new();
        for e in &mut f.evidence {
            if let Some(name) = e
                .key
                .strip_prefix("header.")
                .filter(|_| !URL_EVIDENCE.contains(&e.key.as_str()) && !DERIVED_HEADER_EVIDENCE.contains(&e.key.as_str()))
            {
                e.value = if self.hides_secret(&e.value) {
                    REDACTED.to_string()
                } else {
                    let shown = self.headers(&[HeaderEntry { name: name.to_string(), value: e.value.clone() }]);
                    shown.into_iter().next().map_or_else(|| REDACTED.to_string(), |h| h.value)
                };
                continue;
            }
            if !URL_EVIDENCE.contains(&e.key.as_str()) {
                e.value = self.metadata_text(&e.value);
                continue;
            }
            let redacted = self.url(&e.value);
            if !e.value.is_empty() && redacted != e.value {
                urls.push((e.value.clone(), redacted.clone()));
            }
            e.value = redacted;
        }
        f.explanation = self.metadata_text(&replace_each_once(&f.explanation, &urls));
        for remediation in &mut f.remediation {
            remediation.text = replace_each_once(&remediation.text, &urls);
        }
        for a in f.alternatives.iter_mut().chain(f.does_not_prove.iter_mut()).chain(f.confirm_with.iter_mut()) {
            *a = self.metadata_text(a);
        }
        for remediation in &mut f.remediation {
            remediation.text = self.metadata_text(&remediation.text);
        }
    }

    /// Headers with their values redacted ([`Redactor::header`]) and every
    /// known secret scrubbed from their names, in any letter case (HTTP/2 and
    /// HTTP/3 lowercase names): a server can echo a credential into a header
    /// name as easily as into a value.
    pub fn headers(&self, h: &[HeaderEntry]) -> Vec<HeaderEntry> {
        h.iter()
            .map(|e| {
                // A header named by a hidden auth parameter (an API key
                // header) is withheld whatever the name's length, and so is a
                // value that is one.
                let name = if self.hides_parameter(&e.name) { REDACTED.to_string() } else { self.text_any_case(&e.name) };
                // A later runner pass cannot infer a URL/cookie role from a
                // masked name, so no value survives losing its identifying name.
                let value = if name != e.name || name.contains(REDACTED) || self.hides_parameter(&e.value) {
                    REDACTED.to_string()
                } else {
                    self.metadata_text(&self.header(&e.name, &e.value))
                };
                HeaderEntry { name, value }
            })
            .collect()
    }

    /// A failure's message and field, ignoring ASCII case (a message can
    /// quote a header or metadata name a protocol lowercased). Its phase,
    /// kind and typed fields are kept. The message of a request field that
    /// does not parse is left out when it quotes only part of a secret value
    /// ([`Redactor::shows_part`]).
    pub(crate) fn failure(&self, f: &mut TransportFailure) {
        f.message = self.text_any_case(&f.message);
        let parsed = matches!(f.kind, FailureKind::InvalidUrl | FailureKind::BodySerialization | FailureKind::LintBlocked);
        if parsed && f.phase == Phase::Prepare && self.shows_part(&f.message) {
            f.message = PARSER_MESSAGE_WITHHELD.to_string();
        }
        f.field = f.field.as_deref().map(|s| self.text_any_case(s));
    }

    /// Scrub metadata and every persisted copy of it. Engine assembly calls
    /// this after operational consumers finish; the runner repeats the same
    /// pass when a sensitive extraction teaches it a new secret.
    pub fn record_metadata(&self, r: &mut ExecutionRecord) {
        let scrub = |v: &mut Option<String>| {
            if let Some(s) = v {
                *s = self.metadata_text(s);
            }
        };
        r.prepared.method = self.metadata_text(&r.prepared.method);
        r.prepared.url = self.metadata_text(&self.url(&r.prepared.url));
        for note in &mut r.prepared.inferred {
            *note = self.metadata_text(&self.inferred(note));
        }
        r.prepared.headers = self.headers(&r.prepared.headers);
        scrub(&mut r.prepared.content_type);
        // The label names a resolved username or API key name, which a
        // template can take from a secret.
        r.prepared.auth_label = self.metadata_text(&r.prepared.auth_label);
        scrub(&mut r.prepared.proxy);
        crate::record::redact_attempts(&mut r.attempts, self);
        if let Some(resp) = &mut r.response {
            resp.headers = self.headers(&resp.headers);
            resp.trailers = self.headers(&resp.trailers);
            scrub(&mut resp.reason);
            scrub(&mut resp.body.content_type);
            scrub(&mut resp.body.content_encoding);
            scrub(&mut resp.body.decoding_detail);
        }
        match &mut r.outcome.protocol_status {
            ProtocolStatus::Http { reason, .. } => scrub(reason),
            ProtocolStatus::Grpc { grpc_message, .. } => scrub(grpc_message),
            ProtocolStatus::WebSocket { close_reason, extensions, .. } => {
                *close_reason = self.metadata_text(close_reason);
                if let Some(e) = extensions {
                    scrub(&mut e.offered);
                    scrub(&mut e.answered);
                    scrub(&mut e.problem);
                    if let Some(violation) = &mut e.violation {
                        scrub(&mut violation.detail);
                    }
                }
            }
            ProtocolStatus::Udp { masque: Some(t), .. } => {
                t.proxy = self.metadata_text(&t.proxy);
                t.target = self.metadata_text(&t.target);
            }
            _ => {}
        }
        r.outcome.summary = self.metadata_text(&r.outcome.summary);
        // A refused redirect's warning is fixed words from its typed cause
        // and status (no traffic text): it is restated, not scrubbed, so a
        // secret equal to those words cannot mask the reason.
        let status = r.response.as_ref().map(|resp| resp.status);
        for w in &mut r.outcome.warnings {
            w.message = match r.outcome.redirect_refusal {
                Some(refusal) if w.code == anvil_domain::outcome::WarningCode::RedirectNotFollowed => {
                    if status.is_none() && r.outcome.transport == anvil_domain::outcome::TransportState::Failed {
                        crate::record::refused_redirect_discarded(Some(refusal))
                    } else {
                        refusal.warning(status)
                    }
                }
                _ => self.metadata_text(&w.message),
            };
        }
        for finding in &mut r.findings {
            self.finding(finding);
        }
        for a in &mut r.assertion_results {
            a.label = self.metadata_text(&a.label);
            a.message = self.metadata_text(&a.message);
            scrub(&mut a.actual);
        }
        if let Some(st) = &mut r.stream {
            // Hex previews too: the redactor knows secrets' hex forms.
            for m in &mut st.messages {
                m.preview = self.text(&m.preview);
                for s in [&mut m.event_id, &mut m.event_type].into_iter().flatten() {
                    *s = self.text(s);
                }
            }
        }
    }

    /// Redact sensitive query parameter values and secret values in a URL.
    /// Path segments, query names and values and the fragment are compared
    /// after percent-decoding; a component that hides a secret is replaced
    /// whole, so no reversible encoding of it survives. The fragment is read
    /// as `k=v` pairs too (e.g. `#access_token=…`). If the finished URL still
    /// reveals a secret once decoded (a secret split across components by a
    /// raw `/` or `&`), everything after the authority is replaced.
    pub fn url(&self, u: &str) -> String {
        let scrubbed = self.text_any_case(u);
        if !same_delimiters(u, &scrubbed, b":/?#&=@") {
            // A secret crosses a structural boundary. Withhold the path;
            // retain only an origin that survives userinfo/value scrubbing.
            let safe = redact_userinfo(u);
            let Some((scheme, rest)) = safe.split_once("://").filter(|(scheme, _)| is_scheme(scheme)) else {
                return REDACTED.to_string();
            };
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let origin = format!("{scheme}://{}", &rest[..end]);
            return if self.text_any_case(&origin) != origin || self.reveals_secret(&origin) {
                REDACTED.to_string()
            } else {
                format!("{origin}/{REDACTED}")
            };
        }
        let (base, frag) = match u.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (u, None),
        };
        let (before_query, query) = match base.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (base, None),
        };
        let mut out = self.url_path(before_query);
        if let Some(q) = query {
            out = format!("{out}?{}", self.pairs(q));
        }
        // Userinfo in the authority is always sensitive.
        let out = redact_userinfo(&out);
        let out = match frag {
            Some(f) => format!("{out}#{}", self.pairs(f)),
            None => out,
        };
        self.seal(self.text_any_case(&out))
    }

    /// `k=v&k=v` (a query or a fragment) with sensitive names' values and
    /// every name, value or bare part that hides a secret replaced.
    fn pairs(&self, q: &str) -> String {
        q.split('&')
            .map(|kv| match kv.split_once('=') {
                Some((k, v)) => {
                    let dk = percent_encoding::percent_decode_str(k).decode_utf8_lossy();
                    // A query API key named by a hidden auth parameter: the
                    // name and its value are withheld.
                    let hidden = self.hides_parameter(k);
                    let k = if hidden || self.hides_secret(k) { REDACTED } else { k };
                    if hidden || is_sensitive_name(&dk, &self.extra_names) || self.hides_component(v) {
                        format!("{k}={REDACTED}")
                    } else {
                        format!("{k}={v}")
                    }
                }
                None if self.hides_component(kv) => REDACTED.to_string(),
                None => kv.to_string(),
            })
            .collect::<Vec<_>>()
            .join("&")
    }

    /// Final whole-URL check: components are examined one at a time, so a
    /// secret containing a delimiter that was left raw is split across them.
    /// If the finished URL still reveals a secret, only its scheme and
    /// authority are kept (nothing at all if even that reveals one).
    fn seal(&self, u: String) -> String {
        if !self.reveals_secret(&u) {
            return u;
        }
        let sealed = match u.split_once("://").filter(|(scheme, _)| is_scheme(scheme)) {
            Some((scheme, rest)) => {
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                format!("{scheme}://{}/{REDACTED}", &rest[..end])
            }
            None => REDACTED.to_string(),
        };
        if self.reveals_secret(&sealed) { REDACTED.to_string() } else { sealed }
    }

    /// `scheme://authority/path` (or a bare path) with every path segment that
    /// hides a secret replaced.
    fn url_path(&self, s: &str) -> String {
        let (prefix, path) = match s.split_once("://") {
            Some((scheme, rest)) => {
                let end = rest.find('/').unwrap_or(rest.len());
                (format!("{scheme}://{}", &rest[..end]), &rest[end..])
            }
            None => (String::new(), s),
        };
        let path: Vec<&str> = path.split('/').map(|seg| if self.hides_component(seg) { REDACTED } else { seg }).collect();
        format!("{prefix}{}", path.join("/"))
    }

    /// Redact sensitive JSON fields (by name) and secret values in a JSON
    /// body. Values are replaced in the body as it is written, before it is
    /// decoded: decoding can change one (it completes an escape that starts
    /// before it, or is part of a number) so that it is no longer found. A
    /// value inside a string is replaced there; any other is replaced with
    /// the whole tokens it is part of. When what is left is not JSON (a value
    /// that holds a part of the structure), the body is withheld. A body that
    /// is not JSON is redacted as text.
    pub fn json_text(&self, body: &str) -> String {
        let Ok(mut v) = serde_json::from_str::<serde_json::Value>(body) else {
            return self.text(body);
        };
        let Some(found) = self.matches(body) else {
            return REDACTED.to_string();
        };
        if !found.is_empty() {
            match serde_json::from_str(&without_json_matches(body, &found)) {
                Ok(scrubbed) => v = scrubbed,
                Err(_) => return REDACTED.to_string(),
            }
        }
        self.json_value(&mut v, 0);
        self.text(&serde_json::to_string(&v).unwrap_or_default())
    }

    /// Where [`Redactor::text`] replaces something in `s`: sorted ranges that
    /// do not overlap. `None` past [`MAX_SECRET_MATCHES`], when all of it is
    /// withheld.
    fn matches(&self, s: &str) -> Option<Vec<Range<usize>>> {
        let ranges = match &self.matcher {
            Some(matcher) => match_ranges(matcher, s)?,
            None if self.fallback_patterns.is_empty() => vec![],
            None => fallback_ranges(s, &self.fallback_patterns),
        };
        Some(around_markers(s, ranges))
    }

    fn json_value(&self, v: &mut serde_json::Value, depth: usize) {
        if depth > 64 {
            return;
        }
        match v {
            serde_json::Value::Object(m) => {
                for (k, val) in m.iter_mut() {
                    if is_sensitive_name(k, &self.extra_names) && (val.is_string() || val.is_number()) {
                        *val = serde_json::Value::String(REDACTED.into());
                    } else {
                        self.json_value(val, depth + 1);
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(|x| self.json_value(x, depth + 1)),
            _ => {}
        }
    }
}

/// Registers what the secrets the resolver substituted since `since` (an
/// index into its secrets) into one hex- or base64-encoded field become once
/// the field is `decoded`: the bytes are sent, and shown in a transcript, as
/// text when they are UTF-8 and as lowercase hex otherwise. Each secret is
/// found in the field's canonical encoding and registered as the window of
/// decoded bytes it covers, widened to whole bytes (hex) or whole 4-character
/// groups (base64), so a secret split across the encoding's alignment by what
/// precedes it is covered along with the neighbouring bits it shares bytes
/// with. A secret that cannot be found there makes the field's first
/// preview's worth of bytes secret. Forms shorter than [`MIN_SECRET_LEN`]
/// are not registered.
pub(crate) fn note_decoded_secrets(r: &Resolver, since: usize, encoding: PayloadEncoding, decoded: &[u8]) {
    let canonical = match encoding {
        PayloadEncoding::Text => return,
        PayloadEncoding::Hex => hex::encode(decoded),
        PayloadEncoding::Base64 => base64::engine::general_purpose::STANDARD.encode(decoded),
    };
    let fresh: Vec<String> = r.used_secrets.lock().iter().skip(since).filter(|s| s.len() >= MIN_SECRET_LEN).cloned().collect();
    let mut forms = Vec::new();
    for s in fresh {
        let windows = secret_windows(&s, encoding, &canonical, decoded.len());
        if windows.is_empty() {
            preview_forms(decoded, &mut forms);
        }
        for (start, end) in windows {
            window_forms(decoded, start, end, &mut forms);
        }
    }
    let mut known = r.decoded_secrets.lock();
    for f in forms {
        if f.len() >= MIN_SECRET_LEN && !known.contains(&f) {
            known.push(f);
        }
    }
}

/// Registers the host and port that `url` was parsed to (`target`) when the
/// secrets the resolver substituted since `since` (an index into its secrets)
/// are part of them and they do not hold those values as they were written:
/// parsing rewrites an integer or hexadecimal host as a dotted IPv4 address,
/// decodes and maps other hosts, drops a port's leading zeros, and ends each
/// part at a delimiter inside a value. A value that is still there, apart
/// from its letter case, is found on its own.
pub(crate) fn note_secret_origin(r: &Resolver, since: usize, url: &str, target: &crate::prepare::Target) {
    let fresh: Vec<String> = r.used_secrets.lock().iter().skip(since).cloned().collect();
    if fresh.is_empty() {
        return;
    }
    let url = url.trim();
    let origin = crate::prepare::split_origin(url);
    let start = if origin.scheme.is_empty() { 0 } else { origin.scheme.len() + "://".len() };
    let authority = start..start + origin.authority.len();
    let host = start..start + origin.host.len();
    let parsed = if target.host.contains(':') { format!("[{}]", target.host) } else { target.host.clone() };
    // The parts that were parsed to what is written there.
    let mut kept = Vec::new();
    if origin.host.eq_ignore_ascii_case(&parsed) {
        kept.push(host);
    }
    if let Some(port) = origin.port.filter(|p| p.text == target.port.to_string()) {
        kept.push(port.range);
    }
    let changed = Redactor::new(fresh, vec![]).matches(url).is_none_or(|found| {
        found
            .iter()
            .filter(|m| m.start < authority.end && m.end > authority.start)
            .any(|m| !kept.iter().any(|k| k.start <= m.start && m.end <= k.end))
    });
    if !changed {
        return;
    }
    let mut known = r.decoded_secrets.lock();
    for form in [target.host.clone(), target.authority.clone(), format!("{}:{}", target.host, target.port)] {
        if form.len() >= MIN_SECRET_LEN && !known.contains(&form) {
            known.push(form);
        }
    }
}

/// Whether decoding `json` changes a secret value substituted into it so far:
/// it is found there, but not simply inside a string. A message that quotes
/// the decoded value would not show it as it is known.
pub(crate) fn json_changes_secret(r: &Resolver, json: &str) -> bool {
    let used = r.used_secrets.lock().clone();
    let Some(found) = Redactor::new(used, vec![]).matches(json) else {
        return true;
    };
    let spans = json_spans(json, &found);
    spans.len() != found.len()
        || spans.iter().zip(&found).any(|(s, f)| !s.in_string || s.range != *f || json.as_bytes()[f.clone()].contains(&b'\\'))
}

/// A parser's message about a resolved request field, or a fixed text when it
/// quotes only part of a secret value ([`Redactor::shows_part`]). Whole
/// values are left for the redactor of whoever shows the message.
pub(crate) fn parser_message(r: &Resolver, message: String) -> String {
    let used = r.used_secrets.lock().clone();
    if used.is_empty() {
        return message;
    }
    let redactor = Redactor::new(used, vec![]);
    if redactor.shows_part(&redactor.text_any_case(&message)) { PARSER_MESSAGE_WITHHELD.to_string() } else { message }
}

/// A part of a JSON text that a secret value is in, widened to what decoding
/// reads as one.
struct JsonSpan {
    range: Range<usize>,
    /// Inside a string's quotes; otherwise it covers whole tokens.
    in_string: bool,
}

/// `json` (valid JSON) with every range in `found` (sorted, not overlapping)
/// replaced by the marker: inside a string as it is, elsewhere as a string of
/// its own in place of the tokens it touches.
fn without_json_matches(json: &str, found: &[Range<usize>]) -> String {
    let mut out = String::with_capacity(json.len());
    let mut offset = 0;
    for span in json_spans(json, found) {
        out.push_str(&json[offset..span.range.start]);
        let quote = if span.in_string { "" } else { "\"" };
        out.push_str(quote);
        out.push_str(REDACTED);
        out.push_str(quote);
        offset = span.range.end;
    }
    out.push_str(&json[offset..]);
    out
}

/// Where the ranges in `found` (sorted, not overlapping) are in `json`, in
/// one pass. A range within one string is widened to the escapes it cuts; one
/// that touches anything else to every token it touches.
fn json_spans(json: &str, found: &[Range<usize>]) -> Vec<JsonSpan> {
    let b = json.as_bytes();
    let mut spans: Vec<JsonSpan> = Vec::new();
    let (mut at, mut next) = (0, 0);
    while at < b.len() && next < found.len() {
        let start = at;
        at = json_token_end(b, start);
        if b[start].is_ascii_whitespace() {
            continue;
        }
        while found.get(next).is_some_and(|f| f.end <= start) {
            next += 1;
        }
        let here = &found[next..next + found[next..].iter().take_while(|f| f.start < at).count()];
        let Some(first) = here.first() else { continue };
        if b[start] == b'"' && here.iter().all(|f| f.start > start && f.end < at) {
            let mut unit = start + 1;
            for f in here {
                while unit + json_unit(b, unit) <= f.start {
                    unit += json_unit(b, unit);
                }
                let from = unit;
                while unit < f.end {
                    unit += json_unit(b, unit);
                }
                if from < unit {
                    spans.push(JsonSpan { range: from..unit, in_string: true });
                }
            }
        } else if let Some(last) = spans.last_mut().filter(|s| !s.in_string && first.start < s.range.end) {
            last.range.end = at;
        } else {
            spans.push(JsonSpan { range: start..at, in_string: false });
        }
    }
    spans
}

/// Where the JSON token that starts at `at` ends: a string with its quotes, a
/// number or literal, one punctuation byte, or one byte of whitespace.
fn json_token_end(b: &[u8], at: usize) -> usize {
    let mut end = at + 1;
    match b[at] {
        b'"' => {
            while end < b.len() && b[end] != b'"' {
                end += json_unit(b, end);
            }
            (end + 1).min(b.len())
        }
        b'{' | b'}' | b'[' | b']' | b':' | b',' => end,
        c if c.is_ascii_whitespace() => end,
        _ => {
            while end < b.len() && !b[end].is_ascii_whitespace() && !b"\"{}[]:,".contains(&b[end]) {
                end += 1;
            }
            end
        }
    }
}

/// How many bytes of a JSON string decoding reads as one at `at`: an escape,
/// with the second escape of a surrogate pair, or a single byte.
fn json_unit(b: &[u8], at: usize) -> usize {
    if b[at] != b'\\' {
        return 1;
    }
    if b.get(at + 1) != Some(&b'u') {
        return 2;
    }
    let leading = matches!(b.get(at + 2..at + 4), Some([b'd' | b'D', b'8' | b'9' | b'a' | b'b' | b'A' | b'B']));
    if leading && b.get(at + 6) == Some(&b'\\') { 12 } else { 6 }
}

/// Byte ranges of a decoded field (of `len` bytes, `canonical` once encoded
/// again) that hold secret `s`, the first [`MAX_DECODED_WINDOWS`] of them.
/// The secret is cleaned as the field's decoder cleans it (hex: whitespace,
/// `:` and a `0x` prefix dropped, case ignored; base64: surrounding
/// whitespace dropped).
fn secret_windows(s: &str, encoding: PayloadEncoding, canonical: &str, len: usize) -> Vec<(usize, usize)> {
    let (needle, chars, bytes) = match encoding {
        PayloadEncoding::Text => return vec![],
        PayloadEncoding::Hex => {
            let cleaned: String = s.trim().trim_start_matches("0x").chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
            (cleaned.to_ascii_lowercase(), 2, 1)
        }
        PayloadEncoding::Base64 => (s.trim().to_string(), 4, 3),
    };
    if needle.is_empty() {
        return vec![];
    }
    let mut windows = Vec::new();
    for (i, m) in canonical.match_indices(needle.as_str()) {
        let start = i / chars * bytes;
        let end = ((i + m.len()).div_ceil(chars) * bytes).min(len);
        windows.push((start, end));
        if windows.len() == MAX_DECODED_WINDOWS {
            break;
        }
    }
    windows
}

/// The window `start..end` of a decoded field as hex and, as text, widened to
/// whole characters when the field is UTF-8 (or as it is when only the
/// window is).
fn window_forms(decoded: &[u8], start: usize, end: usize, forms: &mut Vec<String>) {
    let window = &decoded[start..end];
    forms.push(hex::encode(window));
    if let Ok(text) = std::str::from_utf8(decoded) {
        let (mut start, mut end) = (start, end);
        while !text.is_char_boundary(start) {
            start -= 1;
        }
        while !text.is_char_boundary(end) {
            end += 1;
        }
        forms.push(text[start..end].to_string());
    } else if let Ok(text) = std::str::from_utf8(window) {
        forms.push(text.to_string());
    }
}

/// The head of a decoded field that a transcript preview shows: its hex, and
/// its text when the field is UTF-8. Every session plan uses the default
/// transcript limits; if a plan ever gets custom limits, pass them here.
fn preview_forms(decoded: &[u8], forms: &mut Vec<String>) {
    let limit = anvil_transport::session::TranscriptLimits::default().preview_bytes;
    forms.push(hex::encode(&decoded[..decoded.len().min(limit / 2)]));
    if let Ok(text) = std::str::from_utf8(decoded) {
        let mut end = text.len().min(limit);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        forms.push(text[..end].to_string());
    }
}

/// Longest first; equal lengths in a stable order so duplicates are adjacent.
fn sort_longest_first(v: &mut Vec<String>) {
    v.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    v.dedup();
}

/// The encodings Anvil and common clients produce for a value placed in a
/// URL: RFC 3986 component encoding (upper- and lower-case hex),
/// `application/x-www-form-urlencoded`, and the encoding of a value written
/// into the URL itself, where only characters that are not valid there are
/// encoded.
fn encoded_forms(s: &str) -> Vec<String> {
    let upper = crate::prepare::encode_component(s);
    let lower = lower_hex(&upper);
    let form: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
    let written = crate::prepare::encode_target_part(s);
    [upper, lower, form, written].into_iter().filter(|f| f != s).collect()
}

/// A component as written and as every decoding a URL or form writer could
/// have applied makes it: percent-decoding, and form decoding (`+` read as a
/// space), each repeated up to [`MAX_DECODE_ROUNDS`] times (a doubly encoded
/// component). Anvil writes an auth query name percent-encoded
/// (`prepare::encode_component`, a space as `%20`).
fn decoded_forms(component: &str) -> Vec<String> {
    let mut forms = vec![component.to_string()];
    let mut layer = forms.clone();
    for _ in 0..MAX_DECODE_ROUNDS {
        let mut next = Vec::new();
        for f in &layer {
            let percent = percent_encoding::percent_decode_str(f).decode_utf8_lossy().into_owned();
            let form = percent_encoding::percent_decode_str(&f.replace('+', " ")).decode_utf8_lossy().into_owned();
            for decoded in [percent, form] {
                if !forms.contains(&decoded) {
                    forms.push(decoded.clone());
                    next.push(decoded);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        layer = next;
    }
    forms
}

/// The value as it appears inside a serialized JSON string, when escaping
/// changes it (quotes, backslashes, control characters).
fn json_escaped(s: &str) -> Option<String> {
    let quoted = serde_json::to_string(s).ok()?;
    let inner = &quoted[1..quoted.len() - 1];
    (inner != s).then(|| inner.to_string())
}

/// The value as Rust's escaping shows it, when that changes it (control
/// characters, quotes, backslashes, non-printable code points): inside a
/// `{:?}`-formatted string, as messages quote a name, and as
/// [`str::escape_debug`] writes it. A NUL is `\0` there, not JSON's `\u0000`.
fn debug_escaped(s: &str) -> Vec<String> {
    let quoted = format!("{s:?}");
    let inner = quoted[1..quoted.len() - 1].to_string();
    let mut forms = vec![inner, s.escape_debug().to_string()];
    forms.dedup();
    forms.retain(|f| f != s);
    forms
}

/// The value as Anvil writes it into XML it generates (a WS-Security
/// username or password), when escaping changes it (`&`, `<`, `>`, `"`, `'`).
fn xml_escaped(s: &str) -> Option<String> {
    let escaped = anvil_auth::wsse::xml_escape(s);
    (escaped != s).then_some(escaped)
}

/// The value as a multipart part name is written: a `"` as `%22`, nothing
/// else (see `prepare`'s multipart body).
fn quote_escaped(s: &str) -> Option<String> {
    s.contains('"').then(|| s.replace('"', "%22"))
}

/// Every form of a secret value the matchers look for: the value itself, its
/// lowercase hex (a session transcript shows bytes that are not printable
/// text as hex), its URL encodings, its JSON, Rust and XML escapes, and its
/// multipart part-name quoting.
fn secret_forms(s: &str) -> Vec<String> {
    let mut forms = vec![s.to_string(), hex::encode(s)];
    forms.extend(encoded_forms(s));
    forms.extend(json_escaped(s));
    forms.extend(debug_escaped(s));
    forms.extend(xml_escaped(s));
    forms.extend(quote_escaped(s));
    forms
}

fn lower_hex(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len());
    let mut hex_left = 0;
    for c in encoded.chars() {
        if hex_left > 0 {
            out.push(c.to_ascii_lowercase());
            hex_left -= 1;
        } else {
            if c == '%' {
                hex_left = 2;
            }
            out.push(c);
        }
    }
    out
}

fn replace_matches(matcher: &AhoCorasick, s: &str) -> String {
    match match_ranges(matcher, s) {
        Some(ranges) => replace_ranges(s, ranges),
        None => REDACTED.to_string(),
    }
}

/// Merge all overlapping secret ranges. Choosing only nonoverlapping
/// matches can expose the suffix of a second secret that begins in a first.
/// `None` past [`MAX_SECRET_MATCHES`].
fn match_ranges(matcher: &AhoCorasick, s: &str) -> Option<Vec<Range<usize>>> {
    let mut ranges: Vec<Range<usize>> = Vec::new();
    // Standard matches arrive in end order, so a later match can overlap
    // several earlier ranges. Memory stays bounded by the input length.
    for (index, found) in matcher.find_overlapping_iter(s).enumerate() {
        if index == MAX_SECRET_MATCHES {
            return None;
        }
        let mut start = found.start();
        while ranges.last().is_some_and(|r| r.end > start) {
            if let Some(range) = ranges.pop() {
                start = start.min(range.start);
            }
        }
        ranges.push(start..found.end());
    }
    Some(ranges)
}

/// `ranges` (sorted, not overlapping) without those inside a redaction marker
/// that `s` already holds: existing sentinels are fixed points, even if a
/// secret is "redacted". A match crossing a sentinel still covers its whole
/// span.
fn around_markers(s: &str, ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    if ranges.is_empty() {
        return ranges;
    }
    let mut markers = s.match_indices(REDACTED).map(|(at, marker)| at..at + marker.len());
    let mut marker = markers.next();
    let mut adjusted: Vec<Range<usize>> = Vec::new();
    for mut range in ranges {
        while marker.as_ref().is_some_and(|m| m.end <= range.start) {
            marker = markers.next();
        }
        if marker.as_ref().is_some_and(|m| m.start <= range.start && m.end >= range.end) {
            continue;
        }
        while let Some(m) = marker.as_ref().filter(|m| m.start < range.end) {
            range.start = range.start.min(m.start);
            range.end = range.end.max(m.end);
            marker = markers.next();
        }
        if let Some(last) = adjusted.last_mut().filter(|r| r.end > range.start) {
            last.end = last.end.max(range.end);
        } else {
            adjusted.push(range);
        }
    }
    adjusted
}

fn replace_ranges(s: &str, ranges: Vec<Range<usize>>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut offset = 0;
    for range in around_markers(s, ranges) {
        out.push_str(&s[offset..range.start]);
        out.push_str(REDACTED);
        offset = range.end;
    }
    out.push_str(&s[offset..]);
    out
}

fn fallback_ranges(text: &str, patterns: &[String]) -> Vec<Range<usize>> {
    let mut ranges: Vec<Range<usize>> = Vec::new();
    let mut offset = 0;
    let mut matches = 0;
    while offset < text.len() {
        let next = patterns
            .iter()
            .filter_map(|pattern| text[offset..].find(pattern).map(|at| (offset + at, pattern.len())))
            .min_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let Some((start, len)) = next else { break };
        if matches == MAX_SECRET_MATCHES {
            ranges.clear();
            ranges.push(0..text.len());
            return ranges;
        }
        matches += 1;
        let end = start + len;
        if let Some(last) = ranges.last_mut().filter(|r| r.end > start) {
            last.end = last.end.max(end);
        } else {
            ranges.push(start..end);
        }
        // Keep searching inside the match to cover overlaps, at a UTF-8 boundary.
        offset = start + text[start..].chars().next().map_or(1, char::len_utf8);
    }
    ranges
}

fn fallback_redact(text: &str, patterns: &[String]) -> String {
    replace_ranges(text, fallback_ranges(text, patterns))
}

fn same_delimiters(before: &str, after: &str, delimiters: &[u8]) -> bool {
    before.bytes().filter(|b| delimiters.contains(b)).eq(after.bytes().filter(|b| delimiters.contains(b)))
}

fn is_scheme(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

/// `scheme://user:pw@host/...` and the scheme-relative `//user:pw@host/...`
/// with the userinfo replaced.
fn redact_userinfo(u: &str) -> String {
    let (head, rest) = match u.strip_prefix("//") {
        Some(rest) => ("//".to_string(), rest),
        None => match u.split_once("://") {
            Some((scheme, rest)) => (format!("{scheme}://"), rest),
            None => return u.to_string(),
        },
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    match authority.rfind('@') {
        Some(at) => format!("{head}{REDACTED}@{}{}", &authority[at + 1..], &rest[authority_end..]),
        None => u.to_string(),
    }
}

/// Byte offset of the value of the first `anchor` parameter in `s` (a
/// parameter name follows a `;`).
fn anchor_value_start(s: &str) -> Option<usize> {
    let lower = s.to_ascii_lowercase();
    lower.match_indices("anchor").find_map(|(i, name)| {
        let after_name = s[i + name.len()..].trim_start();
        let value = after_name.strip_prefix('=')?.trim_start();
        if s[..i].trim_end().ends_with(';') { Some(s.len() - value.len()) } else { None }
    })
}

/// `text` with every occurrence of each `(from, to)` pair's `from` replaced,
/// in one pass over the original text: at each position the longest `from`
/// that starts there wins, and replaced text is never searched again. One
/// URL that is a prefix of another (a problem report's `type` and
/// `instance` on the same host) cannot leave part of the longer one behind.
fn replace_each_once(text: &str, pairs: &[(String, String)]) -> String {
    if pairs.is_empty() {
        return text.to_string();
    }
    let mut by_length: Vec<&(String, String)> = pairs.iter().collect();
    by_length.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    'scan: while let Some(ch) = rest.chars().next() {
        for (from, to) in &by_length {
            if rest.starts_with(from.as_str()) {
                out.push_str(to);
                rest = &rest[from.len()..];
                continue 'scan;
            }
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// Finds sensitive values in a captured response body: one automaton over all
/// of them, so a body is read once however many values are tracked.
#[derive(Clone, Default)]
pub struct BodyMatcher {
    inner: BodyMatcherInner,
}

#[derive(Clone, Default)]
enum BodyMatcherInner {
    #[default]
    Empty,
    Automaton(AhoCorasick),
    /// The values, when no automaton could be built for them: each is searched
    /// for in turn.
    Values(Vec<Vec<u8>>),
}

impl BodyMatcher {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a String>) -> Self {
        let values: Vec<&[u8]> = values.into_iter().filter(|v| v.len() >= MIN_SECRET_LEN).map(|v| v.as_bytes()).collect();
        if values.is_empty() {
            return BodyMatcher { inner: BodyMatcherInner::Empty };
        }
        let inner =
            match AhoCorasickBuilder::new().kind(Some(AhoCorasickKind::ContiguousNFA)).match_kind(MatchKind::Standard).build(&values) {
                Ok(automaton) => BodyMatcherInner::Automaton(automaton),
                Err(_) => BodyMatcherInner::Values(values.into_iter().map(<[u8]>::to_vec).collect()),
            };
        BodyMatcher { inner }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self.inner, BodyMatcherInner::Empty)
    }

    pub fn is_match(&self, hay: &[u8]) -> bool {
        match &self.inner {
            BodyMatcherInner::Empty => false,
            BodyMatcherInner::Automaton(a) => a.is_match(hay),
            BodyMatcherInner::Values(values) => values.iter().any(|v| hay.windows(v.len()).any(|w| w == v.as_slice())),
        }
    }

    /// The spans of `hay` any value covers, in order, overlapping matches
    /// merged into one; `None` past [`MAX_BODY_MATCHES`] matches.
    pub fn spans(&self, hay: &[u8]) -> Option<Vec<std::ops::Range<usize>>> {
        let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
        let mut add = |found: std::ops::Range<usize>| {
            let mut start = found.start;
            while spans.last().is_some_and(|last| last.end > start) {
                if let Some(last) = spans.pop() {
                    start = start.min(last.start);
                }
            }
            spans.push(start..found.end);
        };
        match &self.inner {
            BodyMatcherInner::Empty => {}
            BodyMatcherInner::Automaton(a) => {
                for (index, m) in a.find_overlapping_iter(hay).enumerate() {
                    if index == MAX_BODY_MATCHES {
                        return None;
                    }
                    add(m.range());
                }
            }
            BodyMatcherInner::Values(values) => {
                let mut found: Vec<std::ops::Range<usize>> = Vec::new();
                for v in values {
                    for at in (0..=hay.len().saturating_sub(v.len())).filter(|&at| hay[at..].starts_with(v)) {
                        if found.len() == MAX_BODY_MATCHES {
                            return None;
                        }
                        found.push(at..at + v.len());
                    }
                }
                found.sort_by_key(|r| (r.end, r.start));
                found.into_iter().for_each(&mut add);
            }
        }
        Some(spans)
    }

    /// Scrub tracked sensitive values from `out.body` in place before it is
    /// persisted in history. A content-encoded body cannot be scrubbed in
    /// place: it is kept only when decoded completely and neither decoded nor
    /// raw bytes match a tracked value. Otherwise both raw and decoded bodies
    /// are cleared and an explanation note is returned.
    pub fn scrub_body(&self, out: &mut crate::ExecutionOutput) -> Option<String> {
        if self.is_empty() || out.body.is_empty() {
            return None;
        }
        let capture = out.record.response.as_ref().map(|r| &r.body);
        let coded = out.decoded_body.is_some()
            || out.response_metadata.as_ref().map_or_else(
                || capture.is_some_and(|b| has_content_coding(b.content_encoding.as_deref())),
                crate::ResponseMetadata::has_content_coding,
            );
        if coded {
            let complete = capture.and_then(|b| b.decoding) == Some(anvil_domain::execution::ContentDecoding::Complete);
            let reason = match out.decoded_body.as_ref().filter(|_| complete) {
                None => Some("it was not fully decoded, so it could not be checked for sensitive run values"),
                Some(d) if self.is_match(d) || self.is_match(&out.body) => Some("it contained a sensitive run value"),
                Some(_) => None,
            };
            let reason = reason?;
            out.body = bytes::Bytes::new();
            out.decoded_body = None;
            return Some(format!("A content-encoded response body was not kept in history: {reason}."));
        }
        match self.spans(&out.body) {
            Some(spans) => {
                if !spans.is_empty() {
                    out.body = bytes::Bytes::from(replace_body_spans(&out.body, &spans));
                }
            }
            None => out.body = bytes::Bytes::from_static(REDACTED.as_bytes()),
        }
        None
    }

    /// Return a scrubbed copy of `out.body` suitable for history retention,
    /// without mutating `out`. Returns `None` if a content-encoded body had to
    /// be withheld.
    pub fn scrub_retained_body(&self, out: &crate::ExecutionOutput) -> Option<bytes::Bytes> {
        if self.is_empty() || out.body.is_empty() {
            return Some(out.body.clone());
        }
        let capture = out.record.response.as_ref().map(|r| &r.body);
        let coded = out.decoded_body.is_some()
            || out.response_metadata.as_ref().map_or_else(
                || capture.is_some_and(|b| has_content_coding(b.content_encoding.as_deref())),
                crate::ResponseMetadata::has_content_coding,
            );
        if coded {
            let complete = capture.and_then(|b| b.decoding) == Some(anvil_domain::execution::ContentDecoding::Complete);
            return match out.decoded_body.as_ref().filter(|_| complete) {
                Some(d) if !self.is_match(d) && !self.is_match(&out.body) => Some(out.body.clone()),
                _ => None,
            };
        }
        match self.spans(&out.body) {
            Some(spans) if spans.is_empty() => Some(out.body.clone()),
            Some(spans) => Some(bytes::Bytes::from(replace_body_spans(&out.body, &spans))),
            None => Some(bytes::Bytes::from_static(REDACTED.as_bytes())),
        }
    }
}

fn replace_body_spans(hay: &[u8], spans: &[std::ops::Range<usize>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut at = 0;
    for span in spans {
        out.extend_from_slice(&hay[at..span.start]);
        out.extend_from_slice(REDACTED.as_bytes());
        at = span.end;
    }
    out.extend_from_slice(&hay[at..]);
    out
}

/// True when a `Content-Encoding` value names any coding other than
/// `identity`, including ones Anvil cannot decode (e.g. `none`).
pub fn has_content_coding(ce: Option<&str>) -> bool {
    ce.is_some_and(|ce| ce.split(',').map(str::trim).any(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_problem_report_uri_is_redacted_as_a_url_wherever_a_finding_quotes_it() {
        use super::*;
        use anvil_domain::diagnostics::{
            Confidence, DiagnosticFinding, Evidence, EvidenceSource, Owner, Remediation, Severity, SourceScope,
        };
        let r = Redactor::new(vec![], vec![]);
        let instance = "https://trace.example/occ/9?access_token=tok-live-5k2r&page=2";
        let mut f = DiagnosticFinding {
            code: "http.service_unavailable".into(),
            rule_id: "http.status".into(),
            rule_version: 1,
            title: "Service unavailable (503)".into(),
            explanation: format!("The body is an RFC 9457 problem report of type \"tag:x\", titled \"t\". {instance:?}"),
            scope: SourceScope::Unknown,
            confidence: Confidence::Confirmed,
            severity: Severity::Error,
            evidence: vec![Evidence {
                source: EvidenceSource::BodyContent,
                key: "body.problem.instance".into(),
                value: instance.into(),
                attempt: Some(0),
            }],
            alternatives: vec![],
            does_not_prove: vec![],
            remediation: vec![Remediation { text: format!("quote the problem report's instance \"{instance}\""), owner: Owner::Caller }],
            owner: Owner::Unknown,
            confirm_with: vec![],
        };
        r.finding(&mut f);
        let all = format!("{} {} {}", f.evidence[0].value, f.explanation, f.remediation[0].text);
        assert!(!all.contains("tok-live-5k2r"), "{all}");
        assert!(f.evidence[0].value.contains("page=2"), "{}", f.evidence[0].value);
        assert!(f.remediation[0].text.contains("https://trace.example/occ/9?access_token="), "{}", f.remediation[0].text);
        // Userinfo in a long, uncut URI is withheld too.
        let long = format!("https://user:{}@trace.example/occ", "S".repeat(300));
        let mut g = f.clone();
        g.evidence[0].value = long.clone();
        g.remediation[0].text = format!("quote the problem report's instance \"{long}\"");
        r.finding(&mut g);
        assert!(!format!("{:?} {}", g.evidence, g.remediation[0].text).contains("SSSS"), "{:?}", g.evidence);

        // A type that is a prefix of the instance cannot leave the instance's
        // own sensitive value behind.
        let ty = "https://e.test/p?token=A";
        let inst = "https://e.test/p?token=A&access_token=private-value";
        let mut h = f.clone();
        h.evidence = vec![
            Evidence { source: EvidenceSource::BodyContent, key: "body.problem.type".into(), value: ty.into(), attempt: Some(0) },
            Evidence { source: EvidenceSource::BodyContent, key: "body.problem.instance".into(), value: inst.into(), attempt: Some(0) },
        ];
        h.explanation = format!("The body is an RFC 9457 problem report of type \"{ty}\", titled \"t\".");
        h.remediation[0].text = format!("quote the problem report's type \"{ty}\" and instance \"{inst}\": they name it.");
        r.finding(&mut h);
        let all = format!("{:?} {} {}", h.evidence, h.explanation, h.remediation[0].text);
        assert!(!all.contains("private-value") && !all.contains("token=A"), "{all}");

        // A known secret that is also a sensitive query name: the URL is
        // redacted structurally first, so the unknown value is withheld too.
        let r = Redactor::new(vec!["token".into()], vec![]);
        let inst = "https://trace.test/occ?token=fresh-credential-Q9";
        let mut k = f.clone();
        k.evidence[0].value = inst.into();
        k.explanation = "The body is an RFC 9457 problem report.".into();
        k.remediation[0].text = format!("quote the problem report's instance \"{inst}\": they name it.");
        r.finding(&mut k);
        let all = format!("{:?} {}", k.evidence, k.remediation[0].text);
        assert!(!all.contains("fresh-credential-Q9"), "{all}");
    }

    #[test]
    fn cookie_structure_is_examined_before_case_folded_name_scrubbing() {
        use super::*;
        let r = Redactor::new(vec!["PATH".into(), "DOMAIN".into(), "encoded-cookie-secret-7q2m".into()], vec![]);
        for value in
            ["sid=x; Path=/mixed/encoded%2dcookie-secret-7q2m; HttpOnly", "sid=x; Domain=encoded%252dcookie-secret-7q2m.example; Secure"]
        {
            let once = r.header("Set-Cookie", value);
            assert!(!once.contains("encoded%"), "{once}");
            assert_eq!(r.header("Set-Cookie", &once), once);
        }
        // Both kinds of match interact across an attribute boundary.
        let r = Redactor::new(vec!["encoded-cookie-secret-7q2m".into(), "Path=/mixed/encoded%2dcookie-secret-7q2m; Tail".into()], vec![]);
        let result = r.header("Set-Cookie", "sid=x; Path=/mixed/encoded%2dcookie-secret-7q2m; Tail");
        assert_eq!(result, REDACTED);
    }

    #[test]
    fn redaction_markers_are_fixed_points_in_metadata() {
        use super::*;
        let r = Redactor::new(vec!["redacted".into()], vec![]);
        for value in [REDACTED.to_string(), format!("text/{REDACTED}; x={REDACTED}"), "the REDACTED value".into()] {
            let once = r.text_any_case(&value);
            assert_eq!(r.text_any_case(&once), once);
            assert_eq!(r.text(&once), once);
        }
    }

    #[test]
    fn repetitive_secret_matches_fail_closed_at_the_work_budget() {
        use super::*;
        let mut r = Redactor::new(vec!["key1".into()], vec![]);
        let text = "key1 safe ".repeat(MAX_SECRET_MATCHES + 1);
        assert_eq!(r.text(&text), REDACTED);
        assert_eq!(r.text_any_case(&text.to_ascii_uppercase()), REDACTED);
        r.fallback_patterns = r.fallback_patterns_for_test();
        r.any_case_fallback = r.fallback_patterns.iter().map(|p| p.to_ascii_lowercase()).collect();
        r.matcher = None;
        r.any_case = None;
        assert_eq!(r.text(&text), REDACTED);
        assert_eq!(r.text_any_case(&text.to_ascii_uppercase()), REDACTED);
    }

    /// A message quotes a name with `{:?}`, where a NUL is `\0` (JSON writes
    /// `\u0000`) and, through `str::escape_debug`, a `'` is `\'`: those forms
    /// of a secret are replaced whole, with and without the matchers, and an
    /// unregistered value is kept.
    #[test]
    fn rust_escaped_secrets_are_redacted_even_without_matchers() {
        use super::*;
        let secrets = ["tok-SENSITIVE-nul\0unit", "tok-SENSITIVE-it's\0unit"];
        let mut text = String::from("start");
        let mut expected = String::from("start");
        for secret in secrets {
            let quoted = format!("{secret:?}");
            let debug = &quoted[1..quoted.len() - 1];
            let escaped = secret.escape_debug().to_string();
            assert!(debug != secret && escaped != secret);
            text.push_str(&format!(" {debug} | {escaped}"));
            expected.push_str(&format!(" {REDACTED} | {REDACTED}"));
        }
        text.push_str(" keep-me-9q");
        expected.push_str(" keep-me-9q");
        let mut r = Redactor::new(secrets.iter().map(|s| s.to_string()).collect(), vec![]);
        assert_eq!(r.text(&text), expected);
        assert_eq!(r.text_any_case(&text.to_ascii_uppercase()), expected.to_ascii_uppercase().replace("‹REDACTED›", REDACTED));
        r.fallback_patterns = r.fallback_patterns_for_test();
        r.any_case_fallback = r.fallback_patterns.iter().map(|p| p.to_ascii_lowercase()).collect();
        r.matcher = None;
        r.any_case = None;
        assert_eq!(r.text(&text), expected);
        assert_eq!(r.text_any_case(&text.to_ascii_uppercase()), expected.to_ascii_uppercase().replace("‹REDACTED›", REDACTED));
    }

    #[test]
    fn overlapping_secrets_are_covered_in_full_even_without_matchers() {
        use super::*;
        let mut r = Redactor::new(vec!["text/plain".into(), "plain;token=secret-77".into(), "aaaa".into()], vec![]);
        let value = "Ü text/plain;token=secret-77 and aaaaa!";
        let expected = format!("Ü {REDACTED} and {REDACTED}!");
        assert_eq!(r.text(value), expected);
        assert_eq!(r.text_any_case(&value.to_ascii_uppercase()), format!("Ü {REDACTED} AND {REDACTED}!"));
        r.fallback_patterns = r.fallback_patterns_for_test();
        r.any_case_fallback = r.fallback_patterns.iter().map(|p| p.to_ascii_lowercase()).collect();
        r.matcher = None;
        r.any_case = None;
        assert_eq!(r.text(value), expected);
        assert_eq!(r.text_any_case(&value.to_ascii_uppercase()), format!("Ü {REDACTED} AND {REDACTED}!"));
    }

    /// Either automaton can fail to build (its size limit); redaction then
    /// degrades to the fallback passes and stays case-insensitive where it
    /// should, keeping every byte it does not replace.
    #[test]
    fn case_insensitive_redaction_survives_failed_matchers() {
        use super::*;
        let secret = "Mixed-Case-Secret-7Q";
        let text = "x-mixed-case-secret-7q: v; MIXED-CASE-SECRET-7Q and Ünïcode";
        let expect = format!("x-{REDACTED}: v; {REDACTED} and Ünïcode");
        let mut r = Redactor::new(vec![secret.into()], vec![]);
        assert_eq!(r.text_any_case(text), expect);
        // Only the case-insensitive automaton failed.
        r.any_case_fallback = r.fallback_patterns_for_test().iter().map(|p| p.to_ascii_lowercase()).collect();
        r.any_case = None;
        assert_eq!(r.text_any_case(text), expect);
        // Both failed.
        r.fallback_patterns = r.fallback_patterns_for_test();
        r.matcher = None;
        assert_eq!(r.text_any_case(text), expect);
        assert_eq!(r.text(&format!("a {secret} b")), format!("a {REDACTED} b"));
    }
    use super::*;

    #[test]
    fn large_redaction_patterns_use_bounded_nfa_memory() {
        let secret = format!("{}sensitive-tail", "x".repeat(1024 * 1024));
        let redactor = Redactor::new(vec![secret.clone()], vec![]);
        assert_eq!(redactor.text(&format!("before {secret} after")), format!("before {REDACTED} after"));
    }

    fn b64(bytes: &[u8]) -> String {
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
    }

    #[test]
    fn auth_002_query_and_header_redaction() {
        let r = Redactor::new(vec!["planted-secret-123".into()], vec![]);
        assert_eq!(r.url("https://h/x?api_key=planted-secret-123&page=2"), format!("https://h/x?api_key={REDACTED}&page=2"));
        assert_eq!(r.header("Authorization", "Bearer abc.def"), format!("Bearer {REDACTED}"));
        assert_eq!(r.header("X-Custom", "v=planted-secret-123"), format!("v={REDACTED}"));
        assert_eq!(r.header("Cookie", "a=1; session=zzz"), format!("a={REDACTED}; session={REDACTED}"));
        assert_eq!(r.url("https://user:pw@h/p"), format!("https://{REDACTED}@h/p"));
    }

    #[test]
    fn known_secrets_are_scrubbed_from_the_parts_of_a_credential_header_that_are_kept() {
        let secret = "reflected-known-secret-7q2m";
        // Sent percent-encoded in a URL path as `tok%2Fen%3Dvalue`.
        let reserved = "tok/en=value";
        let r = Redactor::new(vec![secret.into(), reserved.into()], vec![]);
        let cases = [
            ("Set-Cookie", format!("ordinary=x; Path=/{secret}; HttpOnly"), format!("ordinary={REDACTED}; Path=/{REDACTED}; HttpOnly")),
            ("Set-Cookie", format!("{secret}=x; Path=/"), format!("{REDACTED}={REDACTED}; Path=/")),
            ("Set-Cookie", format!("sid=x; Domain={secret}.example"), format!("sid={REDACTED}; Domain={REDACTED}.example")),
            ("Set-Cookie", "sid=x; Path=/tok%2Fen%3Dvalue".into(), format!("sid={REDACTED}; Path={REDACTED}")),
            ("Cookie", format!("a=1; {secret}=2"), format!("a={REDACTED}; {REDACTED}={REDACTED}")),
            ("Authorization", format!("{secret} opaque"), format!("{REDACTED} {REDACTED}")),
            ("Proxy-Authorization", format!("X-{secret} opaque"), format!("X-{REDACTED} {REDACTED}")),
        ];
        for (i, (name, value, expected)) in cases.iter().enumerate() {
            let out = r.header(name, value);
            assert!(!out.contains(secret) && !out.contains("tok%2Fen%3Dvalue"), "case {i} ({name}): a known secret is kept");
            assert_eq!(&out, expected, "case {i} ({name})");
        }
        // A secret that spans the delimiters the value is split on is replaced whole.
        let r = Redactor::new(vec!["span;Path=/secret".into(), "name-part=value-part".into(), "Bearer whole-value".into()], vec![]);
        assert_eq!(r.header("Set-Cookie", "sid=span;Path=/secret; Secure"), format!("sid={REDACTED}; Secure"));
        assert_eq!(r.header("Cookie", "name-part=value-part; b=2"), format!("{REDACTED}; b={REDACTED}"));
        // A secret that holds the scheme word too (a whole header value marked sensitive) leaves nothing of it.
        assert_eq!(r.header("Authorization", "Bearer whole-value"), REDACTED);
        // Without a known secret in them, the kept parts are unchanged.
        let r = Redactor::new(vec![], vec![]);
        assert_eq!(r.header("Set-Cookie", "sid=abc; Path=/app; HttpOnly"), format!("sid={REDACTED}; Path=/app; HttpOnly"));
        assert_eq!(r.header("Cookie", "a=1; b=2"), format!("a={REDACTED}; b={REDACTED}"));
        assert_eq!(r.header("Authorization", "Bearer abc.def"), format!("Bearer {REDACTED}"));

        let r = Redactor::new(vec!["encoded-cookie-secret-7q2m".into()], vec![]);
        assert_eq!(
            r.header("Set-Cookie", "sid=x; Path=/mixed/encoded%2dcookie-secret-7q2m; HttpOnly"),
            format!("sid={REDACTED}; Path={REDACTED}; HttpOnly")
        );
        assert_eq!(
            r.header("Set-Cookie", "sid=x; Domain=encoded%252dcookie-secret-7q2m.example; Secure"),
            format!("sid={REDACTED}; Domain={REDACTED}; Secure")
        );
        assert_eq!(r.header("Set-Cookie", "encoded%2dcookie-secret-7q2m=x; Path=/"), format!("{REDACTED}={REDACTED}; Path=/"));
        assert_eq!(r.header("Cookie", "ordinary=x; encoded%2dcookie-secret-7q2m=y"), format!("ordinary={REDACTED}; {REDACTED}={REDACTED}"));
    }

    #[test]
    fn data_020_json_body_fields_and_values() {
        let r = Redactor::new(vec!["value-in-body-xyz".into()], vec!["customer_ssn".into()]);
        let out = r.json_text(r#"{"password":"hunter2","nested":{"customer_ssn":"123"},"note":"value-in-body-xyz","ok":"fine"}"#);
        assert!(!out.contains("hunter2") && !out.contains("123\"") && !out.contains("value-in-body-xyz"));
        assert!(out.contains("fine"));
    }

    #[test]
    fn secrets_in_encoded_payloads_are_redacted_as_the_bytes_they_decode_to() {
        let r = Resolver::new(vec![], None);
        r.used_secrets.lock().push("DEADBEEF00C0FFEE".into());
        note_decoded_secrets(&r, 0, PayloadEncoding::Hex, &[0xde, 0xad, 0xbe, 0xef, 0x00, 0xc0, 0xff, 0xee]);
        r.used_secrets.lock().push("c2VjcmV0LXZhbHVl".into());
        note_decoded_secrets(&r, 1, PayloadEncoding::Base64, b"secret-value");
        let red = Redactor::for_execution(&r, &[]);
        assert_eq!(red.text("sent deadbeef00c0ffee"), format!("sent {REDACTED}"));
        assert_eq!(red.text("sent secret-value"), format!("sent {REDACTED}"));
        assert_eq!(red.text(&hex::encode("secret-value")), REDACTED);
        // A secret that does not decode on its own where it sits: the bytes it shares are secret.
        let r = Resolver::new(vec![], None);
        r.used_secrets.lock().push("taXNhbGl".into());
        let field = b"\x01\x02misaligned";
        assert_eq!(b64(field), "AQJtaXNhbGlnbmVk");
        note_decoded_secrets(&r, 0, PayloadEncoding::Base64, field);
        // Characters 3..11 lie in the groups of bytes 0..9.
        assert_eq!(*r.decoded_secrets.lock(), vec![hex::encode(&field[..9]), "\x01\x02misalig".to_string()]);
        assert_eq!(Redactor::for_execution(&r, &[]).text("got 01026d6973616c69676e6564"), format!("got {REDACTED}6e6564"));
    }

    #[test]
    fn short_decoded_secrets_are_redacted_by_the_length_of_each_form() {
        // Two and three decoded bytes: their lowercase hex is 4 and 6 characters.
        let r = Resolver::new(vec![], None);
        r.used_secrets.lock().push("AbCd".into());
        note_decoded_secrets(&r, 0, PayloadEncoding::Hex, &[0xab, 0xcd]);
        r.used_secrets.lock().push("c2Vj".into());
        note_decoded_secrets(&r, 1, PayloadEncoding::Base64, b"sec");
        assert_eq!(*r.decoded_secrets.lock(), vec!["abcd".to_string(), "736563".to_string()]);
        let red = Redactor::for_execution(&r, &[]);
        assert_eq!(red.text("sent abcd"), format!("sent {REDACTED}"));
        assert_eq!(red.text("sent 736563"), format!("sent {REDACTED}"));
        // Three characters of text are too few to scrub.
        assert_eq!(red.text("sec"), "sec");
        // Neither is a secret shorter than 4 characters.
        let r = Resolver::new(vec![], None);
        r.used_secrets.lock().push("abc".into());
        note_decoded_secrets(&r, 0, PayloadEncoding::Hex, &[0x0a, 0xbc]);
        assert!(r.decoded_secrets.lock().is_empty());
    }

    #[test]
    fn decoded_secrets_in_a_field_longer_than_the_preview_are_bounded_windows() {
        let limit = anvil_transport::session::TranscriptLimits::default().preview_bytes;
        let field: Vec<u8> = (0..3_000u32).map(|i| (i % 256) as u8).collect();
        assert!(field.len() > limit);
        // A transcript shows a binary payload's first `limit / 2` bytes as hex.
        let preview = hex::encode(&field[..limit / 2]);

        // Hex: characters 21..37 start and end mid-byte, so bytes 10..19 are secret.
        let r = Resolver::new(vec![], None);
        let secret = hex::encode(&field)[21..37].to_ascii_uppercase();
        assert_eq!(secret, "A0B0C0D0E0F10111");
        r.used_secrets.lock().push(secret);
        note_decoded_secrets(&r, 0, PayloadEncoding::Hex, &field);
        let window = hex::encode(&field[10..19]);
        assert!(r.decoded_secrets.lock().iter().all(|f| f.len() <= window.len()), "{:?}", r.decoded_secrets.lock());
        let out = Redactor::for_execution(&r, &[]).text(&preview);
        assert!(!out.contains(&window) && !out.contains("a0b0c0d0e0f10111"));
        assert_eq!(out, preview.replace(&window, REDACTED));
        assert_eq!(out.matches(REDACTED).count(), 4, "once in every 256 bytes shown");

        // Base64: characters 10..30 are groups 2..8, bytes 6..24.
        let r = Resolver::new(vec![], None);
        let secret = b64(&field)[10..30].to_string();
        r.used_secrets.lock().push(secret);
        note_decoded_secrets(&r, 0, PayloadEncoding::Base64, &field);
        let window = hex::encode(&field[6..24]);
        assert!(r.decoded_secrets.lock().iter().all(|f| f.len() <= window.len()), "{:?}", r.decoded_secrets.lock());
        let out = Redactor::for_execution(&r, &[]).text(&preview);
        assert!(!out.contains(&window));
        assert_eq!(out, preview.replace(&window, REDACTED));

        // A secret the field does not show verbatim: what the preview shows of the field is secret.
        let r = Resolver::new(vec![], None);
        r.used_secrets.lock().push("not-in-the-field".into());
        note_decoded_secrets(&r, 0, PayloadEncoding::Hex, &field);
        assert_eq!(*r.decoded_secrets.lock(), vec![preview.clone()]);
        assert_eq!(Redactor::for_execution(&r, &[]).text(&preview), REDACTED);
    }

    #[test]
    fn credential_names_for_redirect_stripping() {
        assert!(is_credential_name("X-Master-Key", &[]));
        assert!(is_credential_name("X-Client-Key", &[]));
        assert!(is_credential_name("Subscription-Key", &[]));
        assert!(is_credential_name("tenant_key", &[]));
        assert!(is_credential_name("X-API-Key", &[]) && is_credential_name("Cookie", &[]));
        let long = "X-Vendor-Specific-Upstream-Gateway-Routing-Session-Token";
        assert!(long.len() > 48);
        assert!(is_credential_name(long, &[]));
        assert!(is_credential_name("X-Customer-Ssn", &["x-customer-ssn".into()]));
        for n in ["X-Plain", "Accept", "Content-Type", "X-Keyboard"] {
            assert!(!is_credential_name(n, &[]), "{n}");
        }
        // Redaction keeps its own rules.
        assert!(!is_sensitive_name("X-Master-Key", &[]));
        assert!(!is_sensitive_name(long, &[]));
    }

    #[test]
    fn body_spans_cover_every_value_and_merge_overlaps() {
        let values: Vec<String> = ["tok-1", "abcd", "bcde", "aaaa"].into_iter().map(String::from).collect();
        let matchers = [
            BodyMatcher::new(&values),
            BodyMatcher { inner: BodyMatcherInner::Values(values.iter().map(|v| v.as_bytes().to_vec()).collect()) },
        ];
        for m in &matchers {
            let scrub = |hay: &[u8]| String::from_utf8(replace_body_spans(hay, &m.spans(hay).unwrap())).unwrap();
            assert_eq!(scrub(b"a-tok-1-b-tok-1"), format!("a-{REDACTED}-b-{REDACTED}"));
            // Overlapping values are covered whole, not one with a residue.
            assert_eq!(scrub(b"<abcde>"), format!("<{REDACTED}>"));
            assert_eq!(scrub(b"xaaaaaay"), format!("x{REDACTED}y"));
            assert_eq!(scrub(b"nothing here"), "nothing here");
            assert!(m.is_match(b"..bcde..") && !m.is_match(b"bcd"));
        }
        assert!(!BodyMatcher::new(&Vec::<String>::new()).is_match(b"anything"));
        assert_eq!(BodyMatcher::default().spans(b"anything"), Some(vec![]));
    }

    #[test]
    fn a_body_with_too_many_matches_is_withheld_whole() {
        let values = vec!["xxxx".to_string()];
        let hay = vec![b'x'; MAX_BODY_MATCHES + 4];
        assert_eq!(BodyMatcher::new(&values).spans(&hay), None);
    }

    #[test]
    fn content_coding_detection() {
        for ce in [Some("gzip"), Some("identity, br"), Some("none"), Some(" GZIP ")] {
            assert!(has_content_coding(ce), "{ce:?}");
        }
        for ce in [None, Some(""), Some("identity"), Some(" Identity , ")] {
            assert!(!has_content_coding(ce), "{ce:?}");
        }
    }
}
