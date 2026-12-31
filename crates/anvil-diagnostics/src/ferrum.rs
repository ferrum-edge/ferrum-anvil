//! Ferrum Edge compatibility catalogs: the source-audited outcome inventory
//! of each supported release (`catalog/ferrum/<compat-id>/outcomes.json`)
//! and public-signal matching.
//!
//! Every catalog is keyed by the `compatibility_id` an integration profile
//! declares. A profile whose id has no embedded catalog gets no catalog at
//! all — never another release's — so rules fall back to the
//! version-independent token vocabulary ([`shared_tokens`]).
//!
//! Matching compares *observable* signals only (status, `X-Gateway-Error`,
//! body text, gRPC status). Outcomes that share an identical public signal
//! are returned together; the rules then report them as indistinguishable
//! rather than choosing one.

use crate::facts::BodyFacts;
use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;
use std::sync::OnceLock;

/// The source-audited release new profiles default to. The audit and its
/// qualification status (the hosted all-profile Lab run, also recorded in the
/// catalog's `qualification`) are in `docs/audit/gateway-1.7.0-delta.md`.
pub const DEFAULT_COMPATIBILITY_ID: &str = "ferrum-edge-1.7.0";

const EDGE_1_0_1: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ferrum-edge-1.0.1.json.gz"));
const EDGE_1_1_0: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ferrum-edge-1.1.0.json.gz"));
const EDGE_1_2_0: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ferrum-edge-1.2.0.json.gz"));
const EDGE_1_4_0: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ferrum-edge-1.4.0.json.gz"));
const EDGE_1_5_0: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ferrum-edge-1.5.0.json.gz"));
const EDGE_1_6_0: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ferrum-edge-1.6.0.json.gz"));
const EDGE_1_7_0: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ferrum-edge-1.7.0.json.gz"));

/// Every embedded catalog, oldest release first: (compatibility id, its
/// `outcomes.json` under `data/`, compressed by `build.rs`).
const EMBEDDED: &[(&str, &[u8])] = &[
    ("ferrum-edge-1.0.1", EDGE_1_0_1),
    ("ferrum-edge-1.1.0", EDGE_1_1_0),
    ("ferrum-edge-1.2.0", EDGE_1_2_0),
    ("ferrum-edge-1.4.0", EDGE_1_4_0),
    ("ferrum-edge-1.5.0", EDGE_1_5_0),
    ("ferrum-edge-1.6.0", EDGE_1_6_0),
    ("ferrum-edge-1.7.0", EDGE_1_7_0),
];

#[derive(Debug, Deserialize)]
struct RawCatalog {
    compatibility_id: String,
    #[serde(default)]
    public_tokens: Vec<String>,
    #[serde(default)]
    headers: Vec<RawHeader>,
    #[serde(default)]
    outcomes: Vec<RawOutcome>,
    #[serde(default)]
    gateway: serde_json::Value,
    #[serde(default)]
    marker_semantics: RawMarkerSemantics,
    /// The release relays a backend's own 3xx-5xx answer to a WebSocket
    /// upgrade instead of replacing it (Ferrum Edge v0.9.21, #7414).
    #[serde(default)]
    websocket_backend_refusals_relayed: bool,
}

/// Release-specific sentences a catalog adds to the release-neutral wording
/// of the marker findings (`ferrum.token.<t>`, `ferrum.marker.absent`).
#[derive(Debug, Default, Clone, Deserialize)]
pub struct ReleaseNotes {
    #[serde(default)]
    pub explanation: String,
    #[serde(default)]
    pub alternatives: Vec<String>,
    #[serde(default)]
    pub does_not_prove: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawMarkerSemantics {
    #[serde(default)]
    tokens: HashMap<String, ReleaseNotes>,
    #[serde(default)]
    absent: ReleaseNotes,
}

#[derive(Debug, Deserialize)]
struct RawHeader {
    name: String,
    #[serde(default)]
    spoofable_by_backend: serde_json::Value,
}

#[derive(Debug, Deserialize, Clone)]
struct RawOutcome {
    id: String,
    #[serde(default)]
    family: String,
    #[serde(default)]
    public_signal: serde_json::Value,
    #[serde(default)]
    evidence_visibility: String,
    #[serde(default)]
    shared_signal_with: Vec<String>,
    #[serde(default)]
    minimum_truthful_diagnosis: String,
    #[serde(default)]
    must_not_claim: serde_json::Value,
    #[serde(default)]
    remediation: serde_json::Value,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    fixture_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum BodyPattern {
    Json(serde_json::Value),
    Regex(Regex),
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub id: String,
    pub family: String,
    pub statuses: Vec<u16>,
    /// `None` = no constraint could be parsed; `Some(vec![])` = no token expected.
    pub tokens: Option<Vec<String>>,
    pub body_patterns: Vec<BodyPattern>,
    /// True when the body is the backend's own (pass-through) body.
    pub body_passthrough: bool,
    pub grpc_status: Option<i32>,
    /// HTTP 200 and `grpc_status` with no message: a trailers-only response,
    /// trailers after no message, or a gRPC-Web trailer frame alone. Such an
    /// outcome has no body to compare ([`grpc_status_only`]).
    pub grpc_status_only: bool,
    /// The gRPC status arrives in a gRPC-Web trailer frame only, never as
    /// native trailers or in the response headers.
    pub grpc_web_frame_only: bool,
    /// Response messages can come before the gRPC status
    /// (`public_signal.grpc_after_messages`). Every other gRPC outcome with a
    /// [`Self::grpc_messages`] text ends the call before any message.
    pub grpc_after_messages: bool,
    /// The `grpc-message` values (percent-decoded) the outcome's gRPC
    /// rendering carries (`public_signal.grpc_message`, alternatives split on
    /// ` | `). A gRPC response with the outcome's grpc-status and one of these
    /// messages matches it exactly; the message is gateway-authored text, as
    /// weak as a body.
    pub grpc_messages: Vec<String>,
    pub evidence_visibility: String,
    pub shared_signal_with: Vec<String>,
    pub minimum_truthful_diagnosis: String,
    pub must_not_claim: Vec<String>,
    pub remediation: Vec<String>,
    pub owner: String,
    pub fixture_ids: Vec<String>,
    /// The JSON-RPC error the outcome's body is, when it is one (MCP and A2A
    /// gateway outcomes). Such a body carries the request's id, which no
    /// fixed body pattern matches.
    pub jsonrpc: Option<JsonRpcShape>,
    /// The auth-schemes (lowercase) of the `WWW-Authenticate` challenge the
    /// outcome answers with (`public_signal.other_headers`), one per
    /// ` | `-separated alternative: the response carries a challenge with one
    /// of them. `None` when the catalog names no challenge, or describes it
    /// in prose rather than as a challenge (a route's merged challenge list).
    pub challenge_schemes: Option<Vec<String>>,
    /// Every auth-scheme (lowercase) the catalog's `WWW-Authenticate` value
    /// for the outcome names: its [`Self::challenge_schemes`], or the quoted
    /// challenges of a description (`'ApiKey realm="ferrum-edge"'`, the
    /// literal `'ferrum-edge'`). A response's scheme no outcome of the release
    /// names is unknown to the audit and rules nothing out.
    pub challenge_mentions: Vec<String>,
}

/// A JSON-RPC error as an outcome's catalog body shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonRpcShape {
    pub code: i64,
    pub message: String,
    /// `error.data.gateway`, when the body carries that marker.
    pub gateway: Option<String>,
    /// Other codes the outcome's catalog notes list for the same condition.
    pub alternate_codes: Vec<i64>,
    /// Other messages the outcome's catalog notes list with the same code
    /// (matched as exactly as the body's own message).
    pub alternate_messages: Vec<String>,
}

/// Further JSON-RPC error codes an outcome answers with, from its catalog
/// notes ("Distinguishability: Codes: ..."); its body shape shows one.
const JSONRPC_ALTERNATE_CODES: &[(&str, &[i64])] = &[
    ("plugin.mcp_gateway.unknown_item", &[-32008, -32007, -32002, -32601]),
    ("plugin.mcp_gateway.batch_rejections", &[-32009, -32010, -32011]),
];

/// Further messages an outcome answers with under the same code, from its
/// catalog notes ("Messages: ..."); its body shape shows one.
const JSONRPC_ALTERNATE_MESSAGES: &[(&str, &[&str])] = &[("plugin.mcp_gateway.invalid_params", INVALID_PARAMS_MESSAGES)];
const INVALID_PARAMS_MESSAGES: &[&str] = &["Invalid MCP tool call params", "Invalid MCP prompt params", "Invalid MCP resource params"];

/// The JSON-RPC error of a catalog body shape such as
/// `{"jsonrpc":"2.0","id":{id},"error":{"code":-32001,"message":"..."}}`.
fn parse_jsonrpc(id: &str, body_shape: &serde_json::Value) -> Option<JsonRpcShape> {
    static ERROR: OnceLock<Regex> = OnceLock::new();
    static GATEWAY: OnceLock<Regex> = OnceLock::new();
    let shape = body_shape.as_str()?;
    if !shape.contains(r#""jsonrpc":"2.0""#) {
        return None;
    }
    let error = ERROR.get_or_init(|| Regex::new(r#""error":\{"code":(-?\d+),"message":"([^"\\]*)""#).expect("valid regex"));
    let gateway = GATEWAY.get_or_init(|| Regex::new(r#""gateway":"([a-z0-9_]+)""#).expect("valid regex"));
    let c = error.captures(shape)?;
    let alternate_codes = JSONRPC_ALTERNATE_CODES.iter().find(|(o, _)| *o == id).map(|(_, c)| c.to_vec()).unwrap_or_default();
    let alternates = JSONRPC_ALTERNATE_MESSAGES.iter().find(|(o, _)| *o == id);
    let alternate_messages = alternates.map(|(_, m)| m.iter().map(|x| x.to_string()).collect()).unwrap_or_default();
    Some(JsonRpcShape {
        code: c[1].parse().ok()?,
        message: c[2].to_string(),
        gateway: gateway.captures(shape).map(|g| g[1].to_string()),
        alternate_codes,
        alternate_messages,
    })
}

#[derive(Debug)]
pub struct FerrumCatalog {
    pub compatibility_id: String,
    /// Gateway release tag the catalog was audited at (e.g. `v0.9.10`).
    pub release_tag: String,
    pub source_sha: String,
    pub tokens: Vec<String>,
    pub outcomes: Vec<Outcome>,
    /// Whether a backend can make `X-Gateway-Error` appear on a response:
    /// `Some(false)` only when the audit established the gateway strips/overrides it.
    pub marker_spoofable: Option<bool>,
    /// Release-specific notes per public token.
    pub token_notes: HashMap<String, ReleaseNotes>,
    /// Release-specific notes for a 5xx that carries no marker.
    pub absent_notes: ReleaseNotes,
    /// The release relays a backend's own 3xx-5xx answer to a WebSocket
    /// upgrade unchanged and without `X-Gateway-Error` (Ferrum Edge v0.9.21,
    /// #7414), so a tokenless handshake refusal may be the backend's.
    pub relays_websocket_refusals: bool,
}

fn strings(v: &serde_json::Value) -> Vec<String> {
    match v {
        serde_json::Value::String(s) if !s.is_empty() => vec![s.clone()],
        serde_json::Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
        _ => vec![],
    }
}

fn parse_statuses(v: &serde_json::Value) -> Vec<u16> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().map(|n| vec![n as u16]).unwrap_or_default(),
        serde_json::Value::String(s) => {
            let parts: Vec<&str> = s.split('|').map(|p| p.trim()).collect();
            if parts.iter().all(|p| p.parse::<u16>().is_ok()) { parts.iter().filter_map(|p| p.parse().ok()).collect() } else { vec![] }
        }
        _ => vec![],
    }
}

fn parse_tokens(v: &serde_json::Value, known: &[String]) -> Option<Vec<String>> {
    match v {
        serde_json::Value::Null => Some(vec![]),
        serde_json::Value::String(s) => {
            let parts: Vec<String> = s.split('|').map(|p| p.trim().to_string()).collect();
            if parts.iter().all(|p| known.contains(p)) { Some(parts) } else { None }
        }
        _ => None,
    }
}

fn pattern_from_text(alt: &str) -> Option<BodyPattern> {
    let (Some(start), Some(end)) = (alt.find('{'), alt.rfind('}')) else { return None };
    if end <= start {
        return None;
    }
    let candidate = &alt[start..=end];
    if candidate.contains('<') && candidate.contains('>') {
        // Placeholders such as <n> or <limit>: build an anchored regex.
        let mut re = String::from("^");
        let mut rest = candidate;
        while let Some(open) = rest.find('<') {
            re.push_str(&regex::escape(&rest[..open]));
            match rest[open..].find('>') {
                Some(close) => {
                    re.push_str(".{0,200}?");
                    rest = &rest[open + close + 1..];
                }
                None => {
                    re.push_str(&regex::escape(&rest[open..]));
                    rest = "";
                }
            }
        }
        re.push_str(&regex::escape(rest));
        re.push('$');
        return Regex::new(&re).ok().map(BodyPattern::Regex);
    }
    serde_json::from_str::<serde_json::Value>(candidate).ok().map(BodyPattern::Json)
}

/// Whether a catalog outcome's public signal is a gRPC status with no message
/// (HTTP 200, a `grpc_status`, and a `body_shape` that is empty, says
/// "empty (trailers-only)" or is a gRPC-Web trailer frame) on a gRPC wire
/// shape (`grpc-status`, `x-grpc-web` or an `application/grpc` content type
/// among its headers, or trailers in its transport). Such a signal has no
/// body: a JSON form its notes give is the plugin's HTTP rendering, which
/// the gRPC client never sees.
fn grpc_status_only(sig: &serde_json::Value, statuses: &[u16], grpc_status: Option<i32>) -> bool {
    if grpc_status.is_none() || statuses != [200] {
        return false;
    }
    let body = match sig.get("body_shape") {
        None | Some(serde_json::Value::Null) => "",
        Some(serde_json::Value::String(s)) => s.trim(),
        Some(_) => return false,
    };
    let lower = body.to_ascii_lowercase();
    let no_message =
        body.is_empty() || lower.starts_with("empty") || lower.starts_with("(empty") || lower.starts_with("grpc-web trailer frame");
    let grpc_header = |(name, value): (&String, &serde_json::Value)| {
        name.eq_ignore_ascii_case("grpc-status")
            || name.eq_ignore_ascii_case("x-grpc-web")
            || (name.eq_ignore_ascii_case("content-type") && value.as_str().is_some_and(|v| v.trim().starts_with("application/grpc")))
    };
    let grpc_wire = sig.get("other_headers").and_then(|h| h.as_object()).is_some_and(|h| h.iter().any(grpc_header))
        || sig.get("transport").and_then(|t| t.as_str()).is_some_and(|t| t.to_ascii_lowercase().contains("trailers"));
    no_message && grpc_wire
}

fn parse_bodies(v: &serde_json::Value) -> (Vec<BodyPattern>, bool) {
    let Some(s) = v.as_str() else { return (vec![], false) };
    let passthrough = s.to_ascii_lowercase().contains("backend's own") || s.to_ascii_lowercase().contains("backend body");
    let mut pats = Vec::new();
    // Split on " | " only between JSON alternatives.
    for alt in s.split(" | ") {
        if let Some(p) = pattern_from_text(alt) {
            pats.push(p);
        }
    }
    (pats, passthrough)
}

/// Every embedded catalog, oldest release first.
pub fn catalogs() -> &'static [FerrumCatalog] {
    static C: OnceLock<Vec<FerrumCatalog>> = OnceLock::new();
    C.get_or_init(|| {
        EMBEDDED
            .iter()
            .map(|(id, gz)| {
                let mut raw = String::new();
                flate2::read::GzDecoder::new(*gz)
                    .read_to_string(&mut raw)
                    .unwrap_or_else(|e| panic!("embedded Ferrum catalog {id} cannot be read: {e}"));
                let c = load(&raw).unwrap_or_else(|e| panic!("embedded Ferrum catalog {id} is invalid: {e}"));
                assert_eq!(c.compatibility_id, *id, "catalog file declares a different compatibility id");
                c
            })
            .collect()
    })
}

/// Compatibility ids that have an embedded catalog, oldest release first.
pub fn compatibility_ids() -> impl Iterator<Item = &'static str> {
    EMBEDDED.iter().map(|(id, _)| *id)
}

/// The catalog for exactly this compatibility id. `None` for any other id:
/// an unknown release never borrows another release's catalog.
pub fn catalog_for(compatibility_id: &str) -> Option<&'static FerrumCatalog> {
    let id = compatibility_id.trim();
    catalogs().iter().find(|c| c.compatibility_id == id)
}

/// The catalog of [`DEFAULT_COMPATIBILITY_ID`].
pub fn default_catalog() -> &'static FerrumCatalog {
    catalog_for(DEFAULT_COMPATIBILITY_ID).expect("the default compatibility id has an embedded catalog")
}

/// Release-independent baseline `X-Gateway-Error` tokens shared by every
/// Ferrum Edge release (excludes later additions such as `request_timeout`
/// and `loop_detected` so uncatalogued or retired profiles never guess them).
const BASELINE_SHARED_TOKENS: [&str; 7] =
    ["connection_failure", "backend_timeout", "backend_error", "circuit_breaker_open", "overload", "config_stale", "concurrency_limit"];

/// Public tokens every embedded catalog defines, restricted to the
/// release-independent baseline vocabulary. This is the only vocabulary
/// rules use for a trusted profile whose compatibility id has no catalog,
/// and only with the coarse meaning every Ferrum Edge release shares.
pub fn shared_tokens() -> &'static [String] {
    static T: OnceLock<Vec<String>> = OnceLock::new();
    T.get_or_init(|| {
        let all = catalogs();
        if all.is_empty() {
            return Vec::new();
        }
        BASELINE_SHARED_TOKENS.iter().filter(|t| all.iter().all(|c| c.tokens.iter().any(|k| k == **t))).map(|t| (*t).to_string()).collect()
    })
}

pub fn load(raw: &str) -> Result<FerrumCatalog, serde_json::Error> {
    let rc: RawCatalog = serde_json::from_str(raw)?;
    let tokens = rc.public_tokens.clone();
    let outcomes = rc
        .outcomes
        .iter()
        .map(|o| {
            let sig = &o.public_signal;
            let (body_patterns, body_passthrough) = parse_bodies(sig.get("body_shape").unwrap_or(&serde_json::Value::Null));
            let statuses = parse_statuses(sig.get("http_status").unwrap_or(&serde_json::Value::Null));
            let grpc_status = sig.get("grpc_status").and_then(|g| g.as_i64()).map(|g| g as i32);
            let grpc_status_only = grpc_status_only(sig, &statuses, grpc_status);
            let grpc_web_frame_only = sig
                .get("body_shape")
                .and_then(|b| b.as_str())
                .is_some_and(|b| b.trim_start_matches('(').to_ascii_lowercase().starts_with("grpc-web trailer frame"));
            let grpc_after_messages = sig.get("grpc_after_messages").and_then(|v| v.as_bool()).unwrap_or(false);
            Outcome {
                id: o.id.clone(),
                family: o.family.clone(),
                statuses,
                tokens: parse_tokens(sig.get("x_gateway_error").unwrap_or(&serde_json::Value::Null), &tokens),
                body_patterns: if grpc_status_only { vec![] } else { body_patterns },
                body_passthrough,
                grpc_status,
                grpc_status_only,
                grpc_web_frame_only,
                grpc_after_messages,
                grpc_messages: strings(sig.get("grpc_message").unwrap_or(&serde_json::Value::Null))
                    .iter()
                    .flat_map(|m| m.split(" | ").map(|x| x.trim().to_string()).collect::<Vec<_>>())
                    .filter(|m| !m.is_empty())
                    .collect(),
                evidence_visibility: o.evidence_visibility.clone(),
                shared_signal_with: o.shared_signal_with.clone(),
                minimum_truthful_diagnosis: o.minimum_truthful_diagnosis.clone(),
                must_not_claim: strings(&o.must_not_claim),
                remediation: strings(&o.remediation),
                owner: o.owner.clone(),
                fixture_ids: o.fixture_ids.clone(),
                jsonrpc: parse_jsonrpc(&o.id, sig.get("body_shape").unwrap_or(&serde_json::Value::Null)),
                challenge_schemes: parse_challenge_schemes(sig),
                challenge_mentions: challenge_mentions(sig),
            }
        })
        .collect();
    let marker_spoofable =
        rc.headers.iter().find(|h| h.name.eq_ignore_ascii_case("x-gateway-error")).and_then(|h| h.spoofable_by_backend.as_bool());
    let source_sha = rc.gateway.get("source_sha").and_then(|s| s.as_str()).unwrap_or("").to_string();
    let release_tag = rc.gateway.get("release_tag").and_then(|s| s.as_str()).unwrap_or("").to_string();
    Ok(FerrumCatalog {
        compatibility_id: rc.compatibility_id,
        release_tag,
        source_sha,
        tokens,
        outcomes,
        marker_spoofable,
        token_notes: rc.marker_semantics.tokens,
        absent_notes: rc.marker_semantics.absent,
        relays_websocket_refusals: rc.websocket_backend_refusals_relayed,
    })
}

/// The auth-schemes of an outcome's catalog `WWW-Authenticate` value (see
/// [`Outcome::challenge_schemes`]). Each ` | ` alternative, without a trailing
/// `(note)` or `[...]` continuation, must be exactly one well-formed
/// challenge ([`wire_challenges`]). Anything else is a description, and the
/// outcome is not constrained by its challenge.
fn parse_challenge_schemes(sig: &serde_json::Value) -> Option<Vec<String>> {
    let value = catalog_challenge(sig)?;
    let mut schemes = Vec::new();
    for alt in value.split(" | ") {
        let alt = alt.split(" (").next().unwrap_or(alt);
        let alt = alt.split('[').next().unwrap_or(alt).trim();
        let scheme = one_challenge_scheme(alt)?;
        if !schemes.contains(&scheme) {
            schemes.push(scheme);
        }
    }
    (!schemes.is_empty()).then_some(schemes)
}

fn catalog_challenge(sig: &serde_json::Value) -> Option<&str> {
    let headers = sig.get("other_headers")?.as_object()?;
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))?.1.as_str()
}

/// The scheme of `text` when it is exactly one well-formed challenge.
fn one_challenge_scheme(text: &str) -> Option<String> {
    match wire_challenges(text)?.as_slice() {
        [one] => Some(one.scheme.clone()),
        _ => None,
    }
}

/// See [`Outcome::challenge_mentions`]: the parsed schemes, or else the
/// schemes of the description's complete single-quoted literals, each exactly
/// one well-formed challenge (`'Bearer'`, `'hmac realm="ferrum-edge"'`, the
/// literal `'ferrum-edge'`). An apostrophe inside a word (`mechanism's`)
/// opens and closes no literal.
fn challenge_mentions(sig: &serde_json::Value) -> Vec<String> {
    if let Some(s) = parse_challenge_schemes(sig) {
        return s;
    }
    let Some(value) = catalog_challenge(sig) else {
        return vec![];
    };
    let mut out: Vec<String> = Vec::new();
    for literal in quoted_literals(value) {
        if let Some(scheme) = one_challenge_scheme(literal)
            && !out.contains(&scheme)
        {
            out.push(scheme);
        }
    }
    out
}

/// The complete single-quoted literals of `text`: an opening `'` not preceded
/// by a letter or digit, up to the first `'` not followed by one.
fn quoted_literals(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let word = |i: usize| b.get(i).is_some_and(|c| c.is_ascii_alphanumeric());
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\'' && (i == 0 || !word(i - 1)) {
            let open = i + 1;
            let close = (open..b.len()).find(|&j| b[j] == b'\'' && !word(j + 1));
            if let Some(close) = close {
                out.push(&text[open..close]);
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn is_tchar(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

/// One challenge of a `WWW-Authenticate` field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireChallenge<'a> {
    /// The auth-scheme, lowercase.
    pub scheme: String,
    /// The challenge as the field carries it: its scheme and its token68 or
    /// auth-params.
    pub text: &'a str,
}

/// The challenges of a `WWW-Authenticate` field value (all of a response's
/// fields joined with `, `), parsed by the grammar of RFC 9110 §11.2-11.3 and
/// §5.6: `auth-scheme [ 1*SP ( token68 / #auth-param ) ]`, with only SP and
/// HTAB as whitespace, `BWS "=" BWS` in an auth-param, no auth-param name
/// twice in one challenge (case-insensitively), no control character other
/// than HTAB in a quoted-string (RFC 9110 §5.6.4 allows HTAB in quoted text
/// and quoted pairs), and empty list elements allowed. `None` when the value does
/// not parse or holds no challenge.
pub fn wire_challenges(value: &str) -> Option<Vec<WireChallenge<'_>>> {
    let b = value.as_bytes();
    let ows = |mut i: usize| {
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        i
    };
    let token = |i: usize| {
        let end = (i..b.len()).find(|&j| !is_tchar(b[j] as char)).unwrap_or(b.len());
        (end > i).then_some(end)
    };
    // A token68 at `i` ending where a list element may end.
    let token68 = |i: usize| {
        let mut end = (i..b.len()).find(|&j| !(b[j].is_ascii_alphanumeric() || b"-._~+/".contains(&b[j]))).unwrap_or(b.len());
        if end == i {
            return None;
        }
        while end < b.len() && b[end] == b'=' {
            end += 1;
        }
        let next = ows(end);
        (next == b.len() || b[next] == b',').then_some(end)
    };
    // The end of the auth-param value at `i`: a token or a quoted-string.
    let param_value = |i: usize| -> Option<usize> {
        if b.get(i) != Some(&b'"') {
            return token(i);
        }
        // qdtext and quoted-pair are octets: HTAB, SP, VCHAR or obs-text
        // (0x80-0xFF, so any UTF-8 sequence); no other control octet.
        let mut escaped = false;
        for (j, &c) in b.iter().enumerate().skip(i + 1) {
            if (c < 0x20 && c != b'\t') || c == 0x7f {
                return None;
            }
            match c {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => return Some(j + 1),
                _ => {}
            }
        }
        None
    };
    let mut found: Vec<(String, usize, usize)> = Vec::new();
    // The auth-param names of the last challenge; `None` when no auth-param
    // can follow: after a token68, or a scheme with no space after it.
    let mut names: Option<std::collections::HashSet<String>> = None;
    let mut i = 0;
    loop {
        i = ows(i);
        if i == b.len() {
            break;
        }
        if b[i] == b',' {
            i += 1;
            continue;
        }
        let t = token(i)?;
        let eq = ows(t);
        if b.get(eq) == Some(&b'=') {
            // An auth-param of the last challenge: a scheme is followed by a
            // space, a comma or the end, never by "=".
            if !names.as_mut()?.insert(value[i..t].to_ascii_lowercase()) {
                return None;
            }
            i = param_value(ows(eq + 1))?;
            found.last_mut()?.2 = i;
        } else {
            // A new challenge.
            found.push((value[i..t].to_ascii_lowercase(), i, t));
            names = None;
            i = t;
            if b.get(i) == Some(&b' ') {
                // `1*SP`, then a token68 or the auth-param list, which may
                // start with empty elements; OWS may precede a comma.
                let s = (i..b.len()).find(|&j| b[j] != b' ').unwrap_or(b.len());
                names = Some(std::collections::HashSet::new());
                if ows(s) == b.len() || b[ows(s)] == b',' {
                    // No token68 and no auth-param yet.
                } else if let Some(end) = token68(s) {
                    // No auth-param follows a token68.
                    names = None;
                    i = end;
                    found.last_mut()?.2 = i;
                } else {
                    let n = token(s)?;
                    let eq = ows(n);
                    if b.get(eq) != Some(&b'=') {
                        return None;
                    }
                    names = Some(std::collections::HashSet::from([value[s..n].to_ascii_lowercase()]));
                    i = param_value(ows(eq + 1))?;
                    found.last_mut()?.2 = i;
                }
            }
        }
        i = ows(i);
        if i < b.len() {
            if b[i] != b',' {
                return None;
            }
            i += 1;
        }
    }
    let out: Vec<WireChallenge<'_>> =
        found.into_iter().map(|(scheme, start, end)| WireChallenge { scheme, text: &value[start..end] }).collect();
    (!out.is_empty()).then_some(out)
}

/// Observable signals of an HTTP-family response.
pub struct Signal<'a> {
    pub status: u16,
    pub token: Option<&'a str>,
    pub body_text: &'a str,
    pub body: &'a BodyFacts,
    pub grpc_status: Option<i32>,
    /// The gRPC call ended with its status and no message before it
    /// (`Ctx::grpc_status_without_message`).
    pub grpc_no_message: bool,
    /// The status arrived in a gRPC-Web trailer frame.
    pub grpc_web_frame: bool,
    /// The call's percent-decoded `grpc-message`, if any.
    pub grpc_message: Option<&'a str>,
}

/// A JSON-RPC error response (MCP, A2A) as the client observed it.
pub struct JsonRpcSignal<'a> {
    pub status: u16,
    pub token: Option<&'a str>,
    pub code: i64,
    pub message: &'a str,
    /// `error.data.gateway`.
    pub gateway: Option<&'a str>,
}

/// The JSON-RPC outcomes consistent with a [`JsonRpcSignal`].
#[derive(Debug, Default)]
pub struct JsonRpcMatch<'c> {
    /// Status, code, message and gateway marker all matched.
    pub exact: Vec<&'c Outcome>,
    /// Status and code matched (the body shape's code or one its notes
    /// list), not the message: a server behind the gateway can answer with
    /// the same standard code.
    pub code_only: Vec<&'c Outcome>,
}

impl Outcome {
    /// Whether the outcome can answer with the observed `X-Gateway-Error`
    /// token (`None`: the response has none). `None` when its catalog token
    /// could not be parsed.
    pub fn allows_token(&self, observed: Option<&str>) -> Option<bool> {
        self.tokens.as_ref().map(|t| match observed {
            Some(obs) => t.iter().any(|x| x == obs),
            None => t.is_empty(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchStrength {
    /// Status, token and exact body text all matched.
    Exact,
    /// Status and token matched; the body is the backend's own pass-through.
    PassThrough,
    /// HTTP status, token and grpc-status matched a gRPC outcome that sends
    /// no message, and none arrived: there is no body to compare, and a
    /// service behind the gateway can answer in the same shape.
    GrpcStatusOnly,
}

impl FerrumCatalog {
    /// Human-readable release name, e.g. `Ferrum Edge 0.9.10`.
    pub fn release_label(&self) -> String {
        let v = self.release_tag.trim_start_matches('v');
        if v.is_empty() { self.compatibility_id.clone() } else { format!("Ferrum Edge {v}") }
    }

    pub fn is_known_token(&self, t: &str) -> bool {
        self.tokens.iter().any(|k| k == t)
    }

    pub fn outcome(&self, id: &str) -> Option<&Outcome> {
        self.outcomes.iter().find(|o| o.id == id)
    }

    /// All outcomes consistent with the observed signal.
    pub fn match_signal(&self, s: &Signal<'_>) -> Vec<(&Outcome, MatchStrength)> {
        let mut out = Vec::new();
        for o in &self.outcomes {
            if o.statuses.is_empty() || !o.statuses.contains(&s.status) {
                continue;
            }
            if o.allows_token(s.token) != Some(true) {
                continue;
            }
            if let (Some(g), Some(og)) = (s.grpc_status, o.grpc_status)
                && g != og
            {
                continue;
            }
            if o.body_patterns.iter().any(|p| body_matches(p, s)) {
                out.push((o, MatchStrength::Exact));
            } else if o.body_patterns.is_empty() && o.body_passthrough {
                out.push((o, MatchStrength::PassThrough));
            } else if !o.grpc_messages.is_empty()
                && s.grpc_status.is_some()
                && s.grpc_status == o.grpc_status
                && s.grpc_message.is_some_and(|m| o.grpc_messages.iter().any(|x| x == m.trim()))
                && (s.grpc_no_message || o.grpc_after_messages)
                && (s.grpc_web_frame || !o.grpc_web_frame_only)
            {
                out.push((o, MatchStrength::Exact));
            } else if o.grpc_status_only
                && s.grpc_no_message
                && s.grpc_status.is_some()
                && s.grpc_status == o.grpc_status
                && (s.grpc_web_frame || !o.grpc_web_frame_only)
            {
                out.push((o, MatchStrength::GrpcStatusOnly));
            }
        }
        out
    }
}

/// `candidates` without those whose catalog challenge the response
/// contradicts: an outcome that answers with a `WWW-Authenticate` challenge
/// of known schemes ([`Outcome::challenge_schemes`]) is dropped when the
/// response's challenges (`offered`, lowercase schemes) include none of
/// them. Nothing is dropped when the response offers no challenge (a hop may
/// remove the header), for an outcome whose challenge is not known, or when
/// every candidate would be dropped. A route with several authentication
/// plugins merges their challenges, so each candidate whose scheme is
/// offered stays.
///
/// Also returns whether the challenge applies: it offers a scheme and some
/// candidate is consistent with it. Only then does it rule out anything,
/// such as an authored sibling of a match.
pub fn narrow_by_challenge<'c>(candidates: Vec<&'c Outcome>, offered: &[String]) -> (Vec<&'c Outcome>, bool) {
    if offered.is_empty() {
        return (candidates, false);
    }
    let kept: Vec<&Outcome> = candidates.iter().copied().filter(|o| challenge_consistent(o, offered)).collect();
    if kept.is_empty() { (candidates, false) } else { (kept, true) }
}

/// Whether `o` can have produced a response offering the challenges
/// `offered` (lowercase schemes): its catalog challenge is unknown, or one
/// of its schemes is offered.
pub fn challenge_consistent(o: &Outcome, offered: &[String]) -> bool {
    o.challenge_schemes.as_ref().is_none_or(|s| s.iter().any(|x| offered.contains(x)))
}

impl FerrumCatalog {
    /// Whether some outcome of the release answers with a challenge of
    /// `scheme` (lowercase): a scheme the audit recognizes.
    pub fn knows_challenge_scheme(&self, scheme: &str) -> bool {
        self.outcomes.iter().any(|o| o.challenge_mentions.iter().any(|x| x == scheme))
    }

    /// The outcomes whose body is a JSON-RPC error consistent with `s`.
    /// These bodies echo the request's id, so they are matched on status,
    /// error code, message and the `data.gateway` marker instead of the body
    /// text. A marker the catalog body shows must be present; one it does not
    /// show is allowed (an outcome may add it).
    pub fn match_jsonrpc_error(&self, s: &JsonRpcSignal<'_>) -> JsonRpcMatch<'_> {
        let mut m = JsonRpcMatch::default();
        for o in &self.outcomes {
            let Some(j) = &o.jsonrpc else { continue };
            if !o.statuses.contains(&s.status) {
                continue;
            }
            // These outcomes carry no X-Gateway-Error token.
            if s.token.is_some() && o.tokens.as_ref().is_some_and(|t| t.is_empty()) {
                continue;
            }
            let marker = j.gateway.as_deref().is_none_or(|g| s.gateway == Some(g));
            let message = j.message == s.message || j.alternate_messages.iter().any(|m| m == s.message);
            if j.code == s.code && message && marker {
                m.exact.push(o);
            } else if j.code == s.code || j.alternate_codes.contains(&s.code) {
                m.code_only.push(o);
            }
        }
        m
    }
}

fn body_matches(p: &BodyPattern, s: &Signal<'_>) -> bool {
    match p {
        BodyPattern::Json(v) => s.body.json_canonical.as_ref() == Some(v),
        BodyPattern::Regex(r) => r.is_match(s.body_text.trim()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::body_facts;

    const TOKENS: [&str; 9] = [
        "connection_failure",
        "backend_timeout",
        "request_timeout",
        "backend_error",
        "circuit_breaker_open",
        "overload",
        "config_stale",
        "concurrency_limit",
        "loop_detected",
    ];

    #[test]
    fn every_embedded_catalog_loads_under_its_own_id_with_all_public_tokens() {
        let ids: Vec<&str> = compatibility_ids().collect();
        assert_eq!(
            ids,
            [
                "ferrum-edge-1.0.1",
                "ferrum-edge-1.1.0",
                "ferrum-edge-1.2.0",
                "ferrum-edge-1.4.0",
                "ferrum-edge-1.5.0",
                "ferrum-edge-1.6.0",
                "ferrum-edge-1.7.0"
            ]
        );
        for id in ids {
            let c = catalog_for(id).expect("embedded");
            assert_eq!(c.compatibility_id, id);
            assert_eq!(format!("ferrum-edge-{}", c.release_tag.trim_start_matches('v')), id, "release tag matches the id");
            assert_eq!(c.source_sha.len(), 40, "{id}: full source sha");
            for t in TOKENS {
                assert!(c.is_known_token(t), "{id}: missing token {t}");
            }
            assert!(c.outcomes.len() > 50);
            let mut seen = std::collections::HashSet::new();
            assert!(c.outcomes.iter().all(|o| seen.insert(o.id.as_str())), "{id}: duplicate outcome ids");
        }
        assert_eq!(default_catalog().compatibility_id, DEFAULT_COMPATIBILITY_ID);
        assert_eq!(default_catalog().release_label(), "Ferrum Edge 1.7.0");
    }

    /// Ferrum Edge 1.1.0 refuses a repeated oidc_relying_party callback
    /// parameter with its own 400; the 1.0.1 catalog has no such outcome.
    #[test]
    fn catalog_1_1_0_adds_the_repeated_callback_parameter_outcome() {
        let text = r#"{"error":"Repeated callback parameter"}"#;
        let bf = body_facts(Some("application/json"), text.as_bytes());
        let signal = Signal {
            status: 400,
            token: None,
            body_text: text,
            body: &bf,
            grpc_status: None,
            grpc_no_message: false,
            grpc_web_frame: false,
            grpc_message: None,
        };
        let ids =
            |id: &str| -> Vec<String> { catalog_for(id).unwrap().match_signal(&signal).into_iter().map(|(o, _)| o.id.clone()).collect() };
        for id in
            ["ferrum-edge-1.1.0", "ferrum-edge-1.2.0", "ferrum-edge-1.4.0", "ferrum-edge-1.5.0", "ferrum-edge-1.6.0", "ferrum-edge-1.7.0"]
        {
            assert_eq!(ids(id), ["plugin.oidc_relying_party.callback_repeated_parameter"], "{id}");
        }
        assert!(ids("ferrum-edge-1.0.1").is_empty());
    }

    /// Outcomes that Ferrum Edge 1.2.0 added: each matches in its own catalog
    /// and in the later ones, and not in the 1.1.0 one.
    #[test]
    fn catalog_1_2_0_adds_its_own_outcomes() {
        let ids = |id: &str, signal: &Signal<'_>| -> Vec<String> {
            let m = catalog_for(id).unwrap().match_signal(signal);
            m.into_iter().filter(|(_, m)| *m == MatchStrength::Exact).map(|(o, _)| o.id.clone()).collect()
        };
        let http = [
            (503, r#"{"error":"Service unavailable (no upstream target available)"}"#, "gateway.routing.no_upstream_target"),
            (431, r#"{"error":"Request header fields too large"}"#, "upstream.request_header_too_large"),
            (
                400,
                r#"{"error":"AI batch spans several model budgets","details":"model_limits requires every request of a batch to use models of one token budget; send one batch per budget"}"#,
                "plugin.ai_rate_limiter.batch_mixed_models",
            ),
            (
                400,
                r#"{"error":"Request body uninspectable","details":"JSON request body declares a charset other than UTF-8"}"#,
                "plugin.ai_request_guard.body_uninspectable",
            ),
        ];
        for (status, text, expected) in http {
            let bf = body_facts(Some("application/json"), text.as_bytes());
            let signal = Signal {
                status,
                token: None,
                body_text: text,
                body: &bf,
                grpc_status: None,
                grpc_no_message: false,
                grpc_web_frame: false,
                grpc_message: None,
            };
            for id in ["ferrum-edge-1.2.0", "ferrum-edge-1.4.0", "ferrum-edge-1.5.0", "ferrum-edge-1.6.0", "ferrum-edge-1.7.0"] {
                assert_eq!(ids(id, &signal), [expected], "{id}: {text}");
            }
            assert!(ids("ferrum-edge-1.1.0", &signal).is_empty(), "{text}");
        }
        let grpc = [
            (8, "Request header fields too large", "upstream.request_header_too_large.grpc"),
            (14, "Service unavailable (no upstream target available)", "gateway.routing.no_upstream_target.grpc"),
            (12, "Backend does not support HTTP/2, which gRPC requires", "protocol.grpc.backend_protocol_mismatch"),
            (14, "Backend did not establish HTTP/2, which gRPC requires", "protocol.grpc.backend_protocol_unproven"),
            (3, "gRPC request body is not a valid sequence of gRPC frames", "protocol.grpc.request_framing_invalid"),
            (3, "Invalid gRPC framing", "protocol.grpc.request_framing_invalid"),
            (13, "backend response carried a trailer frame in the message stream", "plugin.grpc_web.backend_trailer_frame_refused"),
        ];
        let bf = body_facts(Some("application/grpc"), b"");
        for (code, message, expected) in grpc {
            let signal = Signal {
                status: 200,
                token: None,
                body_text: "",
                body: &bf,
                grpc_status: Some(code),
                grpc_no_message: true,
                grpc_web_frame: expected == "plugin.grpc_web.backend_trailer_frame_refused",
                grpc_message: Some(message),
            };
            for id in ["ferrum-edge-1.2.0", "ferrum-edge-1.4.0", "ferrum-edge-1.5.0", "ferrum-edge-1.6.0", "ferrum-edge-1.7.0"] {
                assert_eq!(ids(id, &signal), [expected], "{id}: {message}");
            }
            assert!(ids("ferrum-edge-1.1.0", &signal).is_empty(), "{message}");
        }
    }

    /// What Ferrum Edge 1.6.0 added or worded anew matches in its own catalog
    /// and in the 1.7.0 one, and not in the 1.5.0 one.
    #[test]
    fn catalog_1_6_0_adds_its_own_outcomes() {
        let ids = |id: &str, signal: &Signal<'_>| -> Vec<String> {
            let m = catalog_for(id).unwrap().match_signal(signal);
            m.into_iter().filter(|(_, m)| *m == MatchStrength::Exact).map(|(o, _)| o.id.clone()).collect()
        };
        let circuit = |message: &str| {
            format!(r#"{{"error":{{"message":"{message}","type":"server_error","param":null,"code":"provider_circuit_open"}}}}"#)
        };
        let open = "plugin.ai_federation.provider_circuit_open";
        let old: &[&str] = &["ferrum-edge-1.5.0"];
        let new: &[&str] = &["ferrum-edge-1.6.0", "ferrum-edge-1.7.0"];
        let refused_host = r#"{"message":"the Istio VirtualService of this host was refused","status_code":500}"#.to_string();
        let http = [
            (500, refused_host, "plugin.request_termination.mesh_virtual_service_refused", new, old),
            (503, circuit("All matching AI providers that accept this request have an open circuit"), open, new, old),
            (503, circuit("All matching AI provider circuits are open"), open, old, new),
        ];
        for (status, text, expected, with, without) in http {
            let bf = body_facts(Some("application/json"), text.as_bytes());
            let signal = Signal {
                status,
                token: None,
                body_text: &text,
                body: &bf,
                grpc_status: None,
                grpc_no_message: false,
                grpc_web_frame: false,
                grpc_message: None,
            };
            for catalog in with {
                assert!(ids(catalog, &signal).iter().any(|id| id == expected), "{catalog}: {text}");
            }
            for catalog in without {
                assert!(ids(catalog, &signal).iter().all(|id| id != expected), "{catalog}: {text}");
            }
        }
        let bf = body_facts(Some("application/grpc"), b"");
        let signal = Signal {
            status: 200,
            token: None,
            body_text: "",
            body: &bf,
            grpc_status: Some(13),
            grpc_no_message: true,
            grpc_web_frame: false,
            grpc_message: Some("the Istio VirtualService of this host was refused"),
        };
        for catalog in new {
            assert_eq!(ids(catalog, &signal), ["plugin.request_termination.mesh_virtual_service_refused.grpc"], "{catalog}");
        }
        assert!(ids("ferrum-edge-1.5.0", &signal).is_empty());
    }

    /// How a gRPC status arrived rules outcomes out: a refusal before dispatch
    /// has no message before it, and a refusal Edge writes as a gRPC-Web
    /// trailer frame never arrives as native trailers. Only the outcomes that
    /// can end a stream match after a message.
    #[test]
    fn a_grpc_outcome_matches_only_the_shape_it_is_sent_in() {
        let c = default_catalog();
        let bf = body_facts(Some("application/grpc"), b"");
        let ids = |code: i32, message: Option<&'static str>, no_message: bool, web_frame: bool| -> Vec<String> {
            let signal = Signal {
                status: 200,
                token: None,
                body_text: "",
                body: &bf,
                grpc_status: Some(code),
                grpc_no_message: no_message,
                grpc_web_frame: web_frame,
                grpc_message: message,
            };
            let wanted = if message.is_some() { MatchStrength::Exact } else { MatchStrength::GrpcStatusOnly };
            c.match_signal(&signal).into_iter().filter(|(_, m)| *m == wanted).map(|(o, _)| o.id.clone()).collect()
        };
        let no_target = Some("Service unavailable (no upstream target available)");
        assert_eq!(ids(14, no_target, true, false), ["gateway.routing.no_upstream_target.grpc"]);
        assert!(ids(14, no_target, false, false).is_empty(), "a backend answered before the status");
        let frame = "plugin.grpc_web.backend_trailer_frame_refused";
        let refused = Some("backend response carried a trailer frame in the message stream");
        assert_eq!(ids(13, refused, false, true), [frame], "it can follow messages");
        assert!(ids(13, refused, true, false).is_empty(), "native trailers");
        assert!(!ids(13, None, true, false).iter().any(|x| x == frame), "native trailers without a message text");
        assert!(ids(13, None, true, true).iter().any(|x| x == frame));
        for (code, message, id) in [
            (8, "Request header fields too large", "upstream.request_header_too_large.grpc"),
            (3, "Invalid gRPC framing", "protocol.grpc.request_framing_invalid"),
        ] {
            assert_eq!(ids(code, Some(message), false, false), [id]);
        }
    }

    /// Outcomes in the embedded 1.0.1 catalog match from their public signals,
    /// and the removed hmac_auth v1 nonce refusal matches nothing.
    #[test]
    fn catalog_1_0_1_outcomes_match_from_public_signals() {
        let ids_for = |id: &str, status: u16, token: Option<&'static str>, text: &str| {
            let bf = body_facts(Some("application/json"), text.as_bytes());
            let signal = Signal {
                status,
                token,
                body_text: text,
                body: &bf,
                grpc_status: None,
                grpc_no_message: false,
                grpc_web_frame: false,
                grpc_message: None,
            };
            let mut ids: Vec<String> = catalog_for(id).unwrap().match_signal(&signal).into_iter().map(|(o, _)| o.id.clone()).collect();
            ids.sort();
            ids
        };
        let ambiguous = r#"{"error":"Ambiguous token query parameter"}"#;
        assert_eq!(
            ids_for("ferrum-edge-1.0.1", 401, None, ambiguous),
            [
                "plugin.jwks_auth.ambiguous_query_token",
                "plugin.jwt_auth.ambiguous_query_token",
                "plugin.oauth2_introspection.ambiguous_query_token"
            ]
        );
        let cases = [
            (
                400,
                None,
                r#"{"error":"Request body contains duplicate JSON object member names or a JSON document the gateway could not evaluate"}"#,
                "plugin.request_transformer.ambiguous_json_body",
            ),
            (
                502,
                Some("backend_error"),
                r#"{"error":"Backend response body contains duplicate JSON object member names or a JSON document the gateway could not evaluate"}"#,
                "plugin.response_transformer.ambiguous_json_body",
            ),
            (
                415,
                None,
                r#"{"error":"gRPC-Web must be translated on a route with gateway-asserted headers"}"#,
                "gateway.routing.grpc_web_relabelled_on_assertion_route",
            ),
            (
                400,
                None,
                r#"{"error":"Request body could not be inspected","message":"Request blocked because the JSON request body has duplicate member names."}"#,
                "plugin.ai_prompt_shield.uninspectable",
            ),
            (508, Some("loop_detected"), r#"{"error":"Proxy hop limit exceeded"}"#, "gateway.admission.proxy_hop_limit"),
            (503, Some("connection_failure"), r#"{"error":"Backend connection limit exceeded"}"#, "upstream.connection_limit.pooled"),
            (504, Some("connection_failure"), r#"{"error":"Backend timeout"}"#, "upstream.connect.timeout"),
        ];
        for (status, token, text, expected) in cases {
            assert_eq!(ids_for("ferrum-edge-1.0.1", status, token, text), [expected], "{text}");
        }
        for text in [
            r#"{"error":"Request contains multiple Content-Type headers"}"#,
            r#"{"error":"Content-Type header contains more than one media type"}"#,
        ] {
            assert_eq!(ids_for("ferrum-edge-1.0.1", 400, None, text), ["frontend_parse.protocol_header_violation"], "{text}");
        }
        // hmac_auth's v1 signing profile is gone (#7114), and its nonce refusal with it.
        let v1 = r#"{"error":"HMAC authorization nonce is not accepted by this signing profile"}"#;
        assert!(ids_for("ferrum-edge-1.0.1", 401, None, v1).is_empty());
        // A backend refusal of a WebSocket upgrade is relayed from 0.9.21 onward
        // (#7414), but the gateway 502 remains for answers it cannot relay,
        // with either token.
        let ws = r#"{"error":"Backend WebSocket connection failed"}"#;
        for token in ["connection_failure", "backend_error"] {
            assert_eq!(ids_for("ferrum-edge-1.0.1", 502, Some(token), ws), ["protocol.ws.backend_connect_failed"], "{token}");
        }
        // The OpenAPI bridge refusal outside the route (#7410) is its own exact JSON-RPC outcome.
        let bridge = JsonRpcSignal {
            status: 200,
            token: None,
            code: -32603,
            message: "OpenAPI bridge operation path is outside this proxy's route",
            gateway: None,
        };
        let m = catalog_for("ferrum-edge-1.0.1").unwrap().match_jsonrpc_error(&bridge);
        assert_eq!(m.exact.iter().map(|o| o.id.as_str()).collect::<Vec<_>>(), ["plugin.mcp_gateway.openapi_bridge_outside_route"]);
    }

    /// v0.9.21 renders gateway refusals of gRPC-Web calls as an HTTP 200
    /// trailer frame (#7064, #7155): each matches its own outcome exactly by
    /// grpc-status and grpc-message, never by the HTTP status the transaction
    /// log keeps, and a different message with the same grpc-status is only a
    /// status candidate.
    #[test]
    fn framed_grpc_refusals_match_by_status_and_message() {
        let bf = body_facts(Some("application/grpc-web+proto"), b"");
        let ids = |id: &str, token: Option<&'static str>, grpc_status: i32, message: Option<&'static str>| {
            let signal = Signal {
                status: 200,
                token,
                body_text: "",
                body: &bf,
                grpc_status: Some(grpc_status),
                grpc_no_message: true,
                grpc_web_frame: true,
                grpc_message: message,
            };
            let mut ids: Vec<(String, MatchStrength)> =
                catalog_for(id).unwrap().match_signal(&signal).into_iter().map(|(o, m)| (o.id.clone(), m)).collect();
            ids.sort_by(|a, b| a.0.cmp(&b.0));
            ids
        };
        let exact = |v: Vec<(String, MatchStrength)>| -> Vec<String> {
            v.into_iter().filter(|(_, m)| *m == MatchStrength::Exact).map(|(id, _)| id).collect()
        };
        for (token, code, message, expected) in [
            (
                None,
                13,
                "gRPC-Web must be translated on a route with gateway-asserted headers",
                "gateway.routing.grpc_web_untranslated_on_assertion_route",
            ),
            (None, 7, "Request protocol not permitted on this route", "gateway.routing.protocol_not_permitted.grpc"),
            (
                Some("circuit_breaker_open"),
                14,
                "Service temporarily unavailable (circuit breaker open)",
                "gateway.admission.circuit_open.grpc",
            ),
        ] {
            assert_eq!(exact(ids("ferrum-edge-1.0.1", token, code, Some(message))), [expected], "{message}");
        }
        // Another service's INTERNAL with its own message is not the assertion refusal.
        let other = ids("ferrum-edge-1.0.1", None, 13, Some("database unavailable"));
        assert!(exact(other.clone()).is_empty(), "{other:?}");
        assert!(
            other
                .iter()
                .any(|(id, m)| id == "gateway.routing.grpc_web_untranslated_on_assertion_route" && *m == MatchStrength::GrpcStatusOnly),
            "{other:?}"
        );
        // The breaker rendering needs its token, as the HTTP form does.
        assert!(exact(ids("ferrum-edge-1.0.1", None, 14, Some("Service temporarily unavailable (circuit breaker open)"))).is_empty());
    }

    /// body_validator's response details are fixed texts; the 502
    /// matches whatever the detail and in either key order (GHSA-84xq-rr63-39pw).
    #[test]
    fn body_validator_response_502_matches_its_fixed_details() {
        for text in [
            r#"{"error":"Response body validation failed","details":"Response body is missing a required field"}"#,
            r#"{"details":"Response body is not valid JSON","error":"Response body validation failed"}"#,
        ] {
            let bf = body_facts(Some("application/json"), text.as_bytes());
            let signal = Signal {
                status: 502,
                token: Some("backend_error"),
                body_text: text,
                body: &bf,
                grpc_status: None,
                grpc_no_message: false,
                grpc_web_frame: false,
                grpc_message: None,
            };
            let ids: Vec<String> =
                catalog_for("ferrum-edge-1.0.1").unwrap().match_signal(&signal).into_iter().map(|(o, _)| o.id.clone()).collect();
            assert_eq!(ids, ["plugin.body_validator.response_validation_failed"], "{text}");
        }
    }

    /// The 1.0.1 catalog records that the release relays a backend's
    /// own WebSocket upgrade refusal (#7414).
    #[test]
    fn websocket_refusal_relay_is_a_1_0_1_fact() {
        assert!(catalog_for("ferrum-edge-1.0.1").unwrap().relays_websocket_refusals);
    }

    #[test]
    fn unknown_compatibility_ids_get_no_catalog_and_only_the_shared_vocabulary() {
        for id in ["ferrum-edge-0.9.21", "ferrum-edge-1.0.0", "", "FERRUM-EDGE-1.0.1"] {
            assert!(catalog_for(id).is_none(), "{id:?} must not borrow another release's catalog");
        }
        assert!(catalog_for(" ferrum-edge-1.0.1 ").is_some(), "surrounding whitespace is not a different release");
        let shared: Vec<&str> = shared_tokens().iter().map(String::as_str).collect();
        assert_eq!(shared, BASELINE_SHARED_TOKENS, "only release-independent baseline tokens are shared for uncatalogued releases");
        assert!(!shared.contains(&"request_timeout"));
        assert!(!shared.contains(&"loop_detected"));
    }

    #[test]
    fn backend_unavailable_signal_is_shared_by_many_upstream_causes() {
        for c in catalogs() {
            let body = br#"{"error":"Backend unavailable"}"#;
            let bf = body_facts(Some("application/json"), body);
            let m = c.match_signal(&Signal {
                status: 502,
                token: Some("connection_failure"),
                body_text: std::str::from_utf8(body).unwrap(),
                body: &bf,
                grpc_status: None,
                grpc_no_message: false,
                grpc_web_frame: false,
                grpc_message: None,
            });
            assert!(
                m.len() > 3,
                "{}: DNS/TCP/TLS/pool causes share one public signal: {:?}",
                c.compatibility_id,
                m.iter().map(|x| &x.0.id).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn mcp_gateway_json_rpc_errors_are_read_from_the_catalog_bodies() {
        let c = default_catalog();
        let tool_denied = c.outcome("plugin.mcp_gateway.tool_denied").and_then(|o| o.jsonrpc.clone()).expect("a JSON-RPC body");
        assert_eq!((tool_denied.code, tool_denied.message.as_str()), (-32001, "MCP tool call denied by gateway policy"));
        assert_eq!(tool_denied.gateway, None);
        let upstream = c.outcome("plugin.mcp_gateway.upstream_session_unavailable").and_then(|o| o.jsonrpc.clone()).unwrap();
        assert_eq!(upstream.gateway.as_deref(), Some("mcp_gateway"));
        let a2a = c.outcome("plugin.a2a_gateway.jsonrpc_method_denied").and_then(|o| o.jsonrpc.clone()).unwrap();
        assert_eq!((a2a.code, a2a.gateway.as_deref()), (-32001, Some("a2a_gateway")));
        let unknown = c.outcome("plugin.mcp_gateway.unknown_item").and_then(|o| o.jsonrpc.clone()).unwrap();
        assert!(unknown.alternate_codes.contains(&-32601), "{unknown:?}");
        assert!(c.outcome("plugin.mcp_gateway.session_not_found").is_some_and(|o| o.jsonrpc.is_none()), "an empty body");
        for id in JSONRPC_ALTERNATE_CODES.iter().map(|(id, _)| id).chain(JSONRPC_ALTERNATE_MESSAGES.iter().map(|(id, _)| id)) {
            for cat in catalogs() {
                assert!(cat.outcome(id).is_some_and(|o| o.jsonrpc.is_some()), "{}: {id}", cat.compatibility_id);
            }
        }
    }

    #[test]
    fn a_json_rpc_error_matches_by_code_message_and_marker() {
        let c = default_catalog();
        fn sig(status: u16, code: i64, message: &'static str, gateway: Option<&'static str>) -> JsonRpcSignal<'static> {
            JsonRpcSignal { status, token: None, code, message, gateway }
        }
        let ids = |v: &[&Outcome]| v.iter().map(|o| o.id.clone()).collect::<Vec<_>>();
        let m = c.match_jsonrpc_error(&sig(200, -32001, "MCP tool call denied by gateway policy", None));
        assert_eq!(ids(&m.exact), ["plugin.mcp_gateway.tool_denied"]);
        assert_eq!(
            ids(&m.code_only),
            [
                "plugin.a2a_gateway.jsonrpc_method_denied",
                "plugin.a2a_gateway.operation_class_changed",
                "plugin.mcp_gateway.prompt_denied",
                "plugin.mcp_gateway.resource_read_denied"
            ],
            "the same code with another message"
        );
        // A2A's body carries its marker: without it, only the code matches.
        let m = c.match_jsonrpc_error(&sig(200, -32001, "A2A method denied by gateway policy", None));
        assert!(m.exact.is_empty(), "{:?}", ids(&m.exact));
        let m = c.match_jsonrpc_error(&sig(200, -32001, "A2A method denied by gateway policy", Some("a2a_gateway")));
        assert_eq!(ids(&m.exact), ["plugin.a2a_gateway.jsonrpc_method_denied"]);
        // Another status is another outcome.
        assert!(c.match_jsonrpc_error(&sig(403, -32001, "MCP tool call denied by gateway policy", None)).exact.is_empty());
        let m = c.match_jsonrpc_error(&sig(200, -32601, "MCP method not found", None));
        assert!(m.exact.is_empty());
        assert_eq!(ids(&m.code_only), ["plugin.mcp_gateway.unknown_item"], "a code the outcome's notes list");
        let m = c.match_jsonrpc_error(&sig(200, -32602, "Invalid MCP tool arguments", None));
        assert_eq!(ids(&m.exact), ["plugin.mcp_gateway.invalid_params"]);
        for audited in ["Invalid MCP tool call params", "Invalid MCP prompt params", "Invalid MCP resource params"] {
            let m = c.match_jsonrpc_error(&sig(200, -32602, audited, None));
            assert_eq!(ids(&m.exact), ["plugin.mcp_gateway.invalid_params"], "{audited}");
        }
        assert!(c.match_jsonrpc_error(&sig(200, -31999, "other", None)).code_only.is_empty());
    }

    /// gRPC outcomes that answer with a status and no message (HTTP 200,
    /// trailers-only or a gRPC-Web trailer frame) have no body to compare:
    /// they match on status, token and grpc-status when no message arrived,
    /// as a weaker kind of match, and never when one did (#570).
    #[test]
    fn grpc_status_only_outcomes_match_without_a_body() {
        let c = default_catalog();
        let only: Vec<&str> = c.outcomes.iter().filter(|o| o.grpc_status_only).map(|o| o.id.as_str()).collect();
        assert!(only.len() >= 28, "{only:?}");
        for id in [
            "gateway.routing.grpc_requires_post",
            "protocol.grpc.overload_h3",
            "protocol.grpc.route_method_not_allowed",
            "plugin.grpc_deadline.missing_deadline",
            "plugin.grpc_method_router.method_not_permitted",
            "plugin.waf.grpc_reject_mapping",
            "plugin.grpc_web.invalid_request",
        ] {
            let o = c.outcome(id).unwrap_or_else(|| panic!("{id}"));
            assert!(o.grpc_status_only && o.body_patterns.is_empty(), "{id}: {:?}", o.body_patterns);
        }
        // Edge maps the plugin's HTTP 400 to INVALID_ARGUMENT; the generic
        // gRPC-Web rendering has no fixed status, so it is no candidate.
        assert_eq!(c.outcome("plugin.grpc_web.invalid_request").unwrap().grpc_status, Some(3));
        let generic = c.outcome("generic.reject.grpc_web_rendering").unwrap();
        assert!(generic.grpc_status.is_none() && !generic.grpc_status_only);
        // A 200 with a body, or without a gRPC wire shape, is not one.
        for id in ["plugin.oidc_relying_party.logout_short_circuit", "plugin.cors.preflight_unmatched_ignore"] {
            assert!(!c.outcome(id).unwrap().grpc_status_only, "{id}");
        }
        let bf = body_facts(Some("application/grpc"), b"");
        let sig = |token: Option<&'static str>, grpc_status: i32, grpc_no_message: bool| Signal {
            status: 200,
            token,
            body_text: "",
            body: &bf,
            grpc_status: Some(grpc_status),
            grpc_no_message,
            grpc_web_frame: false,
            grpc_message: None,
        };
        let ids = |m: Vec<(&Outcome, MatchStrength)>| {
            assert!(
                m.iter().all(|(_, s)| *s == MatchStrength::GrpcStatusOnly),
                "{:?}",
                m.iter().map(|x| (&x.0.id, x.1)).collect::<Vec<_>>()
            );
            m.into_iter().map(|(o, _)| o.id.clone()).collect::<Vec<_>>()
        };
        for cat in catalogs() {
            let m = ids(cat.match_signal(&sig(None, 3, true)));
            for id in ["gateway.routing.grpc_requires_post", "plugin.grpc_deadline.missing_deadline"] {
                assert!(m.iter().any(|x| x == id), "{}: {id} in {m:?}", cat.compatibility_id);
            }
            assert!(!m.iter().any(|x| x == "protocol.grpc.overload_h3"), "another grpc-status: {m:?}");
            let m = ids(cat.match_signal(&sig(Some("overload"), 14, true)));
            assert!(m.iter().any(|x| x == "protocol.grpc.overload_h3"), "{}: {m:?}", cat.compatibility_id);
            assert!(!m.iter().any(|x| x == "protocol.grpc.backend_unavailable"), "a token the outcome does not send: {m:?}");
            // A message arrived: the service answered something, so no outcome without one matches.
            assert!(cat.match_signal(&sig(None, 3, false)).is_empty(), "{}", cat.compatibility_id);
        }
    }

    #[test]
    fn placeholder_bodies_match_as_patterns() {
        for c in catalogs() {
            let body = br#"{"error":"Query parameter count (120) exceeds maximum of 100"}"#;
            let bf = body_facts(Some("application/json"), body);
            let m = c.match_signal(&Signal {
                status: 400,
                token: None,
                body_text: std::str::from_utf8(body).unwrap(),
                body: &bf,
                grpc_status: None,
                grpc_no_message: false,
                grpc_web_frame: false,
                grpc_message: None,
            });
            assert!(
                m.iter().any(|(o, _)| o.id == "size.query_param_count_exceeded"),
                "{}: {:?}",
                c.compatibility_id,
                m.iter().map(|x| &x.0.id).collect::<Vec<_>>()
            );
        }
    }
}
