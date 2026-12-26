//! Request preparation: interpolation, URL/target construction, header
//! validation, body serialization, content-type inference and lint. Runs
//! entirely locally; any failure here means nothing was sent.

use crate::context::AttachmentResolver;
use crate::lint::{self, LintResult};
use crate::vars::Resolver;
use anvil_domain::execution::{FailureKind, Phase, TransportFailure};
use anvil_domain::request::{Body, LintSendPolicy, MultipartContent, RequestSpec, SoapVersion};
use anvil_domain::settings::EffectiveSettings;
use bytes::Bytes;
use serde_json::value::RawValue;

#[derive(Debug, Clone)]
pub struct Target {
    pub scheme: String,
    /// Host for DNS/SNI (no brackets for IPv6).
    pub host: String,
    pub port: u16,
    /// Default Host/`:authority` value.
    pub authority: String,
    /// Raw path (starts with `/`).
    pub path: String,
    /// Raw query without `?` (may be empty).
    pub query: String,
}

impl Target {
    pub fn request_target(&self) -> String {
        if self.query.is_empty() { self.path.clone() } else { format!("{}?{}", self.path, self.query) }
    }

    pub fn url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority, self.request_target())
    }

    pub fn origin(&self) -> (String, String, u16) {
        (self.scheme.clone(), self.host.to_ascii_lowercase(), self.port)
    }
}

/// The first explicit Host wins over the URL authority. Auth-written
/// headers replace all configured headers of the same name before this.
pub fn request_authority(headers: &[(String, String)], target: &Target) -> String {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| target.authority.clone())
}

/// Resolve only the inputs that can change a forward proxy's authority.
/// The caller supplies its per-run-aware template resolver: `None` means
/// an input varies or cannot be resolved. Generated credentials used as
/// Host also remain unproven. No signing or token acquisition occurs here.
pub fn preflight_authority(
    ctx: &crate::ExecutionContext,
    target: &Target,
    resolve: impl Fn(&str, &str) -> Option<String>,
) -> Option<String> {
    preflight_host_header(ctx, resolve).map(|host| host.unwrap_or_else(|| target.authority.clone()))
}

/// The Host header value the request sends, from its headers (or gRPC
/// metadata) or an API key that writes one, as [`preflight_authority`]
/// resolves it: `Some(None)` when none is set, so the URL names the
/// authority, and `None` when it is not known before sending (any header
/// name or Host value that does not resolve, even one an API key's Host
/// would replace).
pub fn preflight_host_header(ctx: &crate::ExecutionContext, resolve: impl Fn(&str, &str) -> Option<String>) -> Option<Option<String>> {
    host_fields(ctx, resolve, false).map(|fields| fields.into_iter().next().flatten())
}

/// [`preflight_host_header`] as the send path settles it: an API key that
/// writes a known Host replaces every configured Host header, so a
/// configured header name or Host value not known before sending leaves it
/// known; the first Host header names the authority (the transport takes
/// it), so one not known before sending after a fixed Host changes nothing;
/// and a header name (an API key's included) not known before sending whose
/// fixed text rules Host out (`X-Trace-{{$uuid}}`) changes nothing. For
/// wording; [`preflight_authority`] stays conservative.
pub fn preflight_host_header_as_sent(
    ctx: &crate::ExecutionContext,
    resolve: impl Fn(&str, &str) -> Option<String>,
) -> Option<Option<String>> {
    // The first field is the Host (a value not known before sending leaves
    // it unknown); no field, none.
    host_fields(ctx, resolve, true).and_then(|fields| match fields.into_iter().next() {
        None => Some(None),
        Some(first) => first.map(Some),
    })
}

/// Every Host field the request configures (its headers, gRPC metadata and
/// an API key that writes one), in order, as
/// [`preflight_host_header_as_sent`] settles them: `None` when which field
/// is the first, which names the authority, is not known before sending (a
/// header name not known before sending that may be Host comes before the
/// first fixed Host); otherwise each field, the first included, `None`
/// where its value, or a later header name that may be Host, is not known
/// before sending, so a first Host whose value changes per send leaves the
/// later fields known. An API key that writes Host replaces them all with
/// its one field, `None` when its value is not known before sending. Which of them go on
/// the wire is up to the transport: HTTP/2 and HTTP/3 send the authority
/// alone, and an HTTP/1.1 transport may write a single Host from it
/// (gRPC-Web does). For wording.
pub fn preflight_host_fields_as_sent(
    ctx: &crate::ExecutionContext,
    resolve: impl Fn(&str, &str) -> Option<String>,
) -> Option<Vec<Option<String>>> {
    host_fields(ctx, resolve, true)
}

/// The Host fields of the request (see [`preflight_host_fields_as_sent`]);
/// not `as_sent`, any one not known before sending leaves them all unknown.
fn host_fields(
    ctx: &crate::ExecutionContext,
    resolve: impl Fn(&str, &str) -> Option<String>,
    as_sent: bool,
) -> Option<Vec<Option<String>>> {
    use anvil_domain::auth::{AuthConfig, KeyLocation};

    /// Applies the Host `auth` writes to `headers`, setting `wrote` when it
    /// writes one.
    fn auth_host(
        auth: &AuthConfig,
        ctx: &crate::ExecutionContext,
        resolve: &impl Fn(&str, &str) -> Option<String>,
        headers: &mut Vec<Option<String>>,
        wrote: &mut bool,
        as_sent: bool,
    ) -> Option<()> {
        match auth {
            AuthConfig::ApiKey { name, value, location: KeyLocation::Header } => {
                let Some(name) = resolve(name, "auth.name") else {
                    // As sent, a key header whose fixed text rules Host out
                    // replaces only the header it names.
                    return (as_sent && !may_name_host_as_resolved(name.trim(), |t| resolve(t, "auth.name"))).then_some(());
                };
                if name.eq_ignore_ascii_case("host") {
                    let value = crate::context::resolve_sensitive(value, ctx.secrets.as_ref())
                        .ok()
                        .and_then(|(raw, _)| resolve(&raw, "auth.value"));
                    // As sent, a value not known before sending is still the
                    // one Host field: the key replaces every configured Host.
                    if value.is_none() && !as_sent {
                        return None;
                    }
                    headers.clear();
                    headers.push(value);
                    *wrote = true;
                }
            }
            // A token written as Host (a JWT, or a JWT-SVID) replaces every
            // configured Host: as sent, that one field. A JWT is signed when
            // sent, so its value is not known before; nor is a JWT-SVID's
            // fetched from the Workload API or read from a file then. A
            // JWT-SVID supplied as a value is sent as it resolves (trimmed,
            // after the prefix). The conservative lookup knows none.
            AuthConfig::Jwt { header_name, .. } if header_name.eq_ignore_ascii_case("host") => {
                if !as_sent {
                    return None;
                }
                headers.clear();
                headers.push(None);
                *wrote = true;
            }
            AuthConfig::JwtSvid { config } if config.header_name.trim().eq_ignore_ascii_case("host") => {
                if !as_sent {
                    return None;
                }
                let value = match &config.source {
                    anvil_domain::workload::JwtSvidSource::Value { token } => {
                        crate::context::resolve_sensitive(token, ctx.secrets.as_ref())
                            .ok()
                            .and_then(|(raw, _)| resolve(&raw, "auth.jwt_svid.token"))
                            .map(
                                |t| if config.prefix.is_empty() { t.trim().to_string() } else { format!("{} {}", config.prefix, t.trim()) },
                            )
                    }
                    _ => None,
                };
                headers.clear();
                headers.push(value);
                *wrote = true;
            }
            AuthConfig::Multi { profiles } => {
                for profile in profiles {
                    auth_host(profile, ctx, resolve, headers, wrote, as_sent)?;
                }
            }
            _ => {}
        }
        Some(())
    }

    let mut headers = Vec::new();
    let metadata = ctx.spec.grpc.as_ref().filter(|_| ctx.spec.protocol == anvil_domain::request::Protocol::Grpc);
    let inputs = ctx.spec.headers.iter().chain(metadata.into_iter().flat_map(|g| &g.metadata));
    // A configured header whose name is not known before sending and may be
    // Host, before any Host field: which field is first is not known. As
    // sent, an API key's Host can still replace them all.
    let mut unknown = false;
    for header in inputs.filter(|header| header.enabled) {
        let Some(name) = resolve(header.name.trim(), "headers.name") else {
            if !as_sent {
                return None;
            }
            // A name whose fixed text rules Host out (`X-Trace-{{$uuid}}`)
            // leaves the Host as it is; one that may be Host after a fixed
            // Host is a later field not known before sending.
            if may_name_host_as_resolved(header.name.trim(), |t| resolve(t, "headers.name")) {
                if headers.is_empty() {
                    unknown = true;
                } else {
                    headers.push(None);
                }
            }
            continue;
        };
        if name.eq_ignore_ascii_case("host") {
            match resolve(&header.value, "headers.value") {
                Some(value) => headers.push(Some(value)),
                // As sent, a field whose value is not known keeps its place.
                None if as_sent => headers.push(None),
                None => return None,
            }
        }
    }
    let (_, auth) = ctx.effective_auth();
    let mut wrote = false;
    auth_host(&auth, ctx, &resolve, &mut headers, &mut wrote, as_sent)?;
    if unknown && !wrote {
        return None;
    }
    Some(headers)
}

/// [`may_name_host_as_resolved`] with no template known before sending.
#[cfg(test)]
fn may_name_host(raw: &str) -> bool {
    may_name_host_as_resolved(raw, |_| None)
}

/// Whether a header name written with templates (`{{…}}`) can resolve to
/// `Host`, case ignored: its fixed text must fit around the templates. A
/// template that `resolve` (given the template alone) resolves before
/// sending is read as the fixed text it resolves to
/// (`{{tracePrefix}}{{$uuid}}` with `tracePrefix` fixed to `X-Trace-` cannot
/// be Host); one it does not may resolve to any text. Read as the resolver
/// reads it: only `{{…}}` is a template, and an unclosed `{{` and everything
/// after it, like any other `{` or `%`, is literal text.
fn may_name_host_as_resolved(raw: &str, resolve: impl Fn(&str) -> Option<String>) -> bool {
    const TARGET: &str = "host";
    // The offsets into `host` the pieces read so far can end at: each piece
    // is matched as it is read, in one pass with at most five states, and
    // reading stops (no template after it is resolved) once none is left. A
    // resolved piece is only compared, never kept.
    let mut ends = [true, false, false, false, false];
    let mut step = |piece: Option<&str>| {
        let mut next = [false; 5];
        match piece {
            None => {
                if let Some(first) = ends.iter().position(|reached| *reached) {
                    next[first..].fill(true);
                }
            }
            Some(fixed) => {
                for at in (0..ends.len()).filter(|at| ends[*at]) {
                    let fits = TARGET.len() - at >= fixed.len() && TARGET[at..at + fixed.len()].eq_ignore_ascii_case(fixed);
                    if fits {
                        next[at + fixed.len()] = true;
                    }
                }
            }
        }
        ends = next;
        ends.contains(&true)
    };
    let mut rest = raw;
    while !rest.is_empty() {
        let more = if let Some(end) = rest.strip_prefix("{{").and_then(|after| after.find("}}")) {
            let template = &rest[..2 + end + 2];
            rest = &rest[template.len()..];
            step(resolve(template).as_deref())
        } else {
            // Literal up to the next template that closes (an unclosed `{{`
            // is literal to the end).
            let first = rest.chars().next().map_or(1, char::len_utf8);
            let next = match rest[first..].find("{{") {
                Some(at) if rest[first + at + 2..].contains("}}") => first + at,
                _ => rest.len(),
            };
            let literal = &rest[..next];
            rest = &rest[next..];
            step(Some(literal))
        };
        if !more {
            return false;
        }
    }
    ends[TARGET.len()]
}

/// A GraphQL request body, with the variables as they are written.
#[derive(serde::Serialize)]
struct GraphQlRequest<'a> {
    query: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    variables: Option<&'a RawValue>,
    #[serde(rename = "operationName", skip_serializing_if = "Option::is_none")]
    operation_name: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct PreparedHttp {
    pub method: String,
    pub target: Target,
    pub headers: Vec<(String, String)>,
    /// Lowercased names of the configured headers marked sensitive. They are
    /// credentials of the request's own origin, like `Authorization`.
    pub sensitive_headers: Vec<String>,
    pub body: Bytes,
    /// Whether the body holds a secret: resolving it substituted a secret
    /// variable, or it has a form field the user marked sensitive (whatever
    /// its value, literal or not). Decided structurally, before encoding: a
    /// form-urlencoded body holds the secret in a form a byte scan does not
    /// find.
    pub body_uses_secret: bool,
    pub content_type: Option<String>,
    pub inferred: Vec<String>,
    pub lint_bypassed: Option<String>,
}

fn local(kind: FailureKind, msg: impl Into<String>, field: &str) -> TransportFailure {
    TransportFailure::new(Phase::Prepare, kind, msg).with_field(field)
}

/// Characters that are not valid unencoded in a request-target.
pub(crate) fn encode_target_part(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            ' ' | '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}' => out.push_str(&format!("%{:02X}", ch as u32)),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("%{:02X}", c as u32)),
            c if !c.is_ascii() => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// The one query encoder, shared with multi-auth so an HMAC profile signs
/// the query parameters an earlier profile added exactly as they are sent.
pub use anvil_auth::encode_query_component as encode_component;

/// The scheme and what follows its `://` when `url` starts with a scheme
/// (RFC 3986 §3.1: a letter, then letters, digits, `+`, `-` or `.`). A `://`
/// later in the URL (a URL in the query) is not a scheme.
fn scheme_split(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let mut chars = scheme.chars();
    let valid =
        chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    valid.then_some((scheme, rest))
}

/// Parse a resolved URL into a target without normalizing the path.
pub fn parse_target(raw: &str, allowed_schemes: &[&str], inferred: &mut Vec<String>) -> Result<Target, TransportFailure> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(local(FailureKind::InvalidUrl, "the URL is empty", "url"));
    }
    let with_scheme = if scheme_split(raw).is_some() {
        raw.to_string()
    } else {
        inferred.push(format!("no scheme given; using {}://", allowed_schemes[0]));
        format!("{}://{raw}", allowed_schemes[0])
    };
    let (scheme, rest) = scheme_split(&with_scheme).ok_or_else(|| local(FailureKind::InvalidUrl, "the URL has no scheme", "url"))?;
    let scheme = scheme.to_ascii_lowercase();
    if !allowed_schemes.contains(&scheme.as_str()) {
        return Err(local(
            FailureKind::UnsupportedScheme,
            format!("scheme '{scheme}' is not supported for this protocol (expected {})", allowed_schemes.join(" or ")),
            "url",
        ));
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return Err(local(FailureKind::InvalidUrl, "the URL has no host", "url"));
    }
    if authority.contains('@') {
        return Err(local(
            FailureKind::InvalidUrl,
            "credentials embedded in the URL are not sent; use an auth profile (Basic) so they are stored and redacted as secrets",
            "url",
        ));
    }
    let parse_scheme = match scheme.as_str() {
        "ws" | "grpc" | "tcp" | "udp" => "http",
        "wss" | "grpcs" | "tls" | "dtls" => "https",
        s => s,
    };
    let u = url::Url::parse(&format!("{parse_scheme}://{authority}/"))
        .map_err(|e| local(FailureKind::InvalidUrl, format!("invalid host or port in '{authority}': {e}"), "url"))?;
    let host = match u.host() {
        Some(url::Host::Domain(d)) => d.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(local(FailureKind::InvalidUrl, "the URL has no host", "url")),
    };
    let default_port = match scheme.as_str() {
        "http" | "ws" | "grpc" => Some(80),
        "https" | "wss" | "grpcs" => Some(443),
        _ => None,
    };
    // `url` drops a port equal to the parse scheme's default, so an explicit `:80`/`:443` on a raw
    // scheme (which has no implicit default) reads back as `None`. Re-parse under the other special
    // scheme, whose default differs, to recover the port that was actually written.
    let explicit_port = match u.port() {
        Some(p) => Some(p),
        None if default_port.is_none() => {
            let alt_scheme = if parse_scheme == "https" { "http" } else { "https" };
            url::Url::parse(&format!("{alt_scheme}://{authority}/")).ok().and_then(|alt| alt.port())
        }
        None => None,
    };
    let port = match explicit_port.or(default_port) {
        Some(p) => p,
        None => return Err(local(FailureKind::InvalidUrl, format!("{scheme}:// URLs need an explicit port"), "url")),
    };
    let host_for_authority = if host.contains(':') { format!("[{host}]") } else { host.clone() };
    let authority = if Some(port) == default_port { host_for_authority } else { format!("{host_for_authority}:{port}") };
    let tail = &rest[end..];
    let tail = tail.split('#').next().unwrap_or("");
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, q),
        None => (tail, ""),
    };
    let path = if path.is_empty() { "/".to_string() } else { encode_target_part(path) };
    Ok(Target { scheme, host, port, authority, path, query: encode_target_part(query) })
}

/// The origin of a URL, split as [`parse_target`] splits it, so a preflight
/// can tell which part a per-send stand-in reaches (the load preflight's
/// `per_run_origin` and [`crate::oauth_http::validate_worker_oauth_endpoint`]).
/// Nothing is validated or normalized: a URL `parse_target` refuses still
/// splits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginSplit<'a> {
    /// Up to the `://` the URL starts with (see [`parse_target`]); empty when
    /// it does not start with a scheme.
    pub scheme: &'a str,
    /// After the scheme's `://` (or from the start), up to the first `/`,
    /// `?` or `#`.
    pub authority: &'a str,
    /// The authority up to the `:` before the port: after the `]` of a
    /// bracketed IPv6 literal, else at the first `:`. The whole authority
    /// when there is no such `:` (or the `[` is never closed).
    pub host: &'a str,
    /// What follows the host's `:`; `None` when no `:` follows the host
    /// (also when anything else follows an IPv6 literal's `]`).
    pub port: Option<PortSpan<'a>>,
}

/// The port text of an [`OriginSplit`] and its byte range in the split URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSpan<'a> {
    pub text: &'a str,
    pub range: std::ops::Range<usize>,
}

/// Split `url` into its scheme, authority, host and port (see [`OriginSplit`]).
pub fn split_origin(url: &str) -> OriginSplit<'_> {
    let (scheme, rest) = scheme_split(url).unwrap_or(("", url));
    let authority_start = url.len() - rest.len();
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host_end = if authority.starts_with('[') { authority.find(']').map(|end| end + 1) } else { authority.find(':') };
    let (host, after_host) = authority.split_at(host_end.unwrap_or(authority.len()));
    let port = after_host.strip_prefix(':').map(|text| {
        let start = authority_start + host.len() + 1;
        PortSpan { text, range: start..start + text.len() }
    });
    OriginSplit { scheme, authority, host, port }
}

/// Why an explicit `Host` value is not `uri-host [":" port]` (RFC 9110
/// §7.2, RFC 3986 §3.2.2): a host name or IPv4 address, or an IPv6 address
/// in brackets, each with an optional port. `None` when it is one. The
/// value is the authority the request names, and its signature covers; it
/// changes a cleartext HTTP forward proxy's absolute-form destination;
/// otherwise it never changes where the connection goes.
pub(crate) fn host_problem(v: &str) -> Option<String> {
    if v.is_empty() {
        return Some("it is empty".into());
    }
    if v.chars().any(char::is_whitespace) {
        return Some("it contains whitespace".into());
    }
    for (c, part) in [('@', "userinfo"), ('/', "a path"), ('?', "a query"), ('#', "a fragment")] {
        if v.contains(c) {
            return Some(format!("it contains {part} ('{c}')"));
        }
    }
    let (host, port) = match v.strip_prefix('[') {
        Some(rest) => {
            let Some((literal, after)) = rest.split_once(']') else { return Some("the IPv6 address has no closing ']'".into()) };
            if literal.parse::<std::net::Ipv6Addr>().is_err() {
                return Some("the address in brackets is not an IPv6 address".into());
            }
            match after.strip_prefix(':') {
                Some(port) => (None, Some(port)),
                None if after.is_empty() => (None, None),
                None => return Some("only a port may follow the IPv6 address".into()),
            }
        }
        None if v.matches(':').count() > 1 => {
            return Some(match v.parse::<std::net::Ipv6Addr>() {
                Ok(_) => "an IPv6 address must be in brackets ([...])".into(),
                Err(_) => "it has more than one ':' (a single ':' separates the host from the port)".into(),
            });
        }
        None => match v.split_once(':') {
            Some((host, port)) => (Some(host), Some(port)),
            None => (Some(v), None),
        },
    };
    if host.is_some_and(|h| h.is_empty()) {
        return Some("it has no host".into());
    }
    if host.is_some_and(|h| !is_reg_name(h)) {
        return Some("the host is not a host name or an IPv4 address".into());
    }
    if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err()) {
        return Some("the port is not a number from 0 to 65535".into());
    }
    None
}

/// An RFC 3986 `reg-name` (which covers an IPv4 address): unreserved and
/// sub-delim characters and percent-encoded octets.
fn is_reg_name(h: &str) -> bool {
    let mut bytes = h.bytes();
    while let Some(b) = bytes.next() {
        let ok = match b {
            b'%' => bytes.next().is_some_and(|x| x.is_ascii_hexdigit()) && bytes.next().is_some_and(|x| x.is_ascii_hexdigit()),
            b => b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b),
        };
        if !ok {
            return false;
        }
    }
    true
}

fn has_header(h: &[(String, String)], name: &str) -> bool {
    h.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
}

pub fn prepare_http(
    spec: &RequestSpec,
    r: &Resolver,
    attachments: &dyn AttachmentResolver,
    settings: &EffectiveSettings,
    send_anyway: bool,
    allowed_schemes: &[&str],
) -> Result<PreparedHttp, TransportFailure> {
    prepare_http_with_redaction_names(spec, r, attachments, settings, &[], send_anyway, allowed_schemes)
}

/// Prepare an HTTP request using configured credential names to identify
/// credential-bearing form fields for cross-origin redirect handling.
pub(crate) fn prepare_http_with_redaction_names(
    spec: &RequestSpec,
    r: &Resolver,
    attachments: &dyn AttachmentResolver,
    settings: &EffectiveSettings,
    redaction_names: &[String],
    send_anyway: bool,
    allowed_schemes: &[&str],
) -> Result<PreparedHttp, TransportFailure> {
    let mut inferred = Vec::new();
    let method = r.resolve(spec.method.trim(), "method")?.to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_') {
        return Err(local(FailureKind::InvalidHeader, format!("'{method}' is not a valid HTTP method token"), "method"));
    }
    let secrets_before_url = r.used_secrets.lock().len();
    let url = r.resolve(&spec.url, "url")?;
    let mut target = parse_target(&url, allowed_schemes, &mut inferred)?;
    crate::redact::note_secret_origin(r, secrets_before_url, &url, &target);
    let mut extra_query = Vec::new();
    for (i, p) in spec.params.iter().enumerate().filter(|(_, p)| p.enabled) {
        let k = r.resolve(&p.name, &format!("params[{i}].name"))?;
        let v = r.resolve(&p.value, &format!("params[{i}].value"))?;
        if p.sensitive {
            r.mark_sensitive(&k, &v);
        }
        extra_query.push(format!("{}={}", encode_component(&k), encode_component(&v)));
    }
    if !extra_query.is_empty() {
        let joined = extra_query.join("&");
        target.query = if target.query.is_empty() { joined } else { format!("{}&{joined}", target.query) };
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut sensitive_headers: Vec<String> = Vec::new();
    for (i, h) in spec.headers.iter().enumerate().filter(|(_, h)| h.enabled) {
        let n = r.resolve(h.name.trim(), &format!("headers[{i}].name"))?;
        let v = r.resolve(&h.value, &format!("headers[{i}].value"))?;
        if h.sensitive {
            r.mark_sensitive(&n, &v);
        }
        if http::HeaderName::from_bytes(n.as_bytes()).is_err() {
            return Err(local(FailureKind::InvalidHeader, format!("'{n}' is not a valid header name"), &format!("headers[{i}].name")));
        }
        if n.starts_with(':') {
            return Err(local(
                FailureKind::InvalidHeader,
                "HTTP/2 pseudo-headers are set by the protocol, not as ordinary headers",
                &format!("headers[{i}].name"),
            ));
        }
        if http::HeaderValue::from_bytes(v.as_bytes()).is_err() {
            return Err(local(
                FailureKind::InvalidHeader,
                format!("the value of '{n}' contains characters not allowed in a header"),
                &format!("headers[{i}].value"),
            ));
        }
        // Sent as the Host (HTTP/1.1) or :authority (HTTP/2, HTTP/3) of
        // every HTTP-based protocol, and signed as such.
        if n.eq_ignore_ascii_case("host")
            && let Some(why) = host_problem(&v)
        {
            return Err(local(
                FailureKind::InvalidHeader,
                format!(
                    "the Host header must be a host with an optional port (a host name, an IPv4 address or an IPv6 address in brackets, then optionally :port), and {why}; the request was not sent"
                ),
                &format!("headers[{i}].value"),
            ));
        }
        if h.sensitive {
            sensitive_headers.push(n.to_ascii_lowercase());
        }
        headers.push((n, v));
    }

    // ---- body ----
    let secret_substitutions_before_body = r.secret_substitutions();
    let mut sensitive_body_field = false;
    // What "send anyway" sent instead of the user's GraphQL variables.
    let mut graphql_bypass = None;
    let (body, inferred_ct, lint_target): (Vec<u8>, Option<String>, Option<(&str, String)>) = match &spec.body {
        Body::None => (vec![], None, None),
        Body::Raw { text, content_type } => {
            let t = r.resolve(text, "body")?;
            // Form text is judged by its names, as form fields are.
            let form = content_type.as_deref().is_some_and(is_form_media_type)
                || headers.iter().any(|(n, v)| n.eq_ignore_ascii_case("content-type") && is_form_media_type(v));
            sensitive_body_field |= form && form_text_pairs(&t, |n| crate::redact::is_credential_name(n, redaction_names)).next().is_some();
            (t.into_bytes(), Some(content_type.clone().unwrap_or_else(|| "text/plain; charset=utf-8".into())), None)
        }
        Body::Json { text } => {
            let t = r.resolve(text, "body")?;
            (t.clone().into_bytes(), Some("application/json".into()), Some(("json", t)))
        }
        Body::Xml { text } => {
            let t = r.resolve(text, "body")?;
            (t.clone().into_bytes(), Some("application/xml".into()), Some(("xml", t)))
        }
        Body::FormUrlEncoded { fields } => {
            let mut parts = Vec::new();
            for (i, f) in fields.iter().enumerate().filter(|(_, f)| f.enabled) {
                let k = r.resolve(&f.name, &format!("body.fields[{i}].name"))?;
                let v = r.resolve(&f.value, &format!("body.fields[{i}].value"))?;
                if f.sensitive {
                    r.mark_sensitive(&k, &v);
                }
                if f.sensitive || crate::redact::is_credential_name(k.trim(), redaction_names) {
                    sensitive_body_field = true;
                }
                parts.push(format!(
                    "{}={}",
                    url::form_urlencoded::byte_serialize(k.as_bytes()).collect::<String>(),
                    url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>()
                ));
            }
            (parts.join("&").into_bytes(), Some("application/x-www-form-urlencoded".into()), None)
        }
        Body::Multipart { parts } => {
            let mut b = [0u8; 12];
            rand::fill(&mut b);
            let boundary = format!("----AnvilFormBoundary{}", hex::encode(b));
            let mut out: Vec<u8> = Vec::new();
            for (i, p) in parts.iter().enumerate().filter(|(_, p)| p.enabled) {
                let resolved_name = r.resolve(&p.name, &format!("body.parts[{i}].name"))?;
                let name = resolved_name.replace('"', "%22");
                out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                match &p.content {
                    MultipartContent::Text { value } => {
                        let v = r.resolve(value, &format!("body.parts[{i}].value"))?;
                        // Multipart parts carry no sensitive flag; a credential-like name alone
                        // keeps the body off cross-origin redirects.
                        if crate::redact::is_credential_name(resolved_name.trim(), redaction_names) {
                            sensitive_body_field = true;
                        }
                        out.extend_from_slice(format!("Content-Disposition: form-data; name=\"{name}\"\r\n").as_bytes());
                        if let Some(ct) = &p.content_type {
                            out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
                        }
                        out.extend_from_slice(b"\r\n");
                        out.extend_from_slice(v.as_bytes());
                    }
                    MultipartContent::File { attachment, file_name } => {
                        let data = attachments
                            .load(attachment)
                            .map_err(|e| local(FailureKind::MissingAttachment, e, &format!("body.parts[{i}].file")))?;
                        let fname = file_name.clone().unwrap_or_else(|| match attachment {
                            anvil_domain::request::AttachmentRef::Stored { file_name, .. } => file_name.clone(),
                            anvil_domain::request::AttachmentRef::LinkedFile { path } => std::path::Path::new(path)
                                .file_name()
                                .map(|f| f.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "file".into()),
                        });
                        out.extend_from_slice(
                            format!("Content-Disposition: form-data; name=\"{name}\"; filename=\"{}\"\r\n", fname.replace('"', "%22"))
                                .as_bytes(),
                        );
                        out.extend_from_slice(
                            format!(
                                "Content-Type: {}\r\n\r\n",
                                p.content_type.clone().unwrap_or_else(|| "application/octet-stream".into())
                            )
                            .as_bytes(),
                        );
                        out.extend_from_slice(&data);
                    }
                }
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            (out, Some(format!("multipart/form-data; boundary={boundary}")), None)
        }
        Body::Binary { attachment, content_type } => {
            let data = attachments.load(attachment).map_err(|e| local(FailureKind::MissingAttachment, e, "body.attachment"))?;
            (data.to_vec(), Some(content_type.clone().unwrap_or_else(|| "application/octet-stream".into())), None)
        }
        Body::GraphQl { query, variables, operation_name } => {
            let q = r.resolve(query, "body.query")?;
            let vars_text = r.resolve(variables, "body.variables")?;
            // Checked here and sent as they are written: numbers, key order
            // and whitespace are the user's.
            let vars = if vars_text.trim().is_empty() {
                None
            } else {
                match serde_json::from_str::<serde_json::Value>(&vars_text) {
                    Ok(v) if v.is_object() => serde_json::from_str::<&RawValue>(&vars_text).ok(),
                    Ok(_) => {
                        return Err(local(FailureKind::BodySerialization, "GraphQL variables must be a JSON object", "body.variables"));
                    }
                    Err(e) => {
                        let problem = format!("GraphQL variables are not valid JSON (line {}, column {}): {e}", e.line(), e.column());
                        if !send_anyway {
                            return Err(local(FailureKind::LintBlocked, problem, "body.variables"));
                        }
                        // The text cannot go in a JSON body, so the request is
                        // sent without `variables`; the record says so.
                        graphql_bypass = Some(format!("{problem}; the request was sent without variables"));
                        None
                    }
                }
            };
            let operation_name = operation_name.as_ref().map(|op| r.resolve(op, "body.operation_name")).transpose()?;
            let request = GraphQlRequest { query: &q, variables: vars, operation_name: operation_name.as_deref() };
            (serde_json::to_vec(&request).unwrap_or_default(), Some("application/json".into()), None)
        }
        Body::Soap { version, envelope, action } => {
            let t = r.resolve(envelope, "body")?;
            let action = match action {
                Some(a) => Some(r.resolve(a, "body.action")?),
                None => None,
            };
            let ct = match version {
                SoapVersion::Soap11 => {
                    if let Some(a) = &action
                        && !has_header(&headers, "SOAPAction")
                    {
                        headers.push(("SOAPAction".into(), format!("\"{a}\"")));
                        inferred.push("SOAPAction header from the SOAP 1.1 action".into());
                    }
                    "text/xml; charset=utf-8".to_string()
                }
                SoapVersion::Soap12 => match &action {
                    Some(a) => format!("application/soap+xml; charset=utf-8; action=\"{a}\""),
                    None => "application/soap+xml; charset=utf-8".to_string(),
                },
            };
            (t.clone().into_bytes(), Some(ct), Some(("xml", t)))
        }
    };
    let body_uses_secret = sensitive_body_field || r.secret_substitutions() > secret_substitutions_before_body;

    // ---- lint ----
    let mut lint_bypassed = graphql_bypass;
    if let Some((kind, text)) = lint_target
        && spec.lint_policy != LintSendPolicy::Off
    {
        let res = if kind == "json" { lint::json(&text) } else { lint::xml(&text) };
        let finding = match res {
            LintResult::Invalid { issues } => {
                let i = &issues[0];
                Some(format!("{} body is not well-formed at line {}, column {}: {}", kind.to_uppercase(), i.line, i.column, i.message))
            }
            // Not parsed at all, so there is no position to report.
            LintResult::Refused { reason } => Some(format!("{} body was not linted: {reason}", kind.to_uppercase())),
            LintResult::Valid | LintResult::Skipped { .. } => None,
        };
        if let Some(msg) = finding {
            if spec.lint_policy == LintSendPolicy::Block && !send_anyway {
                return Err(local(FailureKind::LintBlocked, msg, "body"));
            }
            lint_bypassed = Some(msg);
        }
    }
    let lint_bypassed = lint_bypassed.map(|msg| crate::redact::parser_message(r, msg));

    if body.len() as u64 > settings.limits.max_request_body_bytes {
        return Err(local(
            FailureKind::RequestTooLargeLocal,
            format!("request body is {} bytes, above the local limit of {} bytes", body.len(), settings.limits.max_request_body_bytes),
            "body",
        ));
    }

    let mut content_type = headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone());
    if let Some(ct) = inferred_ct {
        if content_type.is_some() {
            if content_type.as_deref() != Some(ct.as_str()) {
                inferred.push(format!("kept explicit Content-Type (the body type suggests '{ct}')"));
            }
        } else if settings.infer_content_type && !body.is_empty() {
            headers.push(("Content-Type".into(), ct.clone()));
            inferred.push(format!("Content-Type: {ct} (inferred from the body type)"));
            content_type = Some(ct);
        }
    }
    if !has_header(&headers, "user-agent") {
        headers.push(("User-Agent".into(), format!("Ferrum-Anvil/{}", env!("CARGO_PKG_VERSION"))));
        inferred.push("User-Agent added".into());
    }
    if !has_header(&headers, "accept") {
        headers.push(("Accept".into(), "*/*".into()));
    }
    if settings.decompress && !has_header(&headers, "accept-encoding") {
        headers.push(("Accept-Encoding".into(), "gzip, deflate, br, zstd".into()));
        inferred.push("Accept-Encoding: gzip, deflate, br, zstd (automatic decompression is on)".into());
    }
    Ok(PreparedHttp {
        method,
        target,
        headers,
        sensitive_headers,
        body: Bytes::from(body),
        body_uses_secret,
        content_type,
        inferred,
        lint_bypassed,
    })
}

/// Whether a media type, parameters allowed, is that of URL-encoded form text.
pub fn is_form_media_type(content_type: &str) -> bool {
    content_type.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
}

/// The pairs of URL-encoded form text whose decoded name `matches` accepts:
/// that name and the value as written (empty for a part without `=`). A name
/// is tried form-decoded and, where it differs, percent-decoded (`+` kept),
/// without the white space around it.
pub fn form_text_pairs<'a>(text: &'a str, matches: impl Fn(&str) -> bool + 'a) -> impl Iterator<Item = (String, &'a str)> + 'a {
    let decode = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8_lossy().trim().to_string();
    text.split('&').filter(|pair| !pair.is_empty()).filter_map(move |pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let form = decode(&name.replace('+', " "));
        if matches(&form) {
            return Some((form, value));
        }
        name.contains('+').then(|| decode(name)).filter(|n| matches(n)).map(|n| (n, value))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_templated_header_name_may_name_host_only_if_its_fixed_text_fits() {
        for raw in ["{{h}}", "{{a}}st", "H{{x}}t", "{{a}}{{b}}", "HOST", "ho{{x}}", "{{x}}ost{{y}}", "{{a}}s{{b}}"] {
            assert!(super::may_name_host(raw), "{raw}");
        }
        // Only a closed `{{…}}` is a template, as the resolver reads it.
        for raw in ["X-Trace-{{$uuid}}", "{{x}}-id", "Hostname{{x}}", "{{x}}hosts", "X-{{a}}", "{{a}}x{{b}}"] {
            assert!(!super::may_name_host(raw), "{raw}");
        }
        for raw in ["X%Trace-{{$uuid}}", "{{unclosed", "h{%x%}", "{{a}}{{b", "h{x}t", "%{{a}}", "é{{a}}", "ü"] {
            assert!(!super::may_name_host(raw), "{raw}");
        }
        // A template known before sending is its fixed text.
        let fixed = |t: &str| match t {
            "{{tracePrefix}}" => Some("X-Trace-".to_string()),
            "{{ho}}" => Some("HO".to_string()),
            _ => None,
        };
        for raw in ["{{tracePrefix}}{{$uuid}}", "{{$uuid}}{{tracePrefix}}", "{{ho}}"] {
            assert!(!super::may_name_host_as_resolved(raw, fixed), "{raw}");
        }
        for raw in ["{{ho}}{{$uuid}}", "{{ho}}st", "{{tracePrefix}}"] {
            assert_eq!(super::may_name_host_as_resolved(raw, fixed), raw != "{{tracePrefix}}", "{raw}");
        }
        // Pieces are matched as they are read: once Host is ruled out, no
        // template after it is resolved.
        let calls = std::cell::Cell::new(0);
        let counted = |t: &str| {
            calls.set(calls.get() + 1);
            fixed(t)
        };
        let tail = "{{v}}".repeat(32);
        for (raw, resolved) in [(format!("X-{tail}"), 0), (format!("{{{{tracePrefix}}}}{tail}"), 1), (format!("h{{{{ho}}}}{tail}"), 1)] {
            calls.set(0);
            assert!(!super::may_name_host_as_resolved(&raw, counted), "{raw}");
            assert_eq!(calls.get(), resolved, "{raw}");
        }
        // A long name takes one pass with a bounded state, whatever its
        // pieces: no recursion, no revisited suffix.
        let started = std::time::Instant::now();
        assert!(!super::may_name_host(&"{{a}}h".repeat(200_000)));
        assert!(!super::may_name_host(&format!("{}x", "{{a}}o".repeat(200_000))));
        assert!(super::may_name_host(&format!("{}st", "{{a}}".repeat(200_000))));
        assert!(!super::may_name_host(&format!("{}{{{{a}}}}t", "h{{a}}".repeat(200_000))));
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    }

    use super::*;

    #[test]
    fn target_preserves_raw_path_and_encodes_only_invalid_chars() {
        let mut inf = vec![];
        let t = parse_target("https://API.Example.com:8443/a/../b/%2F c?x=1&y=é#frag", &["https", "http"], &mut inf).unwrap();
        assert_eq!(t.host, "api.example.com");
        assert_eq!(t.authority, "api.example.com:8443");
        assert_eq!(t.path, "/a/../b/%2F%20c", "dot segments and existing escapes are preserved");
        assert_eq!(t.query, "x=1&y=%C3%A9");
    }

    /// The split both per-run origin checks rely on: each case is (URL,
    /// scheme, authority, host, port text and its byte range).
    #[test]
    fn split_origin_ends_each_part_where_parse_target_does() {
        type Case = (&'static str, &'static str, &'static str, &'static str, Option<(&'static str, std::ops::Range<usize>)>);
        let cases: [Case; 15] = [
            ("http://127.0.0.1:8080/a?b#c", "http", "127.0.0.1:8080", "127.0.0.1", Some(("8080", 17..21))),
            ("http://127.0.0.1/a:1", "http", "127.0.0.1", "127.0.0.1", None),
            ("http://127.0.0.1?x=:1", "http", "127.0.0.1", "127.0.0.1", None),
            ("http://127.0.0.1#:1", "http", "127.0.0.1", "127.0.0.1", None),
            ("http://127.0.0.1:", "http", "127.0.0.1:", "127.0.0.1", Some(("", 17..17))),
            ("127.0.0.1:9/x", "", "127.0.0.1:9", "127.0.0.1", Some(("9", 10..11))),
            ("http://[::1]:9000/x", "http", "[::1]:9000", "[::1]", Some(("9000", 13..17))),
            ("http://[::1]/x", "http", "[::1]", "[::1]", None),
            ("http://[::1]x:9/", "http", "[::1]x:9", "[::1]", None),
            ("http://[::1:9/", "http", "[::1:9", "[::1:9", None),
            ("http://a:1:2/", "http", "a:1:2", "a", Some(("1:2", 9..12))),
            ("http://u@h:5/", "http", "u@h:5", "u@h", Some(("5", 11..12))),
            ("http:///p", "http", "", "", None),
            ("a://b://c:1/", "a", "b:", "b", Some(("", 6..6))),
            ("localhost:8080/cb?next=https://x", "", "localhost:8080", "localhost", Some(("8080", 10..14))),
        ];
        for (url, scheme, authority, host, port) in cases {
            let split = split_origin(url);
            assert_eq!((split.scheme, split.authority, split.host), (scheme, authority, host), "{url}");
            assert_eq!(split.port.clone().map(|p| (p.text, p.range)), port, "{url}");
            if let Some(p) = split.port {
                assert_eq!(&url[p.range], p.text, "{url}: the range is the port text");
            }
        }
    }

    #[test]
    fn a_url_in_the_query_is_not_a_scheme() {
        let mut inf = vec![];
        let t = parse_target("localhost:8080/cb?next=https://example.com", &["http", "https"], &mut inf).unwrap();
        assert_eq!((t.scheme.as_str(), t.host.as_str(), t.port), ("http", "localhost", 8080));
        assert_eq!(t.path, "/cb");
        assert_eq!(inf, ["no scheme given; using http://"]);
    }

    #[test]
    fn local_001_malformed_urls_fail_locally() {
        let mut inf = vec![];
        for bad in ["", "https://", "ftp://x/", "https://user:pw@h/", "https://exa mple.com/"] {
            let e = parse_target(bad, &["https", "http"], &mut inf).unwrap_err();
            assert!(matches!(e.kind, FailureKind::InvalidUrl | FailureKind::UnsupportedScheme), "{bad}: {:?}", e);
            assert_eq!(e.phase, Phase::Prepare);
        }
    }

    /// The load preflight accepts a per-run port after a fixed loopback host
    /// (`anvil-app` `per_run_origin`) only because a value there can change
    /// the port or make the URL invalid, never the host: an `@` anywhere in
    /// the authority is refused, the host ends at the first `:`, and the port
    /// must be ASCII digits in range. Pinned for every scheme a load request
    /// is sent with, and for a URL whose scheme is inferred.
    #[test]
    fn a_value_after_a_fixed_hosts_port_colon_never_changes_the_host() {
        let schemes = ["http", "https", "ws", "wss", "grpc", "grpcs", "tcp", "tls", "udp", "dtls"];
        let values = [
            "80@evil.example",
            "80\\@evil.example",
            "80#@evil.example",
            "80/../@evil.example",
            "80%40evil.example",
            "\u{ff18}\u{ff10}",
            "80:81",
            "80\tevil",
            "//evil.example",
            "80.evil.example",
            "80\\evil.example",
            "",
        ];
        for scheme in schemes {
            for (host, parsed) in [("127.0.0.1", "127.0.0.1"), ("[::1]", "::1"), ("localhost", "localhost")] {
                for value in values {
                    let url = format!("{scheme}://{host}:{value}/x");
                    if let Ok(t) = parse_target(&url, &[scheme], &mut vec![]) {
                        assert_eq!(t.host, parsed, "{url}");
                    }
                }
            }
        }
        for value in values {
            let url = format!("localhost:{value}/x");
            if let Ok(t) = parse_target(&url, &["https", "http"], &mut vec![]) {
                assert_eq!(t.host, "localhost", "{url}");
            }
        }

        // The two rejections the preflight relies on, explicitly.
        for scheme in schemes {
            for value in ["80@evil.example", "80\\@evil.example", "@evil.example"] {
                let url = format!("{scheme}://127.0.0.1:{value}/x");
                assert!(parse_target(&url, &[scheme], &mut vec![]).is_err(), "{url}");
            }
            for port in ["65536", "99999", "-1", "80x", "\u{ff18}\u{ff10}", "80:81", "80.evil.example", "80%40evil.example"] {
                let url = format!("{scheme}://127.0.0.1:{port}/x");
                assert!(parse_target(&url, &[scheme], &mut vec![]).is_err(), "{url}");
            }
        }
    }

    fn prepared(spec: &RequestSpec) -> PreparedHttp {
        let vars = vec![
            crate::vars::VarEntry { name: "password".into(), value: "tok-SENSITIVE-p@ss w/rd+=".into(), secret: true, literal: false },
            crate::vars::VarEntry { name: "password_ref".into(), value: "{{password}}".into(), secret: false, literal: false },
            crate::vars::VarEntry {
                name: "credentials".into(),
                value: r#"{ "user": "alice", "password": "tok-SENSITIVE-gql-9z8y7x" }"#.into(),
                secret: true,
                literal: false,
            },
            crate::vars::VarEntry { name: "user".into(), value: "alice".into(), secret: false, literal: false },
        ];
        let r = Resolver::new(vec![crate::vars::VarLayer { label: "environment:test".into(), vars }], Some(1));
        let attachments = crate::context::MemoryAttachments::default();
        prepare_http(spec, &r, &attachments, &EffectiveSettings::default(), false, &["https"]).unwrap()
    }

    /// The Host header source is reported apart from the authority it
    /// gives: a Host header equal to the URL's authority is still one.
    #[test]
    fn preflight_host_header_tells_a_host_header_from_the_url() {
        use anvil_domain::auth::{AuthConfig, KeyLocation};
        use anvil_domain::request::KeyValue;
        use anvil_domain::secret::SensitiveValue;
        let resolve = |template: &str, _: &str| (!template.contains("{{")).then(|| template.to_string());
        let mut inf = vec![];
        let target = parse_target("https://shop.example/v1", &["https", "http"], &mut inf).unwrap();
        let spec = RequestSpec::http("GET", "https://shop.example/v1");
        let ctx = crate::ExecutionContext::standalone(spec.clone());
        assert_eq!(preflight_host_header(&ctx, resolve), Some(None));
        assert_eq!(preflight_authority(&ctx, &target, resolve).as_deref(), Some("shop.example"));

        let mut own = spec.clone();
        own.headers.push(KeyValue::new("Host", "shop.example"));
        let ctx = crate::ExecutionContext::standalone(own);
        assert_eq!(preflight_host_header(&ctx, resolve), Some(Some("shop.example".into())));
        assert_eq!(preflight_authority(&ctx, &target, resolve).as_deref(), Some("shop.example"));

        let mut keyed = spec.clone();
        let value = SensitiveValue::Template { value: "api.shop.example".into() };
        keyed.auth = AuthConfig::ApiKey { name: "host".into(), value, location: KeyLocation::Header };
        let ctx = crate::ExecutionContext::standalone(keyed);
        assert_eq!(preflight_host_header(&ctx, resolve), Some(Some("api.shop.example".into())));

        let mut dynamic = spec.clone();
        dynamic.headers.push(KeyValue::new("{{$randomFrom Host|X-Trace}}", "v"));
        let ctx = crate::ExecutionContext::standalone(dynamic.clone());
        assert_eq!(preflight_host_header(&ctx, resolve), None);
        assert_eq!(preflight_host_header_as_sent(&ctx, resolve), None);
        assert_eq!(preflight_authority(&ctx, &target, resolve), None);
        // A per-send name whose fixed text rules Host out leaves a fixed
        // Host as sent; the authority stays unproven.
        let mut traced = spec.clone();
        traced.headers.push(KeyValue::new("Host", "api.shop.example"));
        traced.headers.push(KeyValue::new("X-Trace-{{$uuid}}", "v"));
        let ctx = crate::ExecutionContext::standalone(traced);
        assert_eq!(preflight_host_header_as_sent(&ctx, resolve), Some(Some("api.shop.example".into())));
        assert_eq!(preflight_host_header(&ctx, resolve), None);
        assert_eq!(preflight_authority(&ctx, &target, resolve), None);
        // Every configured Host field, in order (which go on the wire is up
        // to the transport): a later
        // one, or a later name that may be Host, not known before sending is
        // `None`; a known API key Host replaces them all.
        let mut fields = spec.clone();
        fields.headers.push(KeyValue::new("X-Trace-{{$uuid}}", "v"));
        fields.headers.push(KeyValue::new("Host", "api.shop.example"));
        fields.headers.push(KeyValue::new("Host", "second.example"));
        fields.headers.push(KeyValue::new("Host", "{{$randomFrom a.example|b.example}}"));
        fields.headers.push(KeyValue::new("{{$randomFrom Host|X-Other}}", "v"));
        let ctx = crate::ExecutionContext::standalone(fields.clone());
        let expected = vec![Some("api.shop.example".to_string()), Some("second.example".into()), None, None];
        assert_eq!(preflight_host_fields_as_sent(&ctx, resolve), Some(expected));
        assert_eq!(preflight_host_header_as_sent(&ctx, resolve), Some(Some("api.shop.example".into())));
        let value = SensitiveValue::Template { value: "key.shop.example".into() };
        fields.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: KeyLocation::Header };
        let ctx = crate::ExecutionContext::standalone(fields.clone());
        assert_eq!(preflight_host_fields_as_sent(&ctx, resolve), Some(vec![Some("key.shop.example".into())]));
        // So does one whose value is not known before sending: one Host
        // field, its value unknown; the conservative lookup knows none.
        let value = SensitiveValue::Template { value: "{{$randomFrom a.example|b.example}}".into() };
        fields.auth = AuthConfig::ApiKey { name: "Host".into(), value, location: KeyLocation::Header };
        let ctx = crate::ExecutionContext::standalone(fields.clone());
        assert_eq!(preflight_host_fields_as_sent(&ctx, resolve), Some(vec![None]));
        assert_eq!(preflight_host_header_as_sent(&ctx, resolve), None);
        assert_eq!(preflight_host_header(&ctx, resolve), None);
        // So does a token written as Host whose value is not known before
        // sending: a JWT (signed when sent), or a JWT-SVID fetched from the
        // Workload API or read from a file then.
        let token = serde_json::json!({"kind": "template", "value": "t"});
        let svid = |source: serde_json::Value, prefix: &str| serde_json::json!({"type": "jwt_svid", "config": {"source": source, "audiences": ["a"], "header_name": " host ", "prefix": prefix}});
        for auth in [
            serde_json::json!({"type": "jwt", "algorithm": "HS256", "signing_key": token, "claims": {}, "header_name": "Host", "prefix": ""}),
            svid(serde_json::json!({"kind": "workload_api"}), ""),
            svid(serde_json::json!({"kind": "file", "path": "/run/svid.token"}), ""),
        ] {
            fields.auth = serde_json::from_value(auth).unwrap();
            let ctx = crate::ExecutionContext::standalone(fields.clone());
            assert_eq!(preflight_host_fields_as_sent(&ctx, resolve), Some(vec![None]));
            assert_eq!(preflight_host_header_as_sent(&ctx, resolve), None);
            assert_eq!(preflight_host_header(&ctx, resolve), None);
        }
        // A JWT-SVID supplied as a value is sent as it resolves: trimmed,
        // after the prefix. The conservative lookup still knows none.
        let fixed = serde_json::json!({"kind": "template", "value": " svid.example "});
        for (prefix, sent) in [("", "svid.example"), ("Bearer", "Bearer svid.example")] {
            fields.auth = serde_json::from_value(svid(serde_json::json!({"kind": "value", "token": fixed}), prefix)).unwrap();
            let ctx = crate::ExecutionContext::standalone(fields.clone());
            assert_eq!(preflight_host_fields_as_sent(&ctx, resolve), Some(vec![Some(sent.to_string())]));
            assert_eq!(preflight_host_header_as_sent(&ctx, resolve), Some(Some(sent.to_string())));
            assert_eq!(preflight_host_header(&ctx, resolve), None);
        }
        // One whose value is not known before sending (per send) is unknown.
        let per_send_token = serde_json::json!({"kind": "template", "value": "{{$randomFrom a.example|b.example}}"});
        fields.auth = serde_json::from_value(svid(serde_json::json!({"kind": "value", "token": per_send_token}), "")).unwrap();
        let ctx = crate::ExecutionContext::standalone(fields.clone());
        assert_eq!(preflight_host_fields_as_sent(&ctx, resolve), Some(vec![None]));

        // An API key that writes a known Host replaces a configured Host
        // header (or a header whose name may be Host) not known before
        // sending: as sent, the Host is known; the authority stays unproven.
        let mut per_send = spec;
        per_send.headers.push(KeyValue::new("Host", "{{$randomFrom a.example|b.example}}"));
        let ctx = crate::ExecutionContext::standalone(per_send.clone());
        assert_eq!(preflight_host_header_as_sent(&ctx, resolve), None);
        // A first Host whose value changes per send keeps its place: the
        // later fields stay known. A name that may be Host before every Host
        // field leaves which is first unknown.
        let mut second = per_send.clone();
        second.headers.push(KeyValue::new("Host", "second.example"));
        let ctx = crate::ExecutionContext::standalone(second.clone());
        assert_eq!(preflight_host_fields_as_sent(&ctx, resolve), Some(vec![None, Some("second.example".into())]));
        assert_eq!(preflight_host_header_as_sent(&ctx, resolve), None);
        second.headers.insert(0, KeyValue::new("{{$randomFrom Host|X-Other}}", "v"));
        let ctx = crate::ExecutionContext::standalone(second);
        assert_eq!(preflight_host_fields_as_sent(&ctx, resolve), None);
        let value = SensitiveValue::Template { value: "api.shop.example".into() };
        for mut keyed in [per_send, dynamic] {
            keyed.auth = AuthConfig::ApiKey { name: "Host".into(), value: value.clone(), location: KeyLocation::Header };
            let ctx = crate::ExecutionContext::standalone(keyed);
            assert_eq!(preflight_host_header(&ctx, resolve), None);
            assert_eq!(preflight_authority(&ctx, &target, resolve), None);
            assert_eq!(preflight_host_header_as_sent(&ctx, resolve), Some(Some("api.shop.example".into())));
        }
    }

    fn holds(body: &[u8], s: &str) -> bool {
        body.windows(s.len()).any(|w| w == s.as_bytes())
    }

    #[test]
    fn body_uses_secret_is_decided_before_the_body_is_encoded() {
        use anvil_domain::request::KeyValue;
        let mut spec = RequestSpec::http("POST", "https://api.example.com/login");
        spec.body = Body::FormUrlEncoded { fields: vec![KeyValue::new("user", "{{user}}"), KeyValue::new("password", "{{password}}")] };
        let form = prepared(&spec);
        assert!(form.body_uses_secret);
        assert!(!holds(&form.body, "tok-SENSITIVE-p@ss w/rd+="), "the encoded form does not hold the secret byte for byte");

        spec.body = Body::GraphQl {
            query: "mutation Login($input: LoginInput!) { login(input: $input) { ok } }".into(),
            variables: r#"{"input": {{credentials}}}"#.into(),
            operation_name: None,
        };
        let graphql = prepared(&spec);
        assert!(graphql.body_uses_secret);
        let secret = r#"{ "user": "alice", "password": "tok-SENSITIVE-gql-9z8y7x" }"#;
        assert!(holds(&graphql.body, secret), "the variables are sent as they are written");

        // A secret used outside the body does not mark the body.
        spec.headers.push(KeyValue::new("Authorization", "Basic {{password}}"));
        spec.body = Body::FormUrlEncoded { fields: vec![KeyValue::new("user", "{{user}}")] };
        assert!(!prepared(&spec).body_uses_secret);

        // Reusing a secret already resolved in a header still marks the body.
        spec.body = Body::FormUrlEncoded { fields: vec![KeyValue::new("password", "{{password}}")] };
        assert!(prepared(&spec).body_uses_secret);

        // Indirect expansion resolves the secret variable in the body.
        spec.body = Body::Raw { text: "{{password_ref}}".into(), content_type: None };
        assert!(prepared(&spec).body_uses_secret);

        // Multipart text parts are resolved before their bytes are assembled.
        spec.body = Body::Multipart {
            parts: vec![anvil_domain::request::MultipartPart {
                name: "password".into(),
                enabled: true,
                content: MultipartContent::Text { value: "{{password}}".into() },
                content_type: None,
            }],
        };
        assert!(prepared(&spec).body_uses_secret);
    }

    /// A form field marked sensitive holds a secret whether its value is a
    /// secret variable or a literal; once form-encoded, a literal's bytes are
    /// not in the body as such.
    /// "Send anyway" with GraphQL variables that are not JSON sends the query
    /// without them, and the prepared request says so instead of staying silent.
    #[test]
    fn graphql_variables_left_out_by_send_anyway_are_reported() {
        let mut spec = RequestSpec::http("POST", "https://api.example.com/graphql");
        spec.body =
            Body::GraphQl { query: "query Q($id: ID!) { item(id: $id) { id } }".into(), variables: "{id: 1".into(), operation_name: None };
        let r = Resolver::new(vec![], Some(1));
        let attachments = crate::context::MemoryAttachments::default();

        let refused = prepare_http(&spec, &r, &attachments, &EffectiveSettings::default(), false, &["https"]).unwrap_err();
        assert_eq!(refused.kind, FailureKind::LintBlocked);
        assert_eq!(refused.field.as_deref(), Some("body.variables"));

        let sent = prepare_http(&spec, &r, &attachments, &EffectiveSettings::default(), true, &["https"]).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        assert!(body.get("variables").is_none(), "{body}");
        let note = sent.lint_bypassed.expect("the left-out variables are reported");
        assert!(note.starts_with("GraphQL variables are not valid JSON (line 1, column 2)"), "{note}");
        assert!(note.ends_with("the request was sent without variables"), "{note}");

        // Valid variables are sent and nothing is reported.
        spec.body = Body::GraphQl {
            query: "query Q($id: ID!) { item(id: $id) { id } }".into(),
            variables: r#"{"id": 1}"#.into(),
            operation_name: None,
        };
        let ok = prepare_http(&spec, &r, &attachments, &EffectiveSettings::default(), true, &["https"]).unwrap();
        assert_eq!(ok.lint_bypassed, None);
        let body: serde_json::Value = serde_json::from_slice(&ok.body).unwrap();
        assert_eq!(body["variables"], serde_json::json!({"id": 1}));
    }

    #[test]
    fn graphql_variables_are_sent_as_they_are_written() {
        let mut spec = RequestSpec::http("POST", "https://api.example.com/graphql");
        let sent = |spec: &RequestSpec| String::from_utf8(prepared(spec).body.to_vec()).unwrap();
        spec.body = Body::GraphQl {
            query: "query \"Q\"".into(),
            variables: "\n { \"b\" : 12345678901234567890123, \"a\": 1.0 }\n".into(),
            operation_name: Some("Q".into()),
        };
        assert_eq!(sent(&spec), r#"{"query":"query \"Q\"","variables":{ "b" : 12345678901234567890123, "a": 1.0 },"operationName":"Q"}"#);
        spec.body = Body::GraphQl { query: "{ a }".into(), variables: "  ".into(), operation_name: None };
        assert_eq!(sent(&spec), r#"{"query":"{ a }"}"#);
    }

    #[test]
    fn a_sensitive_form_field_marks_the_body_whatever_its_value() {
        use anvil_domain::request::KeyValue;
        let literal = "tok-SENSITIVE-lit p@ss+w/rd";
        let mut spec = RequestSpec::http("POST", "https://api.example.com/login");
        let password = KeyValue { sensitive: true, ..KeyValue::new("password", literal) };
        spec.body = Body::FormUrlEncoded { fields: vec![KeyValue::new("user", "alice"), password.clone()] };
        let form = prepared(&spec);
        assert!(form.body_uses_secret, "a sensitive literal form field marks the body");
        assert!(!holds(&form.body, literal), "the encoded form does not hold the literal byte for byte");

        // A short sensitive value, below the byte scan's minimum, still marks it.
        let pin = KeyValue { sensitive: true, ..KeyValue::new("pin", "123") };
        spec.body = Body::FormUrlEncoded { fields: vec![pin] };
        assert!(prepared(&spec).body_uses_secret);

        // Credential-named literal fields are sensitive even when the user
        // did not mark them explicitly.
        spec.body = Body::FormUrlEncoded { fields: vec![KeyValue::new("user", "alice"), KeyValue::new("password", literal)] };
        assert!(prepared(&spec).body_uses_secret);

        let vars = Resolver::new(vec![], Some(1));
        let attachments = crate::context::MemoryAttachments::default();
        let custom_name = prepare_http_with_redaction_names(
            &RequestSpec {
                body: Body::FormUrlEncoded { fields: vec![KeyValue::new("access_code", "1234")] },
                ..RequestSpec::http("POST", "https://api.example.com/login")
            },
            &vars,
            &attachments,
            &EffectiveSettings::default(),
            &["access_code".into()],
            false,
            &["https"],
        )
        .unwrap();
        assert!(custom_name.body_uses_secret, "configured credential names mark literal fields");

        // A disabled sensitive field is not sent, so it does not either.
        let disabled = KeyValue { enabled: false, ..password };
        spec.body = Body::FormUrlEncoded { fields: vec![KeyValue::new("user", "alice"), disabled] };
        assert!(!prepared(&spec).body_uses_secret);
    }

    #[test]
    fn raw_form_text_is_judged_by_its_decoded_names() {
        let marked = |text: &str, body_type: Option<&str>, header: Option<&str>| {
            let mut spec = RequestSpec::http("POST", "https://api.example.com/login");
            spec.body = Body::Raw { text: text.into(), content_type: body_type.map(str::to_string) };
            spec.headers.extend(header.map(|h| anvil_domain::request::KeyValue::new("content-type", h)));
            let vars = Resolver::new(vec![], Some(1));
            let attachments = crate::context::MemoryAttachments::default();
            let names = ["X-Tenant".to_string()];
            let p = prepare_http_with_redaction_names(&spec, &vars, &attachments, &EffectiveSettings::default(), &names, false, &["https"])
                .unwrap();
            assert_eq!(p.body, text.as_bytes(), "the bytes stay as written");
            p.body_uses_secret
        };
        let form = "Application/x-www-form-urlencoded; charset=utf-8";
        for text in ["mail=a%20b&x-tenant=t1", "a=1&\r\nx%2Dtenant=t1", "flag&%70assword=%E9", "a&token"] {
            assert!(marked(text, Some(form), None), "{text}");
            assert!(marked(text, Some("text/plain"), Some(form)), "{text}");
            assert!(marked(text, None, Some(form)), "{text}");
            assert!(!marked(text, Some("text/plain"), None), "{text}: not a form");
        }
        assert!(!marked("mail=x-tenant&a=b%26x-tenant=1&flag", Some(form), None), "only names count");
    }

    #[test]
    fn a_form_field_name_is_judged_without_the_white_space_around_it() {
        let spec = RequestSpec {
            body: Body::FormUrlEncoded { fields: vec![anvil_domain::request::KeyValue::new("\r\nx-tenant ", "t1")] },
            ..RequestSpec::http("POST", "https://api.example.com/login")
        };
        let vars = Resolver::new(vec![], Some(1));
        let attachments = crate::context::MemoryAttachments::default();
        let names = ["X-Tenant".to_string()];
        let p = prepare_http_with_redaction_names(&spec, &vars, &attachments, &EffectiveSettings::default(), &names, false, &["https"])
            .unwrap();
        assert!(p.body_uses_secret);
        assert_eq!(p.body, b"%0D%0Ax-tenant+=t1".as_slice(), "the name is sent as it is");
    }

    #[test]
    fn credential_name_fields_do_not_register_literal_values_as_secrets() {
        use anvil_domain::request::KeyValue;
        let value = "John Smith";
        let spec = RequestSpec {
            body: Body::FormUrlEncoded { fields: vec![KeyValue::new("author", value)] },
            ..RequestSpec::http("POST", "https://api.example.com/submit")
        };
        let resolver = Resolver::new(vec![], Some(1));
        let attachments = crate::context::MemoryAttachments::default();
        let request = prepare_http(&spec, &resolver, &attachments, &EffectiveSettings::default(), false, &["https"]).unwrap();

        assert!(resolver.used_secrets.lock().is_empty(), "a heuristic name does not register its value as a secret");
        let redactor = crate::redact::Redactor::for_execution(&resolver, &[]);
        let preview = redactor.text(&String::from_utf8_lossy(&request.body));
        let decoded_value = url::form_urlencoded::parse(preview.as_bytes()).find(|(name, _)| name == "author").map(|(_, value)| value);
        assert_eq!(decoded_value.as_deref(), Some(value), "the preview still shows the author value");
    }

    #[test]
    fn a_multipart_credential_named_text_part_marks_the_body() {
        let spec = RequestSpec {
            body: Body::Multipart {
                parts: vec![anvil_domain::request::MultipartPart {
                    name: "password".into(),
                    enabled: true,
                    content: MultipartContent::Text { value: "literal-password".into() },
                    content_type: None,
                }],
            },
            ..RequestSpec::http("POST", "https://api.example.com/login")
        };
        assert!(prepared(&spec).body_uses_secret);
    }

    #[test]
    fn an_explicit_host_is_uri_host_with_an_optional_port() {
        for ok in ["api.example.test", "A.test:8443", "192.0.2.10", "192.0.2.10:8080", "[2001:db8::1]", "[::1]:443", "a%2Db.test"] {
            assert_eq!(host_problem(ok), None, "{ok}");
        }
        for (bad, why) in [
            ("", "empty"),
            ("a.test/admin", "a path"),
            ("user@a.test", "userinfo"),
            ("user:pw@a.test", "userinfo"),
            ("a.test?x=1", "a query"),
            ("a.test#top", "a fragment"),
            ("a.test extra", "whitespace"),
            ("a.test\t", "whitespace"),
            ("2001:db8::1", "brackets"),
            ("a.test:80:90", "more than one ':'"),
            ("a.test::80", "more than one ':'"),
            ("[2001:db8::1", "closing"),
            ("[a.test]", "not an IPv6 address"),
            ("[::1]x", "only a port"),
            (":443", "no host"),
            ("a.test:", "port"),
            ("a.test:+80", "port"),
            ("a.test:65536", "port"),
            ("a\\b.test", "not a host name"),
            ("a%zz.test", "not a host name"),
        ] {
            let problem = host_problem(bad).unwrap_or_else(|| panic!("{bad:?} was accepted"));
            assert!(problem.contains(why), "{bad:?}: {problem}");
        }
    }

    #[test]
    fn ipv6_literal() {
        let mut inf = vec![];
        let t = parse_target("http://[::1]:8080/x", &["http"], &mut inf).unwrap();
        assert_eq!(t.host, "::1");
        assert_eq!(t.authority, "[::1]:8080");
    }

    #[test]
    fn default_preparation_lints_declaration_like_xml_as_text_not_a_dtd() {
        let r = Resolver::new(vec![crate::vars::VarLayer { label: "environment:test".into(), vars: Vec::new() }], Some(1));
        let attachments = crate::context::MemoryAttachments::default();

        let cdata = r#"<document><![CDATA[<!DOCTYPE html><html><body>Report</body></html>]]></document>"#;
        let mut spec = RequestSpec::http("POST", "https://api.example.com/");
        spec.body = Body::Xml { text: cdata.into() };
        let form = prepare_http(&spec, &r, &attachments, &EffectiveSettings::default(), false, &["https"]).unwrap();
        assert_eq!(&form.body[..], cdata.as_bytes());

        let comment = r#"<document><!-- documentation example: <!ENTITY example 'value'> --><value>ok</value></document>"#;
        spec.body = Body::Xml { text: comment.into() };
        prepare_http(&spec, &r, &attachments, &EffectiveSettings::default(), false, &["https"]).unwrap();

        spec.body = Body::Xml { text: r#"<!DOCTYPE r [<!ENTITY a "b">]><r>&a;</r>"#.into() };
        let err = prepare_http(&spec, &r, &attachments, &EffectiveSettings::default(), false, &["https"]).unwrap_err();
        assert_eq!(err.kind, FailureKind::LintBlocked);
        assert_eq!(err.phase, Phase::Prepare);
    }
}
