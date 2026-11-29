//! Credential generation for Anvil.
//!
//! Auth is applied to the *final* serialized request (after interpolation,
//! content-type inference and body serialization) and is re-applied for
//! every actual send, so HMAC nonces, DPoP proofs and JWT time claims are
//! fresh per attempt — including under load. Nothing here performs network
//! I/O except OAuth token acquisition through the [`oauth::TokenHttp`] trait,
//! which the engine implements with the same instrumented transport.

pub mod c14n;
pub mod digest;
pub mod dpop;
pub mod hmac_sig;
pub mod jwt;
pub mod jwt_svid;
pub mod oauth;
pub mod wsse;
pub mod xmldsig;

use anvil_domain::Timestamp;
use anvil_domain::auth::{
    BodyDigestHeader, HmacAlgorithm, HmacProfile, JwtAlgorithm, JwtClaims, KeyLocation, WssePasswordType, XmlSignatureAlgorithm,
};
use anvil_domain::secret::REDACTED;
use base64::Engine;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("{0}")]
    Invalid(String),
    #[error("credential acquisition failed: {0}")]
    Acquisition(String),
    #[error("{0}")]
    Unsupported(String),
    /// No usable token exists and the configured grant needs the user to
    /// sign in interactively (authorization code + PKCE). Never answered by
    /// silently switching to another grant.
    #[error("{0}")]
    InteractionRequired(String),
    /// The acquisition was abandoned: its execution was canceled, or a lock,
    /// a workspace delete, a sign-out or a new sign-in superseded it while it
    /// was in flight. Nothing it obtained was cached or used.
    #[error("{0}")]
    Canceled(String),
}

/// The request exactly as it will be written (after serialization).
#[derive(Debug, Clone)]
pub struct SignableRequest {
    pub method: String,
    pub scheme: String,
    /// `Host` / `:authority` value as sent.
    pub authority: String,
    /// Raw path as sent (no normalization).
    pub raw_path: String,
    /// Raw query as sent, without `?`.
    pub raw_query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl SignableRequest {
    pub fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
    }
}

/// Auth with all secret references already resolved by the engine.
/// Built once per send; variant sizes are irrelevant at that rate.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ResolvedAuth {
    None,
    ApiKey {
        name: String,
        value: Zeroizing<String>,
        location: KeyLocation,
    },
    Basic {
        username: String,
        password: Zeroizing<String>,
    },
    Bearer {
        token: Zeroizing<String>,
        prefix: String,
    },
    Jwt {
        algorithm: JwtAlgorithm,
        signing_key: Zeroizing<String>,
        claims: JwtClaims,
        extra_claims: serde_json::Value,
        kid: Option<String>,
        header_name: String,
        prefix: String,
    },
    /// OAuth2: the engine acquires/refreshes the token first and passes it here.
    OAuth2 {
        access_token: Zeroizing<String>,
        token_type: String,
    },
    Hmac(HmacParams),
    Dpop {
        access_token: Zeroizing<String>,
        private_key_pem: Zeroizing<String>,
        dpop_scheme: bool,
        nonce: Option<String>,
    },
    Wsse {
        /// Send a UsernameToken (with `username` and `password`).
        username_token: bool,
        username: String,
        password: Zeroizing<String>,
        password_type: WssePasswordType,
        timestamp_ttl_secs: Option<u32>,
        saml_assertion: Option<Zeroizing<String>>,
        /// Sign the Body, Timestamp and UsernameToken with an X.509 key.
        signature: Option<WsseSigning>,
    },
    /// JWT-SVID: the engine fetches/reads and checks the token first and
    /// passes it here (empty until then).
    JwtSvid {
        token: Zeroizing<String>,
        header_name: String,
        prefix: String,
    },
    Multi(Vec<ResolvedAuth>),
}

impl std::fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ResolvedAuth({})", self.label())
    }
}

/// The X.509 signing key of a WS-Security profile, resolved from the vault
/// (a PKCS#12 bundle already converted to PEM by the engine).
#[derive(Clone)]
pub struct WsseSigning {
    /// Certificate chain PEM (public).
    pub cert_chain_pem: String,
    /// Private key PEM (PKCS#8, PKCS#1 or SEC1).
    pub private_key_pem: Zeroizing<String>,
    pub algorithm: XmlSignatureAlgorithm,
    /// InclusiveNamespaces PrefixList prefixes (`""` for `#default`).
    pub inclusive_prefixes: Vec<String>,
    /// Other secret values the key came from (a PKCS#12 bundle and its
    /// password), registered for redaction with the key.
    pub source_secrets: Vec<Zeroizing<String>>,
}

#[derive(Clone)]
pub struct HmacParams {
    pub profile: HmacProfile,
    pub username: String,
    pub secret: Zeroizing<String>,
    pub algorithm: HmacAlgorithm,
    pub digest_header: BodyDigestHeader,
    pub namespace: String,
    pub allow_unsafe_legacy: bool,
}

/// Header/query/body changes produced by applying auth to one send.
#[derive(Debug, Default, Clone)]
pub struct Applied {
    /// Headers to set (replacing any existing header of the same name).
    pub set_headers: Vec<(String, String)>,
    pub append_query: Vec<(String, String)>,
    /// Replacement body (WS-Security header insertion).
    pub body: Option<Vec<u8>>,
    /// Human label for evidence ([`ResolvedAuth::label_hiding`] with
    /// [`Applied::hidden`]). It holds no credential value; it names the
    /// resolved username or API key name unless that is hidden.
    pub label: String,
    /// Displayed parameters (a username or API key name) that came from a
    /// secret: labels and messages show [`REDACTED`] in their place, whatever
    /// their length (see [`apply_hiding`]).
    pub hidden: Vec<String>,
    /// Secret values used, for exact-value redaction of evidence and logs.
    pub secrets: Vec<String>,
    /// Non-secret facts about the generated credential (nonce, jti, exp...).
    pub facts: Vec<(String, String)>,
}

impl Applied {
    /// `value` as a message shows it: [`REDACTED`] when it is one of
    /// [`Applied::hidden`].
    pub fn shown<'a>(&self, value: &'a str) -> &'a str {
        shown(value, &self.hidden)
    }
}

/// `value`, or [`REDACTED`] when it is one of `hidden`.
fn shown<'a>(value: &'a str, hidden: &[String]) -> &'a str {
    if hidden.iter().any(|h| h == value) { REDACTED } else { value }
}

impl ResolvedAuth {
    /// The auth type and its non-credential parameters, for evidence. It
    /// names the resolved username or API key name, which can come from a
    /// secret variable: use [`ResolvedAuth::label_hiding`] for a label that
    /// is shown or stored.
    pub fn label(&self) -> String {
        self.label_hiding(&[])
    }

    /// [`ResolvedAuth::label`] with each displayed parameter (a username or
    /// API key name) that is one of `hidden` shown as [`REDACTED`], whatever
    /// its length. The engine passes the parameters that took a secret
    /// variable, so a short secret (which exact-value redaction of text
    /// ignores) is not shown either.
    pub fn label_hiding(&self, hidden: &[String]) -> String {
        let show = |v: &str| shown(v, hidden).to_string();
        match self {
            ResolvedAuth::None => "none".into(),
            ResolvedAuth::ApiKey { name, location, .. } => format!("api_key({location:?} {})", show(name)),
            ResolvedAuth::Basic { username, .. } => format!("basic(user {})", show(username)),
            ResolvedAuth::Bearer { .. } => "bearer".into(),
            ResolvedAuth::Jwt { algorithm, .. } => format!("jwt({algorithm:?})"),
            ResolvedAuth::OAuth2 { .. } => "oauth2(access token)".into(),
            ResolvedAuth::Hmac(p) => format!("hmac({:?}, user {})", p.profile, show(&p.username)),
            ResolvedAuth::Dpop { .. } => "dpop(bound access token)".into(),
            ResolvedAuth::Wsse { username_token, username, password_type, signature, .. } => {
                let mut parts = Vec::new();
                if *username_token {
                    parts.push(format!("{password_type:?}, user {}", show(username)));
                }
                if signature.is_some() {
                    parts.push("X.509 signature".to_string());
                }
                if parts.is_empty() {
                    parts.push("no UsernameToken".to_string());
                }
                format!("ws-security({})", parts.join(", "))
            }
            ResolvedAuth::JwtSvid { header_name, .. } => format!("jwt_svid({})", show(header_name)),
            ResolvedAuth::Multi(v) => format!("multi[{}]", v.iter().map(|a| a.label_hiding(hidden)).collect::<Vec<_>>().join(", ")),
        }
    }
}

fn set(applied: &mut Applied, name: &str, value: String) {
    applied.set_headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    applied.set_headers.push((name.to_string(), value));
}

const QUERY_COMPONENT: &percent_encoding::AsciiSet =
    &percent_encoding::NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

/// Percent-encode one query name or value: everything except ASCII letters,
/// digits and `-._~`. The engine re-exports this as
/// `prepare::encode_component` and uses it to append [`Applied::append_query`]
/// pairs to the request it sends, so a later multi-auth step signs the query
/// that is actually sent.
pub fn encode_query_component(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, QUERY_COMPONENT).to_string()
}

/// Apply auth for one actual send. Every call produces fresh nonces/proofs.
///
/// A [`ResolvedAuth::Multi`] applies its profiles in order (nested sets are
/// flattened), each against the request as it will be sent after the
/// earlier profiles' changes, so a signature covers the query, headers and
/// body the earlier profiles produced:
///
/// - Cookie API keys accumulate into one `Cookie` header, after the
///   request's own cookies, in profile order. A profile's cookie replaces a
///   cookie of the same name already in the request (as a header API key
///   replaces a header of the same name); two profiles sending the same
///   cookie name are refused.
/// - Two profiles setting the same header (other than cookie API keys
///   sharing `Cookie`), or adding the same query parameter, are refused.
/// - A profile that would change what an earlier signature covers is
///   refused rather than sent with a signature that cannot match: after
///   HMAC, the query, the body and the `Host`, `Date`, `Digest` and
///   `Content-Digest` headers; after DPoP, the `Host` header. Put such a
///   profile before the signing one.
/// - A set holds at most one HMAC profile and one DPoP profile.
/// - A cookie API key's name must be an RFC 6265 token and its value
///   cookie-octets, so it cannot add or change another cookie.
pub fn apply(auth: &ResolvedAuth, req: &SignableRequest, now: Timestamp) -> Result<Applied, AuthError> {
    apply_hiding(auth, req, now, &[])
}

/// [`apply`], with the displayed parameters (a username or API key name)
/// that came from a secret: the label and every refusal show [`REDACTED`]
/// in their place (see [`ResolvedAuth::label_hiding`]). The credential sent
/// is the same.
pub fn apply_hiding(auth: &ResolvedAuth, req: &SignableRequest, now: Timestamp, hidden: &[String]) -> Result<Applied, AuthError> {
    let mut steps = Vec::new();
    flatten(auth, &mut steps);
    let hmac = steps.iter().filter(|s| matches!(s, ResolvedAuth::Hmac(_))).count();
    let dpop = steps.iter().filter(|s| matches!(s, ResolvedAuth::Dpop { .. })).count();
    for (kind, count) in [("HMAC", hmac), ("DPoP", dpop)] {
        if count > 1 {
            return Err(AuthError::Invalid(format!("a multi-auth set can hold one {kind} profile")));
        }
    }
    let mut applied = Applied { label: auth.label_hiding(hidden), hidden: hidden.to_vec(), ..Default::default() };
    let mut effective = std::borrow::Cow::Borrowed(req);
    let mut composed = Composed::default();
    for (i, step) in steps.iter().enumerate() {
        let mut out = Applied::default();
        apply_step(step, &effective, now, &mut out, hidden)?;
        composed.check(step, &out, hidden)?;
        if i + 1 < steps.len() {
            absorb(effective.to_mut(), &out);
        }
        for (n, v) in out.set_headers {
            set(&mut applied, &n, v);
        }
        applied.append_query.extend(out.append_query);
        if out.body.is_some() {
            applied.body = out.body;
        }
        applied.secrets.extend(out.secrets);
        applied.facts.extend(out.facts);
    }
    Ok(applied)
}

fn flatten<'a>(auth: &'a ResolvedAuth, steps: &mut Vec<&'a ResolvedAuth>) {
    match auth {
        ResolvedAuth::None => {}
        ResolvedAuth::Multi(parts) => parts.iter().for_each(|p| flatten(p, steps)),
        other => steps.push(other),
    }
}

/// Make `req` the request as it will be sent after `step`'s changes, the
/// way the engine applies them.
fn absorb(req: &mut SignableRequest, step: &Applied) {
    for (n, v) in &step.set_headers {
        req.headers.retain(|(h, _)| !h.eq_ignore_ascii_case(n));
        req.headers.push((n.clone(), v.clone()));
        if n.eq_ignore_ascii_case("host") {
            req.authority = v.clone();
        }
    }
    for (k, v) in &step.append_query {
        let pair = format!("{}={}", encode_query_component(k), encode_query_component(v));
        req.raw_query = if req.raw_query.is_empty() { pair } else { format!("{}&{pair}", req.raw_query) };
    }
    if let Some(b) = &step.body {
        req.body = b.clone();
    }
}

/// What a request signature covers besides the method, scheme and path
/// (which no auth profile changes).
struct Signature {
    label: String,
    query: bool,
    body: bool,
    headers: &'static [&'static str],
}

/// What the profiles applied so far set, for refusing conflicts.
#[derive(Default)]
struct Composed {
    /// Lowercased header name, the profile that set it, and whether it is a
    /// cookie API key's `Cookie` (which later cookie keys extend).
    headers: Vec<(String, String, bool)>,
    cookies: Vec<(String, String)>,
    query: Vec<(String, String)>,
    signatures: Vec<Signature>,
}

impl Composed {
    fn check(&mut self, step: &ResolvedAuth, out: &Applied, hidden: &[String]) -> Result<(), AuthError> {
        let label = step.label_hiding(hidden);
        let cookie_key = match step {
            ResolvedAuth::ApiKey { name, location: KeyLocation::Cookie, .. } => Some(name.as_str()),
            _ => None,
        };
        for sig in &self.signatures {
            let changed = if sig.query && !out.append_query.is_empty() {
                Some("query".to_string())
            } else if sig.body && out.body.is_some() {
                Some("body".to_string())
            } else {
                let signed = |n: &str| sig.headers.iter().any(|h| n.eq_ignore_ascii_case(h));
                out.set_headers.iter().find(|(n, _)| signed(n.as_str())).map(|(n, _)| format!("{} header", shown(n, hidden)))
            };
            if let Some(what) = changed {
                let signer = &sig.label;
                return Err(AuthError::Invalid(format!(
                    "the auth profile {label} would change the {what} after {signer} signed the request, so the signature would not match what is sent; put {label} before {signer} in the multi-auth list"
                )));
            }
        }
        for (n, _) in &out.set_headers {
            let key = n.to_ascii_lowercase();
            let merge = cookie_key.is_some() && key == "cookie";
            if let Some((_, owner, owner_merge)) = self.headers.iter().find(|(h, _, _)| *h == key) {
                if !(merge && *owner_merge) {
                    let n = shown(n, hidden);
                    return Err(AuthError::Invalid(format!(
                        "several auth profiles would each set the {n} header ({owner} and {label}); choose one profile for {n}"
                    )));
                }
            } else {
                self.headers.push((key, label.clone(), merge));
            }
        }
        if let Some(name) = cookie_key {
            if let Some((_, owner)) = self.cookies.iter().find(|(c, _)| c == name) {
                let name = shown(name, hidden);
                return Err(AuthError::Invalid(format!(
                    "several auth profiles would each send the cookie '{name}' ({owner} and {label}); give each cookie credential its own name"
                )));
            }
            self.cookies.push((name.to_string(), label.clone()));
        }
        for (k, _) in &out.append_query {
            if let Some((_, owner)) = self.query.iter().find(|(q, _)| q == k) {
                let k = shown(k, hidden);
                return Err(AuthError::Invalid(format!(
                    "several auth profiles would each add the query parameter '{k}' ({owner} and {label}); give each query credential its own name"
                )));
            }
            self.query.push((k.clone(), label.clone()));
        }
        match step {
            ResolvedAuth::Hmac(_) => {
                self.signatures.push(Signature { label, query: true, body: true, headers: &["host", "date", "digest", "content-digest"] })
            }
            ResolvedAuth::Dpop { .. } => self.signatures.push(Signature { label, query: false, body: false, headers: &["host"] }),
            _ => {}
        }
        Ok(())
    }
}

/// RFC 7230 `tchar`, which an RFC 6265 cookie name is made of.
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// RFC 6265 `cookie-octet`: visible ASCII except `"`, `,`, `;` and `\`.
fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

/// Validate an RFC 6265 cookie API key name (RFC 7230 `tchar`, non-empty).
pub fn validate_cookie_name(name: &str) -> Result<(), AuthError> {
    if name.is_empty() || !name.bytes().all(is_token_char) {
        return Err(AuthError::Invalid(format!(
            "the cookie API key name {name:?} is not a valid cookie name; use letters, digits and !#$%&'*+-.^_`|~ only"
        )));
    }
    Ok(())
}

/// Validate an RFC 6265 cookie API key value (cookie-octets, optionally
/// wrapped in double quotes). Never includes the value in its error message.
pub fn validate_cookie_value(name: &str, value: &str) -> Result<(), AuthError> {
    let inner = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
    if !inner.bytes().all(is_cookie_octet) {
        return Err(AuthError::Invalid(format!(
            "the cookie API key '{name}' has an invalid cookie value (no whitespace, control or non-ASCII characters, \", ; or \\)"
        )));
    }
    Ok(())
}

/// The request's cookies with `name=value` added, replacing any cookie of
/// that name. Every `Cookie` header is read, since the result replaces them all.
/// A name that is not a token or a value that is not cookie-octets (optionally
/// in double quotes) is refused, so a credential cannot add or change another
/// cookie; the message names the cookie, never its value.
fn with_cookie(req: &SignableRequest, name: &str, value: &str, hidden: &[String]) -> Result<String, AuthError> {
    if !name.bytes().all(is_token_char) {
        let name = shown(name, hidden);
        return Err(AuthError::Invalid(format!(
            "the cookie API key name {name:?} is not a valid cookie name; use letters, digits and !#$%&'*+-.^_`|~ only"
        )));
    }
    let inner = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
    if !inner.bytes().all(is_cookie_octet) {
        let name = shown(name, hidden);
        return Err(AuthError::Invalid(format!(
            "the cookie API key '{name}' has an invalid cookie value (no whitespace, control or non-ASCII characters, \", ; or \\)"
        )));
    }
    let added = format!("{name}={value}");
    let mut pairs: Vec<&str> = req
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.split_once('=').map_or(*p, |(n, _)| n).trim() != name)
        .collect();
    pairs.push(&added);
    Ok(pairs.join("; "))
}

fn apply_step(auth: &ResolvedAuth, req: &SignableRequest, now: Timestamp, out: &mut Applied, hidden: &[String]) -> Result<(), AuthError> {
    match auth {
        // `apply` flattens a multi-auth set into its profiles.
        ResolvedAuth::None | ResolvedAuth::Multi(_) => {}
        ResolvedAuth::ApiKey { name, value, location } => {
            if name.trim().is_empty() {
                return Err(AuthError::Invalid("API key name is empty".into()));
            }
            out.secrets.push(value.to_string());
            match location {
                KeyLocation::Header => set(out, name, value.to_string()),
                KeyLocation::Query => out.append_query.push((name.clone(), value.to_string())),
                KeyLocation::Cookie => set(out, "Cookie", with_cookie(req, name, value, hidden)?),
            }
        }
        ResolvedAuth::Basic { username, password } => {
            if username.contains(':') {
                return Err(AuthError::Invalid("Basic auth user names cannot contain ':'".into()));
            }
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{}", password.as_str()));
            out.secrets.push(password.to_string());
            out.secrets.push(token.clone());
            set(out, "Authorization", format!("Basic {token}"));
        }
        ResolvedAuth::Bearer { token, prefix } => {
            out.secrets.push(token.to_string());
            let v = if prefix.is_empty() { token.to_string() } else { format!("{prefix} {}", token.as_str()) };
            set(out, "Authorization", v);
        }
        ResolvedAuth::Jwt { algorithm, signing_key, claims, extra_claims, kid, header_name, prefix } => {
            let token = jwt::sign(*algorithm, signing_key, claims, extra_claims, kid.as_deref(), now)?;
            out.secrets.push(signing_key.to_string());
            out.secrets.push(token.clone());
            let v = if prefix.is_empty() { token } else { format!("{prefix} {token}") };
            set(out, header_name, v);
        }
        ResolvedAuth::OAuth2 { access_token, token_type } => {
            out.secrets.push(access_token.to_string());
            let scheme = if token_type.eq_ignore_ascii_case("bearer") || token_type.is_empty() { "Bearer" } else { token_type.as_str() };
            set(out, "Authorization", format!("{scheme} {}", access_token.as_str()));
        }
        ResolvedAuth::Hmac(p) => {
            let signed = hmac_sig::sign(p, req, now)?;
            out.secrets.push(p.secret.to_string());
            for (n, v) in signed.headers {
                set(out, &n, v);
            }
            out.facts.push(("hmac.nonce".into(), signed.nonce.unwrap_or_default()));
        }
        ResolvedAuth::Dpop { access_token, private_key_pem, dpop_scheme, nonce } => {
            let proof = dpop::proof(
                private_key_pem,
                &req.method,
                &dpop::htu(&req.scheme, &req.authority, &req.raw_path)?,
                Some(access_token),
                nonce.as_deref(),
                now,
            )?;
            out.secrets.push(access_token.to_string());
            out.secrets.push(private_key_pem.to_string());
            set(out, "Authorization", format!("{} {}", if *dpop_scheme { "DPoP" } else { "Bearer" }, access_token.as_str()));
            set(out, "DPoP", proof.jwt.clone());
            out.facts.push(("dpop.jti".into(), proof.jti));
            out.facts.push(("dpop.jkt".into(), proof.jkt));
            out.facts.push(("dpop.htu".into(), proof.htu));
        }
        ResolvedAuth::Wsse { username_token, username, password, password_type, timestamp_ttl_secs, saml_assertion, signature } => {
            let identity = match signature {
                Some(s) => {
                    // Registered before the key is read, so even a refusal
                    // that echoed part of it could be redacted.
                    out.secrets.push(s.private_key_pem.to_string());
                    out.secrets.extend(s.source_secrets.iter().map(|v| v.to_string()));
                    Some(xmldsig::SigningIdentity::from_pem(&s.cert_chain_pem, &s.private_key_pem, s.algorithm)?)
                }
                None => None,
            };
            let spec = wsse::HeaderSpec {
                username_token: username_token.then_some((username.as_str(), password.as_str(), *password_type)),
                timestamp_ttl_secs: *timestamp_ttl_secs,
                saml: saml_assertion.as_deref().map(|s| s.as_str()),
                signature: match (&identity, signature) {
                    (Some(identity), Some(s)) => Some(wsse::SignatureSpec { identity, inclusive_prefixes: &s.inclusive_prefixes }),
                    _ => None,
                },
            };
            let inserted = wsse::insert(&req.body, &spec, now)?;
            if *username_token {
                out.secrets.push(password.to_string());
                // A PasswordDigest and its Nonce authenticate on their own (they
                // can be replayed where the service keeps no nonce cache).
                out.secrets.extend(inserted.token_secrets);
                // A PasswordText password is sent XML-escaped.
                let escaped = wsse::xml_escape(password);
                if escaped != password.as_str() {
                    out.secrets.push(escaped);
                }
            }
            // The SAML assertion is a credential too: it is embedded
            // verbatim, trimmed, so both forms are redacted.
            if let Some(assertion) = saml_assertion {
                out.secrets.push(assertion.to_string());
                let trimmed = assertion.trim();
                if trimmed != assertion.as_str() {
                    out.secrets.push(trimmed.to_string());
                }
                let escaped = wsse::xml_escape(trimmed);
                if escaped != trimmed {
                    out.secrets.push(escaped);
                }
            }
            if let Some(signed) = inserted.signed {
                out.facts.push(("wsse.signature.algorithm".into(), signed.algorithm.into()));
                out.facts.push(("wsse.signature.references".into(), signed.references.join(" ")));
                out.facts.push(("wsse.signature.certificate_sha256".into(), signed.certificate_sha256));
            }
            out.body = Some(inserted.body);
        }
        ResolvedAuth::JwtSvid { token, header_name, prefix } => {
            if token.is_empty() {
                return Err(AuthError::Invalid("no JWT-SVID is available for this request".into()));
            }
            out.secrets.push(token.to_string());
            let v = if prefix.is_empty() { token.to_string() } else { format!("{prefix} {}", token.as_str()) };
            set(out, header_name, v);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hidden username or key name is shown as the redaction marker in the
    /// label and in a multi-auth refusal, whatever its length; the
    /// credential applied is the same.
    #[test]
    fn hidden_parameters_are_masked_in_labels_and_refusals() {
        let key = |name: &str| ResolvedAuth::ApiKey {
            name: name.into(),
            value: Zeroizing::new("tok-SENSITIVE-unit-key".into()),
            location: KeyLocation::Header,
        };
        let basic = ResolvedAuth::Basic { username: "bo".into(), password: Zeroizing::new("tok-SENSITIVE-unit-pw".into()) };
        let hidden = vec!["bo".to_string()];
        assert_eq!(basic.label_hiding(&hidden), format!("basic(user {REDACTED})"));
        assert_eq!(basic.label_hiding(&[]), "basic(user bo)");
        assert_eq!(basic.label(), "basic(user bo)");
        let req = SignableRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "api.example.test".into(),
            raw_path: "/".into(),
            raw_query: String::new(),
            headers: vec![],
            body: vec![],
        };
        let applied = apply_hiding(&basic, &req, Timestamp::now(), &hidden).unwrap();
        assert_eq!(applied.label, format!("basic(user {REDACTED})"));
        assert_eq!(applied.set_headers, apply(&basic, &req, Timestamp::now()).unwrap().set_headers);
        // Two profiles set the header named by the hidden key name.
        let multi = ResolvedAuth::Multi(vec![key("bo"), key("bo")]);
        let AuthError::Invalid(message) = apply_hiding(&multi, &req, Timestamp::now(), &hidden).unwrap_err() else { panic!("not refused") };
        assert!(message.contains(&format!("set the {REDACTED} header (api_key(Header {REDACTED})")), "{message}");
        assert!(!message.contains("bo header") && !message.contains(" bo)"), "{message}");
    }

    #[test]
    fn ws_security_registers_the_saml_assertion_and_the_escaped_password_as_secrets() {
        let assertion = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">audit-only-assertion-3v9k</saml:Assertion>"#;
        let password = "audit-only-pw-<&>-5c1d";
        let auth = ResolvedAuth::Wsse {
            username_token: true,
            username: "alice".into(),
            password: Zeroizing::new(password.into()),
            password_type: WssePasswordType::PasswordText,
            timestamp_ttl_secs: None,
            saml_assertion: Some(Zeroizing::new(format!("\n  {assertion}\n"))),
            signature: None,
        };
        let envelope = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>"#;
        let req = SignableRequest {
            method: "POST".into(),
            scheme: "https".into(),
            authority: "soap.example.test".into(),
            raw_path: "/ws".into(),
            raw_query: String::new(),
            headers: vec![],
            body: envelope.as_bytes().to_vec(),
        };
        let applied = apply(&auth, &req, Timestamp::now()).unwrap();
        let body = String::from_utf8(applied.body.clone().expect("a WS-Security body")).unwrap();
        // What is sent: the trimmed assertion and the escaped password.
        let escaped = wsse::xml_escape(password);
        assert!(body.contains(assertion), "the assertion is not embedded as it is sent");
        assert!(body.contains(&escaped), "the password is not sent XML-escaped");
        let escaped_assertion = wsse::xml_escape(assertion);
        for (what, form) in [
            ("trimmed assertion", assertion),
            ("XML-escaped assertion", escaped_assertion.as_str()),
            ("escaped password", escaped.as_str()),
            ("password", password),
        ] {
            assert!(applied.secrets.iter().any(|s| s == form), "the {what} is not registered for redaction");
        }
        // Every secret sent in the body is covered by one registered form.
        assert!(!applied.secrets.iter().fold(body, |b, s| b.replace(s.as_str(), "")).contains("audit-only"), "a secret is not registered");
        // Without an assertion, nothing more than the password forms.
        let auth = ResolvedAuth::Wsse {
            username_token: true,
            username: "alice".into(),
            password: Zeroizing::new("plain-password".into()),
            password_type: WssePasswordType::PasswordDigest,
            timestamp_ttl_secs: Some(300),
            saml_assertion: None,
            signature: None,
        };
        let applied = apply(&auth, &req, Timestamp::now()).unwrap();
        let body = String::from_utf8(applied.body.expect("a WS-Security body")).unwrap();
        let secrets = applied.secrets;
        assert_eq!(secrets.len(), 3, "the password, the digest and the nonce are registered, nothing more");
        assert_eq!(secrets[0], "plain-password");
        // The digest and nonce sent are registered: once they are redacted, the UsernameToken holds no credential.
        let redacted = secrets.iter().fold(body, |b, s| b.replace(s.as_str(), "‹redacted›"));
        assert!(redacted.contains("#PasswordDigest\">‹redacted›</wsse:Password>"), "the digest is not registered: {redacted}");
        assert!(redacted.contains("#Base64Binary\">‹redacted›</wsse:Nonce>"), "the nonce is not registered: {redacted}");
    }

    #[test]
    fn query_components_encode_everything_but_unreserved_ascii() {
        let corpus = [
            ("aZ09-_.~", "aZ09-_.~"),
            (" ", "%20"),
            ("+", "%2B"),
            ("*", "%2A"),
            ("%", "%25"),
            ("/", "%2F"),
            ("a=b&c", "a%3Db%26c"),
            ("?#[]@!$'(),;:", "%3F%23%5B%5D%40%21%24%27%28%29%2C%3B%3A"),
            ("é", "%C3%A9"),
            ("日本", "%E6%97%A5%E6%9C%AC"),
            ("\u{1F600}", "%F0%9F%98%80"),
            ("\t\n\u{7f}", "%09%0A%7F"),
            ("", ""),
        ];
        for (raw, encoded) in corpus {
            assert_eq!(encode_query_component(raw), encoded, "{raw:?}");
        }
    }
}
