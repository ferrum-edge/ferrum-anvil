//! HTTP-family execution: one logical request = one or more attempts
//! (redirects, safe retries, DPoP nonce challenge, HTTP/3 → TCP fallback),
//! each with freshly applied auth, followed by diagnosis and record assembly.

use crate::context::{ExecutionContext, resolve_sensitive};
use crate::h3_exec::H3Fallback;
use crate::prepare::{self, PreparedHttp, Target};
use crate::record::{self, Assembly};
use crate::redact::Redactor;
use crate::vars::Resolver;
use crate::{Engine, SensitiveEpoch};
use anvil_auth::{ResolvedAuth, SignableRequest};
use anvil_diagnostics::FerrumTrust;
use anvil_domain::Timestamp;
use anvil_domain::auth::{AuthConfig, XmlSigningIdentity};
use anvil_domain::execution::*;
use anvil_domain::integration::{DiagnosticDetailAccess, IntegrationKind, IntegrationProfile};
use anvil_domain::outcome::RedirectRefusal;
use anvil_domain::secret::REDACTED;
use anvil_domain::settings::{EffectiveSettings, HttpVersionPolicy};
use anvil_transport::connector::ProxyPlan;
use anvil_transport::dns::DnsConfig;
use anvil_transport::http::{AttemptOutput, HttpPlan};
use anvil_transport::recorder::EventCtx;
use anvil_transport::tls::{ClientIdentityMaterial, PreparedTls, TlsSettings};
use bytes::Bytes;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub struct Prepared {
    pub http: PreparedHttp,
    pub auth: ResolvedAuth,
    /// [`ResolvedAuth::label_hiding`] with `auth_hidden`, and the scope the
    /// auth came from.
    pub auth_label: String,
    /// The auth's displayed parameters (a username or API key name) that
    /// took a secret variable: labels and messages hide them.
    pub auth_hidden: Vec<String>,
    pub auth_secrets: Vec<String>,
    pub settings: EffectiveSettings,
    pub tls: Option<Arc<PreparedTls>>,
    pub tls_profile_name: Option<String>,
    pub tls_profile_bindings: Vec<anvil_domain::tls::HostBinding>,
    pub proxy: Option<ProxyPlan>,
    pub trust: FerrumTrust,
    pub require_verified_tls: bool,
    pub oauth_key: Option<(anvil_auth::oauth::TokenKey, anvil_auth::oauth::OAuthResolved)>,
    pub inferred: Vec<String>,
    /// The request's PROXY header (HTTP-family requests), for connections to
    /// the request's own `host:port`.
    pub proxy_header: Option<anvil_transport::proxy_protocol::HeaderPlan>,
    /// The engine's epoch when the execution started: what it prepares or
    /// receives after a lock is not kept.
    pub epoch: SensitiveEpoch,
}

/// Whether a profile's host `pattern` (a name, or `*.suffix` for any name
/// under it) matches `host`, case ignored.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    match p.strip_prefix("*.") {
        Some(suffix) => h.ends_with(&format!(".{suffix}")),
        None => p == h,
    }
}

pub(crate) fn binding_matches(b: &[anvil_domain::tls::HostBinding], t: &Target) -> bool {
    b.is_empty() || b.iter().any(|x| host_matches(&x.host, &t.host) && x.port.map(|p| p == t.port).unwrap_or(true))
}

/// Resolve auth configuration secrets into a [`ResolvedAuth`]. Each
/// displayed parameter (a username or API key name) that took a secret
/// variable joins `hidden`, whole: labels and messages hide it whatever its
/// length, though exact-value redaction ignores a secret shorter than 4
/// characters.
fn resolve_auth(
    engine: &Engine,
    auth: &AuthConfig,
    ctx: &ExecutionContext,
    r: &Resolver,
    oauth_key: &mut Option<(anvil_auth::oauth::TokenKey, anvil_auth::oauth::OAuthResolved)>,
    hidden: &mut Vec<String>,
) -> Result<ResolvedAuth, TransportFailure> {
    let fail = |m: String| TransportFailure::new(Phase::Prepare, FailureKind::AuthPreparationFailed, m).with_field("auth");
    let displayed = |template: &str, field: &str, hidden: &mut Vec<String>| -> Result<String, TransportFailure> {
        let before = r.secret_substitutions();
        let value = r.resolve(template, field)?;
        if r.secret_substitutions() > before && !value.is_empty() && !hidden.contains(&value) {
            hidden.push(value.clone());
        }
        Ok(value)
    };
    let sens = |v: &anvil_domain::secret::SensitiveValue, field: &str| -> Result<Zeroizing<String>, TransportFailure> {
        let (raw, _) = resolve_sensitive(v, ctx.secrets.as_ref())
            .map_err(|_| fail(format!("could not resolve {field}; check the vault and active variables")))?;
        let resolved = r.resolve(&raw, field).map_err(|mut failure| {
            failure.message = format!("could not resolve {field}; check the vault and active variables");
            failure
        })?;
        Ok(Zeroizing::new(resolved))
    };
    Ok(match auth {
        AuthConfig::Inherit | AuthConfig::None => ResolvedAuth::None,
        AuthConfig::ApiKey { name, value, location } => {
            ResolvedAuth::ApiKey { name: displayed(name, "auth.name", hidden)?, value: sens(value, "auth.value")?, location: *location }
        }
        AuthConfig::Basic { username, password } => {
            ResolvedAuth::Basic { username: displayed(username, "auth.username", hidden)?, password: sens(password, "auth.password")? }
        }
        AuthConfig::Bearer { token, prefix } => ResolvedAuth::Bearer { token: sens(token, "auth.token")?, prefix: prefix.clone() },
        AuthConfig::Jwt { algorithm, signing_key, claims, kid, header_name, prefix } => {
            let extra = if claims.extra_json.trim().is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::from_str(&r.resolve(&claims.extra_json, "auth.claims.extra_json")?)
                    .map_err(|e| fail(format!("additional JWT claims are not valid JSON: {e}")))?
            };
            let mut c = claims.clone();
            c.iss = c.iss.map(|v| r.resolve(&v, "auth.claims.iss")).transpose()?;
            c.sub = c.sub.map(|v| r.resolve(&v, "auth.claims.sub")).transpose()?;
            c.aud = c.aud.map(|v| r.resolve(&v, "auth.claims.aud")).transpose()?;
            ResolvedAuth::Jwt {
                algorithm: *algorithm,
                signing_key: sens(signing_key, "auth.signing_key")?,
                claims: c,
                extra_claims: extra,
                kid: kid.clone(),
                header_name: header_name.clone(),
                prefix: prefix.clone(),
            }
        }
        AuthConfig::OAuth2 { config } => {
            let (resolved, _) = crate::oauth_http::resolve_oauth(config, ctx, r)?;
            let key = crate::oauth_http::cache_key(ctx, &resolved);
            let cached = engine.tokens.get(&key);
            *oauth_key = Some((key, resolved));
            match cached {
                Some(t) => ResolvedAuth::OAuth2 { access_token: t.access_token.clone(), token_type: t.token_type.clone() },
                None => ResolvedAuth::OAuth2 { access_token: Zeroizing::new(String::new()), token_type: "Bearer".into() },
            }
        }
        AuthConfig::Hmac { config } => ResolvedAuth::Hmac(anvil_auth::HmacParams {
            profile: config.profile,
            username: displayed(&config.username, "auth.username", hidden)?,
            secret: sens(&config.secret, "auth.secret")?,
            algorithm: config.algorithm,
            digest_header: config.digest_header,
            namespace: r.resolve(&config.namespace, "auth.namespace")?,
        }),
        AuthConfig::Dpop { config } => ResolvedAuth::Dpop {
            access_token: sens(&config.access_token, "auth.access_token")?,
            private_key_pem: sens(&config.private_key_pem, "auth.private_key_pem")?,
            dpop_scheme: config.dpop_scheme,
            nonce: None,
        },
        AuthConfig::Wsse { config } => {
            let signature = match &config.signature {
                None => None,
                Some(sig) => {
                    let inclusive_prefixes = anvil_auth::c14n::parse_prefix_list(&sig.inclusive_prefix_list)
                        .map_err(|e| fail(format!("the WS-Security signature's InclusiveNamespaces PrefixList is invalid: {e}")))?;
                    let (cert_chain_pem, private_key_pem, source_secrets) = match &sig.identity {
                        XmlSigningIdentity::Pem { cert_chain_pem, private_key_pem } => {
                            (cert_chain_pem.clone(), sens(private_key_pem, "auth.signature.private_key_pem")?, Vec::new())
                        }
                        XmlSigningIdentity::Pkcs12 { bundle_b64, password } => {
                            let bundle = sens(bundle_b64, "auth.signature.bundle_b64")?;
                            let pw = sens(password, "auth.signature.password")?;
                            let (chain, key) = crate::pkcs12::decode(&bundle, &pw)
                                .map_err(|m| fail(format!("WS-Security signing key: {m}")).with_field("auth.signature.pkcs12"))?;
                            (chain, key, vec![bundle, pw])
                        }
                    };
                    Some(anvil_auth::WsseSigning {
                        cert_chain_pem,
                        private_key_pem,
                        algorithm: sig.algorithm,
                        inclusive_prefixes,
                        source_secrets,
                    })
                }
            };
            let (username, password) = if config.username_token {
                (displayed(&config.username, "auth.username", hidden)?, sens(&config.password, "auth.password")?)
            } else {
                (String::new(), Zeroizing::new(String::new()))
            };
            ResolvedAuth::Wsse {
                username_token: config.username_token,
                username,
                password,
                password_type: config.password_type,
                timestamp_ttl_secs: config.timestamp_ttl_secs,
                saml_assertion: config.saml_assertion.as_ref().map(|s| sens(s, "auth.saml_assertion")).transpose()?,
                signature,
            }
        }
        AuthConfig::JwtSvid { config } => {
            // The Workload API step (`crate::workload::prepare`) has already
            // fetched and checked the token and put it here as a value; any
            // other source has no token yet, and `apply` refuses to send.
            let token = match &config.source {
                anvil_domain::workload::JwtSvidSource::Value { token } => sens(token, "auth.jwt_svid.token")?,
                _ => Zeroizing::new(String::new()),
            };
            ResolvedAuth::JwtSvid { token, header_name: config.header_name.trim().to_string(), prefix: config.prefix.clone() }
        }
        AuthConfig::Multi { profiles } => {
            let mut v = Vec::new();
            for p in profiles {
                v.push(resolve_auth(engine, p, ctx, r, oauth_key, hidden)?);
            }
            ResolvedAuth::Multi(v)
        }
    })
}

/// Prepared TLS material, the selected profile's name and its host bindings.
pub(crate) type TlsChoice = (Arc<PreparedTls>, Option<String>, Vec<anvil_domain::tls::HostBinding>);

/// Build the TLS settings for a target (profile scoping + host binding),
/// for an execution of `epoch` in `ctx`'s workspace (see
/// [`Engine::prepared_tls`]).
pub(crate) fn tls_for(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    settings: &EffectiveSettings,
    target: &Target,
    inferred: &mut Vec<String>,
) -> Result<TlsChoice, TransportFailure> {
    let profile = settings.tls_profile_id.and_then(|id| ctx.tls_profiles.iter().find(|p| p.id == id));
    let Some(p) = profile else {
        if settings.tls_profile_id.is_some() {
            return Err(TransportFailure::new(Phase::Prepare, FailureKind::TlsProfileInvalid, "the selected TLS profile no longer exists")
                .with_field("settings.tls_profile"));
        }
        let strict = engine.prepared_tls(epoch, &ctx.isolation, "default-strict", &TlsSettings::strict_system())?;
        return Ok((strict, None, vec![]));
    };
    let prepared = prepared_from_profile(engine, epoch, ctx, p, &target.host, target.port, inferred)?;
    Ok((prepared, Some(p.name.clone()), p.bindings.clone()))
}

/// Prepared TLS material for one profile, presenting its client identity only
/// to `host:port` when the profile's bindings allow it.
pub(crate) fn prepared_from_profile(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    p: &anvil_domain::tls::TlsProfile,
    host: &str,
    port: u16,
    inferred: &mut Vec<String>,
) -> Result<Arc<PreparedTls>, TransportFailure> {
    let mut s = TlsSettings {
        verify: p.verify,
        use_system_roots: p.use_system_roots,
        extra_roots_pem: p.extra_roots_pem.clone(),
        client_identity: None,
        min_version: p.min_version,
        server_name_override: p.server_name_override.clone().filter(|n| !n.trim().is_empty()),
        server_spiffe: p.server_spiffe.clone(),
    };
    let bind =
        Target { scheme: "https".into(), host: host.to_string(), port, authority: String::new(), path: "/".into(), query: String::new() };
    if let Some(anvil_domain::tls::ClientIdentity::WorkloadApi { .. }) = &p.client_identity {
        // Fetched and materialized before preparation for every connection
        // that uses this profile over TLS; reaching here means this
        // connection was not one of them.
        inferred.push(format!(
            "client identity of TLS profile '{}' (an X.509-SVID from the SPIFFE Workload API) not presented: it is fetched only for TLS requests and TLS proxies that select the profile",
            p.name
        ));
    } else if let Some(id) = &p.client_identity {
        if binding_matches(&p.bindings, &bind) {
            s.client_identity = Some(match id {
                anvil_domain::tls::ClientIdentity::Pem { cert_chain_pem, private_key_pem } => {
                    let (key, _) = resolve_sensitive(private_key_pem, ctx.secrets.as_ref()).map_err(|_| {
                        TransportFailure::new(
                            Phase::Prepare,
                            FailureKind::ClientIdentityInvalid,
                            "could not resolve the TLS private key; check the vault",
                        )
                        .with_field("tls.client_identity.private_key")
                    })?;
                    ClientIdentityMaterial { cert_chain_pem: cert_chain_pem.clone(), private_key_pem: key }
                }
                anvil_domain::tls::ClientIdentity::Pkcs12 { bundle_b64, password } => {
                    let (b, _) = resolve_sensitive(bundle_b64, ctx.secrets.as_ref()).map_err(|_| {
                        TransportFailure::new(
                            Phase::Prepare,
                            FailureKind::ClientIdentityInvalid,
                            "could not resolve the TLS identity bundle; check the vault",
                        )
                    })?;
                    let (pw, _) = resolve_sensitive(password, ctx.secrets.as_ref()).map_err(|_| {
                        TransportFailure::new(
                            Phase::Prepare,
                            FailureKind::ClientIdentityInvalid,
                            "could not resolve the TLS identity password; check the vault",
                        )
                    })?;
                    crate::pkcs12::to_pem(&b, &pw)?
                }
                anvil_domain::tls::ClientIdentity::WorkloadApi { .. } => unreachable!("handled above"),
            });
        } else {
            inferred.push(format!("client certificate from TLS profile '{}' not presented: {} is not in its host bindings", p.name, host));
        }
    }
    // The material fingerprint keeps a rotated Workload API SVID (or its
    // bundle) from reusing the previous rustls configuration.
    let material: String =
        s.client_identity.iter().map(|c| c.cert_chain_pem.as_str()).chain(s.extra_roots_pem.iter().map(String::as_str)).collect();
    let key = format!(
        "{}|{}|{}|{}",
        p.id,
        p.updated_at.unix_millis(),
        s.client_identity.is_some(),
        anvil_transport::certs::sha256_hex(material.as_bytes())
    );
    engine.prepared_tls(epoch, &ctx.isolation, &key, &s)
}

fn proxy_invalid(msg: impl Into<String>, field: &str) -> TransportFailure {
    TransportFailure::new(Phase::Prepare, FailureKind::ProxyConfigInvalid, msg).with_field(field)
}

/// Headers that are connection-specific in HTTP/2 and never sent on a CONNECT.
const CONNECTION_SPECIFIC: &[&str] = &["host", "connection", "upgrade", "transfer-encoding", "keep-alive", "proxy-connection", "te"];

/// Protocol marker headers on an HBONE `CONNECT`.
const HBONE_MARKERS: &[&str] = &["x-ferrum-mesh-protocol", "x-istio-protocol"];

/// Validated extra headers for an HBONE `CONNECT` (marker, baggage, extras).
/// A `datagram` tunnel (UDP) always carries the marker with the value `udp`,
/// which is what makes the endpoint relay datagrams; the byte-stream marker
/// value is `hbone`, and it is optional.
fn hbone_connect_headers(
    h: &anvil_domain::tls::HboneOptions,
    datagram: bool,
) -> Result<Vec<(http::HeaderName, http::HeaderValue)>, TransportFailure> {
    use anvil_domain::tls::HboneMarker;
    let mut out = Vec::new();
    let mut push = |name: &str, value: &str, field: &str| -> Result<(), TransportFailure> {
        let n = http::HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|_| proxy_invalid(format!("'{name}' is not a valid HBONE CONNECT header name"), field))?;
        if CONNECTION_SPECIFIC.contains(&n.as_str()) {
            return Err(proxy_invalid(format!("'{name}' is a connection-specific header and cannot be sent on an HTTP/2 CONNECT"), field));
        }
        if datagram && field != "proxy.hbone.marker" && HBONE_MARKERS.contains(&n.as_str()) {
            return Err(proxy_invalid(
                format!(
                    "'{name}' is set by Anvil on a UDP tunnel (the marker value udp selects the datagram relay); remove it from the HBONE proxy's extra headers"
                ),
                field,
            ));
        }
        let v = http::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|_| proxy_invalid(format!("the value of HBONE CONNECT header '{name}' is not a valid header value"), field))?;
        out.push((n, v));
        Ok(())
    };
    let value = if datagram { "udp" } else { "hbone" };
    match (h.marker, datagram) {
        (HboneMarker::None, false) => {}
        (HboneMarker::IstioProtocol, _) => push("x-istio-protocol", value, "proxy.hbone.marker")?,
        (HboneMarker::None | HboneMarker::FerrumMeshProtocol, _) => push("x-ferrum-mesh-protocol", value, "proxy.hbone.marker")?,
    }
    if let Some(b) = h.baggage.as_deref().map(str::trim).filter(|b| !b.is_empty()) {
        push("baggage", b, "proxy.hbone.baggage")?;
    }
    for (i, kv) in h.extra_headers.iter().enumerate().filter(|(_, kv)| kv.enabled) {
        push(&kv.name, &kv.value, &format!("proxy.hbone.extra_headers[{i}]"))?;
    }
    Ok(out)
}

/// The `CONNECT` headers of the selected HBONE proxy profile for a UDP
/// datagram tunnel (the `udp` marker, then the profile's baggage and extras).
pub(crate) fn hbone_datagram_connect_headers(
    ctx: &ExecutionContext,
    settings: &EffectiveSettings,
) -> Result<Vec<(http::HeaderName, http::HeaderValue)>, TransportFailure> {
    let opts = settings
        .proxy_profile_id
        .and_then(|id| ctx.proxy_profiles.iter().find(|p| p.id == id))
        .and_then(|p| p.hbone.clone())
        .unwrap_or_default();
    hbone_connect_headers(&opts, true)
}

pub(crate) fn proxy_for(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    settings: &EffectiveSettings,
    target: &Target,
    inferred: &mut Vec<String>,
) -> Result<Option<ProxyPlan>, TransportFailure> {
    use anvil_domain::tls::ProxyKind;
    let Some(pid) = settings.proxy_profile_id else { return Ok(None) };
    let p = ctx
        .proxy_profiles
        .iter()
        .find(|p| p.id == pid)
        .ok_or_else(|| proxy_invalid("the selected proxy profile no longer exists", "settings.proxy"))?;
    if anvil_transport::net::no_proxy_matches(&p.no_proxy, &target.host, target.port) {
        inferred.push(format!("proxy '{}' bypassed for {} (NO_PROXY)", p.name, target.host));
        return Ok(None);
    }
    let (host, port) = anvil_transport::net::parse_proxy_address(&p.address)?;
    let credentials = match (&p.username, &p.password) {
        (Some(u), Some(pw)) => {
            let (v, _) = resolve_sensitive(pw, ctx.secrets.as_ref())
                .map_err(|_| proxy_invalid("could not resolve the proxy password; check the vault", "proxy.password"))?;
            Some((u.clone(), v))
        }
        (Some(u), None) => Some((u.clone(), Zeroizing::new(String::new()))),
        _ => None,
    };
    if p.kind == ProxyKind::Hbone && credentials.is_some() {
        return Err(proxy_invalid(
            "an HBONE endpoint authenticates the client by its SVID (mutual TLS); remove the proxy username/password",
            "proxy.username",
        ));
    }
    let profile_tls = match p.tls_profile_id {
        Some(id) => {
            let tp = ctx.tls_profiles.iter().find(|t| t.id == id).ok_or_else(|| {
                proxy_invalid(format!("the TLS profile selected for proxy '{}' no longer exists", p.name), "proxy.tls_profile")
            })?;
            Some(prepared_from_profile(engine, epoch, ctx, tp, &host, port, inferred)?)
        }
        None => None,
    };
    let tls = match p.kind {
        ProxyKind::Https => Some(match profile_tls {
            Some(t) => t,
            None => Arc::new(anvil_transport::tls::prepare(&TlsSettings::strict_system())?),
        }),
        ProxyKind::Hbone => Some(profile_tls.ok_or_else(|| {
            proxy_invalid(
                format!(
                    "HBONE proxy '{}' has no TLS profile: HBONE is HTTP/2 CONNECT over mutual TLS, so it needs the client SVID and the endpoint's trust bundle; nothing was sent",
                    p.name
                ),
                "proxy.tls_profile",
            )
        })?),
        _ => None,
    };
    let connect_headers = match (&p.kind, &p.hbone) {
        (ProxyKind::Hbone, Some(h)) => hbone_connect_headers(h, false)?,
        _ => vec![],
    };
    Ok(Some(ProxyPlan { kind: p.kind, host, port, credentials, tls, label: format!("{} ({})", p.name, p.address), connect_headers }))
}

pub(crate) fn trust_for(ctx: &ExecutionContext, target: &Target) -> (FerrumTrust, bool) {
    for i in &ctx.integrations {
        let IntegrationKind::FerrumGateway { hosts, compatibility_id, require_verified_tls, .. } = &i.kind;
        if hosts.iter().any(|h| host_matches(&h.host, &target.host) && h.port.map(|p| p == target.port).unwrap_or(true)) {
            return (
                FerrumTrust::Trusted {
                    profile_name: i.name.clone(),
                    compatibility_id: compatibility_id.clone(),
                    channel_authenticated: false,
                },
                *require_verified_tls,
            );
        }
    }
    (FerrumTrust::NotConfigured, false)
}

/// Whether one of a Ferrum gateway profile's frontend hosts matches `target`.
fn profile_matches(i: &IntegrationProfile, target: &Target) -> bool {
    let IntegrationKind::FerrumGateway { hosts, .. } = &i.kind;
    hosts.iter().any(|h| host_matches(&h.host, &target.host) && h.port.map(|p| p == target.port).unwrap_or(true))
}

/// The first Ferrum gateway profile whose frontend hosts match `target`: the
/// one [`trust_for`] takes its trust from.
fn profile_for<'a>(ctx: &'a ExecutionContext, target: &Target) -> Option<&'a IntegrationProfile> {
    ctx.integrations.iter().find(|i| profile_matches(i, target))
}

/// A note naming the Ferrum gateway profiles that also match `target` but are
/// not used (only the first match is), so that one profile (an imported one,
/// say) never shadows another silently.
fn shadowed_profiles(ctx: &ExecutionContext, target: &Target) -> Option<String> {
    let matching: Vec<String> = ctx.integrations.iter().filter(|i| profile_matches(i, target)).map(|i| format!("'{}'", i.name)).collect();
    let (used, ignored) = matching.split_first()?;
    if ignored.is_empty() {
        return None;
    }
    let (at, ignored) = (&target.authority, ignored.join(", "));
    Some(format!("several Ferrum gateway profiles match {at}: {used} is used and {ignored} ignored; remove the profile you do not want"))
}

/// Every diagnostic reference lookup a response to a request sent to
/// `target` may start: those of all the Ferrum gateway profiles `target`
/// matches. Only the first match is used, but which profile is first changes
/// when a profile is saved or deleted, so a judgement that must hold until
/// then counts them all. A lookup sends its profile's credential to its
/// admin URL. A request sent elsewhere never starts one, even when it is
/// redirected to `target`.
pub fn diagnostic_lookups_for<'a>(ctx: &'a ExecutionContext, target: &Target) -> Vec<&'a DiagnosticDetailAccess> {
    ctx.integrations
        .iter()
        .filter(|i| profile_matches(i, target))
        .filter_map(|i| {
            let IntegrationKind::FerrumGateway { detail, .. } = &i.kind;
            detail.as_ref()
        })
        .collect()
}

/// The diagnostic reference lookup a final response from `last` starts for a
/// request first sent to `first`: that of the profile `last` matches, only
/// when `first` matches that same profile. Whoever decides whether a request
/// may start a lookup (the desktop's confirmation of a webview draft) judges
/// it by the request's own destination, so a redirect from an origin no
/// profile covers into a gateway, or from one gateway into another, must not
/// start one there.
pub(crate) fn detail_access_after<'a>(ctx: &'a ExecutionContext, first: &Target, last: &Target) -> Option<&'a DiagnosticDetailAccess> {
    let profile = profile_for(ctx, last)?;
    if !profile_for(ctx, first).is_some_and(|p| std::ptr::eq(p, profile)) {
        return None;
    }
    let IntegrationKind::FerrumGateway { detail, .. } = &profile.kind;
    detail.as_ref()
}

/// The diagnostic reference lookup of the profile that `target` matches, if
/// that profile configures one.
pub(crate) fn detail_access_for<'a>(ctx: &'a ExecutionContext, target: &Target) -> Option<&'a DiagnosticDetailAccess> {
    let IntegrationKind::FerrumGateway { detail, .. } = &profile_for(ctx, target)?.kind;
    detail.as_ref()
}

pub(crate) fn prepare_all(engine: &Engine, ctx: &ExecutionContext, r: &Resolver, allowed: &[&str]) -> Result<Prepared, TransportFailure> {
    prepare_all_at(engine, engine.sensitive_epoch(), ctx, r, allowed)
}

/// [`prepare_all`] for an execution of `epoch`.
pub(crate) fn prepare_all_at(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    r: &Resolver,
    allowed: &[&str],
) -> Result<Prepared, TransportFailure> {
    crate::oauth_http::validate_oauth_endpoint(ctx, r)?;
    let settings = crate::settings::resolve(&ctx.settings_layers);
    let http = prepare::prepare_http_with_redaction_names(
        &ctx.spec,
        r,
        ctx.attachments.as_ref(),
        &settings,
        &ctx.redaction_names,
        ctx.send_anyway,
        allowed,
    )?;
    let mut inferred = http.inferred.clone();
    let (auth_scope, auth_cfg) = ctx.effective_auth();
    auth_cfg
        .oauth_profile()
        .map_err(|message| TransportFailure::new(Phase::Prepare, FailureKind::AuthPreparationFailed, message).with_field("auth"))?;
    let mut oauth_key = None;
    let mut auth_hidden = Vec::new();
    let auth = resolve_auth(engine, &auth_cfg, ctx, r, &mut oauth_key, &mut auth_hidden)?;
    // Every redactor built from the resolver hides them where Anvil writes them.
    {
        let mut hidden = r.hidden_parameters.lock();
        for v in &auth_hidden {
            if !hidden.contains(v) {
                hidden.push(v.clone());
            }
        }
    }
    let shown = auth.label_hiding(&auth_hidden);
    let auth_label = if matches!(auth, ResolvedAuth::None) { "none".into() } else { format!("{shown} (from {auth_scope})") };
    let tls_scheme = matches!(http.target.scheme.as_str(), "https" | "wss" | "grpcs");
    let (tls, tls_name, bindings) = if tls_scheme {
        tls_for(engine, epoch, ctx, &settings, &http.target, &mut inferred).map(|(a, b, c)| (Some(a), b, c))?
    } else {
        (None, None, vec![])
    };
    let proxy = proxy_for(engine, epoch, ctx, &settings, &http.target, &mut inferred)?;
    let proxy_header = crate::proxy_protocol::request_header(&ctx.spec, r, &settings, proxy.as_ref())?;
    if let (Some(spec), Some(_)) = (&ctx.spec.proxy_protocol, &proxy_header) {
        inferred.push(crate::proxy_protocol::request_header_note(spec, &http.target.authority));
    }
    let (trust, require_verified_tls) = trust_for(ctx, &http.target);
    Ok(Prepared {
        http,
        auth,
        auth_label,
        auth_hidden,
        auth_secrets: vec![],
        settings,
        tls,
        tls_profile_name: tls_name,
        tls_profile_bindings: bindings,
        proxy,
        trust,
        require_verified_tls,
        oauth_key,
        inferred,
        proxy_header,
        epoch,
    })
}

/// Whether two targets are the same TCP listener (`host:port`): a PROXY
/// header is configured for the request's own listener only.
fn same_listener(a: &Target, b: &Target) -> bool {
    a.host.eq_ignore_ascii_case(&b.host) && a.port == b.port
}

/// Request headers about the content, which a redirect that drops the content
/// drops too (RFC 9110 §15.4), with the digest fields that replaced `Digest`
/// (RFC 9530) and the obsolete `Content-MD5`. A request without content must
/// not expect `100-continue` either (RFC 9110 §10.1.1). `Content-Type` and
/// `Content-Length` are not sent with an empty body at all.
const CONTENT_HEADERS: [&str; 11] = [
    "content-encoding",
    "content-language",
    "content-location",
    "content-range",
    "content-disposition",
    "content-digest",
    "content-md5",
    "digest",
    "repr-digest",
    "last-modified",
    "expect",
];

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Whether a configured header is a credential of the request's own origin:
/// a known credential name (`Authorization`, `Cookie`, `X-API-Key`, names
/// containing `token`, `secret`, ... or ending in `-key` / `_key`), a header
/// marked sensitive, or a value holding a resolved secret variable. Such
/// headers are not forwarded to another origin unless the redirect policy
/// allows it.
fn carries_credential(name: &str, value: &str, marked: &[String], extra_names: &[String], secrets: &[String]) -> bool {
    crate::redact::is_credential_name(name, extra_names)
        || marked.iter().any(|m| m.eq_ignore_ascii_case(name))
        || secrets.iter().any(|s| !s.is_empty() && (value == s.as_str() || (s.len() >= 4 && value.contains(s.as_str()))))
}

fn invalid_header(msg: String, field: &str) -> TransportFailure {
    TransportFailure::new(Phase::Prepare, FailureKind::InvalidHeader, msg).with_field(field)
}

/// Why a header an auth profile produced is not valid on the wire (a line
/// break pasted with a token, a header name with a space), naming the header,
/// never its value: the value is a credential. `None` when every header is
/// valid.
pub(crate) fn auth_header_problem(applied: &anvil_auth::Applied) -> Option<String> {
    let label = &applied.label;
    for (n, v) in &applied.set_headers {
        // A header name can be an API key name that came from a secret.
        let shown = applied.shown(n);
        if http::HeaderName::from_bytes(n.as_bytes()).is_err() {
            return Some(format!("the auth profile {label} would send a header named {shown:?}, which is not a valid header name"));
        }
        if http::HeaderValue::from_bytes(v.as_bytes()).is_err() {
            return Some(format!(
                "the auth profile {label} produced a value for the {shown} header that is not a valid header value (it holds a line break or control character, for example pasted with the credential)"
            ));
        }
        if n.eq_ignore_ascii_case("host")
            && let Some(why) = prepare::host_problem(v)
        {
            return Some(format!("the auth profile {label} would send a Host header that is not a host with an optional port: {why}"));
        }
    }
    None
}

/// The `Host` (HTTP/1.1) or `:authority` (HTTP/2, HTTP/3) a request is sent
/// with: the first explicit `Host` header wins over the target URL's
/// authority, as the HTTP send path and the HTTP-based sessions (WebSocket,
/// SSE and gRPC, over every HTTP version) build the request. Request
/// signatures cover this value, so the send path, sessions and the preview
/// all use it.
pub(crate) use crate::prepare::request_authority;

/// What an auth profile signs for one send of `method` to `target` with
/// `headers` and `body`.
pub(crate) fn signable_request(method: &str, target: &Target, headers: &[(String, String)], body: &[u8]) -> SignableRequest {
    SignableRequest {
        method: method.to_string(),
        scheme: target.scheme.clone(),
        authority: request_authority(headers, target),
        raw_path: target.path.clone(),
        raw_query: target.query.clone(),
        headers: headers.to_vec(),
        body: body.to_vec(),
    }
}

/// Refuse a header an auth profile produced that is not valid on the wire
/// rather than send the request without it (see [`auth_header_problem`]).
pub(crate) fn check_auth_headers(applied: &anvil_auth::Applied) -> Result<(), TransportFailure> {
    match auth_header_problem(applied) {
        Some(why) => Err(invalid_header(format!("{why}; the request was not sent"), "auth")),
        None => Ok(()),
    }
}

/// The request's final headers for the wire. A header that is not valid on
/// the wire fails the request, naming the header (never its value), rather
/// than being left out of what is sent.
pub(crate) fn wire_headers(headers: &[(String, String)]) -> Result<Vec<(http::HeaderName, http::HeaderValue)>, TransportFailure> {
    let mut out = Vec::with_capacity(headers.len());
    for (n, v) in headers {
        let why = match (http::HeaderName::from_bytes(n.as_bytes()), http::HeaderValue::from_bytes(v.as_bytes())) {
            (Ok(name), Ok(value)) => {
                out.push((name, value));
                continue;
            }
            (Err(_), _) => format!("{n:?} is not a valid header name"),
            (_, Err(_)) => format!("the {n} header value is not a valid header value"),
        };
        return Err(invalid_header(format!("{why}; the request was not sent"), "headers"));
    }
    Ok(out)
}

/// The name of one `name=value` pair of a `Cookie` header.
fn cookie_name(pair: &str) -> &str {
    pair.split_once('=').map_or(pair, |(n, _)| n).trim()
}

/// Add the workspace jar's cookies for `target` (never across workspaces) to
/// the request's `Cookie` header. A stored cookie whose name the request
/// already sends (a configured `Cookie` header or a cookie API key) is left
/// out: the request's own cookie wins, as a cookie API key replaces a
/// configured cookie of the same name. Returns a note for each stored cookie
/// that cannot be sent (its value is not a valid header value).
pub(crate) fn add_jar_cookies(engine: &Engine, isolation: &str, target: &Target, headers: &mut Vec<(String, String)>) -> Vec<String> {
    let limit = crate::cookies::MAX_COOKIE_HEADER_BYTES;
    let (mut notes, mut bytes) = cookie_header_budget(headers);
    let Some(stored) = engine.cookie_header(isolation, target) else { return notes };
    let sent: Vec<String> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .map(|p| cookie_name(p).to_string())
        .filter(|n| !n.is_empty())
        .collect();
    let mut added = String::new();
    for pair in stored.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let name = cookie_name(pair);
        if sent.iter().any(|s| s == name) {
            continue;
        }
        if http::HeaderValue::from_bytes(pair.as_bytes()).is_err() {
            notes.push(format!("stored cookie '{name}' not sent: its value is not a valid header value"));
            continue;
        }
        let size = pair.len() + if bytes == 0 { 0 } else { 2 };
        if bytes + size > limit {
            notes.push("a stored cookie exceeds the 8 KiB request cookie budget".into());
            continue;
        }
        if !added.is_empty() {
            added.push_str("; ");
        }
        added.push_str(pair);
        bytes += size;
    }
    if added.is_empty() {
        return notes;
    }
    match headers.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case("cookie")) {
        Some((_, v)) if v.trim().is_empty() => *v = added,
        Some((_, v)) => {
            // Both allocations are independently bounded by the checked size.
            v.push_str("; ");
            v.push_str(&added);
        }
        None => headers.push(("Cookie".into(), added)),
    }
    notes
}

/// The independent output ceiling also applies when automatic cookies are off.
pub(crate) fn cookie_header_budget(headers: &mut Vec<(String, String)>) -> (Vec<String>, usize) {
    let limit = crate::cookies::MAX_COOKIE_HEADER_BYTES;
    let mut notes = vec![];
    let mut bytes = 0;
    // Cap all final Cookie fields together, including explicitly configured
    // credentials, before adding jar state or allocating a combined value.
    headers.retain(|(name, value)| {
        if !name.eq_ignore_ascii_case("cookie") {
            return true;
        }
        let added = value.len() + if bytes == 0 { 0 } else { 2 };
        if bytes + added > limit {
            notes.push("a Cookie header exceeds the 8 KiB request cookie budget".into());
            false
        } else {
            bytes += added;
            true
        }
    });
    (notes, bytes)
}

/// Whether a request body holds a resolved secret value byte for byte (at
/// least 4 bytes, as for redaction). A backstop only: an encoded body (form
/// fields, re-serialized GraphQL variables) is covered by
/// `PreparedHttp::body_uses_secret`.
fn body_carries_secret(body: &[u8], secrets: &[String]) -> bool {
    secrets.iter().filter(|s| s.len() >= 4).any(|s| body.windows(s.len()).any(|w| w == s.as_bytes()))
}

/// Records why a redirect was not followed; the redirect response stays the
/// final response and nothing is sent to its target. The note goes to the
/// prepared request's notes and, as the reason, to `stopped` (which the
/// record turns into an outcome warning).
fn redirect_refused(
    inferred: &mut Vec<String>,
    stopped: &mut Option<RedirectRefusal>,
    target: &Target,
    refusal: RedirectRefusal,
    why: &str,
) {
    // The target and any preparation error stay in this note; the outcome
    // keeps only the typed cause.
    inferred.push(format!("redirect to {} not followed: {why}", target.authority));
    *stopped = Some(refusal);
}

/// Stores the cookies of a response that another attempt follows (a redirect
/// hop, an authentication challenge or a 425 retry). Extraction reads only the
/// final response, whose cookies are stored once its extractions are known.
fn store_followed_cookies(
    engine: &Engine,
    epoch: SensitiveEpoch,
    prep: &mut Prepared,
    isolation: &str,
    target: &Target,
    response: Option<&ResponseRecord>,
    redactor: &Redactor,
) {
    if prep.settings.cookies
        && let Some(r) = response
        && engine.store_cookies(epoch, isolation, target, r, redactor)
        && !prep.inferred.iter().any(|note| note == crate::SECRET_COOKIE_NAME_NOTE)
    {
        prep.inferred.push(crate::SECRET_COOKIE_NAME_NOTE.into());
    }
}

/// A policy that asks for replay of a non-idempotent method is refused
/// before any traffic: early data can be replayed by anyone on the path.
fn early_data_policy_check(p: &anvil_domain::settings::EarlyDataPolicy) -> Result<(), TransportFailure> {
    match p.invalid_extra_method().filter(|_| p.enabled) {
        None => Ok(()),
        Some(m) => Err(TransportFailure::new(
            Phase::Prepare,
            FailureKind::UnsupportedCombination,
            format!(
                "{m} cannot be sent as 0-RTT early data: early data can be replayed, and only idempotent methods (RFC 9110 §9.2.2: PUT, DELETE, TRACE besides GET, HEAD and OPTIONS) may be listed; nothing was sent"
            ),
        )
        .with_field("settings.early_data.extra_methods")),
    }
}

/// How the early-data opt-in applies to one attempt: off without the opt-in
/// or without TLS; held (resumption only) for a method the policy does not
/// allow and for the retry after `425 Too Early`; otherwise sent as early data
/// when a ticket allows it. The resend after a reused connection was found
/// closed is given the reason of the attempt it repeats.
fn early_intent(
    p: &anvil_domain::settings::EarlyDataPolicy,
    method: &str,
    https: bool,
    reason: &AttemptReason,
) -> anvil_transport::http::EarlyDataIntent {
    use anvil_transport::http::EarlyDataIntent;
    if !p.enabled || !https {
        EarlyDataIntent::Off
    } else if matches!(reason, AttemptReason::TooEarlyRetry) {
        EarlyDataIntent::Hold(EarlyDataNotUsed::RetryAfterTooEarly)
    } else if !p.allows(method) {
        EarlyDataIntent::Hold(EarlyDataNotUsed::MethodNotEligible)
    } else {
        EarlyDataIntent::Send
    }
}

struct AttemptTarget {
    method: String,
    target: Target,
    headers: Vec<(String, String)>,
    body: Bytes,
    with_credentials: bool,
    tls: Option<Arc<PreparedTls>>,
    /// The TLS profile selected for this target, if any.
    tls_profile: Option<String>,
    /// The proxy route for this target (its own NO_PROXY decision).
    proxy: Option<ProxyPlan>,
}

/// The connection side of a hop: what the record's TLS and proxy summary and
/// the Ferrum attribution of its response are decided from.
struct Hop {
    target: Target,
    tls: Option<Arc<PreparedTls>>,
    tls_profile: Option<String>,
    proxy: Option<ProxyPlan>,
}

impl AttemptTarget {
    fn hop(&self) -> Hop {
        Hop { target: self.target.clone(), tls: self.tls.clone(), tls_profile: self.tls_profile.clone(), proxy: self.proxy.clone() }
    }
}

pub async fn execute(engine: &Engine, ctx: &ExecutionContext, events: EventCtx, cancel: CancellationToken) -> crate::ExecutionOutput {
    execute_viewing(engine, ctx, events, cancel, None, None, None).await
}

/// [`execute`], with the checks reading what `view` picks from the response
/// instead of its body (see [`record::BodyView`]). `keep` receives the
/// redactor the record was redacted with, once a request was prepared (an
/// MCP session redacts its notes with its exchanges' redactors). `stop` ends
/// reading a body that already holds what the request needs (see
/// [`anvil_transport::http::BodyStop`]).
#[allow(clippy::collapsible_if)] // the redirect branch reads clearer nested
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_viewing(
    engine: &Engine,
    ctx: &ExecutionContext,
    events: EventCtx,
    cancel: CancellationToken,
    view: Option<record::BodyView<'_>>,
    keep: Option<&parking_lot::Mutex<Option<Redactor>>>,
    stop: Option<anvil_transport::http::BodyStop>,
) -> crate::ExecutionOutput {
    let started_at = Timestamp::now();
    // Taken first, or when the context was built (`ExecutionContext::epoch`):
    // what this execution prepares or receives after a lock (a new epoch) or
    // a delete of its workspace is not kept: its prepared TLS material, its
    // cookies, its connections and its session tickets.
    let epoch = engine.epoch_for(ctx);
    let resolver = Resolver::new(ctx.var_layers.clone(), ctx.seed).with_secrets(ctx.secrets.clone());
    if let Err(failure) = crate::oauth_http::validate_oauth_endpoint(ctx, &resolver) {
        return record::local_failure_with(ctx, &resolver, started_at, failure, None);
    }
    // SPIFFE Workload API identities and JWT-SVIDs, before anything is sent.
    // Canceling the execution abandons a Workload API call in flight.
    let (materialized, workload) = crate::workload::prepare(engine, ctx, &resolver, &cancel).await;
    let materialized = match materialized {
        Ok(m) => m,
        Err(f) => return record::local_failure_with(ctx, &resolver, started_at, f, Some(workload)),
    };
    let workload = (!workload.is_empty()).then_some(workload);
    let ctx = materialized.as_ref().unwrap_or(ctx);
    let prepared = prepare_all_at(engine, epoch, ctx, &resolver, &["https", "http"]);
    let mut prep = match prepared.and_then(|p| early_data_policy_check(&p.settings.early_data).map(|()| p)) {
        Ok(p) => p,
        Err(f) => return record::local_failure_with(ctx, &resolver, started_at, f, workload),
    };
    let mut redactor = Redactor::for_execution(&resolver, &ctx.redaction_names);
    let mut extra_findings: Vec<anvil_diagnostics::Draft> = Vec::new();

    // OAuth: acquire/refresh through the same transport before sending.
    // Interactive grants without a usable token fail here, typed, before the
    // API request exists on the wire. Canceling the execution stops waiting
    // for the token (see `oauth_http::acquire`).
    if let Some((key, cfg)) = &prep.oauth_key {
        match crate::oauth_http::acquire(engine, epoch, ctx, &prep.settings, key, cfg, &cancel).await {
            Ok(t) => {
                replace_oauth(&mut prep.auth, &t);
            }
            Err(e) => {
                let f = crate::oauth_http::acquisition_failure(cfg, e, "The API request was not sent.");
                return record::local_failure_with(ctx, &resolver, started_at, f, workload);
            }
        }
    }
    crate::local_checks::bearer_expiry(&prep.auth, &mut extra_findings);

    let mut attempts: Vec<AttemptObservation> = Vec::new();
    let mut last: Option<AttemptOutput> = None;
    let mut current = AttemptTarget {
        method: prep.http.method.clone(),
        target: prep.http.target.clone(),
        headers: prep.http.headers.clone(),
        body: prep.http.body.clone(),
        with_credentials: true,
        tls: prep.tls.clone(),
        tls_profile: prep.tls_profile_name.clone(),
        proxy: prep.proxy.clone(),
    };
    let destination = anvil_transport::destination::DestinationPolicy::default();
    let original_origin = current.target.origin();
    // The request's own destination: a gateway lookup starts only when it
    // matches the same profile as the origin of the final response.
    let first_target = current.target.clone();
    // The hop behind `last`: its origin decides the Ferrum attribution of the
    // final response, and the record's TLS and proxy summary describe it.
    let mut last_hop = current.hop();
    let mut redirects = 0u8;
    let mut retries = 0u8;
    let mut dpop_challenge_used = false;
    let mut too_early_retried = false;
    // The reason of the attempt that a resend after a reused connection was
    // found closed repeats (at most one per execution).
    let mut resent: Option<AttemptReason> = None;
    // The reason of the HTTP/3 attempt that the TCP fallback repeats.
    let mut fallback_repeats: Option<AttemptReason> = None;
    let mut reason = AttemptReason::Initial;
    let mut credentials_stripped = false;
    let mut redirect_not_followed: Option<RedirectRefusal> = None;
    let mut final_auth_facts: Vec<(String, String)> = vec![];

    loop {
        // ---- per-attempt auth (fresh nonces / proofs / time claims) ----
        let signable = signable_request(&current.method, &current.target, &current.headers, &current.body);
        let mut headers = current.headers.clone();
        let mut query = current.target.query.clone();
        let mut body = current.body.clone();
        if current.with_credentials {
            let applied = anvil_auth::apply_hiding(&prep.auth, &signable, Timestamp::now(), &prep.auth_hidden)
                .map_err(|e| TransportFailure::new(Phase::Prepare, FailureKind::AuthPreparationFailed, e.to_string()).with_field("auth"))
                .and_then(|a| check_auth_headers(&a).map(|()| a));
            match applied {
                Ok(applied) => {
                    for s in &applied.secrets {
                        redactor.add_secret(s);
                    }
                    for (n, v) in applied.set_headers {
                        headers.retain(|(h, _)| !h.eq_ignore_ascii_case(&n));
                        headers.push((n, v));
                    }
                    for (k, v) in applied.append_query {
                        let pair = format!("{}={}", prepare::encode_component(&k), prepare::encode_component(&v));
                        query = if query.is_empty() { pair } else { format!("{query}&{pair}") };
                    }
                    if let Some(b) = applied.body {
                        body = Bytes::from(b);
                    }
                    final_auth_facts = applied.facts;
                }
                Err(f) => {
                    if attempts.is_empty() {
                        return record::local_failure_with(ctx, &resolver, started_at, f, workload);
                    }
                    prep.inferred.push(format!("the follow-up attempt to {} was not sent: {}", current.target.authority, f.message));
                    // A redirect hop that could not be prepared was not
                    // followed: the response is the redirect (#712).
                    if matches!(reason, AttemptReason::Redirect { .. }) {
                        redirect_not_followed = Some(RedirectRefusal::HopNotPrepared);
                    }
                    break;
                }
            }
        }
        // Cookies from the workspace jar (never across workspaces), after
        // the request's own cookies, which win over a stored one.
        let cookie_notes = if prep.settings.cookies {
            add_jar_cookies(engine, &ctx.isolation, &current.target, &mut headers)
        } else {
            cookie_header_budget(&mut headers).0
        };
        for n in cookie_notes {
            if !prep.inferred.contains(&n) {
                prep.inferred.push(n);
            }
        }
        let header_pairs = match wire_headers(&headers) {
            Ok(h) => h,
            Err(f) => {
                if attempts.is_empty() {
                    return record::local_failure_with(ctx, &resolver, started_at, f, workload);
                }
                prep.inferred.push(format!("the follow-up attempt to {} was not sent: {}", current.target.authority, f.message));
                if matches!(reason, AttemptReason::Redirect { .. }) {
                    redirect_not_followed = Some(RedirectRefusal::HopNotPrepared);
                }
                break;
            }
        };
        let target_for_plan = Target { query: query.clone(), ..current.target.clone() };
        let early_reason = match (&reason, &resent, &fallback_repeats) {
            (AttemptReason::ReusedConnectionClosed { .. }, Some(r), _) | (AttemptReason::ProtocolFallback { .. }, _, Some(r)) => r,
            _ => &reason,
        };
        // The TCP fallback after HTTP/3 goes out over TCP (HTTP/2 or HTTP/1.1).
        let fallback_attempt = matches!(reason, AttemptReason::ProtocolFallback { .. });
        let version = if fallback_attempt { HttpVersionPolicy::Auto } else { prep.settings.http_version };
        let display_url = redactor.url(&target_for_plan.url());
        // The PROXY header is configured for the request's own listener: a
        // redirect elsewhere is followed without it, and the attempt says so.
        let (proxy_header, proxy_header_withheld) = match &prep.proxy_header {
            Some(h) if same_listener(&current.target, &prep.http.target) => {
                let r = redactor.clone();
                let redact: anvil_transport::proxy_protocol::SharedRedact = Arc::new(move |s: &str| r.text(s));
                (Some(anvil_transport::proxy_protocol::ConnectionHeader { plan: h.clone(), redact: Some(redact) }), None)
            }
            Some(_) => {
                let why = format!(
                    "not sent: the PROXY header is configured for {} only, and this attempt goes to {}",
                    prep.http.target.authority, current.target.authority
                );
                if !prep.inferred.iter().any(|i| i.starts_with("PROXY header withheld")) {
                    prep.inferred.push(format!("PROXY header withheld on the redirect to {}: {why}", current.target.authority));
                }
                (None, Some(why))
            }
            None => (None, None),
        };
        let plan = HttpPlan {
            method: http::Method::from_bytes(current.method.as_bytes()).unwrap_or(http::Method::GET),
            https: current.target.scheme == "https",
            host: current.target.host.clone(),
            port: current.target.port,
            authority: current.target.authority.clone(),
            request_target: target_for_plan.request_target(),
            headers: header_pairs,
            body: body.clone(),
            version,
            timeouts: prep.settings.timeouts,
            limits: prep.settings.limits,
            keepalive: prep.settings.keepalive,
            dns: DnsConfig {
                resolver: prep.settings.resolver.clone(),
                overrides: prep.settings.dns_overrides.clone(),
                ip_preference: prep.settings.ip_preference,
            },
            proxy: current.proxy.clone(),
            tls: current.tls.clone(),
            isolation: ctx.isolation.clone(),
            display_url,
            proxy_header,
            proxy_header_withheld,
            early_data: early_intent(&prep.settings.early_data, &current.method, current.target.scheme == "https", early_reason),
            fence: Some(epoch.transport()),
            body_stop: stop.clone(),
        };
        let index = attempts.len() as u32;
        if matches!(reason, AttemptReason::ReusedConnectionClosed { .. })
            && let Some(f) = attempts.last_mut().and_then(|a| a.failure.as_mut())
        {
            f.message = format!("{} (sent once more on a new connection as attempt {index}, with its auth applied again)", f.message);
        }
        if fallback_attempt
            && let Some(a) = attempts.last_mut()
            && a.dispatch != DispatchState::NotDispatched
            && let Some(f) = a.failure.as_mut()
        {
            f.message = format!(
                "{} (the {} request may have been received; being idempotent, it was sent over TCP as attempt {index}, signed again)",
                f.message, current.method
            );
        }
        let (outs, closed_under) = match version {
            HttpVersionPolicy::Http3Only | HttpVersionPolicy::Http3WithFallback => {
                let e = engine
                    .h3
                    .execute_attempt_guarded(&plan, index, reason.clone(), &events, &cancel, Some((&destination, redirects > 0)))
                    .await;
                (e.outputs, e.resend_on_new_connection)
            }
            _ => {
                let e = engine
                    .http
                    .execute_attempt_guarded(&plan, index, reason.clone(), &events, &cancel, Some((&destination, redirects > 0)))
                    .await;
                // The TCP fallback gets the transport's resend of a request
                // that never left, not the engine's: its next attempt would
                // go out over HTTP/3 again.
                (e.outputs, e.resend_on_new_connection.filter(|_| !fallback_attempt))
            }
        };
        let mut out_iter = outs.into_iter().peekable();
        let mut out = None;
        while let Some(o) = out_iter.next() {
            if out_iter.peek().is_some() {
                attempts.push(o.observation);
            } else {
                out = Some(o);
            }
        }
        let out = out.expect("transport returns at least one attempt");
        attempts.push(out.observation.clone());
        last_hop = current.hop();

        // ---- redirects ----
        if let Some(resp) = &out.response
            && is_redirect(resp.status)
            && prep.settings.redirects.follow
        {
            if let Some(loc) = resp.header_values("location").first().map(|s| s.to_string()) {
                if redirects >= prep.settings.redirects.max {
                    // A loop, or a chain longer than the limit: the API was
                    // not reached, and the outcome says so (#712).
                    prep.inferred
                        .push(format!("redirect not followed: the limit of {} redirect(s) was reached", prep.settings.redirects.max));
                    redirect_not_followed = Some(RedirectRefusal::LimitReached);
                    last = Some(out);
                    break;
                }
                let base = url::Url::parse(&current.target.url()).ok();
                let joined = base.map(|b| b.join(&loc));
                // A `Location` with another scheme (`ftp:`, `tel:`), or one
                // that is not a URL at all, is never read as a host name
                // (#712).
                if joined.as_ref().is_some_and(|u| !u.as_ref().is_ok_and(|u| matches!(u.scheme(), "http" | "https"))) {
                    prep.inferred.push(format!("redirect not followed: {}", RedirectRefusal::UnfollowableTarget.cause()));
                    redirect_not_followed = Some(RedirectRefusal::UnfollowableTarget);
                    last = Some(out);
                    break;
                }
                let next = joined.and_then(Result::ok).map(|u| u.to_string()).unwrap_or(loc.clone());
                let mut inf = vec![];
                match prepare::parse_target(&next, &["https", "http"], &mut inf) {
                    Ok(t) => {
                        redirects += 1;
                        let status = resp.status;
                        let (method, body) = match status {
                            303 if current.method != "HEAD" => ("GET".to_string(), Bytes::new()),
                            301 | 302 if current.method == "POST" => ("GET".to_string(), Bytes::new()),
                            _ => (current.method.clone(), current.body.clone()),
                        };
                        // Every hop is evaluated for its own target: the
                        // credential policy against the original origin, the
                        // proxy route (NO_PROXY) and TLS policy for the new
                        // host. A hop that cannot be evaluated is not followed.
                        let cross_origin = t.origin() != original_origin;
                        let mut headers = current.headers.clone();
                        headers.retain(|(n, _)| !n.eq_ignore_ascii_case("host"));
                        let session_withheld = cross_origin && headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("mcp-session-id"));
                        // Notes on what a hop withheld are recorded once it is
                        // prepared: a hop refused below sends nothing.
                        let mut withheld_notes = Vec::new();
                        if session_withheld {
                            headers.retain(|(n, _)| !n.eq_ignore_ascii_case("mcp-session-id"));
                            withheld_notes.push(format!("MCP session header withheld on the cross-origin redirect to {}", t.authority));
                        }
                        if body.is_empty() {
                            headers.retain(|(n, _)| !n.eq_ignore_ascii_case("content-type") && !n.eq_ignore_ascii_case("content-length"));
                        }
                        // The headers that describe the content go with it.
                        if method != current.method || body.len() != current.body.len() {
                            headers.retain(|(n, _)| !CONTENT_HEADERS.iter().any(|c| n.eq_ignore_ascii_case(c)));
                        }
                        let mut with_credentials = current.with_credentials;
                        // Recorded once the hop is prepared: a hop refused
                        // below sends nothing, so it strips nothing either.
                        let mut stripped_here = false;
                        if cross_origin && !prep.settings.redirects.forward_credentials_cross_origin {
                            // Configured credential headers (including a manual
                            // `Cookie` header) are removed, and auth (headers,
                            // API-key query parameters and API-key cookies) is
                            // no longer applied. The workspace cookie jar is
                            // separate: it sends the stored cookies that match
                            // the new target under cookie rules. Stripping is
                            // sticky: a later hop back to the original origin
                            // stays without them. The new target's query comes
                            // from `Location` only.
                            let secrets = resolver.used_secrets.lock().clone();
                            // A redirect that resends the body (including
                            // 307/308 and body-retaining 301/302) does not
                            // send it to another origin if it contains a
                            // secret. This refusal is lifted when the policy
                            // allows forwarding credentials cross-origin.
                            if !body.is_empty() && (prep.http.body_uses_secret || body_carries_secret(&body, &secrets)) {
                                let refusal = RedirectRefusal::SecretBody;
                                let why = refusal.why(status, "");
                                redirect_refused(&mut prep.inferred, &mut redirect_not_followed, &t, refusal, &why);
                                last = Some(out);
                                break;
                            }
                            let (marked, names) = (&prep.http.sensitive_headers, &ctx.redaction_names);
                            let mut withheld: Vec<String> = vec![];
                            headers.retain(|(n, v)| {
                                let credential = carries_credential(n, v, marked, names, &secrets);
                                if credential && !withheld.iter().any(|w| w.eq_ignore_ascii_case(n)) {
                                    // A hidden auth parameter (an API key header) whatever its length.
                                    let shown = if redactor.hides_parameter(n) { REDACTED.to_string() } else { redactor.text(n) };
                                    withheld.push(shown);
                                }
                                !credential
                            });
                            if !withheld.is_empty() {
                                let list = withheld.join(", ");
                                withheld_notes.push(format!("credential headers withheld on the redirect to {}: {list}", t.authority));
                            }
                            with_credentials = false;
                            stripped_here = true;
                        }
                        let mut hop_notes = vec![];
                        let proxy = match proxy_for(engine, epoch, ctx, &prep.settings, &t, &mut hop_notes) {
                            Ok(p) => p,
                            Err(f) => {
                                let refusal = RedirectRefusal::ProxyRoute;
                                let why = refusal.why(status, &f.message);
                                redirect_refused(&mut prep.inferred, &mut redirect_not_followed, &t, refusal, &why);
                                last = Some(out);
                                break;
                            }
                        };
                        let (tls, tls_profile) = if t.scheme == "https" {
                            // The redirect target gets its own TLS policy; the
                            // client identity is presented only where bound.
                            let cross_bound = binding_matches(&prep.tls_profile_bindings, &t) && !prep.tls_profile_bindings.is_empty();
                            let prepared = if cross_origin && !cross_bound {
                                let mut strict_ctx = ctx.clone();
                                strict_ctx.tls_profiles.iter_mut().for_each(|p| {
                                    if !binding_matches(&p.bindings, &t) || p.bindings.is_empty() {
                                        p.client_identity = None;
                                    }
                                });
                                tls_for(engine, epoch, &strict_ctx, &prep.settings, &t, &mut hop_notes)
                            } else {
                                tls_for(engine, epoch, ctx, &prep.settings, &t, &mut hop_notes)
                            };
                            match prepared {
                                Ok((tls, name, _)) => (Some(tls), name),
                                Err(f) => {
                                    let refusal = RedirectRefusal::TlsSettings;
                                    let why = refusal.why(status, &f.message);
                                    redirect_refused(&mut prep.inferred, &mut redirect_not_followed, &t, refusal, &why);
                                    last = Some(out);
                                    break;
                                }
                            }
                        } else {
                            (None, None)
                        };
                        credentials_stripped |= stripped_here;
                        prep.inferred.extend(withheld_notes);
                        for n in hop_notes {
                            if !prep.inferred.contains(&n) {
                                prep.inferred.push(n);
                            }
                        }
                        store_followed_cookies(engine, epoch, &mut prep, &ctx.isolation, &current.target, out.response.as_ref(), &redactor);
                        current = AttemptTarget { method, target: t, headers, body, with_credentials, tls, tls_profile, proxy };
                        reason = AttemptReason::Redirect { status };
                        last = Some(out);
                        continue;
                    }
                    Err(_) => {
                        // An `ftp:` or otherwise unusable `Location` (#712).
                        prep.inferred.push(format!("redirect not followed: {}", RedirectRefusal::UnfollowableTarget.cause()));
                        redirect_not_followed = Some(RedirectRefusal::UnfollowableTarget);
                        last = Some(out);
                        break;
                    }
                }
            }
        }

        // ---- DPoP nonce challenge (RFC 9449 §8): one fresh proof ----
        if let Some(resp) = &out.response
            && !dpop_challenge_used
            && matches!(prep.auth, ResolvedAuth::Dpop { .. })
            && (resp.status == 401 || resp.status == 400)
            && let Some(nonce) = resp.header_values("dpop-nonce").first().map(|s| s.to_string())
        {
            dpop_challenge_used = true;
            if let ResolvedAuth::Dpop { nonce: n, .. } = &mut prep.auth {
                *n = Some(nonce);
            }
            store_followed_cookies(engine, epoch, &mut prep, &ctx.isolation, &current.target, out.response.as_ref(), &redactor);
            reason = AttemptReason::AuthChallenge { scheme: "DPoP".into() };
            last = Some(out);
            continue;
        }

        // ---- 425 Too Early (RFC 8470 §5.2): the server did not process the
        // request; one retry after the handshake, never as early data, and
        // only for a request eligible for early data under the opt-in ----
        if let Some(resp) = &out.response
            && resp.status == 425
            && !too_early_retried
            && current.target.scheme == "https"
            && prep.settings.early_data.enabled
            && prep.settings.early_data.allows(&current.method)
        {
            too_early_retried = true;
            store_followed_cookies(engine, epoch, &mut prep, &ctx.isolation, &current.target, out.response.as_ref(), &redactor);
            reason = AttemptReason::TooEarlyRetry;
            last = Some(out);
            continue;
        }

        // ---- a reused connection found closed under the request ----
        // The server closed the pooled connection as the request went out on
        // it (or refused the request on it unprocessed), and the transport
        // did not send it again: it may have been received, with this
        // attempt's per-send auth, and it is idempotent or the server did not
        // process it (HTTP/2 `REFUSED_STREAM` or a stream above a graceful
        // `GOAWAY`, HTTP/3 `H3_REQUEST_REJECTED` or HEADERS cut short by the
        // close). It is signed again (new nonces, proofs and time claims) and
        // sent once more on a new connection, over the same protocol. Not a
        // retry: once per execution, whatever the retry setting, which it
        // does not use up.
        if let Some(after) = closed_under
            && resent.is_none()
            && out.response.is_none()
        {
            resent = Some(std::mem::replace(&mut reason, AttemptReason::ReusedConnectionClosed { after }));
            last = Some(out);
            continue;
        }

        // ---- HTTP/3 → TCP fallback (the automatic policy) ----
        // HTTP/3 failed without a response. The request is sent over TCP as a
        // new attempt, signed again (new nonces, proofs and time claims: the
        // server may have seen the first ones), only when nothing of it was
        // sent over HTTP/3 or its method is idempotent. Not a retry: it does
        // not use the retry setting.
        let failed_without_response = out.response.is_none() && out.observation.failure.is_some();
        let dispatch = out.observation.dispatch;
        match crate::h3_exec::tcp_fallback(version, failed_without_response, dispatch, &current.method, cancel.is_cancelled()) {
            H3Fallback::Tcp => {
                fallback_repeats = Some(std::mem::replace(&mut reason, AttemptReason::ProtocolFallback { from: "h3".into() }));
                last = Some(out);
                continue;
            }
            H3Fallback::NotResent => {
                if let Some(f) = attempts.last_mut().and_then(|a| a.failure.as_mut()) {
                    f.message = format!(
                        "{} (not sent again over TCP: the {} request may have been received over HTTP/3 and is not idempotent)",
                        f.message, current.method
                    );
                }
            }
            H3Fallback::None => {}
        }

        // ---- safe automatic retries (off by default) ----
        if let Some(f) = &out.observation.failure
            && out.response.is_none()
            && retries < prep.settings.retries.max_retries
            && f.kind != FailureKind::Canceled
            && !f.kind.is_local_preparation()
        {
            // Never replay a possibly processed non-idempotent request:
            // retry only when the request provably never left, or when the
            // method is idempotent (repeating it is safe by definition).
            let idempotent = anvil_diagnostics::facts::is_idempotent(&current.method);
            let safe = out.observation.dispatch == DispatchState::NotDispatched || idempotent;
            if safe {
                retries += 1;
                let backoff = prep.settings.retries.backoff_ms.saturating_mul(1u64 << (retries - 1).min(6));
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_millis(backoff)) => {}
                    _ = cancel.cancelled() => { last = Some(out); break; }
                }
                reason = AttemptReason::Retry { after: f.kind };
                last = Some(out);
                continue;
            }
        }
        last = Some(out);
        break;
    }

    let last = last.expect("at least one attempt");
    // Ferrum attribution belongs to the origin that produced the final
    // response: after a redirect it is that target's integration profile (or
    // none) and its TLS requirement, never the original request's.
    let (mut trust, require_verified_tls) = trust_for(ctx, &last_hop.target);
    // Channel authentication for Ferrum trust: verified TLS on the final connection.
    if let FerrumTrust::Trusted { channel_authenticated, .. } = &mut trust {
        let verified = last
            .observation
            .connection
            .as_ref()
            .and_then(|c| c.tls.as_ref())
            .map(|t| matches!(t.verification, TlsVerification::Verified))
            .unwrap_or(false);
        *channel_authenticated = verified;
        if require_verified_tls && !verified {
            // Profile requires verified TLS but the channel was not verified:
            // markers are treated as unverified.
            trust = FerrumTrust::NotConfigured;
        }
    }
    // G01: the gateway's own record of the final response, when the profile
    // its origin matches configures a lookup and the request was sent to that
    // same profile's frontend in the first place. Never for an untrusted
    // destination, never after a redirect from another origin into a
    // gateway, and never from the response header alone.
    let gateway_detail = match (&trust, detail_access_after(ctx, &first_target, &last_hop.target), last.response.as_ref()) {
        (FerrumTrust::Trusted { .. }, Some(access), Some(response)) if !cancel.is_cancelled() => {
            let lookup = crate::gateway_detail::Lookup { engine, epoch, ctx, settings: &prep.settings, resolver: &resolver };
            Some(lookup.run(access, response, &last.observation, &mut redactor, &cancel).await)
        }
        _ => None,
    };
    let mut inferred = prep.inferred.clone();
    // Say why a reference on a gateway's response was not looked up when
    // only the redirect into that gateway stopped it.
    if gateway_detail.is_none()
        && matches!(trust, FerrumTrust::Trusted { .. })
        && detail_access_for(ctx, &last_hop.target).is_some()
        && detail_access_after(ctx, &first_target, &last_hop.target).is_none()
        && last.response.as_ref().is_some_and(|r| {
            !matches!(anvil_diagnostics::gateway_detail::response_ref(r), anvil_diagnostics::gateway_detail::ResponseRef::Absent)
        })
    {
        inferred.push(crate::gateway_detail::REDIRECT_LOOKUP_NOTE.to_string());
    }
    inferred.extend(shadowed_profiles(ctx, &last_hop.target));
    inferred.extend(ctx.notes.iter().cloned());
    let used_secrets = resolver.used_secrets.lock().clone();
    for s in &used_secrets {
        redactor.add_secret(s);
    }
    if let Some(k) = keep {
        *k.lock() = Some(redactor.clone());
    }
    // An automatic HTTP/3 → TCP fallback is reported, never hidden.
    let fallback_from = attempts.iter().find_map(|a| match &a.reason {
        AttemptReason::ProtocolFallback { from } => Some(from.clone()),
        _ => None,
    });
    let final_cookie_response = last.response.clone();
    let isolation = ctx.isolation.clone();
    let store_cookies = prep.settings.cookies;
    let assembly = Assembly {
        ctx,
        started_at,
        prepared_method: prep.http.method.clone(),
        prepared_url: prep.http.target.url(),
        prepared_headers: prep.http.headers.clone(),
        prepared_body: prep.http.body.clone(),
        content_type: prep.http.content_type.clone(),
        auth_label: prep.auth_label.clone(),
        auth_facts: final_auth_facts,
        settings: prep.settings.clone(),
        // The connection that produced the final response (the last hop).
        tls_profile: last_hop.tls_profile.clone(),
        proxy: last_hop.proxy.as_ref().map(|p| p.label.clone()),
        tls_verification_enabled: last_hop.tls.as_ref().map(|t| t.verify).unwrap_or(true),
        inferred,
        lint_bypassed: prep.http.lint_bypassed.clone(),
        attempts,
        last,
        trust,
        credentials_stripped,
        redirect_not_followed,
        protocol_fallback_from: fallback_from,
        redactor: &redactor,
        extra_findings,
        stream: None,
        protocol_status_override: None,
        workload_api: workload,
        body_view: view,
        gateway_detail,
    };
    let mut output = record::assemble_with(assembly, engine.rules.as_deref());
    let mut learned_sensitive = false;
    let mut new_secrets = Vec::new();
    for (name, value, sensitive) in &output.extracted {
        if *sensitive {
            redactor.add_name(name);
            new_secrets.push(value.clone());
            learned_sensitive = true;
        }
    }
    if learned_sensitive {
        redactor.add_secrets(new_secrets);
        if let Some(k) = keep {
            *k.lock() = Some(redactor.clone());
        }
    }
    if store_cookies
        && output.refused_sensitive_extractions.is_empty()
        && !output.extracted.iter().any(|(_, value, sensitive)| *sensitive && value.len() > crate::MAX_SENSITIVE_EXTRACTION_BYTES)
        && let Some(response) = &final_cookie_response
        && engine.store_cookies(epoch, &isolation, &last_hop.target, response, &redactor)
    {
        if !output.record.prepared.inferred.iter().any(|note| note == crate::SECRET_COOKIE_NAME_NOTE) {
            output.record.prepared.inferred.push(crate::SECRET_COOKIE_NAME_NOTE.into());
        }
    }
    output
}

/// Swap a refreshed OAuth token into every OAuth 2.0 part of `a`.
pub(crate) fn replace_oauth(a: &mut ResolvedAuth, t: &anvil_auth::oauth::CachedToken) {
    match a {
        ResolvedAuth::OAuth2 { access_token, token_type } => {
            *access_token = t.access_token.clone();
            *token_type = t.token_type.clone();
        }
        ResolvedAuth::Multi(v) => v.iter_mut().for_each(|x| replace_oauth(x, t)),
        _ => {}
    }
}
