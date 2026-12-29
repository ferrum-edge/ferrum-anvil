//! Token-endpoint HTTP for OAuth acquisition, using the same instrumented
//! transport and the workspace's trust and proxy settings (never a separate
//! client), plus the engine half of the interactive authorization-code + PKCE
//! flow: resolving the profile in effect, redeeming a code through this
//! transport and caching the token under the key the engine sends with.
//!
//! Every acquisition is bound to the execution's cancellation token and to
//! the token-cache generation it started in: a canceled execution stops
//! waiting at once (a client-credentials request is abandoned; a refresh
//! finishes on the token cache's own task so a rotated refresh token is not
//! lost), and a token that arrives after a lock, a sign-out or a newer
//! sign-in is discarded rather than cached or sent.

use crate::context::{ExecutionContext, resolve_sensitive};
use crate::prepare;
use crate::vars::Resolver;
use crate::{Engine, SensitiveEpoch};
use anvil_auth::AuthError;
use anvil_auth::oauth::{BoxFut, CachedToken, Generation, OAuthResolved, TokenHttp, TokenKey};
use anvil_domain::Timestamp;
use anvil_domain::auth::{OAuth2Config, OAuthClientAuth, OAuthGrant};
use anvil_domain::execution::{AttemptReason, FailureKind, Phase, TransportFailure};
use anvil_domain::settings::{EffectiveSettings, HttpVersionPolicy};
use anvil_transport::dns::{DnsConfig, is_literal_loopback};
use anvil_transport::http::HttpPlan;
use anvil_transport::recorder::EventCtx;
use base64::Engine as _;
use bytes::Bytes;
use serde::Serialize;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Token requests over the engine transport, planned with the request's TLS
/// profile, proxy, DNS and timeouts. Each request future owns what it needs,
/// so it can outlive the caller (see [`TokenHttp::post_form`]); a caller
/// stops a request by dropping it.
pub struct EngineTokenHttp<'a> {
    pub engine: &'a Engine,
    pub ctx: &'a ExecutionContext,
    pub settings: &'a EffectiveSettings,
    /// The engine's epoch when the execution (or sign-in) started: TLS
    /// material and connections of a token request it plans after a lock
    /// are not kept.
    pub epoch: SensitiveEpoch,
}

impl EngineTokenHttp<'_> {
    fn plan(&self, url: &str, form: Vec<(String, String)>, basic: Option<(String, String)>) -> Result<HttpPlan, String> {
        require_token_endpoint_route(url, self.ctx, self.settings, false)?;
        let mut inferred = vec![];
        let t = prepare::parse_target(url, &["https", "http"], &mut inferred).map_err(|e| e.message)?;
        let body: String = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form.iter()).finish();
        let mut headers = vec![
            (http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/x-www-form-urlencoded")),
            (http::header::ACCEPT, http::HeaderValue::from_static("application/json")),
        ];
        if let Some((u, p)) = basic {
            let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", enc(&u), enc(&p)));
            let value = http::HeaderValue::from_str(&format!("Basic {token}")).map_err(|e| e.to_string())?;
            headers.push((http::header::AUTHORIZATION, value));
        }
        let epoch = self.epoch;
        let tls = if t.scheme == "https" {
            let mut inf = vec![];
            Some(crate::http_exec::tls_for(self.engine, epoch, self.ctx, self.settings, &t, &mut inf).map_err(|e| e.message)?.0)
        } else {
            None
        };
        // The token endpoint uses the request's proxy profile (and its
        // NO_PROXY list), exactly like the API request would.
        let proxy = crate::http_exec::proxy_for(self.engine, epoch, self.ctx, self.settings, &t, &mut inferred).map_err(|e| e.message)?;
        if t.scheme == "http" && proxy.is_some() {
            return Err(PROXIED_CLEARTEXT.into());
        }
        Ok(HttpPlan {
            method: http::Method::POST,
            https: t.scheme == "https",
            host: t.host.clone(),
            port: t.port,
            authority: t.authority.clone(),
            request_target: t.request_target(),
            headers,
            body: Bytes::from(body),
            version: HttpVersionPolicy::Auto,
            timeouts: self.settings.timeouts,
            limits: self.settings.limits,
            keepalive: true,
            dns: DnsConfig {
                resolver: self.settings.resolver.clone(),
                overrides: self.settings.dns_overrides.clone(),
                ip_preference: self.settings.ip_preference,
            },
            proxy,
            tls,
            isolation: format!("{}|oauth", self.ctx.isolation),
            display_url: url.to_string(),
            // The token endpoint is another listener: never the request's PROXY header.
            proxy_header: None,
            proxy_header_withheld: None,
            early_data: anvil_transport::http::EarlyDataIntent::Off,
            fence: Some(epoch.transport()),
            body_stop: None,
        })
    }
}

impl TokenHttp for EngineTokenHttp<'_> {
    fn post_form(
        &self,
        url: &str,
        form: Vec<(String, String)>,
        basic: Option<(String, String)>,
    ) -> BoxFut<'static, Result<(u16, Vec<u8>), String>> {
        let plan = self.plan(url, form, basic);
        let transport = self.engine.http.clone();
        Box::pin(async move {
            let plan = plan?;
            // Nothing cancels the request from inside: its caller stops it by
            // dropping this future, and a refresh the token cache finishes on
            // its own task belongs to no single execution.
            let never = CancellationToken::new();
            let mut outs = transport.execute(&plan, 0, AttemptReason::Initial, &EventCtx::none(), &never).await;
            let out = outs.pop().ok_or("no attempt")?;
            match (out.response, out.observation.failure) {
                (Some(r), None) => Ok((r.status, out.body.to_vec())),
                (_, Some(f)) => Err(format!("token endpoint {}: {:?} — {}", plan.authority, f.kind, f.message)),
                (None, None) => Err("token endpoint returned no response".into()),
            }
        })
    }
}

/// Resolve an OAuth 2 profile's templates and secret references. Also returns
/// whether a secret variable is part of the audience, which a browser sign-in
/// would show.
pub(crate) fn resolve_oauth(
    config: &OAuth2Config,
    ctx: &ExecutionContext,
    r: &Resolver,
) -> Result<(OAuthResolved, bool), TransportFailure> {
    let fail = |m: String| TransportFailure::new(Phase::Prepare, FailureKind::AuthPreparationFailed, m).with_field("auth");
    // Expansion errors may quote variable names obtained from vault values.
    // Sanitize at their source, before history, flow observers or IPC see them.
    let resolve = |value: &str, field: &str| {
        r.resolve(value, field).map_err(|mut failure| {
            failure.message = format!("could not resolve {field}; check the vault and active variables");
            failure
        })
    };
    let token_url = resolve_token_endpoint(config, ctx, r)?;
    let (raw_secret, _) = resolve_sensitive(&config.client_secret, ctx.secrets.as_ref())
        .map_err(|_| fail("could not resolve auth.client_secret; check the vault and active variables".into()))?;
    // Only interactive grants visit the authorization endpoint.
    let authorization_url = match config.grant {
        OAuthGrant::ClientCredentials => String::new(),
        OAuthGrant::AuthorizationCodePkce | OAuthGrant::RefreshToken => resolve(&config.authorization_url, "auth.authorization_url")?,
    };
    let client_id = resolve(&config.client_id, "auth.client_id")?;
    let client_secret = Zeroizing::new(resolve(&raw_secret, "auth.client_secret")?);
    let scope = resolve(&config.scope, "auth.scope")?;
    let before = r.secret_substitutions();
    let audience = resolve(&config.audience, "auth.audience")?;
    let secret_audience = r.secret_substitutions() > before;
    let resolved = OAuthResolved {
        grant: config.grant,
        token_url,
        authorization_url,
        client_id,
        client_secret,
        scope,
        audience,
        basic_client_auth: config.client_auth == OAuthClientAuth::BasicHeader,
        token_cache_id: config.token_cache_id,
        refresh_skew_secs: config.refresh_skew_secs as i64,
    };
    Ok((resolved, secret_audience))
}

fn resolve_token_endpoint(config: &OAuth2Config, ctx: &ExecutionContext, r: &Resolver) -> Result<String, TransportFailure> {
    if let Some((template, endpoint)) = r.oauth_endpoint.lock().as_ref()
        && template == &config.token_url
    {
        return Ok(endpoint.clone());
    }
    let endpoint = r.resolve(&config.token_url, "auth.token_url").map_err(|mut failure| {
        failure.message = "could not resolve auth.token_url; check the vault and active variables".into();
        failure
    })?;
    let settings = crate::settings::resolve(&ctx.settings_layers);
    require_token_endpoint_route(&endpoint, ctx, &settings, false)
        .map_err(|message| TransportFailure::new(Phase::Prepare, FailureKind::AuthPreparationFailed, message).with_field("auth"))?;
    *r.oauth_endpoint.lock() = Some((config.token_url.clone(), endpoint.clone()));
    Ok(endpoint)
}

/// Check the effective endpoint, then freeze the complete deferred variable
/// scope before request fields, mixed auth credentials or workload identities
/// are prepared. HTTP and every session entry point use this gate before effects.
/// Acquisition uses the same endpoint expansion, including dynamic helper state.
pub fn validate_oauth_endpoint(ctx: &ExecutionContext, r: &Resolver) -> Result<(), TransportFailure> {
    ctx.secrets
        .validate_context()
        .map_err(|message| TransportFailure::new(Phase::Prepare, FailureKind::AuthPreparationFailed, message).with_field("profile"))?;
    let (_, auth) = ctx.effective_auth();
    let config = auth
        .oauth_profile()
        .map_err(|message| TransportFailure::new(Phase::Prepare, FailureKind::AuthPreparationFailed, message).with_field("auth"))?;
    if let Some(config) = config {
        resolve_token_endpoint(config, ctx, r)?;
    }
    r.materialize_variables()
}

/// A load producer cannot authorize an origin from one sample of a dynamic
/// helper, dataset cell or extracted value. These markers preserve its origin
/// proof while allowing per-run paths and literal-loopback ports.
pub const OAUTH_PER_RUN_VALUE: &str = "anvil-oauth-per-run-value";

/// `input` with each dynamic helper replaced by [`OAUTH_PER_RUN_VALUE`],
/// tokenized as every resolution tokenizes (see [`crate::vars::mask_dynamic`]).
pub fn mask_oauth_dynamic(input: &str) -> String {
    crate::vars::mask_dynamic(input, OAUTH_PER_RUN_VALUE)
}

/// Validate the expanded origin at the producer, before resolving or exporting
/// any credential. The worker checks the actual endpoint again on acquisition.
pub fn validate_worker_oauth_endpoint(ctx: &ExecutionContext, r: &Resolver) -> Result<(), String> {
    let (_, auth) = ctx.effective_auth();
    let Some(config) = auth.oauth_profile().map_err(str::to_string)? else {
        return Ok(());
    };
    let mut endpoint = r
        .resolve(&mask_oauth_dynamic(&config.token_url), "auth.token_url")
        .map_err(|_| "could not resolve auth.token_url; check the vault and active variables".to_string())?;
    let varies = |value: &str| value.contains(OAUTH_PER_RUN_VALUE);
    let origin = prepare::split_origin(&endpoint);
    if varies(origin.scheme) {
        return Err("the OAuth token endpoint scheme depends on per-run values".into());
    }
    let port_varies = varies(origin.authority);
    if port_varies {
        let Some(port) = origin.port.filter(|_| !varies(origin.host)) else {
            return Err("the OAuth token endpoint host depends on per-run values".into());
        };
        let loopback = url::Url::parse(&format!("http://{}/", origin.host)).ok().is_some_and(|url| is_literal_loopback(&url));
        if !loopback || !port.text.replace(OAUTH_PER_RUN_VALUE, "").bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("a per-run OAuth token endpoint port requires a fixed literal-loopback host and digits".into());
        }
        endpoint.replace_range(port.range, "1");
    }
    let settings = crate::settings::resolve(&ctx.settings_layers);
    require_token_endpoint_route(&endpoint.replace(OAUTH_PER_RUN_VALUE, "1"), ctx, &settings, port_varies)
}

/// The common acquisition boundary, checked before resolving credentials and
/// again before constructing transport headers/body. DNS names (including
/// localhost) cannot opt into cleartext; only a canonical literal loopback can.
pub fn require_secure_token_endpoint(raw: &str) -> Result<(), String> {
    let u = url::Url::parse(raw).map_err(|_| "the OAuth token endpoint is not a valid URL".to_string())?;
    if u.scheme() == "https" || (u.scheme() == "http" && is_literal_loopback(&u)) {
        Ok(())
    } else {
        Err("the OAuth token endpoint requires HTTPS or literal-loopback HTTP".into())
    }
}

const PROXIED_CLEARTEXT: &str =
    "literal-loopback HTTP for the OAuth token endpoint requires a direct connection; use HTTPS or bypass the proxy for it (NO_PROXY)";

/// [`require_secure_token_endpoint`], and literal-loopback HTTP only on a
/// direct connection: a proxy would receive the form and Basic credentials in
/// cleartext and deliver them to its own loopback. Decided from the selected
/// proxy profile and its NO_PROXY list (for every port when `every_port`),
/// before any credential is resolved; a selected profile that no longer exists
/// counts as a proxy.
pub fn require_token_endpoint_route(
    raw: &str,
    ctx: &ExecutionContext,
    settings: &EffectiveSettings,
    every_port: bool,
) -> Result<(), String> {
    require_secure_token_endpoint(raw)?;
    let u = url::Url::parse(raw).map_err(|_| "the OAuth token endpoint is not a valid URL".to_string())?;
    let Some(id) = settings.proxy_profile_id.filter(|_| u.scheme() == "http") else {
        return Ok(());
    };
    let host = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        _ => String::new(),
    };
    let port = u.port_or_known_default().unwrap_or(80);
    let bypassed = ctx.proxy_profiles.iter().find(|p| p.id == id).is_some_and(|p| {
        if every_port {
            anvil_transport::net::no_proxy_matches_every_port(&p.no_proxy, &host)
        } else {
            anvil_transport::net::no_proxy_matches(&p.no_proxy, &host, port)
        }
    });
    if bypassed { Ok(()) } else { Err(PROXIED_CLEARTEXT.into()) }
}

/// Token-cache key: the workspace isolation plus every setting that decides
/// what the token authorizes (issuer, authorization URL of an interactive
/// grant, client and its authentication, grant, audience, scope, token-cache
/// id — which the app sets to the workspace, folder or request that defines
/// the profile). Sends, the interactive sign-in, status and sign-out all use
/// this same key.
pub(crate) fn cache_key(ctx: &ExecutionContext, resolved: &OAuthResolved) -> TokenKey {
    TokenKey::new(&ctx.isolation, resolved)
}

/// Reuse, refresh or acquire the token for `key`; `cancel` ends this
/// caller's wait at once. A client-credentials request is abandoned with it
/// and caches nothing. A refresh keeps running on the token cache's own task
/// (the issuer may already have rotated the refresh token) and its token is
/// cached for the next send, unless a newer sign-in came first; a lock, a
/// delete of the workspace or a sign-out aborts it.
///
/// An execution whose workspace was deleted since its `epoch` was taken
/// (its context built, or it started) neither uses nor fills the workspace's
/// tokens: a client-credentials token is acquired for this send only, and an
/// interactive grant needs a new sign-in. A token cached for a workspace
/// restored with the same id is never sent for the deleted one, and nothing
/// is cached for the deleted one afterwards.
pub(crate) async fn acquire(
    engine: &Engine,
    epoch: SensitiveEpoch,
    ctx: &ExecutionContext,
    settings: &EffectiveSettings,
    key: &TokenKey,
    cfg: &OAuthResolved,
    cancel: &CancellationToken,
) -> Result<CachedToken, AuthError> {
    require_token_endpoint_route(&cfg.token_url, ctx, settings, false).map_err(AuthError::Invalid)?;
    let http = EngineTokenHttp { engine, ctx, settings, epoch };
    // Taken before the jar generation is read: a delete advances the jar
    // generation before it clears the workspace's tokens, so either the
    // delete is seen here or `since` predates its clear and the cache refuses
    // the call.
    let since = engine.tokens.generation(key);
    let uncached = anvil_auth::oauth::TokenCache::new();
    let r = async {
        if workspace_deleted_since(engine, epoch, ctx) {
            uncached.get_or_acquire(key, cfg, &http, Timestamp::now()).await
        } else {
            engine.tokens.get_or_acquire_since(key, since, cfg, &http, Timestamp::now()).await
        }
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(AuthError::Canceled("the execution was canceled while its OAuth token was being acquired".into())),
        r = r => r,
    }
}

/// Whether the workspace of `ctx` was deleted ([`Engine::clear_isolation`])
/// since `epoch` was taken; never for an epoch of no workspace.
fn workspace_deleted_since(engine: &Engine, epoch: SensitiveEpoch, ctx: &ExecutionContext) -> bool {
    epoch.jar.is_some_and(|jar| jar != engine.cookies.generation(&ctx.isolation))
}

/// Typed local failure for a token that could not be obtained before sending.
pub(crate) fn acquisition_failure(cfg: &OAuthResolved, e: AuthError, not_sent: &str) -> TransportFailure {
    match e {
        AuthError::InteractionRequired(m) => {
            TransportFailure::new(Phase::Prepare, FailureKind::OAuthInteractionRequired, format!("{m} {not_sent}")).with_field("auth")
        }
        AuthError::Canceled(m) => {
            TransportFailure::new(Phase::Prepare, FailureKind::Canceled, format!("{m}. {not_sent}")).with_field("auth")
        }
        other => TransportFailure::new(
            Phase::Prepare,
            FailureKind::AuthPreparationFailed,
            format!("OAuth token acquisition from {} failed: {other}. {not_sent}", cfg.token_url),
        )
        .with_field("auth"),
    }
}

/// The OAuth 2 profile in effect for an execution context, resolved for an
/// interactive authorization-code + PKCE sign-in.
pub struct InteractiveOAuth {
    /// Where the auth profile was inherited from (`request`, `folder:<name>`, `workspace`).
    pub scope_label: String,
    pub grant: OAuthGrant,
    pub authorization_endpoint: String,
    pub token_url: String,
    pub client_id: String,
    pub scope: String,
    key: TokenKey,
    resolved: OAuthResolved,
    /// A secret variable is part of the audience.
    secret_audience: bool,
    settings: EffectiveSettings,
}

impl InteractiveOAuth {
    /// The authorization endpoint a browser sign-in opens, with the profile's
    /// audience in its query. An audience that holds a secret variable is
    /// refused there: the URL is shown in the browser and in the sign-in's
    /// events. An endpoint with an audience of its own does not take it.
    pub fn sign_in_endpoint(&self) -> Result<String, TransportFailure> {
        let endpoint = anvil_auth::oauth::endpoint_with_audience(&self.authorization_endpoint, &self.resolved.audience);
        if self.secret_audience && endpoint != self.authorization_endpoint {
            return Err(TransportFailure::new(
                Phase::Prepare,
                FailureKind::AuthPreparationFailed,
                "the audience of the OAuth profile uses a secret variable, and a browser sign-in would show it in the browser's address; use a plain value",
            )
            .with_field("auth.audience"));
        }
        Ok(endpoint)
    }

    /// The engine token-cache key (contains no secret).
    pub fn cache_key(&self) -> &TokenKey {
        &self.key
    }
}

/// Token metadata safe to show and log (never token values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TokenSummary {
    pub token_type: String,
    pub expires_at: Option<Timestamp>,
    pub refresh_token_available: bool,
}

impl TokenSummary {
    fn of(t: &CachedToken) -> Self {
        TokenSummary { token_type: t.token_type.clone(), expires_at: t.expires_at, refresh_token_available: t.refresh_token.is_some() }
    }
}

/// Resolve the effective OAuth profile of `ctx` for an interactive sign-in.
/// Fails (typed, nothing sent) when the effective auth is not OAuth 2, uses
/// the non-interactive client-credentials grant, or has no authorization URL.
pub fn interactive_oauth(ctx: &ExecutionContext) -> Result<InteractiveOAuth, TransportFailure> {
    let fail = |m: &str| TransportFailure::new(Phase::Prepare, FailureKind::AuthPreparationFailed, m).with_field("auth");
    let (scope_label, auth) = ctx.effective_auth();
    let config =
        auth.oauth_profile().map_err(fail)?.ok_or_else(|| fail("the effective auth for this request is not an OAuth 2 profile"))?;
    let r = Resolver::new(ctx.var_layers.clone(), ctx.seed).with_secrets(ctx.secrets.clone());
    resolve_token_endpoint(config, ctx, &r)?;
    r.materialize_variables()?;
    if config.grant == OAuthGrant::ClientCredentials {
        return Err(fail("this OAuth profile uses the client-credentials grant, which needs no browser sign-in"));
    }
    // Resolved once: the endpoint the browser visits is the one in the key.
    let (resolved, secret_audience) = resolve_oauth(config, ctx, &r)?;
    if resolved.authorization_url.trim().is_empty() {
        return Err(fail("the OAuth profile has no authorization URL; set it to the issuer's authorization endpoint")
            .with_field("auth.authorization_url"));
    }
    if resolved.token_url.trim().is_empty() || resolved.client_id.trim().is_empty() {
        return Err(fail("the OAuth profile needs a token URL and a client id"));
    }
    let settings = crate::settings::resolve(&ctx.settings_layers);
    Ok(InteractiveOAuth {
        scope_label,
        grant: resolved.grant,
        authorization_endpoint: resolved.authorization_url.clone(),
        token_url: resolved.token_url.clone(),
        client_id: resolved.client_id.clone(),
        scope: resolved.scope.clone(),
        key: cache_key(ctx, &resolved),
        resolved,
        secret_audience,
        settings,
    })
}

/// The token-cache generation a sign-in starts in. Take it before the
/// browser step and pass it to [`redeem_authorization_code`]: a lock, a
/// delete of the workspace or a sign-out in between then discards the
/// redeemed token.
pub fn sign_in_generation(engine: &Engine, target: &InteractiveOAuth) -> Generation {
    engine.tokens.generation(&target.key)
}

/// Redeem an authorization code at the token endpoint through the engine
/// transport (the request's TLS profile, proxy, DNS and timeouts) and cache
/// the token where [`Engine::execute`] will find it — only if the cache is
/// still in `generation`; otherwise the token is dropped and the call fails
/// with [`AuthError::Canceled`]. Storing it starts a new generation for the
/// profile, so a refresh that began before this sign-in cannot overwrite it.
/// When the workspace of `ctx` was deleted since the context was built
/// ([`ExecutionContext::epoch`]), the code is not redeemed. `cancel` abandons
/// the redemption.
#[allow(clippy::too_many_arguments)]
pub async fn redeem_authorization_code(
    engine: &Engine,
    ctx: &ExecutionContext,
    target: &InteractiveOAuth,
    generation: Generation,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    cancel: &CancellationToken,
) -> Result<TokenSummary, AuthError> {
    ctx.secrets.validate_context().map_err(AuthError::Invalid)?;
    require_token_endpoint_route(&target.resolved.token_url, ctx, &target.settings, false).map_err(AuthError::Invalid)?;
    // `generation` was taken before this check: a delete that is not seen
    // here clears the workspace's tokens after it, and the store is refused.
    if workspace_deleted_since(engine, engine.epoch_for(ctx), ctx) {
        return Err(AuthError::Canceled("the workspace was deleted during this sign-in; the authorization code was not redeemed".into()));
    }
    let http = EngineTokenHttp { engine, ctx, settings: &target.settings, epoch: engine.sensitive_epoch() };
    engine.tokens.requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Err(AuthError::Canceled("the sign-in was canceled while the authorization code was being redeemed".into()));
        }
        r = anvil_auth::oauth::exchange_code(&target.resolved, code, verifier, redirect_uri, &http) => r?,
    };
    let summary = TokenSummary::of(&t);
    if !engine.tokens.store_sign_in(&target.key, generation, t) {
        return Err(AuthError::Canceled(
            "a lock, a workspace delete, a sign-out or another sign-in superseded this sign-in; the redeemed token was discarded".into(),
        ));
    }
    Ok(summary)
}

/// Metadata of the cached token for this profile, if any.
pub fn token_status(engine: &Engine, target: &InteractiveOAuth) -> Option<TokenSummary> {
    engine.tokens.get(&target.key).map(|t| TokenSummary::of(&t))
}

/// Forget the cached token (sign out of the target API in this session).
pub fn forget_token(engine: &Engine, target: &InteractiveOAuth) -> bool {
    engine.tokens.remove(&target.key)
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use crate::vars::{VarEntry, VarLayer};
    use anvil_domain::request::RequestSpec;
    use anvil_domain::secret::SensitiveValue;

    #[test]
    fn endpoint_policy_requires_https_or_canonical_literal_loopback() {
        for url in [
            "https://issuer.example/token",
            "https://10.0.0.1/token",
            "http://127.0.0.1/token",
            "http://127.1/token",
            "http://[::1]/token",
            "http://[::ffff:127.0.0.1]/token",
        ] {
            assert!(require_secure_token_endpoint(url).is_ok(), "{url}");
        }
        for url in [
            "http://issuer.example/token",
            "http://localhost/token",
            "http://localhost./token",
            "http://10.0.0.1/token",
            "http://[::ffff:10.0.0.1]/token",
            "http://[::]/token",
            "ftp://127.0.0.1/token",
        ] {
            assert!(require_secure_token_endpoint(url).is_err(), "{url}");
        }
    }

    #[test]
    fn the_oauth_masker_tokenizes_as_the_shared_masker() {
        for input in [
            "http://127.0.0.1:{{$randomInt}}/token",
            "{{ $randomFrom a|b }}{{plain}}{{ also-plain }}",
            "{{$a}}}}{{$b",
            "{{{{$a}}}}",
            "no references",
            "{{unclosed",
            "",
        ] {
            assert_eq!(mask_oauth_dynamic(input), crate::vars::mask_dynamic(input, OAUTH_PER_RUN_VALUE), "{input}");
        }
        assert_eq!(mask_oauth_dynamic("http://h/{{$uuid}}?{{v}}"), format!("http://h/{OAUTH_PER_RUN_VALUE}?{{{{v}}}}"));
    }

    /// Which part of a load worker's token URL a per-run value may reach:
    /// only the path, query or fragment, or the port after a fixed literal
    /// loopback host. Each refusal comes before any credential is resolved.
    #[test]
    fn a_worker_token_endpoint_varies_only_in_its_path_or_a_literal_loopback_port() {
        let check = |token_url: &str| {
            let mut spec = RequestSpec::http("GET", "https://api.example/");
            spec.auth = anvil_domain::auth::AuthConfig::OAuth2 {
                config: OAuth2Config {
                    grant: OAuthGrant::ClientCredentials,
                    token_url: token_url.into(),
                    client_id: "client".into(),
                    client_secret: SensitiveValue::template("{{credential}}"),
                    authorization_url: String::new(),
                    scope: String::new(),
                    audience: String::new(),
                    client_auth: OAuthClientAuth::RequestBody,
                    token_cache_id: None,
                    refresh_skew_secs: 30,
                },
            };
            let ctx = ExecutionContext::standalone(spec);
            let resolver = Resolver::new(
                vec![VarLayer {
                    label: "test".into(),
                    vars: vec![VarEntry { name: "credential".into(), value: "unused-credential".into(), secret: true, literal: false }],
                }],
                None,
            );
            let result = validate_worker_oauth_endpoint(&ctx, &resolver);
            assert!(resolver.used_secrets.lock().is_empty(), "{token_url}: no credential is resolved");
            result
        };
        for ok in [
            "https://issuer.example/token",
            "https://issuer.example/{{$uuid}}?x={{$randomInt}}#{{$uuid}}",
            "http://127.0.0.1/token/{{$uuid}}",
            "http://127.0.0.1:{{$randomInt}}/token",
            "http://127.0.0.1:80{{$randomInt}}/token",
            "http://127.0.0.1:{{$randomInt}}",
            "http://[::1]:{{$randomInt}}/token",
            "http://[::ffff:127.0.0.1]:{{$randomInt}}/token",
            "https://127.8.9.10:{{$randomInt}}/token",
        ] {
            assert_eq!(check(ok), Ok(()), "{ok}");
        }
        let scheme = "the OAuth token endpoint scheme depends on per-run values";
        let host = "the OAuth token endpoint host depends on per-run values";
        let port = "a per-run OAuth token endpoint port requires a fixed literal-loopback host and digits";
        for (refused, why) in [
            ("{{$randomFrom http|https}}://127.0.0.1/token", scheme),
            ("http{{$uuid}}://127.0.0.1/token", scheme),
            ("http://{{$randomFrom 127.0.0.1|issuer.example}}/token", host),
            ("http://127.0.0.{{$randomInt}}/token", host),
            ("http://127.0.0.1{{$uuid}}:80/token", host),
            ("http://[::1]{{$uuid}}/token", host),
            ("http://[::1{{$uuid}}]:80/token", host),
            ("http://localhost:{{$randomInt}}/token", port),
            ("https://issuer.example:{{$randomInt}}/token", port),
            ("http://10.0.0.1:{{$randomInt}}/token", port),
            ("http://127.0.0.1:{{$randomInt}}x/token", port),
            ("http://127.0.0.1:{{$randomInt}}:1/token", port),
        ] {
            assert_eq!(check(refused), Err(why.to_string()), "{refused}");
        }
        // Past the per-run checks, the endpoint (its port spliced to one
        // valid port) still goes through the route rules.
        assert_eq!(
            check("ftp://127.0.0.1:{{$randomInt}}/token"),
            Err("the OAuth token endpoint requires HTTPS or literal-loopback HTTP".to_string())
        );
    }

    #[test]
    fn all_grants_validate_resolved_url_before_resolving_client_credentials() {
        let ctx = ExecutionContext::standalone(RequestSpec::http("GET", "https://api.example/"));
        for grant in [OAuthGrant::ClientCredentials, OAuthGrant::RefreshToken, OAuthGrant::AuthorizationCodePkce] {
            let config = OAuth2Config {
                grant,
                token_url: "{{endpoint}}".into(),
                client_id: "{{client}}".into(),
                client_secret: SensitiveValue::template("{{credential}}"),
                authorization_url: String::new(),
                scope: String::new(),
                audience: String::new(),
                client_auth: OAuthClientAuth::RequestBody,
                token_cache_id: None,
                refresh_skew_secs: 30,
            };
            let resolver = Resolver::new(
                vec![VarLayer {
                    label: "test".into(),
                    vars: vec![
                        VarEntry { name: "endpoint".into(), value: "http://issuer.example/token".into(), secret: false, literal: false },
                        VarEntry { name: "client".into(), value: "unused-client".into(), secret: true, literal: false },
                        VarEntry { name: "credential".into(), value: "unused-credential".into(), secret: true, literal: false },
                    ],
                }],
                None,
            );
            let error = resolve_oauth(&config, &ctx, &resolver).err().unwrap();
            assert_eq!(error.kind, FailureKind::AuthPreparationFailed);
            assert!(error.message.contains("HTTPS"));
            assert!(resolver.used_secrets.lock().is_empty());
            assert_eq!(resolver.used.lock().len(), 1);
        }
    }

    #[tokio::test]
    async fn common_transport_rejects_forms_and_basic_auth_without_dispatch() {
        let engine = Engine::new();
        let ctx = ExecutionContext::standalone(RequestSpec::http("GET", "https://api.example/"));
        let settings = EffectiveSettings::default();
        let http = EngineTokenHttp { engine: &engine, ctx: &ctx, settings: &settings, epoch: engine.sensitive_epoch() };
        for grant in ["client_credentials", "refresh_token", "authorization_code"] {
            let result = http
                .post_form(
                    "http://localhost/token",
                    vec![("grant_type".into(), grant.into()), ("code_verifier".into(), "unused-verifier".into())],
                    Some(("unused-client".into(), "unused-secret".into())),
                )
                .await;
            assert!(result.unwrap_err().contains("HTTPS"));
        }
        assert_eq!(engine.http.pool.stats().connections, 0);
        assert_eq!(engine.tokens.requests.load(std::sync::atomic::Ordering::Relaxed), 0,);
    }

    #[tokio::test]
    async fn literal_loopback_cleartext_requires_a_direct_route_before_dispatch() {
        let mut ctx = ExecutionContext::standalone(RequestSpec::http("GET", "https://api.example/"));
        let profile = anvil_domain::tls::ProxyProfile {
            id: anvil_domain::Id::new(),
            workspace_id: anvil_domain::Id::new(),
            name: "corp".into(),
            kind: anvil_domain::tls::ProxyKind::Http,
            address: "proxy.example:3128".into(),
            username: None,
            password: None,
            no_proxy: "localhost,127.0.0.1:8443,[::1]".into(),
            tls_profile_id: None,
            hbone: None,
            created_at: anvil_domain::Timestamp::now(),
            updated_at: anvil_domain::Timestamp::now(),
        };
        let id = profile.id;
        ctx.proxy_profiles.push(profile);
        let mut settings = EffectiveSettings::default();
        let route =
            |url: &str, settings: &EffectiveSettings, every_port: bool| require_token_endpoint_route(url, &ctx, settings, every_port);
        assert!(route("http://127.0.0.1:8080/token", &settings, false).is_ok(), "no proxy is selected");
        settings.proxy_profile_id = Some(id);
        for url in ["http://127.0.0.1:8080/token", "http://127.1/token", "http://[::ffff:127.0.0.1]/token"] {
            assert!(route(url, &settings, false).unwrap_err().contains("direct connection"), "{url}");
        }
        assert!(route("http://localhost/token", &settings, false).unwrap_err().contains("HTTPS"), "names never opt in");
        assert!(route("https://issuer.example/token", &settings, false).is_ok(), "TLS protects the proxied hop");
        assert!(route("http://127.0.0.1:8443/token", &settings, false).is_ok(), "NO_PROXY bypasses the proxy");
        assert!(route("http://127.0.0.1:8443/token", &settings, true).is_err(), "a port entry does not cover per-run ports");
        assert!(route("http://[::1]:9/token", &settings, true).is_ok());
        settings.proxy_profile_id = Some(anvil_domain::Id::new());
        assert!(route("http://[::1]/token", &settings, false).is_err(), "a missing profile counts as a proxy");
        // The common transport refuses before any connection or dispatch.
        settings.proxy_profile_id = Some(id);
        let engine = Engine::new();
        let http = EngineTokenHttp { engine: &engine, ctx: &ctx, settings: &settings, epoch: engine.sensitive_epoch() };
        let result = http
            .post_form(
                "http://127.0.0.1:8080/token",
                vec![("grant_type".into(), "client_credentials".into())],
                Some(("unused-client".into(), "unused-secret".into())),
            )
            .await;
        assert!(result.unwrap_err().contains("direct connection"));
        assert_eq!(engine.http.pool.stats().connections, 0);
    }
}
