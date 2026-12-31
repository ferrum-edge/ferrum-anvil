//! Ferrum-specific rules. Current public markers are coarse and, per the
//! v0.9.5, v0.9.7, v0.9.8, v0.9.9 and v0.9.10 audits, can be influenced by others than the
//! gateway core (the gateway stamps `backend_error` onto a backend's own 5xx;
//! a backend could author `X-Gateway-Upstream-Status` before 0.9.8, and a
//! plugin rejection still can). Rules therefore:
//! * treat markers from untrusted destinations as "Ferrum-like" only;
//! * never map a coarse token to a single precise cause;
//! * report conflicting / unknown / missing markers explicitly;
//! * use the catalog of the trusted profile's own compatibility id — never
//!   another release's — and report a missing catalog instead of matching;
//! * use catalog signature matches as "consistent with", listing every
//!   outcome that shares the same public signal.

use super::Ctx;
use crate::facts::FerrumTrust;
use crate::ferrum::{self, FerrumCatalog, JsonRpcSignal, MatchStrength, Signal};
use crate::{Draft, warn};
use anvil_domain::diagnostics::{Confidence, EvidenceSource as E, Owner, Remediation, Severity, SourceScope};
use anvil_domain::outcome::{OutcomeWarning, WarningCode};

const MARKER: &str = "x-gateway-error";
const UPSTREAM_STATUS: &str = "x-gateway-upstream-status";
/// Most characters of one marker value a finding quotes.
const MAX_SHOWN_MARKER_CHARS: usize = 80;

fn scope_for_family(f: &str) -> SourceScope {
    match f {
        "upstream_network" => SourceScope::GatewayToUpstream,
        "streaming" => SourceScope::ResponseDelivery,
        "frontend_tls" | "frontend_parse" | "l4" => SourceScope::ClientToPeer,
        "protocol" => SourceScope::GatewayAdmission,
        _ => SourceScope::GatewayAdmission,
    }
}

/// The owner a catalog outcome names, spelled as the contract's [`Owner`]
/// (`catalog_drift.rs` requires that spelling); anything else is `Unknown`.
fn owner_from(s: &str) -> Owner {
    match s {
        "caller" => Owner::Caller,
        "gateway_operator" => Owner::GatewayOperator,
        "api_owner" => Owner::ApiOwner,
        "network_administrator" => Owner::NetworkAdministrator,
        "identity_provider" => Owner::IdentityProvider,
        _ => Owner::Unknown,
    }
}

fn token_scope(t: &str) -> SourceScope {
    match t {
        "connection_failure" | "backend_timeout" => SourceScope::GatewayToUpstream,
        // 0.9.8 to 0.9.10: the route's total deadline expired before any backend held
        // the attempt, a gateway-side deadline decision.
        "request_timeout" => SourceScope::GatewayAdmission,
        // On 0.9.5 to 0.9.10 `backend_error` is stamped on the application's own 5xx
        // (upstream application), on failed upstream exchanges (gateway to
        // upstream) and on gateway-local refusals such as retained-buffer
        // capacity or response-phase policy rejections (live: UP-015,
        // GW-020 content guard). The token alone does not identify the leg.
        "backend_error" => SourceScope::Unknown,
        // From 0.9.17: the hop-limit 508, refused before routing.
        "circuit_breaker_open" | "overload" | "config_stale" | "concurrency_limit" | "loop_detected" => SourceScope::GatewayAdmission,
        _ => SourceScope::Unknown,
    }
}

fn token_owner(t: &str) -> Owner {
    match t {
        // Application 5xx belongs to the API owner, gateway-local refusals to
        // the operator; the token cannot tell them apart.
        "backend_error" => Owner::Unknown,
        // A slow client upload is the caller's, gateway processing and the
        // route's budget the operator's; the token cannot tell them apart.
        "request_timeout" => Owner::Unknown,
        "connection_failure" | "backend_timeout" | "circuit_breaker_open" | "overload" | "config_stale" | "concurrency_limit" => {
            Owner::GatewayOperator
        }
        // A routing loop between gateways (the hop-limit 508, from 0.9.17).
        "loop_detected" => Owner::GatewayOperator,
        _ => Owner::Unknown,
    }
}

/// What the rules know about the trusted profile's gateway release.
enum Basis {
    /// The embedded, source-audited catalog of the profile's compatibility id.
    Catalog(&'static FerrumCatalog),
    /// No catalog for this compatibility id: only the vocabulary and coarse
    /// token meaning shared by every audited release apply.
    Uncatalogued { compat: String },
}

impl Basis {
    fn is_known_token(&self, t: &str) -> bool {
        match self {
            Basis::Catalog(c) => c.is_known_token(t),
            Basis::Uncatalogued { .. } => ferrum::shared_tokens().iter().any(|k| k == t),
        }
    }

    fn marker_spoofable(&self) -> Option<bool> {
        match self {
            Basis::Catalog(c) => c.marker_spoofable,
            Basis::Uncatalogued { .. } => None,
        }
    }

    /// Wording for the `{basis}` placeholder.
    fn describe(&self) -> String {
        match self {
            Basis::Catalog(c) => format!("compatibility catalog {}", c.compatibility_id),
            Basis::Uncatalogued { compat } => {
                format!("no catalog for {compat}; the vocabulary shared by {}", audited_releases())
            }
        }
    }
}

/// The marker values as a finding quotes them: each value redacted whole
/// before it is split at commas, so a secret is matched in its own case and
/// in one piece, then each part trimmed, without control characters and cut.
/// The lowercased tokens are for matching only.
fn shown_markers(ctx: &Ctx<'_>, values: &[&str]) -> Vec<String> {
    let mut shown: Vec<String> = Vec::new();
    for &v in values {
        let v = ctx.input.redact.map_or_else(|| v.to_string(), |redact| redact(v));
        for part in v.split(',') {
            let p: String = part.trim().chars().filter(|c| !c.is_control()).take(MAX_SHOWN_MARKER_CHARS).collect();
            if !p.is_empty() && !shown.contains(&p) {
                shown.push(p);
            }
        }
    }
    shown
}

fn audited_releases() -> String {
    ferrum::compatibility_ids().collect::<Vec<_>>().join(", ")
}

/// Whether the gateway writes token `t` on a gRPC error (HTTP 200 with a
/// non-zero grpc-status) arriving over `http_version`. Its overload and
/// stale-configuration fences carry `overload` / `config_stale` only on the
/// HTTP/3 frontend (`protocol.grpc.overload_h3`, `protocol.grpc.config_stale_h3`);
/// the HTTP/1.1 and HTTP/2 gRPC refusals carry no marker on every audited
/// release, so such a token there was added by a plugin or an intermediary.
fn grpc_head_carries(t: &str, http_version: &str) -> bool {
    !matches!(t, "overload" | "config_stale") || http_version == "HTTP/3"
}

fn has_error_signal(ctx: &Ctx<'_>, status: u16) -> bool {
    status >= 400
        || matches!(ctx.input.protocol_status, anvil_domain::outcome::ProtocolStatus::Grpc { grpc_status: Some(g), .. } if *g != 0)
}

pub fn rules(ctx: &Ctx<'_>, out: &mut Vec<Draft>, warnings: &mut Vec<OutcomeWarning>) {
    let Some(r) = ctx.input.response else { return };
    let idx = ctx.attempt_index();

    // Collect marker values (repeated headers and comma-joined values).
    let values: Vec<&str> = r.header_values(MARKER).into_iter().chain(r.trailer_values(MARKER)).collect();
    let mut tokens: Vec<String> = Vec::new();
    for v in &values {
        for part in v.split(',') {
            let p = part.trim().to_ascii_lowercase();
            if !p.is_empty() && !tokens.contains(&p) {
                tokens.push(p);
            }
        }
    }
    // What a finding quotes of the values: never the lowercased tokens, which no redactor matches.
    let shown = if tokens.is_empty() { vec![] } else { shown_markers(ctx, &values) };
    let degraded = r.header_values(UPSTREAM_STATUS).iter().any(|v| v.trim().eq_ignore_ascii_case("degraded"));

    let (trusted, channel_auth, profile, compat) = match ctx.input.trust {
        FerrumTrust::Trusted { channel_authenticated, profile_name, compatibility_id } => {
            (true, *channel_authenticated, profile_name.clone(), compatibility_id.trim().to_string())
        }
        FerrumTrust::NotConfigured => (false, false, String::new(), String::new()),
    };

    if !trusted {
        if !tokens.is_empty() || degraded {
            warn(
                warnings,
                WarningCode::UnverifiedFerrumMarker,
                "A Ferrum-like diagnostic header was observed from a destination that is not a trusted Ferrum profile.",
            );
            let mut d = Draft::new(
                "ferrum.marker.unverified",
                "ferrum.marker",
                Confidence::Confirmed,
                SourceScope::Unknown,
                Owner::Caller,
                Severity::Info,
            )
            .var("values", if tokens.is_empty() { "X-Gateway-Upstream-Status: degraded".into() } else { shown.join(", ") });
            for t in &shown {
                d = d.ev_at(E::FerrumMarkerUnverified, "header.x-gateway-error", t.clone(), idx);
            }
            out.push(d);
        }
        return;
    }

    let basis = match ferrum::catalog_for(&compat) {
        Some(c) => Basis::Catalog(c),
        None if compat.is_empty() => Basis::Uncatalogued { compat: "(no compatibility id)".into() },
        None => Basis::Uncatalogued { compat: compat.clone() },
    };
    if let Basis::Uncatalogued { compat } = &basis
        && (!tokens.is_empty() || degraded || has_error_signal(ctx, r.status))
    {
        out.push(
            Draft::new(
                "ferrum.catalog.unavailable",
                "ferrum.catalog",
                Confidence::Unknown,
                SourceScope::Unknown,
                Owner::Caller,
                Severity::Warning,
            )
            .ev(E::Configuration, "integration.compatibility_id", compat.clone())
            .ev(E::Configuration, "catalog.available", audited_releases())
            .var("compat", compat.clone())
            .var("profile", profile.clone())
            .var("available", audited_releases()),
        );
    }

    // Provenance ceiling: markers are only as trustworthy as the channel and
    // the gateway's ownership of the header. Without a catalog the header's
    // ownership is not established, so the ceiling stays at likely.
    let ceiling = if channel_auth && basis.marker_spoofable() == Some(false) { Confidence::Confirmed } else { Confidence::Likely };
    let src = E::FerrumMarkerTrusted;

    if degraded {
        warn(warnings, WarningCode::DegradedRouting, "The gateway reported degraded upstream selection for this request.");
        out.push(
            Draft::new(
                "ferrum.degraded_routing",
                "ferrum.marker",
                Confidence::Likely.min(ceiling),
                SourceScope::GatewayToUpstream,
                Owner::GatewayOperator,
                Severity::Info,
            )
            .ev_at(src, "header.x-gateway-upstream-status", "degraded", idx)
            .var("status", r.status.to_string())
            .var("profile", profile.clone()),
        );
    }

    let token = match tokens.len() {
        0 => None,
        1 => Some(tokens[0].clone()),
        _ => {
            let mut d = Draft::new(
                "ferrum.marker.conflicting",
                "ferrum.marker",
                Confidence::ConflictingEvidence,
                SourceScope::Unknown,
                Owner::GatewayOperator,
                Severity::Warning,
            )
            .var("values", shown.join(", "));
            for t in &shown {
                d = d.ev_at(src, "header.x-gateway-error", t.clone(), idx);
            }
            out.push(d);
            return;
        }
    };

    if let Some(t) = &token
        && !basis.is_known_token(t)
    {
        out.push(
            Draft::new(
                "ferrum.marker.unknown_token",
                "ferrum.marker",
                Confidence::Unknown,
                SourceScope::Unknown,
                Owner::GatewayOperator,
                Severity::Warning,
            )
            .ev_at(src, "header.x-gateway-error", shown.join(", "), idx)
            .var("token", shown.join(", "))
            .var("basis", basis.describe()),
        );
        return;
    }

    // Status/marker consistency. The gateway core writes its tokens only on
    // 5xx HTTP responses, and on gRPC errors: HTTP 200 with a non-zero
    // grpc-status (trailers-only); every audited release derives them the same
    // way (0.9.8 adds request_timeout, also only on a 504), so this holds for
    // all of them. A known token on any other 1xx-4xx response (a gRPC
    // request's 401 JSON refusal, or a grpc-status 0 success included)
    // therefore did not come from the gateway's error classification: a
    // response-header plugin on a rejection path, or an intermediary, added it
    // (live: GW-019 reject-path decoration). Report the conflict instead of the
    // token's meaning, and do not match catalog outcomes against it. The
    // grpc-status is read from the response itself as well, so a plain HTTP
    // request answered in gRPC's shape is judged by that shape.
    let wire_grpc_status = match ctx.input.protocol_status {
        anvil_domain::outcome::ProtocolStatus::Grpc { grpc_status: Some(g), .. } => Some(*g),
        _ => r.header_values("grpc-status").into_iter().chain(r.trailer_values("grpc-status")).find_map(|v| v.trim().parse::<i32>().ok()),
    };
    let grpc_error_head = r.status == 200 && wire_grpc_status.is_some_and(|g| g != 0);
    if let Some(t) = &token
        && r.status < 500
        && !(grpc_error_head && grpc_head_carries(t, &r.http_version))
    {
        out.push(
            Draft::new(
                "ferrum.marker.inconsistent",
                "ferrum.marker",
                Confidence::ConflictingEvidence,
                SourceScope::Unknown,
                Owner::GatewayOperator,
                Severity::Warning,
            )
            .ev_at(src, "header.x-gateway-error", t.clone(), idx)
            .ev_at(E::HttpStatus, "status", r.status.to_string(), idx)
            .var("token", t.clone())
            .var("status", r.status.to_string())
            .var("basis", basis.describe()),
        );
        return;
    }

    if let Some(t) = &token {
        let code = format!("ferrum.token.{t}");
        let conf = Confidence::Confirmed.min(ceiling);
        let mut d = Draft::new(code, "ferrum.marker", conf, token_scope(t), token_owner(t), Severity::Error)
            .ev_at(src, "header.x-gateway-error", t.clone(), idx)
            .ev_at(E::HttpStatus, "status", r.status.to_string(), idx)
            .var("status", r.status.to_string())
            .var("token", t.clone())
            .var("profile", profile.clone());
        if let Basis::Catalog(c) = &basis
            && let Some(n) = c.token_notes.get(t)
        {
            d = with_release_notes(d, n);
        }
        if !channel_auth {
            d = d.not_proven(
                "That this marker was authored by the gateway: the connection to the gateway was not authenticated with verified TLS.",
            );
        }
        out.push(d);
    } else if r.status >= 500 && wire_grpc_status.is_none() {
        // A 5xx without a marker is unexplained whatever the request's
        // protocol; one carrying a grpc-status is explained by that status.
        let mut d = Draft::new(
            "ferrum.marker.absent",
            "ferrum.marker",
            Confidence::Unknown,
            SourceScope::Unknown,
            Owner::Unknown,
            Severity::Warning,
        )
        .ev_at(E::HttpStatus, "status", r.status.to_string(), idx)
        .var("status", r.status.to_string())
        .var("profile", profile.clone());
        if let Basis::Catalog(c) = &basis {
            d = with_release_notes(d, &c.absent_notes);
        }
        out.push(d);
    }

    // ---- catalog signature match ----
    // Only against the profile's own release: without a catalog there is no
    // audited outcome inventory to compare with (reported above).
    let Basis::Catalog(cat) = basis else { return };
    let release = cat.release_label();
    let body_text = String::from_utf8_lossy(ctx.input.body);
    let (grpc_status, grpc_message) = match ctx.input.protocol_status {
        anvil_domain::outcome::ProtocolStatus::Grpc { grpc_status, grpc_message, .. } => (*grpc_status, grpc_message.as_deref()),
        _ => (None, None),
    };
    let matches = cat.match_signal(&Signal {
        status: r.status,
        token: token.as_deref(),
        body_text: &body_text,
        body: ctx.body,
        grpc_status,
        grpc_no_message: ctx.grpc_status_without_message(),
        grpc_web_frame: matches!(
            ctx.input.protocol_status,
            anvil_domain::outcome::ProtocolStatus::Grpc { source: anvil_domain::outcome::GrpcStatusSource::TrailerFrame, .. }
        ),
        grpc_message,
    });
    let exact: Vec<_> = matches.iter().filter(|(_, s)| *s == MatchStrength::Exact).map(|(o, _)| *o).collect();
    let passthrough: Vec<_> = matches.iter().filter(|(_, s)| *s == MatchStrength::PassThrough).map(|(o, _)| *o).collect();
    let status_only: Vec<_> = matches.iter().filter(|(_, s)| *s == MatchStrength::GrpcStatusOnly).map(|(o, _)| *o).collect();

    // Body text is weak evidence: a backend can return identical bytes.
    let body_ceiling = Confidence::Likely.min(ceiling);

    // The gateway's own Via hop is written only by its backend-response
    // builder; 0.9.5 to 0.9.10 never add it to pre-dispatch authentication or
    // authorization rejections (lab-verified on both). A body that matches such a
    // rejection but arrived with that hop was relayed from behind the
    // gateway, so the gateway-rejection candidates are contradicted.
    let exact = match gateway_via_hop(r) {
        Some(via) => {
            let (contradicted, rest): (Vec<_>, Vec<_>) = exact.into_iter().partition(|o| pre_dispatch_reject(o));
            if !contradicted.is_empty() && rest.is_empty() {
                let ids: Vec<String> = contradicted.iter().map(|o| o.id.clone()).collect();
                out.push(
                    Draft::new(
                        "ferrum.relayed_backend_response",
                        "ferrum.catalog",
                        body_ceiling,
                        SourceScope::UpstreamApplication,
                        Owner::ApiOwner,
                        Severity::Error,
                    )
                    .ev_at(E::HttpHeader, "header.via", via.clone(), idx)
                    .ev_at(E::HttpStatus, "status", r.status.to_string(), idx)
                    .ev_at(E::BodyContent, "body.signature", ctx.excerpt(&body_text, 160), idx)
                    .ev(E::Configuration, "catalog.contradicted", ids.join(", "))
                    .ev(E::Configuration, "catalog.compatibility_id", cat.compatibility_id.clone())
                    .var("status", r.status.to_string())
                    .var("via", via)
                    .var("release", release.clone())
                    .var("outcome", ids.join(", ")),
                );
                return;
            }
            rest
        }
        None => exact,
    };
    // Outcomes with the same status and body can differ in their
    // WWW-Authenticate challenge (basic_auth's `Basic` and hmac_auth's `hmac`
    // both answer 401 "Invalid credentials"). The challenge the response
    // offers rules out a candidate whose catalog challenge it does not carry.
    // Parsed only when there is a candidate to narrow.
    let offered = if exact.is_empty() { Vec::new() } else { offered_schemes(&r.header_values("www-authenticate").join(", "), cat) };
    let before = exact.len();
    let (exact, challenge_applies) = ferrum::narrow_by_challenge(exact, &offered);
    // The authored look-alikes of the matches (`shared_signal_with`) are
    // candidates too, unless the challenge rules them out as it does matches,
    // or they never answer with the observed token: a match with two tokens
    // has look-alikes for each.
    let mut ids: Vec<String> = exact.iter().map(|o| o.id.clone()).collect();
    let mut sibling_ruled_out = false;
    for o in &exact {
        for s in &o.shared_signal_with {
            if ids.contains(s) || cat.outcome(s).is_some_and(|x| x.allows_token(token.as_deref()) == Some(false)) {
                continue;
            }
            if challenge_applies && cat.outcome(s).is_some_and(|x| !ferrum::challenge_consistent(x, &offered)) {
                sibling_ruled_out = true;
            } else {
                ids.push(s.clone());
            }
        }
    }
    let narrowed_by_challenge = exact.len() < before || sibling_ruled_out;
    // Ferrum Edge v0.9.21 relays a backend's own 3xx-5xx answer to a
    // WebSocket upgrade unchanged and without X-Gateway-Error (#7414), so a
    // tokenless handshake refusal through such a release can be the backend's
    // own answer, whatever its body: the gateway's tokenless WebSocket
    // refusals have no header that sets them apart. Only the gateway's own
    // record of this response (a bound diagnostic reference that names a
    // rejection) settles that the gateway refused it.
    let relayed_ws_refusal = matches!(ctx.input.protocol, anvil_domain::request::Protocol::WebSocket)
        && cat.relays_websocket_refusals
        && token.is_none()
        && (300..=599).contains(&r.status)
        && !gateway_record_shows_rejection(ctx);
    // A JSON-RPC error (MCP, A2A): the gateway's bodies echo the request's
    // id, which no fixed body pattern matches; its code and message do.
    if exact.is_empty()
        && passthrough.is_empty()
        && let Some(e) = &ctx.body.jsonrpc_error
        && let Ok(code) = i64::try_from(e.code)
    {
        let signal = JsonRpcSignal { status: r.status, token: token.as_deref(), code, message: &e.message, gateway: e.gateway.as_deref() };
        jsonrpc_outcomes(ctx, cat, &signal, body_ceiling, out);
        return;
    }
    // A gRPC status with no message: the gateway's outcomes that answer so
    // have no body to compare, and a service behind it can answer alike. They
    // are candidates, never a match (#570).
    if exact.is_empty() && passthrough.is_empty() && !status_only.is_empty() {
        grpc_status_outcomes(ctx, cat, r.status, grpc_status.unwrap_or_default(), &status_only, out);
        return;
    }
    if exact.len() == 1 && ids.len() == 1 {
        let o = exact[0];
        let (confidence, owner) =
            if relayed_ws_refusal { (Confidence::Unknown, Owner::Unknown) } else { (body_ceiling, owner_from(&o.owner)) };
        let mut d = Draft::new("ferrum.outcome", "ferrum.catalog", confidence, scope_for_family(&o.family), owner, Severity::Error)
            .ev_at(E::HttpStatus, "status", r.status.to_string(), idx)
            .ev_at(E::BodyContent, "body.signature", ctx.excerpt(&body_text, 160), idx)
            .ev(E::Configuration, "catalog.outcome", o.id.clone())
            .ev(E::Configuration, "catalog.compatibility_id", cat.compatibility_id.clone())
            .var("outcome", o.id.clone())
            .var("release", release.clone());
        let mut diagnosis = o.minimum_truthful_diagnosis.clone();
        if narrowed_by_challenge {
            d = d.ev_at(E::HttpHeader, "header.www-authenticate.schemes", ctx.excerpt(&offered.join(", "), 160), idx);
            diagnosis.push_str(CHALLENGE_DECIDED);
            d.extra_does_not_prove.push(CHALLENGE_NOT_PROOF.into());
        }
        d.catalog_text = Some((catalog_title(&o.id), diagnosis));
        d.extra_does_not_prove.extend(o.must_not_claim.iter().cloned());
        d.extra_does_not_prove.push("That the gateway (rather than a backend returning identical bytes) authored this body.".into());
        d.extra_remediation.extend(o.remediation.iter().map(|t| Remediation { text: t.clone(), owner: owner_from(&o.owner) }));
        if relayed_ws_refusal {
            d = relayed_ws_refusal_caveat(d, &release);
        }
        out.push(d);
    } else if !exact.is_empty() {
        let mut d = Draft::new(
            "ferrum.outcome_ambiguous",
            "ferrum.catalog",
            Confidence::Unknown,
            SourceScope::Unknown,
            Owner::GatewayOperator,
            Severity::Error,
        )
        .ev_at(E::HttpStatus, "status", r.status.to_string(), idx)
        .ev_at(E::BodyContent, "body.signature", ctx.excerpt(&body_text, 160), idx)
        .ev(E::Configuration, "catalog.candidates", ids.join(", "))
        .ev(E::Configuration, "catalog.compatibility_id", cat.compatibility_id.clone())
        .var("count", ids.len().to_string())
        .var("release", release.clone());
        if narrowed_by_challenge {
            d = d.ev_at(E::HttpHeader, "header.www-authenticate.schemes", ctx.excerpt(&offered.join(", "), 160), idx);
            d.extra_does_not_prove.push(CHALLENGE_NOT_PROOF.into());
        }
        for id in &ids {
            if let Some(o) = cat.outcome(id) {
                d.extra_alternatives.push(format!("{} ({})", o.minimum_truthful_diagnosis, o.id));
            }
        }
        // The common, always-true statement for the group.
        d = d.var("common", common_conclusion(cat, exact[0], &ids, narrowed_by_challenge));
        if relayed_ws_refusal {
            d = relayed_ws_refusal_caveat(d, &release);
        }
        out.push(d);
    } else if let Some(o) = passthrough.first() {
        let mut d = Draft::new(
            "ferrum.backend_passthrough",
            "ferrum.catalog",
            body_ceiling,
            SourceScope::UpstreamApplication,
            Owner::ApiOwner,
            Severity::Error,
        )
        .ev_at(E::HttpStatus, "status", r.status.to_string(), idx)
        .ev(E::Configuration, "catalog.outcome", o.id.clone())
        .ev(E::Configuration, "catalog.compatibility_id", cat.compatibility_id.clone())
        .var("status", r.status.to_string())
        .var("release", release);
        if let Some(t) = &token {
            d = d.var("token", t.clone());
        } else {
            d = d.var("token", "none".to_string());
        }
        out.push(d);
    }
}

/// Whether the gateway's own record of this response, looked up through a
/// bound diagnostic reference, names a rejection: the gateway, not a backend
/// it relayed, refused the request.
fn gateway_record_shows_rejection(ctx: &Ctx<'_>) -> bool {
    use crate::gateway_detail::{GatewayDetail, LookupOutcome};
    match ctx.input.gateway_detail {
        Some(GatewayDetail::Looked { outcome: LookupOutcome::Resolved(view), .. }) => {
            view.detail.as_ref().is_some_and(|d| d.rejection.is_some() || d.rejection_phase.is_some())
        }
        _ => false,
    }
}

/// The relayed-backend alternative for a tokenless WebSocket handshake
/// refusal on a release that relays the backend's own refusal (#7414).
fn relayed_ws_refusal_caveat(mut d: Draft, release: &str) -> Draft {
    d.extra_alternatives.push(format!(
        "The backend answered the WebSocket upgrade with this status and body itself, and {release} relayed its answer unchanged (a relayed refusal carries no X-Gateway-Error)."
    ));
    d.extra_does_not_prove.push(
        "That the gateway, rather than the backend whose refusal it relays, refused the upgrade: no response header tells the two apart; a bound diagnostic reference naming the gateway's rejection would."
            .into(),
    );
    d
}

/// Findings for a JSON-RPC error matched against the catalog's JSON-RPC
/// outcomes: one outcome (status, code, message and marker all match), several,
/// or only the code (weak: a server behind the gateway can use the same code).
fn jsonrpc_outcomes(ctx: &Ctx<'_>, cat: &FerrumCatalog, s: &JsonRpcSignal<'_>, ceiling: Confidence, out: &mut Vec<Draft>) {
    let idx = ctx.attempt_index();
    let release = cat.release_label();
    let body_text = String::from_utf8_lossy(ctx.input.body);
    let m = cat.match_jsonrpc_error(s);
    let evidence = |d: Draft| {
        d.ev_at(E::HttpStatus, "status", s.status.to_string(), idx)
            .ev_at(E::BodyContent, "jsonrpc.error.code", s.code.to_string(), idx)
            .ev_at(E::BodyContent, "body.signature", ctx.excerpt(&body_text, 160), idx)
            .ev(E::Configuration, "catalog.compatibility_id", cat.compatibility_id.clone())
    };
    if m.exact.len() == 1 && m.exact[0].shared_signal_with.is_empty() {
        let o = m.exact[0];
        let d = Draft::new("ferrum.outcome", "ferrum.catalog", ceiling, scope_for_family(&o.family), owner_from(&o.owner), Severity::Error);
        let mut d = evidence(d).ev(E::Configuration, "catalog.outcome", o.id.clone()).var("outcome", o.id.clone()).var("release", release);
        d.catalog_text = Some((catalog_title(&o.id), o.minimum_truthful_diagnosis.clone()));
        d.extra_does_not_prove.extend(o.must_not_claim.iter().cloned());
        d.extra_does_not_prove.push("That the gateway, not a server behind it answering alike, authored this response.".into());
        d.extra_remediation.extend(o.remediation.iter().map(|t| Remediation { text: t.clone(), owner: owner_from(&o.owner) }));
        out.push(d);
        return;
    }
    let candidates = if m.exact.is_empty() { &m.code_only } else { &m.exact };
    if candidates.is_empty() {
        return;
    }
    let mut ids: Vec<String> = candidates.iter().map(|o| o.id.clone()).collect();
    // Outcomes the catalog says look the same are candidates too.
    for o in candidates {
        for s in &o.shared_signal_with {
            if !ids.contains(s) {
                ids.push(s.clone());
            }
        }
    }
    let mut d = if m.exact.is_empty() {
        let (scope, owner) = (SourceScope::Unknown, Owner::Unknown);
        let d = Draft::new("ferrum.jsonrpc_code", "ferrum.catalog", Confidence::Unknown, scope, owner, Severity::Warning);
        d.var("code", s.code.to_string()).var("outcomes", ids.join(", "))
    } else {
        let (scope, owner) = (SourceScope::Unknown, Owner::GatewayOperator);
        let d = Draft::new("ferrum.outcome_ambiguous", "ferrum.catalog", Confidence::Unknown, scope, owner, Severity::Error);
        d.var("count", ids.len().to_string()).var("common", common_conclusion(cat, candidates[0], &ids, false))
    };
    d = evidence(d).ev(E::Configuration, "catalog.candidates", ids.join(", ")).var("release", release);
    for id in &ids {
        if let Some(o) = cat.outcome(id) {
            d.extra_alternatives.push(format!("{} ({})", o.minimum_truthful_diagnosis, o.id));
        }
    }
    out.push(d);
}

/// The gateway outcomes a gRPC status with no message is consistent with
/// ([`MatchStrength::GrpcStatusOnly`]): unknown confidence and owner, every
/// matched candidate listed. Unlike body matches, the catalog's
/// `shared_signal_with` siblings are not added: a sibling that answers in
/// this shape matched already, and one that does not (an HTTP 400 JSON
/// refusal beside a trailers-only one) contradicts the observed response.
fn grpc_status_outcomes(ctx: &Ctx<'_>, cat: &FerrumCatalog, status: u16, code: i32, candidates: &[&ferrum::Outcome], out: &mut Vec<Draft>) {
    let idx = ctx.attempt_index();
    let ids: Vec<String> = candidates.iter().map(|o| o.id.clone()).collect();
    let mut d = Draft::new(
        "ferrum.grpc_status_outcomes",
        "ferrum.catalog",
        Confidence::Unknown,
        SourceScope::Unknown,
        Owner::Unknown,
        Severity::Warning,
    )
    .ev_at(E::HttpStatus, "status", status.to_string(), idx)
    .ev_at(E::GrpcStatus, "grpc-status", code.to_string(), idx)
    .ev(E::Configuration, "catalog.candidates", ids.join(", "))
    .ev(E::Configuration, "catalog.compatibility_id", cat.compatibility_id.clone())
    .var("status", status.to_string())
    .var("code", code.to_string())
    .var("outcomes", ids.join(", "))
    .var("release", cat.release_label());
    for id in &ids {
        if let Some(o) = cat.outcome(id) {
            d.extra_alternatives.push(format!("{} ({})", o.minimum_truthful_diagnosis, o.id));
        }
    }
    out.push(d);
}

/// Append a catalog's release-specific sentences to a marker finding. The
/// wording catalog keeps these findings release-neutral (`{release_detail}`
/// is empty when no catalog applies).
fn with_release_notes(mut d: Draft, n: &ferrum::ReleaseNotes) -> Draft {
    if !n.explanation.trim().is_empty() {
        d = d.var("release_detail", n.explanation.clone());
    }
    d.extra_alternatives.extend(n.alternatives.iter().cloned());
    d.extra_does_not_prove.extend(n.does_not_prove.iter().cloned());
    d
}

/// The Via hop Ferrum Edge adds on its backend-response path (default
/// pseudonym `ferrum-edge`), if present. A renamed or disabled pseudonym
/// yields `None`, which keeps the ordinary catalog matching.
fn gateway_via_hop(r: &anvil_domain::execution::ResponseRecord) -> Option<String> {
    r.header_values("via")
        .into_iter()
        .flat_map(|v| v.split(','))
        .map(|hop| hop.trim())
        .find(|hop| hop.split_whitespace().nth(1).map(|name| name.eq_ignore_ascii_case("ferrum-edge")).unwrap_or(false))
        .map(|hop| hop.to_string())
}

/// Outcomes rendered by the gateway's pre-dispatch reject builder (no Via):
/// authentication / authorization 4xx rejections. Credential-lifetime expiry
/// is excluded because it can replace a response after dispatch, and 5xx
/// plugin outcomes because some are raised at the final request body, where
/// the audit could not rule out the backend-response builder.
fn pre_dispatch_reject(o: &ferrum::Outcome) -> bool {
    matches!(o.family.as_str(), "auth" | "authorization")
        && !o.id.contains("lifetime")
        && !o.id.starts_with("protocol.")
        && !o.statuses.is_empty()
        && o.statuses.iter().all(|s| *s < 500)
}

fn catalog_title(id: &str) -> String {
    let family = id.split('.').next().unwrap_or("");
    let label = match family {
        "upstream" => "Gateway could not complete the upstream exchange",
        "gateway" => "Gateway rejected or could not serve the request",
        "size" | "size_limit" => "Gateway size limit",
        "frontend_parse" => "Gateway rejected the request framing",
        "frontend_tls" => "Gateway TLS listener rejected the connection",
        "protocol" => "Gateway protocol-specific rejection",
        "streaming" => "Response stream failed after headers",
        "auth" => "Gateway authentication outcome",
        "plugin" => "Gateway plugin outcome",
        "proxy" => "Gateway proxy outcome",
        "l4" => "Gateway L4 outcome",
        "generic" => "Gateway outcome",
        _ => "Ferrum Edge outcome",
    };
    label.to_string()
}

/// The lowercase auth-schemes of the challenges in a `WWW-Authenticate`
/// field value (all of the response's fields joined with `, `) that the
/// release's catalog recognizes, each once. They are the evidence narrowing
/// cites: catalog scheme names, never text cut out of the field. Nothing when
/// the field does not parse ([`ferrum::wire_challenges`]): a malformed field
/// is no evidence to rule a candidate out by.
fn offered_schemes(value: &str, cat: &FerrumCatalog) -> Vec<String> {
    let mut schemes: Vec<String> = Vec::new();
    for c in ferrum::wire_challenges(value).unwrap_or_default() {
        if cat.knows_challenge_scheme(&c.scheme) && !schemes.contains(&c.scheme) {
            schemes.push(c.scheme);
        }
    }
    schemes
}

/// Appended to the diagnosis of an outcome the response's challenge singled
/// out: the attribution holds only if the challenge is the one Edge generated
/// for the response (a rejecting plugin's, or the route's when the
/// authentication phase answers a request without a credential).
const CHALLENGE_DECIDED: &str = " The response's WWW-Authenticate challenge singled out this outcome among others with the same status and body; \
     that holds only if the challenge Edge generated for this response reached Anvil unchanged, since a gateway response-header policy can \
     set or replace it.";

/// What a challenge that narrowed the candidates does not prove.
const CHALLENGE_NOT_PROOF: &str = "That the response carries the WWW-Authenticate challenge Edge generated for it: a gateway response-header \
     policy (such as security_headers) can set or replace that field, and then an outcome the challenge ruled out may have produced the \
     response. A bound diagnostic record (its rejection source and phase) or the correlated gateway log can help identify the outcome.";

/// The condition on a list of alternatives a challenge narrowed.
const CHALLENGE_NARROWED: &str = "That holds only if the response carries the WWW-Authenticate challenge Edge generated for it: a gateway \
     response-header policy can set or replace that field, and then an outcome the challenge ruled out may have produced the response.";

/// What holds for every outcome in `ids` (`first` is the first match): their
/// diagnosis when they all state the same one; otherwise only that one of
/// them, listed as the finding's alternatives, produced the response. Never
/// the diagnosis of one of several outcomes whose diagnoses differ, even
/// when the catalog names them as look-alikes (`shared_signal_with`).
/// When the response's challenge `narrowed` the list, the conclusion is
/// conditional on that challenge being the one Edge generated.
fn common_conclusion(cat: &FerrumCatalog, first: &ferrum::Outcome, ids: &[String], narrowed: bool) -> String {
    let diagnoses: Vec<&str> = ids.iter().filter_map(|id| cat.outcome(id)).map(|o| o.minimum_truthful_diagnosis.as_str()).collect();
    let same = diagnoses.len() == ids.len() && diagnoses.iter().all(|d| *d == first.minimum_truthful_diagnosis);
    let common = if same {
        first.minimum_truthful_diagnosis.clone()
    } else {
        "If the response came from a Ferrum Edge gateway, one of the outcomes listed as alternatives produced it; the response does not show which."
            .to_string()
    };
    if narrowed { format!("{common} {CHALLENGE_NARROWED}") } else { common }
}

#[cfg(test)]
mod tests {
    use super::{catalog_title, token_owner, token_scope};
    use crate::facts::{DiagnosticInput, FerrumTrust};
    use anvil_domain::diagnostics::{Confidence, DiagnosticFinding, Owner, SourceScope};
    use anvil_domain::execution::{BodyCapture, BodyCompleteness, HeaderEntry, ResponseRecord};
    use anvil_domain::outcome::ProtocolStatus;
    use anvil_domain::request::Protocol;

    // Deliberately unsupported, independent of which numbered release ships next.
    const UNSUPPORTED_COMPATIBILITY_ID: &str = "ferrum-edge-unsupported-test-release";

    /// Every outcome family of every embedded catalog has its own title;
    /// the generic fallback is for a family a later catalog adds.
    #[test]
    fn every_catalog_family_has_a_title() {
        for c in crate::ferrum::catalogs() {
            for o in &c.outcomes {
                assert_ne!(catalog_title(&o.id), "Ferrum Edge outcome", "{}: {}", c.compatibility_id, o.id);
            }
        }
        assert_eq!(catalog_title("size_limit.synthetic_response_over_ceiling"), catalog_title("size.request_body"));
    }

    #[test]
    fn token_scope_and_owner_cover_the_pinned_vocabulary() {
        let contract: serde_json::Value =
            serde_json::from_str(include_str!("../../../../contracts/ferrum-contracts/vocabularies/gateway-errors.json"))
                .expect("pinned gateway error vocabulary");
        let tokens = contract["x_gateway_error_tokens"].as_array().expect("token list");
        let expected: std::collections::BTreeSet<&str> = [
            "connection_failure",
            "backend_timeout",
            "backend_error",
            "circuit_breaker_open",
            "overload",
            "config_stale",
            "concurrency_limit",
            "request_timeout",
            "loop_detected",
        ]
        .into_iter()
        .collect();
        let actual: std::collections::BTreeSet<&str> = tokens.iter().map(|token| token["token"].as_str().unwrap()).collect();
        assert_eq!(actual, expected, "update the explicit scope/owner mappings for any vocabulary change");
        for token in actual {
            let expected_scope = match token {
                "connection_failure" | "backend_timeout" => SourceScope::GatewayToUpstream,
                "backend_error" => SourceScope::Unknown,
                _ => SourceScope::GatewayAdmission,
            };
            let expected_owner = match token {
                "backend_error" | "request_timeout" => Owner::Unknown,
                _ => Owner::GatewayOperator,
            };
            assert_eq!(token_scope(token), expected_scope, "token_scope({token})");
            assert_eq!(token_owner(token), expected_owner, "token_owner({token})");
        }
    }

    fn response(status: u16, content_type: &str, headers: &[(&str, &str)]) -> ResponseRecord {
        ResponseRecord {
            status,
            reason: None,
            http_version: "HTTP/1.1".into(),
            headers: headers.iter().map(|(n, v)| HeaderEntry { name: n.to_string(), value: v.to_string() }).collect(),
            trailers: vec![],
            trailers_received: false,
            body: BodyCapture {
                completeness: BodyCompleteness::Complete,
                wire_bytes: 0,
                declared_length: None,
                captured_bytes: 0,
                display_truncated: false,
                content_type: Some(content_type.into()),
                content_encoding: None,
                decoded_bytes: None,
                decoding: None,
                decoding_detail: None,
                blob_sha256: None,
            },
        }
    }

    fn diagnose(protocol: Protocol, r: &ResponseRecord, body: &[u8]) -> Vec<DiagnosticFinding> {
        diagnose_as(protocol, r, body, "ferrum-edge-1.0.1")
    }

    fn diagnose_as(protocol: Protocol, r: &ResponseRecord, body: &[u8], compat: &str) -> Vec<DiagnosticFinding> {
        diagnose_redacted(protocol, r, body, compat, None)
    }

    fn diagnose_redacted(
        protocol: Protocol,
        r: &ResponseRecord,
        body: &[u8],
        compat: &str,
        redact: Option<&dyn Fn(&str) -> String>,
    ) -> Vec<DiagnosticFinding> {
        let trust = FerrumTrust::Trusted { profile_name: "lab".into(), compatibility_id: compat.into(), channel_authenticated: false };
        let ps = ProtocolStatus::Http { status: r.status, reason: None };
        crate::diagnose(&DiagnosticInput {
            protocol,
            method: "GET",
            preparation_failure: None,
            attempts: &[],
            response: Some(r),
            body,
            stream: None,
            protocol_status: &ps,
            trust: &trust,
            tls_verification_enabled: true,
            credentials_stripped_on_redirect: false,
            protocol_fallback_from: None,
            workload: None,
            gateway_detail: None,
            redact,
        })
        .findings
    }

    /// A catalog finding quotes the first 160 characters of the body as its
    /// signature, redacted before the cut: a secret the gateway echoes across
    /// the cut (here in a rejected header name) leaves no prefix.
    #[test]
    fn a_quoted_body_signature_is_redacted_before_it_is_cut() {
        const SECRET: &str = "zq7-echoed-secret-5r7t";
        let scrub = |s: &str| s.replace(SECRET, anvil_domain::secret::REDACTED);
        // `{"error":"Request header '` is 26 characters: the cut falls 4 characters into the secret.
        let name = format!("{}{SECRET}", "h".repeat(130));
        let body = format!(r#"{{"error":"Request header '{name}' exceeds maximum size of 8192 bytes"}}"#);
        let r = response(431, "application/json", &[]);
        let signature = |f: &[DiagnosticFinding]| {
            f.iter().flat_map(|x| x.evidence.iter()).find(|e| e.key == "body.signature").map(|e| e.value.clone()).expect("a quoted body")
        };
        // Ground truth: cut first, the signature ends with the secret's first 4 characters.
        let plain = diagnose(Protocol::Http, &r, body.as_bytes());
        assert!(signature(&plain).ends_with(&SECRET[..4]), "{}", signature(&plain));

        let f = diagnose_redacted(Protocol::Http, &r, body.as_bytes(), "ferrum-edge-1.0.1", Some(&scrub));
        let expected = format!(r#"{{"error":"Request header '{}{}"#, "h".repeat(130), anvil_domain::secret::REDACTED);
        assert_eq!(signature(&f), expected);
        for x in &f {
            for text in std::iter::once(&x.explanation).chain(x.evidence.iter().map(|e| &e.value)) {
                assert!(!(4..=SECRET.len()).any(|n| text.contains(&SECRET[..n])), "{}: a prefix of the secret is quoted: {text}", x.code);
            }
        }
    }

    /// Marker values are matched lowercased but quoted as received, redacted
    /// before they are split at commas: a mixed-case secret is never quoted
    /// lowercased (which no redactor matches) nor in pieces.
    #[test]
    fn marker_values_are_quoted_redacted_never_lowercased() {
        use anvil_domain::secret::REDACTED;
        const SECRETS: [&str; 2] = ["Sk-Live-Marker,Secret-7Q", "Sk-Live-Mixed-Case-7Q"];
        let scrub = |s: &str| SECRETS.iter().fold(s.to_string(), |s, secret| s.replace(secret, REDACTED));
        let leaks = |f: &[DiagnosticFinding]| {
            let texts = f.iter().flat_map(|x| std::iter::once(&x.explanation).chain(x.evidence.iter().map(|e| &e.value)));
            texts.map(|t| t.to_ascii_lowercase()).any(|t| t.contains("sk-live") || t.contains("secret-7q") || t.contains("case-7q"))
        };
        // A comma inside the secret makes two lowercased tokens: they conflict, quoted redacted whole.
        let r = response(502, "application/json", &[("x-gateway-error", SECRETS[0])]);
        let f = diagnose_redacted(Protocol::Http, &r, b"{}", "ferrum-edge-1.0.1", Some(&scrub));
        let conflicting = find(&f, "ferrum.marker.conflicting").expect("two tokens conflict");
        assert_eq!(evidence(conflicting, "header.x-gateway-error"), Some(REDACTED));
        assert!(!leaks(&f), "{f:?}");
        // One value outside the vocabulary.
        let r = response(502, "application/json", &[("x-gateway-error", SECRETS[1])]);
        let f = diagnose_redacted(Protocol::Http, &r, b"{}", "ferrum-edge-1.0.1", Some(&scrub));
        let unknown = find(&f, "ferrum.marker.unknown_token").expect("an unknown token");
        assert_eq!(evidence(unknown, "header.x-gateway-error"), Some(REDACTED));
        assert!(!leaks(&f), "{f:?}");
        // The vocabulary is still matched whatever the case.
        let r = response(502, "application/json", &[("x-gateway-error", "Connection_Failure")]);
        let f = diagnose_redacted(Protocol::Http, &r, b"{}", "ferrum-edge-1.0.1", Some(&scrub));
        assert!(find(&f, "ferrum.token.connection_failure").is_some(), "{:?}", codes(&f));
    }

    fn find<'a>(f: &'a [DiagnosticFinding], code: &str) -> Option<&'a DiagnosticFinding> {
        f.iter().find(|x| x.code == code)
    }

    fn evidence<'a>(f: &'a DiagnosticFinding, key: &str) -> Option<&'a str> {
        f.evidence.iter().find(|e| e.key == key).map(|e| e.value.as_str())
    }

    /// An `mcp_gateway` JSON-RPC error echoes the request's id, so no fixed
    /// body pattern matches it: its code, message and marker map it to the
    /// catalog outcome, on every audited release, capped at likely over
    /// plain HTTP.
    #[test]
    fn a_gateway_json_rpc_error_maps_to_its_catalog_outcome() {
        const DENIED: &str = r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"MCP tool call denied by gateway policy"}}"#;
        const INVALID: &str = r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"Invalid MCP tool arguments"}}"#;
        const UNKNOWN: &str = r#"{"jsonrpc":"2.0","id":"a-7","error":{"code":-32003,"message":"Unknown MCP tool"}}"#;
        let r = response(200, "application/json", &[]);
        let cases = [
            (DENIED, "plugin.mcp_gateway.tool_denied"),
            (INVALID, "plugin.mcp_gateway.invalid_params"),
            (UNKNOWN, "plugin.mcp_gateway.unknown_item"),
        ];
        let compat = "ferrum-edge-1.0.1";
        for (body, outcome) in cases {
            let f = diagnose_as(Protocol::Http, &r, body.as_bytes(), compat);
            let codes: Vec<&String> = f.iter().map(|x| &x.code).collect();
            let o = find(&f, "ferrum.outcome").unwrap_or_else(|| panic!("{compat} {outcome}: {codes:?}"));
            assert_eq!(evidence(o, "catalog.outcome"), Some(outcome), "{compat}");
            assert_eq!(o.confidence, Confidence::Likely, "plain-HTTP trust and a body a server could also send");
            assert!(find(&f, "app.jsonrpc_error").is_some(), "the application failure is reported too");
        }
        let r400 = response(400, "application/json", &[]);
        const MISSING: &str = "Missing Mcp-Session-Id header; call initialize to obtain a session";
        let missing = format!(r#"{{"jsonrpc":"2.0","id":2,"error":{{"code":-32600,"message":"{MISSING}"}}}}"#);
        let f = diagnose_as(Protocol::Http, &r400, missing.as_bytes(), "ferrum-edge-1.0.1");
        let o = find(&f, "ferrum.outcome").expect("session outcome");
        assert_eq!(evidence(o, "catalog.outcome"), Some("plugin.mcp_gateway.session_or_version_rejected"));
        assert!(find(&f, "app.jsonrpc_error").is_none(), "its wording says the transport succeeded; a 400 has the status findings");
    }

    /// The code alone is weak evidence: a server behind the gateway uses the
    /// same codes. Without the audited message it is reported as consistent
    /// with the outcomes that use the code, never as their match.
    #[test]
    fn a_json_rpc_code_without_the_audited_message_is_only_consistent() {
        let r = response(200, "application/json", &[]);
        let own = r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"Invalid params: echo needs a text argument"}}"#;
        let f = diagnose_as(Protocol::Http, &r, own.as_bytes(), "ferrum-edge-1.0.1");
        assert!(find(&f, "ferrum.outcome").is_none(), "{:?}", f.iter().map(|x| &x.code).collect::<Vec<_>>());
        let c = find(&f, "ferrum.jsonrpc_code").expect("code-only finding");
        assert_eq!(c.confidence, Confidence::Unknown);
        assert_eq!(evidence(c, "catalog.candidates"), Some("plugin.mcp_gateway.invalid_params"));
        assert!(c.explanation.contains("-32602") && c.explanation.contains("may not have produced it"), "{}", c.explanation);
        // -32001 with A2A's message but without its marker: consistent with both denials.
        let a2a = r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"A2A method denied by gateway policy"}}"#;
        let f = diagnose_as(Protocol::Http, &r, a2a.as_bytes(), "ferrum-edge-1.0.1");
        let ids = find(&f, "ferrum.jsonrpc_code").and_then(|c| evidence(c, "catalog.candidates")).unwrap_or_default().to_string();
        assert!(ids.contains("plugin.mcp_gateway.tool_denied") && ids.contains("plugin.a2a_gateway.jsonrpc_method_denied"), "{ids}");
        // A result is no error at all.
        let ok = br#"{"jsonrpc":"2.0","id":2,"result":{"content":[]}}"#;
        let codes: Vec<String> = diagnose_as(Protocol::Http, &r, ok, "ferrum-edge-1.0.1").into_iter().map(|x| x.code).collect();
        assert!(!codes.iter().any(|c| c.starts_with("ferrum.") || c.starts_with("app.")), "{codes:?}");
    }

    /// Live GW-019 (policy lab): a response_transformer on an ip_restriction
    /// rejection added `X-Gateway-Error: overload` to the 403. The gateway core
    /// never writes a token on a 4xx, so this must not become an overload claim.
    #[test]
    fn known_token_on_a_4xx_is_inconsistent_not_attributed() {
        let body = br#"{"error":"IP address denied"}"#;
        let r = response(403, "application/json", &[("x-gateway-error", "overload")]);
        let f = diagnose(Protocol::Http, &r, body);
        assert!(!f.iter().any(|x| x.code.starts_with("ferrum.token.")), "{:?}", f.iter().map(|x| &x.code).collect::<Vec<_>>());
        assert!(find(&f, "ferrum.outcome").is_none(), "no catalog attribution against a conflicting marker");
        let inc = find(&f, "ferrum.marker.inconsistent").expect("inconsistent marker finding");
        assert_eq!(inc.confidence, Confidence::ConflictingEvidence);
        assert!(inc.explanation.contains("overload") && inc.explanation.contains("403"), "{}", inc.explanation);
        assert!(!inc.remediation.iter().any(|r| r.text.to_lowercase().contains("disable")), "no bypass advice");
        assert!(find(&f, "http.forbidden").is_some(), "the generic 403 meaning is still reported");
    }

    #[test]
    fn known_token_on_a_5xx_keeps_its_capped_meaning() {
        let body = br#"{"error":"Service overloaded"}"#;
        let r = response(503, "application/json", &[("x-gateway-error", "overload")]);
        let f = diagnose(Protocol::Http, &r, body);
        let t = find(&f, "ferrum.token.overload").expect("token finding");
        assert_eq!(t.confidence, Confidence::Likely, "plain-HTTP trust caps at likely");
        assert!(find(&f, "ferrum.marker.inconsistent").is_none());
    }

    #[test]
    fn grpc_trailers_only_token_on_http_200_is_not_inconsistent() {
        let r = response(200, "application/grpc", &[("x-gateway-error", "circuit_breaker_open"), ("grpc-status", "14")]);
        let f = diagnose(Protocol::Http, &r, b"");
        assert!(find(&f, "ferrum.marker.inconsistent").is_none(), "{:?}", f.iter().map(|x| &x.code).collect::<Vec<_>>());
    }

    fn diagnose_grpc(
        r: &ResponseRecord,
        body: &[u8],
        ps: ProtocolStatus,
        stream: Option<&anvil_domain::execution::StreamTranscript>,
    ) -> Vec<DiagnosticFinding> {
        let trust =
            FerrumTrust::Trusted { profile_name: "lab".into(), compatibility_id: "ferrum-edge-1.0.1".into(), channel_authenticated: false };
        crate::diagnose(&DiagnosticInput {
            protocol: Protocol::Grpc,
            method: "POST",
            preparation_failure: None,
            attempts: &[],
            response: Some(r),
            body,
            stream,
            protocol_status: &ps,
            trust: &trust,
            tls_verification_enabled: true,
            credentials_stripped_on_redirect: false,
            protocol_fallback_from: None,
            workload: None,
            gateway_detail: None,
            redact: None,
        })
        .findings
    }

    fn grpc(http: u16, grpc_status: Option<i32>, source: anvil_domain::outcome::GrpcStatusSource) -> ProtocolStatus {
        ProtocolStatus::Grpc { http_status: Some(http), grpc_status, grpc_message: None, source }
    }

    /// On a gRPC request the marker is judged by the response's shape, not
    /// the request's protocol (#570): a token is a gateway error class only on
    /// a 5xx or on HTTP 200 with a non-zero grpc-status, and a 5xx with neither
    /// a marker nor a grpc-status is reported as unexplained.
    #[test]
    fn grpc_marker_rules_follow_the_response_shape() {
        use anvil_domain::outcome::GrpcStatusSource::{Missing, Trailers, TrailersOnly};
        let inconsistent = |f: &[DiagnosticFinding]| find(f, "ferrum.marker.inconsistent").is_some();
        // A 401 JSON refusal of a gRPC request with a token.
        let r = response(401, "application/json", &[("x-gateway-error", "backend_error")]);
        let f = diagnose_grpc(&r, br#"{"error":"Unauthorized"}"#, grpc(401, None, Missing), None);
        assert!(inconsistent(&f), "{:?}", codes(&f));
        assert!(find(&f, "ferrum.token.backend_error").is_none());
        // A gRPC success (grpc-status 0) with a token.
        let r = response(200, "application/grpc", &[("x-gateway-error", "backend_error")]);
        let f = diagnose_grpc(&r, b"", grpc(200, Some(0), Trailers), None);
        assert!(inconsistent(&f), "{:?}", codes(&f));
        // A gRPC error with a token the gateway writes there keeps the token's meaning.
        let mut r = response(200, "application/grpc", &[("x-gateway-error", "circuit_breaker_open"), ("grpc-status", "14")]);
        r.http_version = "HTTP/2".into();
        let f = diagnose_grpc(&r, b"", grpc(200, Some(14), TrailersOnly), None);
        assert!(!inconsistent(&f), "{:?}", codes(&f));
        assert!(find(&f, "ferrum.token.circuit_breaker_open").is_some(), "{:?}", codes(&f));
        // overload and config_stale ride on a gRPC error only from the HTTP/3
        // frontend; over HTTP/1.1 or HTTP/2 a plugin or intermediary added them
        // (review F1, DeepSeek).
        for token in ["overload", "config_stale"] {
            for (version, expected_inconsistent) in [("HTTP/3", false), ("HTTP/2", true), ("HTTP/1.1", true)] {
                let mut r = response(200, "application/grpc", &[("x-gateway-error", token), ("grpc-status", "14")]);
                r.http_version = version.into();
                let f = diagnose_grpc(&r, b"", grpc(200, Some(14), TrailersOnly), None);
                assert_eq!(inconsistent(&f), expected_inconsistent, "{token} over {version}: {:?}", codes(&f));
                assert_eq!(find(&f, &format!("ferrum.token.{token}")).is_some(), !expected_inconsistent, "{token} over {version}");
            }
        }
        // An unmarked 503 to a gRPC request.
        let r = response(503, "application/json", &[]);
        let f = diagnose_grpc(&r, br#"{"error":"Service Unavailable"}"#, grpc(503, None, Missing), None);
        assert!(find(&f, "ferrum.marker.absent").is_some(), "{:?}", codes(&f));
    }

    /// A gRPC status with no message is matched against the outcomes Ferrum
    /// Edge answers that way (#570), as candidates only: a service behind the
    /// gateway sends the same shape, so nothing is attributed and no owner is
    /// named. After a message, no such outcome applies.
    #[test]
    fn a_grpc_status_without_a_message_lists_the_gateway_outcomes_that_send_it() {
        use anvil_domain::outcome::GrpcStatusSource::{TrailerFrame, Trailers, TrailersOnly};
        let candidates = |f: &[DiagnosticFinding], code: i32| {
            let c = find(f, "ferrum.grpc_status_outcomes").unwrap_or_else(|| panic!("no candidates: {:?}", codes(f)));
            assert_eq!((c.confidence, c.owner, c.scope), (Confidence::Unknown, Owner::Unknown, SourceScope::Unknown));
            assert!(c.does_not_prove.iter().any(|x| x.contains("That the gateway produced this status")), "{:?}", c.does_not_prove);
            assert!(
                c.explanation.contains("Ferrum Edge 1.0.1") && c.explanation.contains(&format!("grpc-status {code} ")),
                "{}",
                c.explanation
            );
            evidence(c, "catalog.candidates").unwrap_or_default().split(", ").map(String::from).collect::<Vec<_>>()
        };
        let r = response(200, "application/grpc", &[("grpc-status", "3")]);
        let f = diagnose_grpc(&r, b"", grpc(200, Some(3), TrailersOnly), None);
        let ids = candidates(&f, 3);
        for id in [
            "gateway.routing.grpc_requires_post",
            "plugin.grpc_deadline.missing_deadline",
            "plugin.body_validator.request_protobuf_invalid",
        ] {
            assert!(ids.iter().any(|x| x == id), "{id} in {ids:?}");
        }
        assert!(!f.iter().any(|x| x.code.starts_with("ferrum.outcome")), "{:?}", codes(&f));
        assert_eq!(find(&f, "app.grpc_status").map(|x| x.owner), Some(Owner::Unknown));
        // gRPC-Web: the body is the trailer frame alone.
        let r = response(200, "application/grpc-web+proto", &[]);
        let frame = b"\x80\x00\x00\x00\x0fgrpc-status: 3\r\n";
        let f = diagnose_grpc(&r, frame, grpc(200, Some(3), TrailerFrame), None);
        let ids = candidates(&f, 3);
        // Edge maps the plugin's HTTP 400 to INVALID_ARGUMENT (review F1,
        // Sol); the generic rendering has no fixed status, and a sibling that
        // answers HTTP 400 JSON cannot have produced this response (F3).
        assert!(ids.iter().any(|x| x == "plugin.grpc_web.invalid_request"), "{ids:?}");
        for id in ["generic.reject.grpc_web_rendering", "gateway.routing.hbone_connect_grpc_content_type"] {
            assert!(!ids.iter().any(|x| x == id), "{id} in {ids:?}");
        }
        let r = response(200, "application/grpc-web+proto", &[]);
        let frame = b"\x80\x00\x00\x00\x10grpc-status: 13\r\n";
        let f = diagnose_grpc(&r, frame, grpc(200, Some(13), TrailerFrame), None);
        let ids = find(&f, "ferrum.grpc_status_outcomes").and_then(|c| evidence(c, "catalog.candidates")).unwrap_or_default().to_string();
        assert!(ids.contains("gateway.routing.grpc_web_untranslated_on_assertion_route"), "{ids}");
        assert!(!ids.contains("plugin.grpc_web.invalid_request") && !ids.contains("generic.reject.grpc_web_rendering"), "{ids}");
        // After a message the service answered: no gateway outcome without one.
        let replied = anvil_domain::execution::StreamTranscript {
            messages: vec![anvil_domain::execution::StreamMessage {
                direction: anvil_domain::execution::Direction::Received,
                offset_us: 0,
                kind: "grpc_message".into(),
                size: 4,
                preview: String::new(),
                preview_is_hex: false,
                preview_truncated: false,
                event_id: None,
                event_type: None,
            }],
            ..Default::default()
        };
        let r = response(200, "application/grpc", &[]);
        let f = diagnose_grpc(&r, b"\x00\x00\x00\x00\x00", grpc(200, Some(3), Trailers), Some(&replied));
        assert!(find(&f, "ferrum.grpc_status_outcomes").is_none(), "{:?}", codes(&f));
        assert_eq!(find(&f, "app.grpc_status").map(|x| x.owner), Some(Owner::ApiOwner));
        // The message was dropped from the retained entries of a long call; the
        // whole-session counter still shows it arrived (review F2, Sol).
        let counted = anvil_domain::execution::StreamTranscript { received_count: 1, dropped_messages: 1, ..Default::default() };
        let f = diagnose_grpc(&r, b"", grpc(200, Some(3), Trailers), Some(&counted));
        assert!(find(&f, "ferrum.grpc_status_outcomes").is_none(), "{:?}", codes(&f));
        assert_eq!(find(&f, "app.grpc_status").map(|x| x.owner), Some(Owner::ApiOwner));
    }

    /// Live GW-013 (policy lab): OPA fail-closed 503 carries no marker. The
    /// "absent marker" finding must name the plugin-rejection possibility
    /// rather than only pointing at the application.
    #[test]
    fn absent_marker_names_plugin_rejections() {
        let body = br#"{"error":"authorization service unavailable"}"#;
        let r = response(503, "application/json", &[]);
        let f = diagnose(Protocol::Http, &r, body);
        let a = find(&f, "ferrum.marker.absent").expect("absent marker finding");
        assert_eq!(a.confidence, Confidence::Unknown);
        assert!(a.alternatives.iter().any(|x| x.contains("plugin")), "{:?}", a.alternatives);
    }

    /// Live UP-015 / GW-020 (admission and policy labs): the gateway stamps
    /// `backend_error` on its own retained-buffer refusal and on an AI
    /// response-guard rejection of a provider 200. The token must not pin the
    /// failure on the gateway-to-upstream leg or on one owner.
    #[test]
    fn backend_error_token_does_not_claim_a_leg_or_owner() {
        let body = br#"{"error":"Response buffering capacity exceeded"}"#;
        let r = response(503, "application/json", &[("x-gateway-error", "backend_error")]);
        let f = diagnose(Protocol::Http, &r, body);
        let t = find(&f, "ferrum.token.backend_error").expect("token finding");
        assert_eq!(t.scope, anvil_domain::diagnostics::SourceScope::Unknown);
        assert_eq!(t.owner, anvil_domain::diagnostics::Owner::Unknown);
        assert_eq!(t.confidence, Confidence::Likely);
        assert!(t.alternatives.iter().any(|a| a.contains("response policy")), "{:?}", t.alternatives);
        assert!(
            !f.iter().any(|x| x.confidence >= Confidence::Likely && x.scope == anvil_domain::diagnostics::SourceScope::UpstreamApplication)
        );
    }

    fn candidates(f: &[DiagnosticFinding]) -> Vec<String> {
        f.iter()
            .filter(|x| x.code.starts_with("ferrum.outcome"))
            .flat_map(|x| x.evidence.iter().filter(|e| e.key == "catalog.candidates" || e.key == "catalog.outcome"))
            .flat_map(|e| e.value.split(", ").map(String::from).collect::<Vec<_>>())
            .collect()
    }

    /// A profile whose compatibility id has no embedded catalog never borrows
    /// another release's: no outcome matching, an explicit unknown-confidence
    /// finding, and only the release-neutral token meaning (capped at likely).
    #[test]
    fn unknown_release_gets_no_catalog_and_only_shared_token_semantics() {
        assert!(crate::ferrum::catalog_for(UNSUPPORTED_COMPATIBILITY_ID).is_none());
        let body = br#"{"error":"Backend timeout"}"#;
        let r = response(504, "application/json", &[("x-gateway-error", "backend_timeout")]);
        let f = diagnose_as(Protocol::Http, &r, body, UNSUPPORTED_COMPATIBILITY_ID);
        let u = find(&f, "ferrum.catalog.unavailable").expect("catalog-unavailable finding");
        assert_eq!(u.confidence, Confidence::Unknown);
        assert_eq!(u.scope, SourceScope::Unknown);
        assert!(u.explanation.contains(UNSUPPORTED_COMPATIBILITY_ID) && u.explanation.contains("ferrum-edge-1.0.1"), "{}", u.explanation);
        assert!(!f.iter().any(|x| x.code.starts_with("ferrum.outcome") || x.code == "ferrum.backend_passthrough"), "{:?}", codes(&f));
        let t = find(&f, "ferrum.token.backend_timeout").expect("shared token meaning still applies");
        assert_eq!(t.confidence, Confidence::Likely);
        assert_eq!(t.scope, SourceScope::GatewayToUpstream);
        let text = format!("{} {:?}", t.explanation, t.does_not_prove);
        assert!(!text.contains("1.0.1"), "no release-specific claim for an unaudited release: {text}");
        // A token outside the shared baseline vocabulary stays unknown for
        // uncatalogued or retired releases (never over-attributing later tokens).
        for (status, tok) in [(502, "upstream_reset"), (504, "request_timeout"), (508, "loop_detected")] {
            for compat in [UNSUPPORTED_COMPATIBILITY_ID, "ferrum-edge-0.9.5"] {
                let r = response(status, "application/json", &[("x-gateway-error", tok)]);
                let f = diagnose_as(Protocol::Http, &r, br#"{"error":"x"}"#, compat);
                let unknown = find(&f, "ferrum.marker.unknown_token").expect("unknown token finding");
                assert_eq!(unknown.confidence, Confidence::Unknown, "{compat} {tok}");
                let missing = format!("no catalog for {compat}");
                assert!(unknown.explanation.contains(&missing), "{compat} {tok}: {}", unknown.explanation);
                assert!(find(&f, &format!("ferrum.token.{tok}")).is_none(), "{compat} {tok}");
            }
        }
        // A plain success with no marker needs no catalog at all.
        let r = response(200, "application/json", &[]);
        let f = diagnose_as(Protocol::Http, &r, b"{}", UNSUPPORTED_COMPATIBILITY_ID);
        assert!(find(&f, "ferrum.catalog.unavailable").is_none());
    }

    /// The route-timeout 504s are separated by their token:
    /// request_timeout when no backend held the attempt, backend_timeout when one did.
    #[test]
    fn route_timeout_504_token_separates_the_outcomes() {
        let body = br#"{"error":"Request timeout"}"#;
        let (compat, label) = ("ferrum-edge-1.0.1", "Ferrum Edge 1.0.1");
        let r = response(504, "application/json", &[("x-gateway-error", "request_timeout")]);
        let f = diagnose_as(Protocol::Http, &r, body, compat);
        assert_eq!(candidates(&f), ["upstream.route_request_timeout.not_dispatched"], "{compat}");
        let o = find(&f, "ferrum.outcome").expect("a single catalog outcome");
        assert_eq!(o.confidence, Confidence::Likely);
        assert_eq!(o.scope, anvil_domain::diagnostics::SourceScope::GatewayAdmission, "no backend held the attempt");
        let t = find(&f, "ferrum.token.request_timeout").expect("token finding");
        assert_eq!(t.confidence, Confidence::Likely);
        assert_eq!(t.scope, anvil_domain::diagnostics::SourceScope::GatewayAdmission);
        assert_eq!(t.owner, anvil_domain::diagnostics::Owner::Unknown);
        assert!(t.explanation.contains(label), "{}", t.explanation);
        assert!(t.does_not_prove.iter().any(|d| d.contains("earlier attempt")), "{:?}", t.does_not_prove);
        let upstream = anvil_domain::diagnostics::SourceScope::GatewayToUpstream;
        assert!(!f.iter().any(|x| x.code.starts_with("ferrum.") && x.scope == upstream), "no backend-leg claim: {:?}", codes(&f));

        let r = response(504, "application/json", &[("x-gateway-error", "backend_timeout")]);
        let f = diagnose_as(Protocol::Http, &r, body, compat);
        assert_eq!(candidates(&f), ["upstream.route_request_timeout.backend_held"], "{compat}");
        let o = find(&f, "ferrum.outcome").expect("backend-held catalog outcome");
        assert_eq!(o.confidence, Confidence::Likely);
        assert_eq!(o.scope, SourceScope::GatewayToUpstream);
        let t = find(&f, "ferrum.token.backend_timeout").expect("backend-held token finding");
        assert_eq!(t.confidence, Confidence::Likely);
        assert_eq!(t.scope, SourceScope::GatewayToUpstream);
        assert!(find(&f, "ferrum.token.request_timeout").is_none());
    }

    /// Release notes on a token finding come from the profile's own catalog.
    #[test]
    fn token_release_notes_follow_the_profile_release() {
        let body = br#"{"error":"Backend timeout"}"#;
        let r = response(504, "application/json", &[("x-gateway-error", "backend_timeout")]);
        let t101 = diagnose_as(Protocol::Http, &r, body, "ferrum-edge-1.0.1");
        let t101 = find(&t101, "ferrum.token.backend_timeout").unwrap();
        assert!(
            t101.explanation.contains("Ferrum Edge 1.0.1")
                && t101.explanation.contains("did not answer before its deadline")
                && !t101.explanation.contains("a backend held the request"),
            "{}",
            t101.explanation
        );
        assert_eq!(t101.confidence, Confidence::Likely);
        assert!(t101.does_not_prove.iter().any(|d| d == "That the backend received the request."), "{:?}", t101.does_not_prove);
    }

    #[test]
    fn records_name_the_catalog_actually_used() {
        let v = crate::render::catalog().version.clone();
        let t = |id: &str| FerrumTrust::Trusted { profile_name: "p".into(), compatibility_id: id.into(), channel_authenticated: true };
        let supported = [
            "ferrum-edge-1.0.1",
            "ferrum-edge-1.1.0",
            "ferrum-edge-1.2.0",
            "ferrum-edge-1.4.0",
            "ferrum-edge-1.5.0",
            "ferrum-edge-1.6.0",
            "ferrum-edge-1.7.0",
        ];
        for id in supported {
            assert_eq!(crate::catalog_version_for(&t(id)), format!("findings:{v} ferrum:{id}"));
        }
        assert_eq!(
            crate::catalog_version_for(&t(UNSUPPORTED_COMPATIBILITY_ID)),
            format!("findings:{v} ferrum:{UNSUPPORTED_COMPATIBILITY_ID}(no-catalog)")
        );
        assert_eq!(crate::catalog_version_for(&FerrumTrust::NotConfigured), format!("findings:{v} ferrum:none"));
        assert_eq!(crate::catalog_version(), format!("findings:{v} ferrum:{}", supported.join(",")));
    }

    fn codes(f: &[DiagnosticFinding]) -> Vec<&str> {
        f.iter().map(|x| x.code.as_str()).collect()
    }

    /// Live GW-010 (policy lab): a WAF 403 and an application 403 with the
    /// same bytes both reach the ambiguous finding; it must say so.
    #[test]
    fn ambiguous_outcome_names_backend_identical_bytes() {
        let r = response(403, "application/json", &[]);
        let f = diagnose(Protocol::Http, &r, br#"{"error":"Forbidden"}"#);
        let a = find(&f, "ferrum.outcome_ambiguous").expect("ambiguous finding");
        assert_eq!(a.confidence, Confidence::Unknown);
        assert!(a.alternatives.iter().any(|x| x.contains("backend returned a response with identical")), "{:?}", a.alternatives);
        assert!(!a.title.to_lowercase().contains("waf"));
    }

    /// basic_auth and hmac_auth reject a credential with the same 401 status
    /// and body; only the WWW-Authenticate challenge tells them apart (#651).
    #[test]
    fn the_challenge_tells_apart_outcomes_with_the_same_status_and_body() {
        let body = br#"{"error":"Invalid credentials"}"#;
        let hmac = response(401, "application/json", &[("www-authenticate", r#"hmac realm="ferrum-edge""#)]);
        let f = diagnose(Protocol::Http, &hmac, body);
        assert!(find(&f, "ferrum.outcome_ambiguous").is_none(), "{:?}", codes(&f));
        let o = find(&f, "ferrum.outcome").expect("one outcome");
        assert_eq!(evidence(o, "catalog.outcome"), Some("plugin.hmac_auth.invalid_credentials"));
        assert_eq!(evidence(o, "header.www-authenticate.schemes"), Some("hmac"));
        assert!(!o.explanation.contains("basic_auth"), "{}", o.explanation);

        let basic = response(401, "application/json", &[("WWW-Authenticate", r#"Basic realm="ferrum-edge", charset="UTF-8""#)]);
        let f = diagnose(Protocol::Http, &basic, body);
        assert_eq!(
            evidence(find(&f, "ferrum.outcome").expect("one outcome"), "catalog.outcome"),
            Some("plugin.basic_auth.invalid_credentials")
        );

        // A route with both plugins merges their challenges: still ambiguous,
        // and the common conclusion names neither plugin.
        let both = response(
            401,
            "application/json",
            &[("www-authenticate", r#"hmac realm="ferrum-edge", Basic realm="ferrum-edge", charset="UTF-8""#)],
        );
        for r in [&both, &response(401, "application/json", &[])] {
            let f = diagnose(Protocol::Http, r, body);
            let a = find(&f, "ferrum.outcome_ambiguous").expect("ambiguous finding");
            let candidates = evidence(a, "catalog.candidates").unwrap();
            assert!(
                candidates.contains("plugin.basic_auth.invalid_credentials") && candidates.contains("plugin.hmac_auth.invalid_credentials")
            );
            assert!(!a.explanation.contains("basic_auth") && !a.explanation.contains("hmac_auth"), "{}", a.explanation);
            assert!(a.explanation.contains("one of the outcomes listed as alternatives produced it"), "{}", a.explanation);
            assert!(a.alternatives.iter().any(|x| x.contains("(plugin.hmac_auth.invalid_credentials)")), "{:?}", a.alternatives);
        }

        // A challenge no candidate answers with narrows nothing: one the
        // catalog does not name, and one it names that would rule out every
        // candidate.
        let other = response(401, "application/json", &[("www-authenticate", r#"Negotiate"#)]);
        let f = diagnose(Protocol::Http, &other, body);
        assert!(find(&f, "ferrum.outcome_ambiguous").is_some(), "{:?}", codes(&f));
        let contrary = response(401, "application/json", &[("www-authenticate", r#"Bearer error="invalid_request""#)]);
        let f = diagnose(Protocol::Http, &contrary, body);
        let a = find(&f, "ferrum.outcome_ambiguous").unwrap_or_else(|| panic!("{:?}", codes(&f)));
        for id in ["plugin.basic_auth.invalid_credentials", "plugin.hmac_auth.invalid_credentials"] {
            assert!(evidence(a, "catalog.candidates").is_some_and(|c| c.contains(id)), "{id}: {:?}", a.evidence);
        }
        assert_eq!(evidence(a, "header.www-authenticate.schemes"), None, "{:?}", a.evidence);
        assert!(!a.explanation.contains("That holds only if"), "{}", a.explanation);
    }

    /// jwks_auth and oauth2_introspection refuse an mTLS-bound token alike
    /// under `Bearer`; their diagnoses differ, so the conclusion names
    /// neither. Under `DPoP` only jwks_auth answers, so it is the outcome.
    #[test]
    fn a_challenge_both_bearer_plugins_send_keeps_both_and_claims_neither() {
        let body = br#"{"error":"mTLS binding mismatch"}"#;
        let bearer = response(401, "application/json", &[("www-authenticate", r#"Bearer error="invalid_token""#)]);
        let f = diagnose(Protocol::Http, &bearer, body);
        let a = find(&f, "ferrum.outcome_ambiguous").expect("ambiguous finding");
        let candidates = evidence(a, "catalog.candidates").unwrap();
        assert!(candidates.contains("plugin.jwks_auth.mtls_binding_mismatch"), "{candidates}");
        assert!(candidates.contains("plugin.oauth2_introspection.mtls_binding_mismatch"), "{candidates}");
        assert!(a.explanation.contains("one of the outcomes listed as alternatives produced it"), "{}", a.explanation);
        assert!(!a.explanation.contains("jwks_auth plugin produced"), "{}", a.explanation);

        let dpop = response(401, "application/json", &[("www-authenticate", r#"DPoP error="invalid_token""#)]);
        let f = diagnose(Protocol::Http, &dpop, body);
        assert!(find(&f, "ferrum.outcome_ambiguous").is_none(), "{:?}", codes(&f));
        let o = find(&f, "ferrum.outcome").expect("one outcome");
        assert_eq!(evidence(o, "catalog.outcome"), Some("plugin.jwks_auth.mtls_binding_mismatch"));
        assert_eq!(evidence(o, "header.www-authenticate.schemes"), Some("dpop"));
    }

    /// Only a well-formed challenge of a scheme the release's catalog knows
    /// rules a candidate out; an unknown scheme or a malformed field narrows
    /// nothing, also when unconstrained candidates would survive.
    #[test]
    fn only_a_known_well_formed_challenge_narrows() {
        let missing = br#"{"error":"Authentication required"}"#;
        let plain = diagnose(Protocol::Http, &response(401, "application/json", &[]), missing);
        let base = find(&plain, "ferrum.outcome_ambiguous").map(|a| evidence(a, "catalog.candidates").unwrap().to_string());
        for header in ["Negotiate", "Negotiate YIIBhgYGKwYBBQUC==", "Basic ??"] {
            let f = diagnose(Protocol::Http, &response(401, "application/json", &[("www-authenticate", header)]), missing);
            let got = find(&f, "ferrum.outcome_ambiguous").map(|a| evidence(a, "catalog.candidates").unwrap().to_string());
            assert_eq!(got, base, "{header}: {:?}", codes(&f));
            assert!(
                f.iter().filter(|x| x.code.starts_with("ferrum.")).all(|x| evidence(x, "header.www-authenticate.schemes").is_none()),
                "{header}"
            );
        }
        let invalid = br#"{"error":"Invalid credentials"}"#;
        let f = diagnose(Protocol::Http, &response(401, "application/json", &[("www-authenticate", "Basic ??")]), invalid);
        assert!(find(&f, "ferrum.outcome_ambiguous").is_some(), "malformed: {:?}", codes(&f));
        // Combined fields and a quoted comma still parse.
        let r = response(
            401,
            "application/json",
            &[("www-authenticate", r#"hmac realm="a, b""#), ("www-authenticate", r#"Basic realm="ferrum-edge", charset="UTF-8""#)],
        );
        let f = diagnose(Protocol::Http, &r, invalid);
        let a = find(&f, "ferrum.outcome_ambiguous").expect("both offered");
        assert!(evidence(a, "catalog.candidates").unwrap().contains("plugin.hmac_auth.invalid_credentials"));
    }

    /// The schemes the audit recognizes are the catalog's challenges and the
    /// complete quoted challenges of its descriptions, never a word of their
    /// prose (the `s` of "mechanism's").
    #[test]
    fn the_known_schemes_are_the_catalogs_challenges() {
        let cat = crate::ferrum::catalog_for("ferrum-edge-1.0.1").expect("embedded catalog");
        let mut all: Vec<String> = cat.outcomes.iter().flat_map(|o| o.challenge_mentions.clone()).collect();
        all.sort();
        all.dedup();
        assert_eq!(all, ["apikey", "basic", "bearer", "clientcertificate", "dpop", "ferrum-edge", "hmac", "ws-security"]);
        assert!(!cat.knows_challenge_scheme("s"));
    }

    /// A challenge that does not follow the grammar narrows nothing, whether
    /// the candidates all name a challenge or some name none (#651).
    #[test]
    fn a_malformed_challenge_narrows_nothing() {
        let malformed = [
            r#"Basic realm="first", REALM="second""#,
            r#"hmac realm="ferrum-edge", realm="ferrum-edge""#,
            "Basic \u{a0}realm=\"ferrum-edge\"",
            "Basic\u{a0}realm=\"ferrum-edge\"",
            "Basic\trealm=\"ferrum-edge\"",
            "hmac realm=\"ferrum\u{1}edge\"",
            r#"Bearer realm="oidc", REALM="oidc""#,
            "Bearer \u{a0}realm=\"oidc\"",
            r#"Bearer realm="oidc" error="invalid_token""#,
            r#"Basic, realm="first""#,
            r#"ApiKey, realm="first""#,
            r#"hmac, realm="ferrum-edge""#,
        ];
        let invalid = br#"{"error":"Invalid credentials"}"#;
        let missing = br#"{"error":"Authentication required"}"#;
        for body in [&invalid[..], &missing[..]] {
            let plain = diagnose(Protocol::Http, &response(401, "application/json", &[]), body);
            let base = evidence(find(&plain, "ferrum.outcome_ambiguous").expect("ambiguous"), "catalog.candidates").unwrap().to_string();
            for header in malformed {
                let f = diagnose(Protocol::Http, &response(401, "application/json", &[("www-authenticate", header)]), body);
                let a = find(&f, "ferrum.outcome_ambiguous").unwrap_or_else(|| panic!("{header:?}: {:?}", codes(&f)));
                assert_eq!(evidence(a, "catalog.candidates"), Some(base.as_str()), "{header:?}");
                assert!(
                    f.iter().filter(|x| x.code.starts_with("ferrum.")).all(|x| evidence(x, "header.www-authenticate.schemes").is_none()),
                    "{header:?}"
                );
            }
        }
        // An unknown scheme narrows nothing either, and the gateway's own
        // fallback challenge still does.
        let f = diagnose(Protocol::Http, &response(401, "application/json", &[("www-authenticate", "S")]), missing);
        let a = find(&f, "ferrum.outcome_ambiguous").expect("S narrows nothing");
        let candidates = evidence(a, "catalog.candidates").unwrap();
        assert_eq!(candidates.split(", ").count(), 3, "{candidates}");
        assert!(candidates.contains("proxy.auth_phase.missing_credential") && candidates.contains("plugin.oidc_relying_party."));
        let f = diagnose(Protocol::Http, &response(401, "application/json", &[("www-authenticate", "ferrum-edge")]), missing);
        let o = find(&f, "ferrum.outcome").expect("the fallback challenge narrows");
        assert_eq!(evidence(o, "catalog.outcome"), Some("proxy.auth_phase.missing_credential"));
        assert_eq!(evidence(o, "header.www-authenticate.schemes"), Some("ferrum-edge"));
    }

    /// The header evidence names the offered schemes the release knows,
    /// which decided it, never text cut out of the field: a cut could split a
    /// secret the field holds before redaction sees it whole.
    #[test]
    fn the_header_evidence_names_the_deciding_schemes() {
        let invalid = br#"{"error":"Invalid credentials"}"#;
        let negotiate = format!("Negotiate {}==", "YIIBhgYGKwYBBQUC".repeat(20));
        let api_key = format!(r#"ApiKey realm="{}""#, "r".repeat(300));
        for (lead, schemes) in [(negotiate.as_str(), "hmac"), (api_key.as_str(), "apikey, hmac")] {
            let value = format!(r#"{lead}, hmac realm="ferrum-edge""#);
            let r = response(401, "application/json", &[("www-authenticate", value.as_str())]);
            let f = diagnose(Protocol::Http, &r, invalid);
            let o = find(&f, "ferrum.outcome").expect("one outcome");
            assert_eq!(evidence(o, "catalog.outcome"), Some("plugin.hmac_auth.invalid_credentials"));
            assert_eq!(evidence(o, "header.www-authenticate.schemes"), Some(schemes));
        }
        // A secret across the boundary of two challenges.
        let secret = r#"s3cr3t-realm", Negotiate YIIB"#;
        let r = response(401, "application/json", &[("www-authenticate", r#"hmac realm="s3cr3t-realm", Negotiate YIIBhgYG=="#)]);
        let redact = |t: &str| t.replace(secret, "[REDACTED]");
        let f = diagnose_redacted(Protocol::Http, &r, invalid, "ferrum-edge-1.0.1", Some(&redact));
        let o = find(&f, "ferrum.outcome").expect("one outcome");
        assert_eq!(evidence(o, "header.www-authenticate.schemes"), Some("hmac"));
        for x in f.iter().filter(|x| x.code.starts_with("ferrum.")) {
            assert!(x.evidence.iter().all(|e| !e.value.contains("s3cr3t")), "{}: {:?}", x.code, x.evidence);
        }
    }

    /// jwks_auth and hmac_auth answer a malformed Authorization field with
    /// the same status and body but different challenges, and the catalog
    /// has a record for each: the finding's ID, explanation and alternatives
    /// follow the challenge alike. Under `hmac` it is hmac_auth's, qualified
    /// on the challenge being the plugin's own; under `Bearer`, jwks_auth's
    /// and its oauth2_introspection look-alike stay candidates; with Basic and
    /// hmac, basic_auth's and hmac_auth's (#651).
    #[test]
    fn a_malformed_authorization_field_is_told_apart_by_its_challenge() {
        let body = br#"{"error":"Invalid Authorization header"}"#;
        let outcomes = |a: &DiagnosticFinding| a.alternatives.iter().filter(|x| x.contains("(plugin.")).count();
        // Edge v1.0.1, a single-plugin hmac_auth route.
        let hmac = response(401, "application/json", &[("www-authenticate", r#"hmac realm="ferrum-edge""#)]);
        let f = diagnose(Protocol::Http, &hmac, body);
        let o = find(&f, "ferrum.outcome").unwrap_or_else(|| panic!("{:?}", codes(&f)));
        assert_eq!(evidence(o, "catalog.outcome"), Some("plugin.hmac_auth.invalid_authorization_header"));
        assert!(o.explanation.contains("its hmac_auth plugin produced this outcome"), "{}", o.explanation);
        assert!(o.explanation.contains("the challenge Edge generated for this response reached Anvil unchanged"), "{}", o.explanation);
        assert!(!o.explanation.contains("jwks_auth"), "{}", o.explanation);
        assert!(o.does_not_prove.iter().any(|t| t.contains("security_headers")), "{:?}", o.does_not_prove);
        let cases = [
            (
                r#"Bearer error="invalid_request""#,
                "plugin.jwks_auth.invalid_authorization_header, plugin.oauth2_introspection.invalid_authorization_header",
                "hmac",
            ),
            (
                r#"Basic realm="ferrum-edge", hmac realm="ferrum-edge""#,
                "plugin.basic_auth.invalid_authorization_header, plugin.hmac_auth.invalid_authorization_header",
                "jwks",
            ),
        ];
        for (header, want, absent) in cases {
            let r = response(401, "application/json", &[("www-authenticate", header)]);
            let f = diagnose(Protocol::Http, &r, body);
            let a = find(&f, "ferrum.outcome_ambiguous").unwrap_or_else(|| panic!("{header}: {:?}", codes(&f)));
            let mut got: Vec<&str> = evidence(a, "catalog.candidates").unwrap().split(", ").collect();
            got.sort_unstable();
            assert_eq!(got.join(", "), want, "{header}");
            assert!(a.alternatives.iter().all(|x| !x.contains(absent)), "{header}: {:?}", a.alternatives);
            assert_eq!(outcomes(a), 2, "{header}: {:?}", a.alternatives);
            assert!(a.explanation.contains("one of the outcomes listed as alternatives produced it"), "{}", a.explanation);
            // The conclusion itself is conditional on the challenge: a
            // response-header policy can replace it (on an hmac_auth route,
            // with `Bearer`, hmac_auth produced the response).
            assert!(
                a.explanation.contains("That holds only if the response carries the WWW-Authenticate challenge Edge generated"),
                "{}",
                a.explanation
            );
            assert!(a.explanation.contains("an outcome the challenge ruled out may have produced the response"), "{}", a.explanation);
            assert!(a.does_not_prove.iter().any(|t| t.contains("security_headers")), "{:?}", a.does_not_prove);
        }
        // Both challenges: every record whose challenge is offered.
        let r = response(401, "application/json", &[("www-authenticate", r#"Bearer error="invalid_request", hmac realm="ferrum-edge""#)]);
        let f = diagnose(Protocol::Http, &r, body);
        let a = find(&f, "ferrum.outcome_ambiguous").unwrap_or_else(|| panic!("{:?}", codes(&f)));
        assert_eq!(outcomes(a), 3, "{:?}", a.alternatives);
        // No challenge: nothing is ruled out, and nothing is qualified on one.
        let r = response(401, "application/json", &[]);
        let f = diagnose(Protocol::Http, &r, body);
        let a = find(&f, "ferrum.outcome_ambiguous").unwrap_or_else(|| panic!("{:?}", codes(&f)));
        assert!(outcomes(a) >= 4, "{:?}", a.alternatives);
        assert!(a.does_not_prove.iter().all(|t| !t.contains("security_headers")), "{:?}", a.does_not_prove);
        assert!(!a.explanation.contains("That holds only if"), "{}", a.explanation);
    }

    /// No plugin rejects a request without a credential: Edge's
    /// authentication phase answers it with the route's challenge. The
    /// condition on that challenge names Edge's challenge for the response,
    /// never a rejecting plugin's (#651).
    #[test]
    fn a_missing_credential_decided_by_its_challenge_is_conditioned_on_edges_challenge() {
        let missing = br#"{"error":"Authentication required"}"#;
        let r = response(401, "application/json", &[("www-authenticate", r#"hmac realm="ferrum-edge""#)]);
        let f = diagnose(Protocol::Http, &r, missing);
        let o = find(&f, "ferrum.outcome").unwrap_or_else(|| panic!("{:?}", codes(&f)));
        assert_eq!(evidence(o, "catalog.outcome"), Some("proxy.auth_phase.missing_credential"));
        assert_eq!(evidence(o, "header.www-authenticate.schemes"), Some("hmac"));
        assert!(o.explanation.contains("the challenge Edge generated for this response reached Anvil unchanged"), "{}", o.explanation);
        assert!(o.explanation.contains("its authentication phase produced this outcome"), "{}", o.explanation);
        assert!(!o.explanation.contains("plugin produced this outcome"), "{}", o.explanation);
        for text in std::iter::once(&o.explanation).chain(&o.does_not_prove) {
            assert!(!text.contains("rejecting plugin") && !text.contains("rejected the request"), "{text}");
        }
    }

    /// The records this change split or reworded say no more than their
    /// sources show: the gRPC deadline that expires while an authenticate or
    /// authorize plugin runs is the deadline handler's, in either phase, and
    /// the HMAC malformed-header record drops `AUTH-021` (the routing
    /// refusal alone) from the failure-matrix seed associations it kept; the
    /// rest stay consistent with `fixture_index` (they are seeds, not cases
    /// that send a malformed header).
    #[test]
    fn the_split_and_reworded_records_claim_only_their_sources() {
        let cat = crate::ferrum::catalog_for("ferrum-edge-1.0.1").expect("embedded catalog");
        let get = |id: &str| cat.outcomes.iter().find(|o| o.id == id).unwrap_or_else(|| panic!("{id}"));
        let deadline = &get("proxy.auth_phase.grpc_deadline_exceeded").minimum_truthful_diagnosis;
        assert!(deadline.contains("its gRPC deadline handler, during the authentication or authorization phase, produced"), "{deadline}");
        let hmac = get("plugin.hmac_auth.invalid_authorization_header");
        assert!(!hmac.fixture_ids.iter().any(|f| f == "AUTH-021"), "{:?}", hmac.fixture_ids);
        assert!(hmac.fixture_ids.iter().all(|f| cat_index_has(f, &hmac.id)), "{:?}", hmac.fixture_ids);
    }

    /// Whether the 1.0.1 catalog's `fixture_index` maps `fixture` to `id`.
    fn cat_index_has(fixture: &str, id: &str) -> bool {
        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../../../../catalog/ferrum/ferrum-edge-1.0.1/outcomes.json")).expect("catalog");
        raw["fixture_index"][fixture].as_array().is_some_and(|ids| ids.iter().any(|v| v == id))
    }

    #[test]
    fn wire_challenges_follow_the_grammar() {
        let schemes = |v: &str| {
            crate::ferrum::wire_challenges(v).map(|c| c.iter().map(|x| (x.scheme.clone(), x.text.to_string())).collect::<Vec<_>>())
        };
        let one = |s: &str, t: &str| Some(vec![(s.to_string(), t.to_string())]);
        assert_eq!(schemes("Negotiate YIIBhgYGKwYBBQUC=="), one("negotiate", "Negotiate YIIBhgYGKwYBBQUC=="));
        assert_eq!(schemes(r#"Bearer realm="x", error="invalid_token""#), one("bearer", r#"Bearer realm="x", error="invalid_token""#));
        assert_eq!(schemes(r#"Bearer realm = "a\"b""#), one("bearer", r#"Bearer realm = "a\"b""#));
        assert_eq!(schemes("ferrum-edge"), one("ferrum-edge", "ferrum-edge"));
        // A lone word, or one ending in "=", is a token68.
        assert_eq!(schemes("Basic realm="), one("basic", "Basic realm="));
        // OWS may precede a comma, after a bare scheme too.
        assert_eq!(
            schemes("ferrum-edge \t, Negotiate"),
            Some(vec![("ferrum-edge".into(), "ferrum-edge".into()), ("negotiate".into(), "Negotiate".into())])
        );
        // A space, then an empty element, opens the auth-param list.
        assert_eq!(schemes(r#"Basic , realm="x""#), one("basic", r#"Basic , realm="x""#));
        // obs-text in a quoted string is any octet from 0x80, whatever
        // character its UTF-8 encodes (U+0085 here).
        assert_eq!(schemes("Negotiate realm=\"a\u{85}b\", hmac").map(|c| c.len()), Some(2));
        assert_eq!(
            schemes(r#" , Basic realm="a, b", charset=UTF-8 ,, Bearer , Negotiate abc= "#),
            Some(vec![
                ("basic".into(), r#"Basic realm="a, b", charset=UTF-8"#.into()),
                ("bearer".into(), "Bearer".into()),
                ("negotiate".into(), "Negotiate abc=".into()),
            ])
        );
        for bad in [
            "",
            " , ",
            "Basic ??",
            "Basic??",
            "Basic realm=\"x\"=",
            r#"Basic realm="x"#,
            r#"Basic realm="x" charset="y""#,
            r#"Basic realm="x", REALM="y""#,
            "Basic \u{a0}realm=x",
            "Basic\trealm=x",
            "Basic realm=\"\u{7f}\"",
            "Basic realm=\"a\\\u{1}\"",
            r#"Basic, realm="x""#,
            "Basic \t realm=x",
            "Negotiate abc, realm=x",
            "realm=x",
            "=x",
        ] {
            assert_eq!(schemes(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn catalog_challenges_parse_only_as_challenges() {
        let cat = crate::ferrum::catalog_for("ferrum-edge-1.0.1").expect("embedded catalog");
        let schemes = |id: &str| cat.outcome(id).unwrap_or_else(|| panic!("{id}")).challenge_schemes.clone();
        assert_eq!(schemes("plugin.basic_auth.invalid_credentials"), Some(vec!["basic".to_string()]));
        assert_eq!(schemes("plugin.hmac_auth.invalid_credentials"), Some(vec!["hmac".to_string()]));
        // Every catalog value is either parsed as challenge schemes or, when it
        // is prose (a merged challenge list), left unconstrained.
        let mut parsed = 0;
        for o in &cat.outcomes {
            if let Some(s) = &o.challenge_schemes {
                parsed += 1;
                assert!(!s.is_empty() && s.iter().all(|x| x.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')), "{}: {s:?}", o.id);
            }
        }
        assert!(parsed >= 90, "{parsed}");
    }

    /// A token-less 503 `Response buffering capacity exceeded` is the reject-path
    /// form of a gateway-generated (plugin short-circuit) response the
    /// retained-response budget refused. Core budget refusals (for example
    /// ai_response_guard's redact window) send it with no OpenAPI validation
    /// involved. The two candidates' diagnoses differ, so the common conclusion
    /// claims neither: it names no plugin, no decompression and no backend
    /// handoff, and the capacity-only outcome is listed as an alternative.
    #[test]
    fn synthetic_capacity_refusal_renders_a_capacity_only_common_conclusion() {
        let compat = "ferrum-edge-1.0.1";
        let r = response(503, "application/json", &[]);
        let f = diagnose_as(Protocol::Http, &r, br#"{"error":"Response buffering capacity exceeded"}"#, compat);
        let a = find(&f, "ferrum.outcome_ambiguous").expect("ambiguous finding");
        let cat = crate::ferrum::catalog_for(compat).expect("embedded catalog");
        let core = cat.outcome("gateway.capacity.synthetic_response_buffer").expect("core synthetic outcome");
        assert!(a.explanation.contains("one of the outcomes listed as alternatives produced it"), "{}", a.explanation);
        assert!(a.alternatives.iter().any(|x| x.contains(&core.minimum_truthful_diagnosis)), "{:?}", a.alternatives);
        let lower = a.explanation.to_lowercase();
        for claim in ["decompress", "openapi", "backend answered"] {
            assert!(!lower.contains(claim), "{claim:?} in {}", a.explanation);
        }
        let candidates: Vec<&str> = evidence(a, "catalog.candidates").expect("candidates").split(", ").collect();
        assert_eq!(
            candidates,
            ["gateway.capacity.synthetic_response_buffer", "plugin.openapi_validator.synthetic_response_decode_capacity"],
            "the backend form (backend_error) is not a candidate"
        );
        assert!(!codes(&f).contains(&"ferrum.outcome"), "{:?}", codes(&f));
    }

    /// v0.9.21 relays a backend's own WebSocket upgrade refusal unchanged and
    /// without X-Gateway-Error (#7414): a tokenless handshake refusal that
    /// matches a gateway outcome keeps the relayed-backend alternative and no
    /// owner, while a bound diagnostic reference whose record names the
    /// gateway's rejection settles the author.
    #[test]
    fn a_tokenless_websocket_refusal_on_a_relaying_release_may_be_the_backends() {
        let body = br#"{"error":"Backend connection limit exceeded"}"#;
        let r = response(503, "application/json", &[]);
        let relayed = |f: &[DiagnosticFinding]| {
            let o = find(f, "ferrum.outcome").unwrap_or_else(|| panic!("no outcome: {:?}", codes(f)));
            assert!(
                o.evidence.iter().any(|e| e.key == "catalog.outcome" && e.value == "protocol.ws.backend_connection_limit"),
                "{:?}",
                o.evidence
            );
            (o.confidence, o.owner, o.alternatives.iter().any(|a| a.contains("relayed its answer unchanged")))
        };
        let f = diagnose_as(Protocol::WebSocket, &r, body, "ferrum-edge-1.0.1");
        let (confidence, owner, alternative) = relayed(&f);
        assert_eq!((confidence, owner, alternative), (Confidence::Unknown, Owner::Unknown, true));
        let o = find(&f, "ferrum.outcome").unwrap();
        assert!(o.does_not_prove.iter().any(|d| d.contains("rather than the backend whose refusal it relays")), "{:?}", o.does_not_prove);

        // The same signal over plain HTTP is not a relayed upgrade refusal.
        let f = diagnose_as(Protocol::Http, &r, body, "ferrum-edge-1.0.1");
        let plain = find(&f, "ferrum.outcome");
        assert!(plain.is_none_or(|o| o.alternatives.iter().all(|a| !a.contains("relayed its answer unchanged"))), "{plain:?}");

        // A bound reference whose record names the gateway's rejection settles the author.
        let record = br#"{"schema_version":"ferrum.diagnostic_ref.v1","ref":"fd1_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f","namespace":"ferrum","created_at":"2026-11-27T10:00:00Z","expires_at":"2099-01-01T00:00:00Z","protocol":"http1","status":503,"gateway_error":null,"detail_available":true,"detail":{"error_class":null,"body_error_class":null,"rejection_phase":null,"route_timeout_phase":null,"backend_dispatch":"not_dispatched","proxy_id":"ws","backend_target":null,"duration_bucket":"lt_10ms","rejection":{"source":"gateway","phase":"backend_admission"}}}"#;
        let view = crate::gateway_detail::parse_view(record).expect("a valid record");
        let detail = crate::gateway_detail::GatewayDetail::Looked {
            reference: view.reference.clone(),
            endpoint: "http://127.0.0.1:18090".into(),
            channel_authenticated: true,
            outcome: crate::gateway_detail::LookupOutcome::Resolved(Box::new(view)),
        };
        let trust =
            FerrumTrust::Trusted { profile_name: "lab".into(), compatibility_id: "ferrum-edge-1.0.1".into(), channel_authenticated: false };
        let ps = ProtocolStatus::Http { status: r.status, reason: None };
        let f = crate::diagnose(&DiagnosticInput {
            protocol: Protocol::WebSocket,
            method: "GET",
            preparation_failure: None,
            attempts: &[],
            response: Some(&r),
            body,
            stream: None,
            protocol_status: &ps,
            trust: &trust,
            tls_verification_enabled: true,
            credentials_stripped_on_redirect: false,
            protocol_fallback_from: None,
            workload: None,
            gateway_detail: Some(&detail),
            redact: None,
        })
        .findings;
        let (confidence, _, alternative) = relayed(&f);
        assert_eq!(confidence, Confidence::Likely);
        assert!(!alternative);
    }
}
