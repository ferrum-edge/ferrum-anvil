//! Local credential checks that need no network (decode is not verification).

use anvil_auth::ResolvedAuth;
use anvil_diagnostics::Draft;
use anvil_domain::diagnostics::{Confidence, EvidenceSource, Owner, Severity, SourceScope};

fn check_token(token: &str, out: &mut Vec<Draft>) {
    if token.split('.').count() != 3 {
        return;
    }
    let Ok(i) = anvil_auth::jwt::inspect(token, anvil_domain::Timestamp::now(), 0) else { return };
    // The claim as the token has it, and the instant it names.
    let raw = |name| i.claims.get(name).map(|v| v.to_string()).unwrap_or_default();
    let when = |name| {
        let claim = anvil_auth::jwt::NumericDate::from_claim(i.claims.get(name));
        claim.and_then(|t| t.to_timestamp()).map(|d| d.to_rfc3339()).unwrap_or_default()
    };
    match i.time_status {
        anvil_auth::jwt::TimeStatus::Expired => out.push(
            Draft::new(
                "auth.token_expired_locally",
                "local.credentials",
                Confidence::Likely,
                SourceScope::LocalClient,
                Owner::Caller,
                Severity::Warning,
            )
            .ev(EvidenceSource::LocalValidation, "jwt.exp", raw("exp"))
            .var("when", when("exp")),
        ),
        anvil_auth::jwt::TimeStatus::NotYetValid => out.push(
            Draft::new(
                "auth.token_not_yet_valid_locally",
                "local.credentials",
                Confidence::Likely,
                SourceScope::LocalClient,
                Owner::Caller,
                Severity::Warning,
            )
            .ev(EvidenceSource::LocalValidation, "jwt.nbf", raw("nbf"))
            .var("when", when("nbf")),
        ),
        _ => {}
    }
}

/// AUTH-004/005: flag bearer JWTs that are expired / not yet valid by the local clock.
pub fn bearer_expiry(auth: &ResolvedAuth, out: &mut Vec<Draft>) {
    match auth {
        ResolvedAuth::Bearer { token, .. } => check_token(token, out),
        ResolvedAuth::OAuth2 { access_token, .. } => check_token(access_token, out),
        ResolvedAuth::Dpop { access_token, .. } => check_token(access_token, out),
        ResolvedAuth::Multi(v) => v.iter().for_each(|a| bearer_expiry(a, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// RFC 7519 §2: a NumericDate may have a fraction, and such a token is
    /// flagged like any other.
    #[test]
    fn a_token_with_fractional_times_is_flagged_with_its_own_value() {
        let now = anvil_domain::Timestamp::now().unix_seconds();
        let seg = |v: serde_json::Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        for (claim, seconds, code) in
            [("exp", now - 600, "auth.token_expired_locally"), ("nbf", now + 600, "auth.token_not_yet_valid_locally")]
        {
            let claims = serde_json::json!({ claim: seconds as f64 + 0.5 });
            let mut out = Vec::new();
            check_token(&format!("{}.{}.c2ln", seg(serde_json::json!({"alg": "HS256"})), seg(claims)), &mut out);
            assert_eq!(out.len(), 1, "{claim}: {out:?}");
            let shown = format!("{:?}", out[0]);
            assert!(shown.contains(code), "{shown}");
            assert!(shown.contains(&format!("{seconds}.5")), "{shown}");
            assert!(shown.contains(&anvil_domain::Timestamp::from_unix(seconds, 500_000_000).unwrap().to_rfc3339()), "{shown}");
        }
    }
}
