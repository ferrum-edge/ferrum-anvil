//! JWT helper: signs with user-supplied key material only, and inspects
//! tokens. Decoding is NOT verification; inspection reports time-claim status
//! against the local clock and says explicitly that the signature is unverified.

use crate::AuthError;
use anvil_domain::Timestamp;
use anvil_domain::auth::{JwtAlgorithm, JwtClaims};
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Serialize;

fn alg(a: JwtAlgorithm) -> Algorithm {
    match a {
        JwtAlgorithm::HS256 => Algorithm::HS256,
        JwtAlgorithm::HS384 => Algorithm::HS384,
        JwtAlgorithm::HS512 => Algorithm::HS512,
        JwtAlgorithm::RS256 => Algorithm::RS256,
        JwtAlgorithm::ES256 => Algorithm::ES256,
    }
}

pub fn sign(
    algorithm: JwtAlgorithm,
    key: &str,
    claims: &JwtClaims,
    extra: &serde_json::Value,
    kid: Option<&str>,
    now: Timestamp,
) -> Result<String, AuthError> {
    let mut body = serde_json::Map::new();
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            body.insert(k.clone(), v.clone());
        }
    } else if !extra.is_null() {
        return Err(AuthError::Invalid("additional JWT claims must be a JSON object".into()));
    }
    let ts = now.unix_seconds();
    body.insert("iat".into(), ts.into());
    if let Some(v) = &claims.iss {
        body.insert("iss".into(), v.clone().into());
    }
    if let Some(v) = &claims.sub {
        body.insert("sub".into(), v.clone().into());
    }
    if let Some(v) = &claims.aud {
        body.insert("aud".into(), v.clone().into());
    }
    // The offsets come from a profile (possibly imported): out of range is
    // refused, never wrapped into another time.
    if let Some(e) = claims.expires_in_secs {
        let exp = ts.checked_add(e).ok_or_else(|| AuthError::Invalid("JWT expires-in offset is out of range".into()))?;
        body.insert("exp".into(), exp.into());
    }
    if let Some(n) = claims.not_before_offset_secs {
        let nbf = ts.checked_add(n).ok_or_else(|| AuthError::Invalid("JWT not-before offset is out of range".into()))?;
        body.insert("nbf".into(), nbf.into());
    }
    let mut header = Header::new(alg(algorithm));
    header.kid = kid.map(|s| s.to_string());
    let enc =
        match algorithm {
            JwtAlgorithm::HS256 | JwtAlgorithm::HS384 | JwtAlgorithm::HS512 => {
                if key.is_empty() {
                    return Err(AuthError::Invalid("JWT HMAC secret is empty".into()));
                }
                EncodingKey::from_secret(key.as_bytes()).map_err(|e| AuthError::Invalid(format!("JWT HMAC secret is not usable: {e}")))?
            }
            JwtAlgorithm::RS256 => EncodingKey::from_rsa_pem(key.as_bytes())
                .map_err(|e| AuthError::Invalid(format!("RS256 key is not a valid RSA PEM: {e}")))?,
            JwtAlgorithm::ES256 => EncodingKey::from_ec_pem(key.as_bytes())
                .map_err(|e| AuthError::Invalid(format!("ES256 key is not a valid P-256 PEM: {e}")))?,
        };
    jsonwebtoken::encode(&header, &serde_json::Value::Object(body), &enc)
        .map_err(|e| AuthError::Invalid(format!("JWT signing failed: {e}")))
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TimeStatus {
    Valid,
    Expired,
    NotYetValid,
    NoExpiry,
}

#[derive(Debug, Clone, Serialize)]
pub struct Inspection {
    pub header: serde_json::Value,
    pub claims: serde_json::Value,
    pub time_status: TimeStatus,
    /// Always false: decoding does not verify the signature.
    pub signature_verified: bool,
    pub notes: Vec<String>,
}

/// A time claim in seconds since the epoch. RFC 7519 §2 lets a NumericDate have
/// a fraction, so `1767225600.5` is as good a value as `1767225600`.
fn numeric_date(claims: &serde_json::Value, name: &str) -> Option<f64> {
    claims.get(name).and_then(|v| v.as_f64())
}

/// The instant of the time claim `name` to the second; `None` when the claim is
/// absent, not a number or out of range.
pub fn time_claim(claims: &serde_json::Value, name: &str) -> Option<Timestamp> {
    numeric_date(claims, name).and_then(|t| Timestamp::from_unix_seconds(t.floor() as i64))
}

/// Decode a JWT for display. Never treats the token as verified.
pub fn inspect(token: &str, now: Timestamp, leeway_secs: i64) -> Result<Inspection, AuthError> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::Invalid("not a compact JWS (expected three dot-separated parts)".into()));
    }
    let dec = |s: &str| -> Result<serde_json::Value, AuthError> {
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s.trim_end_matches('='))
            .map_err(|_| AuthError::Invalid("JWT segment is not base64url".into()))?;
        serde_json::from_slice(&b).map_err(|_| AuthError::Invalid("JWT segment is not JSON".into()))
    };
    let header = dec(parts[0])?;
    let claims = dec(parts[1])?;
    let ts = now.unix_millis() as f64 / 1000.0;
    let leeway = leeway_secs as f64;
    let exp = numeric_date(&claims, "exp");
    let nbf = numeric_date(&claims, "nbf");
    let shown = |name| time_claim(&claims, name).map(|d| d.to_rfc3339()).unwrap_or_default();
    let mut notes = vec!["Decoded only: the signature has not been verified.".to_string()];
    let time_status = if nbf.is_some_and(|n| ts + leeway < n) {
        notes.push(format!("Not valid until {} (local clock).", shown("nbf")));
        TimeStatus::NotYetValid
    } else if let Some(e) = exp {
        if ts - leeway >= e {
            notes.push(format!("Expired at {} (local clock).", shown("exp")));
            TimeStatus::Expired
        } else {
            TimeStatus::Valid
        }
    } else {
        TimeStatus::NoExpiry
    };
    if let Some(a) = header.get("alg").and_then(|a| a.as_str())
        && a.eq_ignore_ascii_case("none")
    {
        notes.push("Header declares alg \"none\": the token is unsigned and must never be accepted as verified.".into());
    }
    Ok(Inspection { header, claims, time_status, signature_verified: false, notes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hs256_sign_then_inspect_times() {
        let now = Timestamp::from_unix_seconds(1_800_000_000).unwrap();
        let claims = JwtClaims { sub: Some("bob".into()), expires_in_secs: Some(60), ..Default::default() };
        let t = sign(JwtAlgorithm::HS256, "bob-jwt-secret-key-12345678901234", &claims, &serde_json::Value::Null, None, now).unwrap();
        let i = inspect(&t, now, 0).unwrap();
        assert_eq!(i.time_status, TimeStatus::Valid);
        assert!(!i.signature_verified);
        let later = Timestamp::from_unix_seconds(1_800_000_061).unwrap();
        assert_eq!(inspect(&t, later, 0).unwrap().time_status, TimeStatus::Expired);
        // Independent verification with the same secret.
        let mut v = jsonwebtoken::Validation::new(Algorithm::HS256);
        v.validate_exp = false;
        v.required_spec_claims.clear();
        jsonwebtoken::decode::<serde_json::Value>(
            &t,
            &jsonwebtoken::DecodingKey::from_secret(b"bob-jwt-secret-key-12345678901234").unwrap(),
            &v,
        )
        .unwrap();
    }

    #[test]
    fn time_offsets_out_of_range_are_refused() {
        let now = Timestamp::from_unix_seconds(1_800_000_000).unwrap();
        // The offsets are refused before the key is read.
        let key = "tok-SENSITIVE-jwt-hmac-test-key";
        let exp = JwtClaims { expires_in_secs: Some(i64::MAX), ..Default::default() };
        let e = sign(JwtAlgorithm::HS256, key, &exp, &serde_json::Value::Null, None, now).unwrap_err();
        assert_eq!(e.to_string(), "JWT expires-in offset is out of range");
        let nbf = JwtClaims { not_before_offset_secs: Some(i64::MAX - 1), ..Default::default() };
        let e = sign(JwtAlgorithm::HS256, key, &nbf, &serde_json::Value::Null, None, now).unwrap_err();
        assert_eq!(e.to_string(), "JWT not-before offset is out of range");
    }

    /// RFC 7519 §2: a NumericDate may have a fraction. Such a token expires and
    /// becomes valid at that very instant, not a second earlier or later.
    #[test]
    fn fractional_time_claims_are_honored() {
        let seg = |v: serde_json::Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        let claims = serde_json::json!({"nbf": 1000.25, "exp": 2000.5});
        let t = format!("{}.{}.c2ln", seg(serde_json::json!({"alg": "HS256"})), seg(claims));
        let at = |millis, leeway| inspect(&t, Timestamp::from_unix_millis(millis).unwrap(), leeway).unwrap();
        for (millis, leeway, expected) in [
            (1_000_249, 0, TimeStatus::NotYetValid),
            (1_000_250, 0, TimeStatus::Valid),
            (999_250, 1, TimeStatus::Valid),
            (2_000_499, 0, TimeStatus::Valid),
            (2_000_500, 0, TimeStatus::Expired),
            (2_001_499, 1, TimeStatus::Valid),
            (2_001_500, 1, TimeStatus::Expired),
        ] {
            assert_eq!(at(millis, leeway).time_status, expected, "at {millis} ms with leeway {leeway}");
        }
        let shown = Timestamp::from_unix_seconds(2000).unwrap().to_rfc3339();
        assert!(at(3_000_000, 0).notes.contains(&format!("Expired at {shown} (local clock).")));
    }

    #[test]
    fn unsigned_token_is_flagged() {
        let t = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.";
        let i = inspect(t, Timestamp::now(), 0).unwrap();
        assert!(i.notes.iter().any(|n| n.contains("unsigned")));
    }
}
