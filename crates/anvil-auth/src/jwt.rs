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

/// A NumericDate (RFC 7519 §2): seconds since the epoch, which may have a
/// fraction. Compared as integers, so a boundary is not moved by rounding.
/// Claims come from the token, so arithmetic saturates and never wraps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NumericDate {
    /// Rounded toward negative infinity.
    secs: i64,
    /// Added to `secs`, below one second.
    nanos: u32,
}

impl NumericDate {
    /// The time claim `v`; `None` when it is absent or not a number. A fraction
    /// is read to the microsecond, about what a JSON number (`f64`) resolves
    /// at today's dates, so a claim with up to six decimals is exact.
    pub fn from_claim(v: Option<&serde_json::Value>) -> Option<Self> {
        let v = v?;
        if let Some(secs) = v.as_i64() {
            return Some(NumericDate { secs, nanos: 0 });
        }
        let f = v.as_f64()?;
        let whole = f.floor();
        let micros = ((f - whole) * 1e6).round() as u32;
        // `as` saturates. A fraction that rounds up to one is the next second.
        let secs = whole as i64;
        Some(if micros >= 1_000_000 {
            NumericDate { secs: secs.saturating_add(1), nanos: 0 }
        } else {
            NumericDate { secs, nanos: micros * 1_000 }
        })
    }

    /// Whole seconds since the epoch, rounded toward negative infinity.
    pub fn unix_seconds(self) -> i64 {
        self.secs
    }

    /// `self` moved by `secs` seconds.
    pub fn saturating_add(self, secs: i64) -> Self {
        NumericDate { secs: self.secs.saturating_add(secs), ..self }
    }

    /// `self` moved back by `secs` seconds.
    pub fn saturating_sub(self, secs: i64) -> Self {
        NumericDate { secs: self.secs.saturating_sub(secs), ..self }
    }

    /// Seconds from `earlier` to `self`, rounded up: positive exactly when
    /// `self` is later.
    pub fn seconds_after(self, earlier: Self) -> i64 {
        self.secs.saturating_sub(earlier.secs).saturating_add((self.nanos > earlier.nanos).into())
    }

    /// The instant with its fraction; `None` when out of range.
    pub fn to_timestamp(self) -> Option<Timestamp> {
        Timestamp::from_unix(self.secs, self.nanos)
    }
}

impl From<Timestamp> for NumericDate {
    fn from(t: Timestamp) -> Self {
        NumericDate { secs: t.unix_seconds(), nanos: t.subsec_nanos() }
    }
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
    let now = NumericDate::from(now);
    let exp = NumericDate::from_claim(claims.get("exp"));
    let nbf = NumericDate::from_claim(claims.get("nbf"));
    let shown = |t: NumericDate| t.to_timestamp().map(|d| d.to_rfc3339()).unwrap_or_default();
    let mut notes = vec!["Decoded only: the signature has not been verified.".to_string()];
    let time_status = if let Some(n) = nbf.filter(|n| now.saturating_add(leeway_secs) < *n) {
        notes.push(format!("Not valid until {} (local clock).", shown(n)));
        TimeStatus::NotYetValid
    } else if let Some(e) = exp {
        if now.saturating_sub(leeway_secs) >= e {
            notes.push(format!("Expired at {} (local clock).", shown(e)));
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
    /// becomes valid at that very instant, on a clock with nanoseconds, and
    /// the leeway moves the instant without rounding it.
    #[test]
    fn fractional_time_claims_are_honored() {
        use TimeStatus::*;
        let seg = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let inspected = |claims: &str, (secs, nanos), leeway| {
            let t = format!("{}.{}.c2ln", seg(r#"{"alg":"HS256"}"#), seg(claims));
            inspect(&t, Timestamp::from_unix(secs, nanos).unwrap(), leeway).unwrap()
        };
        for (claims, now, leeway, expected) in [
            (r#"{"nbf":1000.25,"exp":2000.5}"#, (1000, 249_999_999), 0, NotYetValid),
            (r#"{"nbf":1000.25,"exp":2000.5}"#, (1000, 250_000_000), 0, Valid),
            (r#"{"nbf":1000.25,"exp":2000.5}"#, (999, 250_000_000), 1, Valid),
            (r#"{"nbf":1000.25,"exp":2000.5}"#, (2000, 499_999_999), 0, Valid),
            (r#"{"nbf":1000.25,"exp":2000.5}"#, (2000, 500_000_000), 0, Expired),
            (r#"{"nbf":1000.25,"exp":2000.5}"#, (2001, 499_999_999), 1, Valid),
            (r#"{"nbf":1000.25,"exp":2000.5}"#, (2001, 500_000_000), 1, Expired),
            // Below a millisecond, at today's dates.
            (r#"{"exp":1767225600.0005}"#, (1_767_225_600, 499_999), 0, Valid),
            (r#"{"exp":1767225600.0005}"#, (1_767_225_600, 500_000), 0, Expired),
            (r#"{"nbf":1767225600.123457,"exp":1767225601}"#, (1_767_225_600, 123_456_999), 0, NotYetValid),
            (r#"{"nbf":1767225600.123457,"exp":1767225601}"#, (1_767_225_600, 123_457_000), 0, Valid),
            // Fractions that a binary number does not hold exactly.
            (r#"{"exp":1023.003}"#, (1024, 2_999_999), 1, Valid),
            (r#"{"exp":1023.003}"#, (1024, 3_000_000), 1, Expired),
            (r#"{"exp":999.9999999}"#, (999, 999_999_999), 0, Valid),
            (r#"{"exp":-0.5}"#, (-1, 499_999_999), 0, Valid),
            (r#"{"exp":-0.5}"#, (-1, 500_000_000), 0, Expired),
        ] {
            assert_eq!(inspected(claims, now, leeway).time_status, expected, "{claims} at {now:?} with leeway {leeway}");
        }
        let notes = |claims, now| inspected(claims, now, 0).notes;
        let expired = notes(r#"{"exp":1767225600.5}"#, (1_767_225_601, 0));
        assert!(expired.contains(&"Expired at 2026-01-01T00:00:00.500+00:00 (local clock).".into()), "{expired:?}");
        let early = notes(r#"{"nbf":1767225600.5}"#, (1_767_225_600, 250_000_000));
        assert!(early.contains(&"Not valid until 2026-01-01T00:00:00.500+00:00 (local clock).".into()), "{early:?}");
        // A whole second is shown without a fraction, as ever.
        let whole = notes(r#"{"exp":1767225600}"#, (1_767_225_600, 1));
        assert!(whole.contains(&"Expired at 2026-01-01T00:00:00+00:00 (local clock).".into()), "{whole:?}");
    }

    /// Claims and leeway of any size are compared, never wrapped or a panic.
    #[test]
    fn time_claims_at_the_limits_saturate() {
        let at = |v: serde_json::Value| NumericDate::from_claim(Some(&v));
        let (min, max) = (at(i64::MIN.into()).unwrap(), at(i64::MAX.into()).unwrap());
        assert_eq!((min.saturating_sub(1), max.saturating_add(1)), (min, max));
        assert_eq!((min.seconds_after(max), max.seconds_after(min)), (i64::MIN, i64::MAX));
        assert_eq!((at(1e300.into()), at((-1e300).into())), (Some(max), Some(min)));
        assert_eq!((min.to_timestamp(), max.to_timestamp()), (None, None));
        for v in [serde_json::json!("1767225600"), serde_json::Value::Null, serde_json::json!([1])] {
            assert_eq!(at(v), None);
        }
        let seg = |v: serde_json::Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        let now = Timestamp::from_unix(1_767_225_600, 1).unwrap();
        for (claims, expected) in [
            (serde_json::json!({"exp": i64::MIN}), TimeStatus::Expired),
            (serde_json::json!({"exp": i64::MAX}), TimeStatus::Valid),
            (serde_json::json!({"nbf": i64::MAX}), TimeStatus::NotYetValid),
        ] {
            let t = format!("{}.{}.c2ln", seg(serde_json::json!({"alg": "HS256"})), seg(claims.clone()));
            for leeway in [0, 60] {
                assert_eq!(inspect(&t, now, leeway).unwrap().time_status, expected, "{claims}");
            }
        }
    }

    #[test]
    fn unsigned_token_is_flagged() {
        let t = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.";
        let i = inspect(t, Timestamp::now(), 0).unwrap();
        assert!(i.notes.iter().any(|n| n.contains("unsigned")));
    }

    fn token(claims: serde_json::Value) -> String {
        let seg = |v: serde_json::Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        format!("{}.{}.c2ln", seg(serde_json::json!({"alg": "HS256"})), seg(claims))
    }

    /// RFC 7519 §4.1.4: a token is not accepted "on or after" `exp`; §4.1.5:
    /// not before `nbf`. The leeway widens both ends by the same amount.
    #[test]
    fn time_status_at_the_exact_boundaries_and_with_leeway() {
        let at = |t: &str, secs, leeway| inspect(t, Timestamp::from_unix_seconds(secs).unwrap(), leeway).unwrap().time_status;
        let t = token(serde_json::json!({"nbf": 1000, "exp": 2000}));
        for (secs, leeway, expected) in [
            (999, 0, TimeStatus::NotYetValid),
            (1000, 0, TimeStatus::Valid),
            (1999, 0, TimeStatus::Valid),
            (2000, 0, TimeStatus::Expired),
            (969, 30, TimeStatus::NotYetValid),
            (970, 30, TimeStatus::Valid),
            (2029, 30, TimeStatus::Valid),
            (2030, 30, TimeStatus::Expired),
        ] {
            assert_eq!(at(&t, secs, leeway), expected, "at {secs} with {leeway} s leeway");
        }
        // Without `exp` nothing claims the token is still valid.
        assert_eq!(at(&token(serde_json::json!({"nbf": 1000})), 5000, 0), TimeStatus::NoExpiry);
        assert_eq!(at(&token(serde_json::json!({"nbf": 1000})), 999, 0), TimeStatus::NotYetValid);
    }

    /// The typed fields are what the editor shows, so an additional claim of
    /// the same name never replaces them; one the profile leaves unset stands.
    #[test]
    fn additional_claims_never_replace_the_typed_ones() {
        let now = Timestamp::from_unix_seconds(1_800_000_000).unwrap();
        let key = "tok-SENSITIVE-jwt-hmac-claims-test-key";
        let claims = JwtClaims { sub: Some("bob".into()), aud: Some("api".into()), expires_in_secs: Some(60), ..Default::default() };
        let extra = serde_json::json!({"sub": "admin", "aud": "other", "exp": 9_999_999_999i64, "iat": 1, "iss": "extra", "role": "r"});
        let t = sign(JwtAlgorithm::HS256, key, &claims, &extra, Some("k1"), now).unwrap();
        let i = inspect(&t, now, 0).unwrap();
        let expected = [
            ("sub", serde_json::json!("bob")),
            ("aud", serde_json::json!("api")),
            ("exp", serde_json::json!(1_800_000_060)),
            ("iat", serde_json::json!(1_800_000_000)),
            ("iss", serde_json::json!("extra")),
            ("role", serde_json::json!("r")),
        ];
        for (name, value) in expected {
            assert_eq!(i.claims[name], value, "{name}");
        }
        assert_eq!(i.header["kid"], "k1");
    }

    #[test]
    fn an_empty_secret_or_claims_that_are_not_an_object_are_not_signed() {
        let now = Timestamp::from_unix_seconds(1_800_000_000).unwrap();
        let sign = |alg, key, extra| sign(alg, key, &JwtClaims::default(), &extra, None, now).map_err(|e| e.to_string());
        for alg in [JwtAlgorithm::HS256, JwtAlgorithm::HS384, JwtAlgorithm::HS512] {
            assert_eq!(sign(alg, "", serde_json::Value::Null).unwrap_err(), "JWT HMAC secret is empty", "anyone could sign with it");
        }
        for extra in [serde_json::json!([]), serde_json::json!("sub"), serde_json::json!(1)] {
            let e = sign(JwtAlgorithm::HS256, "tok-SENSITIVE-jwt-hmac-claims-test-key", extra).unwrap_err();
            assert_eq!(e, "additional JWT claims must be a JSON object");
        }
    }
}
