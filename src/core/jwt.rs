//! The pure, network-free half of token checking: does a compact JWT's signature verify under
//! RS256 against a JWK Set? Contract: `contract/auth/core/jwt-verify.md`. No claim (`exp`, `iss`,
//! `typ`, ...) is checked here: that is a caller's business rule (see [`crate::verify`]).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use jsonwebtoken::{Algorithm, DecodingKey, crypto};
use serde_json::{Map, Value};

use super::{CoreError, Jwk, JwkSet};

/// The result of checking one token's signature. Deliberately not a `Result<_, CoreError>`:
/// every outcome here is an ordinary verification result a caller must branch on, not an
/// exceptional failure (I/O, parse-of-a-document-we-trust) like [`CoreError`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JwtOutcome {
    /// Signature verified. Carries the decoded claims, unexamined.
    Ok {
        kid: String,
        /// The header's `typ`, if present (e.g. `"at+jwt"` for a centarisone access token,
        /// `"JWT"` for an ID token) — a caller distinguishing token types needs this, and it
        /// lives in the header, not the claims.
        typ: Option<String>,
        claims: serde_json::Value,
    },
    /// No key in the set has the `kid` the token's header names (or the header has no `kid`
    /// at all).
    UnknownKid,
    /// The header's `alg` is not `RS256` — centarisone only ever signs `RS256`, and accepting
    /// another algorithm here (including `none`) would open an algorithm-confusion hole.
    UnsupportedAlg,
    /// The `kid` and `alg` matched a key, but the signature did not verify against it.
    BadSignature,
    /// Not a well-formed compact JWT (not three segments, or a segment is not base64url without
    /// padding, or not a JSON object), or its header has `crit`.
    Malformed,
}

impl std::fmt::Debug for JwtOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ok { kid, typ, .. } => f
                .debug_struct("Ok")
                .field("kid", kid)
                .field("typ", typ)
                .finish_non_exhaustive(),
            Self::UnknownKid => f.write_str("UnknownKid"),
            Self::UnsupportedAlg => f.write_str("UnsupportedAlg"),
            Self::BadSignature => f.write_str("BadSignature"),
            Self::Malformed => f.write_str("Malformed"),
        }
    }
}

struct Parsed<'a> {
    kid: Option<String>,
    typ: Option<String>,
    claims: Map<String, Value>,
    signed: &'a str,
    signature: &'a str,
}

/// All that needs no key. jsonwebtoken's own parser ignores `crit`.
fn parse(token: &str) -> Result<Parsed<'_>, JwtOutcome> {
    let malformed = JwtOutcome::Malformed;
    let Some((signed, signature)) = token.rsplit_once('.') else {
        return Err(malformed);
    };
    let Some((header, claims)) = signed.split_once('.') else {
        return Err(malformed);
    };
    let (Some(header), Some(claims)) = (json_part(header), json_part(claims)) else {
        return Err(malformed);
    };
    let text = |name: &str| match header.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(JwtOutcome::Malformed),
    };
    let (alg, kid, typ) = (text("alg")?, text("kid")?, text("typ")?);
    if alg.is_none() || header.contains_key("crit") || B64.decode(signature).is_err() {
        return Err(malformed);
    }
    if alg.as_deref() != Some("RS256") {
        return Err(JwtOutcome::UnsupportedAlg);
    }
    Ok(Parsed {
        kid,
        typ,
        claims,
        signed,
        signature,
    })
}

fn json_part(part: &str) -> Option<Map<String, Value>> {
    serde_json::from_slice(&B64.decode(part).ok()?).ok()
}

/// Reads the `kid` out of a token that [`verify_signature`] could accept, without checking the
/// signature. A caller uses this to decide which key to fetch (e.g. through
/// [`CachedJwks::find`](super::CachedJwks::find)).
pub fn header_kid(token: &str) -> Option<String> {
    parse(token).ok()?.kid
}

pub fn verify_signature(token: &str, jwks: &JwkSet) -> JwtOutcome {
    let parsed = match parse(token) {
        Ok(parsed) => parsed,
        Err(outcome) => return outcome,
    };
    match parsed.kid.as_deref().and_then(|kid| jwks.find(kid)) {
        Some(jwk) => verify_with_key(parsed, jwk),
        None => JwtOutcome::UnknownKid,
    }
}

/// [`verify_signature`] with the key that `find` gets from the cache. An error means the keys could
/// not be read, which says nothing about the token.
pub(super) fn verify_with(
    token: &str,
    find: impl FnOnce(&str) -> Result<Jwk, CoreError>,
) -> Result<JwtOutcome, CoreError> {
    let parsed = match parse(token) {
        Ok(parsed) => parsed,
        Err(outcome) => return Ok(outcome),
    };
    let Some(kid) = parsed.kid.as_deref() else {
        return Ok(JwtOutcome::UnknownKid);
    };
    match find(kid) {
        Ok(jwk) => Ok(verify_with_key(parsed, &jwk)),
        Err(CoreError::UnknownKid(_)) => Ok(JwtOutcome::UnknownKid),
        Err(e) => Err(e),
    }
}

fn verify_with_key(parsed: Parsed<'_>, jwk: &Jwk) -> JwtOutcome {
    let verified = DecodingKey::from_rsa_components(&jwk.n, &jwk.e).and_then(|key| {
        let message = parsed.signed.as_bytes();
        crypto::verify(parsed.signature, message, &key, Algorithm::RS256)
    });
    if matches!(verified, Ok(true)) {
        JwtOutcome::Ok {
            kid: jwk.kid.clone(),
            typ: parsed.typ,
            claims: Value::Object(parsed.claims),
        }
    } else {
        JwtOutcome::BadSignature
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::CachedJwks;
    use crate::testing::vector_path;
    use std::fs;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        token: String,
        outcome: String,
        #[serde(default)]
        claims: Option<serde_json::Value>,
    }

    #[derive(serde::Deserialize)]
    struct Fixture {
        jwks: JwkSet,
        cases: Vec<Case>,
    }

    fn fixture() -> Fixture {
        let path = vector_path("core/testcases/jwt-verify.json");
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "read {}: {e} (run `cargo run --example gen_core_fixtures`)",
                path.display()
            )
        });
        serde_json::from_str(&raw).expect("parse jwt-verify.json fixture")
    }

    #[test]
    fn matches_spec_fixture() {
        let fx = fixture();
        assert!(!fx.cases.is_empty());

        for case in &fx.cases {
            let outcome = verify_signature(&case.token, &fx.jwks);
            match case.outcome.as_str() {
                "ok" => match outcome {
                    JwtOutcome::Ok { claims, .. } => {
                        assert_eq!(
                            Some(claims),
                            case.claims.clone(),
                            "case {:?} claims mismatch",
                            case.name
                        );
                    }
                    other => panic!("case {:?} expected Ok, got {other:?}", case.name),
                },
                "unknown_kid" => {
                    assert_eq!(outcome, JwtOutcome::UnknownKid, "case {:?}", case.name)
                }
                "unsupported_alg" => {
                    assert_eq!(outcome, JwtOutcome::UnsupportedAlg, "case {:?}", case.name)
                }
                "bad_signature" => {
                    assert_eq!(outcome, JwtOutcome::BadSignature, "case {:?}", case.name)
                }
                "malformed" => assert_eq!(outcome, JwtOutcome::Malformed, "case {:?}", case.name),
                other => panic!("unknown expected outcome {other:?} in case {:?}", case.name),
            }
        }
    }

    #[test]
    fn a_token_that_no_key_can_save_causes_no_fetch() {
        let fx = fixture();
        let keys = CachedJwks::new(300, || Ok(fixture().jwks));
        let mut seen = 0;
        for case in &fx.cases {
            if case.outcome == "malformed" || case.outcome == "unsupported_alg" {
                assert!(verify_with(&case.token, |kid| keys.find(kid)).is_ok());
                seen += 1;
            }
        }
        assert!(seen > 0);
        assert_eq!(keys.fetch_count(), 0);
    }
}
