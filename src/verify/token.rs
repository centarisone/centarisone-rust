//! Verifying a centarisone access token. Contract: `contract/auth/verify/access-token.md`.

use thiserror::Error;

use super::claims::AccessClaims;
use crate::core::{
    CachedJwks, CoreError, HttpFetch, Issuer, JwksFetch, JwtOutcome, now_secs, verify_with_cache,
};

/// RFC 9068: a centarisone access token's JWT header `typ`.
const ACCESS_TOKEN_TYP: &str = "at+jwt";

#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum RejectReason {
    #[error("signature did not verify (unknown kid, unsupported alg, or bad signature)")]
    Signature,
    #[error("typ is not at+jwt")]
    WrongTyp,
    #[error("iss does not match the configured issuer")]
    WrongIssuer,
    #[error("exp is in the past")]
    Expired,
    /// `aud` is the token's project number. A correctly-signed token issued for a different
    /// project must not verify here.
    #[error("aud does not match the configured audience (project number)")]
    WrongAudience,
    /// The signature verified and `typ` was right, but the claims don't deserialize as
    /// `AccessClaims` at all (missing a required field, wrong type, ...).
    #[error("claims did not deserialize as AccessClaims")]
    MalformedClaims,
    /// Only at a sign-in, a refresh or `client_credentials`: the token is for another client.
    #[error("client_id is not ours")]
    WrongClient,
    /// Only at a sign-in or `client_credentials`: the token is not for the expected `sub`.
    #[error("sub is not the expected one")]
    WrongSubject,
}

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("token rejected: {0}")]
    Rejected(#[from] RejectReason),
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// Every check after the key lookup, for `expected_audience`: the project number of the product
/// that takes the token.
pub(crate) fn check_access_token(
    outcome: JwtOutcome,
    configured_issuer: &str,
    expected_audience: &str,
    now: i64,
) -> Result<AccessClaims, RejectReason> {
    let JwtOutcome::Ok { typ, claims, .. } = outcome else {
        return Err(RejectReason::Signature);
    };

    if typ.as_deref() != Some(ACCESS_TOKEN_TYP) {
        return Err(RejectReason::WrongTyp);
    }

    let access_claims: AccessClaims =
        serde_json::from_value(claims).map_err(|_| RejectReason::MalformedClaims)?;

    if access_claims.iss != configured_issuer {
        return Err(RejectReason::WrongIssuer);
    }
    if access_claims.aud != expected_audience {
        return Err(RejectReason::WrongAudience);
    }
    if access_claims.exp <= now {
        return Err(RejectReason::Expired);
    }

    Ok(access_claims)
}

/// Verifies centarisone access tokens against a live issuer: discovery runs once at
/// construction, and the keys are cached for 5 minutes and read again once on an unknown `kid`.
/// Threads can share one.
pub struct Verifier {
    issuer: String,
    /// Every token's `aud` must equal this exactly.
    audience: String,
    keys: CachedJwks<JwksFetch>,
}

impl Verifier {
    /// `issuer_url` and `audience` (this product's project number) are the only configuration:
    /// the address of the keys comes from `<issuer_url>/.well-known/openid-configuration`.
    pub fn new(
        issuer_url: &str,
        audience: impl Into<String>,
        http: impl HttpFetch + Send + Sync + 'static,
    ) -> Result<Self, VerifyError> {
        let issuer = Issuer::discover(issuer_url, http)?;
        Ok(Self {
            issuer: issuer.discovery.issuer,
            audience: audience.into(),
            keys: issuer.keys,
        })
    }

    /// [`VerifyError::Rejected`] is about the token. [`VerifyError::Core`] means the keys could
    /// not be read, and says nothing about the token.
    pub fn verify_access_token(&self, token: &str) -> Result<AccessClaims, VerifyError> {
        let outcome = verify_with_cache(token, &self.keys)?;
        Ok(check_access_token(
            outcome,
            &self.issuer,
            &self.audience,
            now_secs(),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{JwkSet, verify_signature};
    use crate::testing::vector_path;
    use std::fs;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        token: String,
        outcome: String,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        claims: Option<AccessClaims>,
    }

    #[derive(serde::Deserialize)]
    struct Fixture {
        configured_issuer: String,
        configured_audience: String,
        now: i64,
        jwks: JwkSet,
        cases: Vec<Case>,
    }

    fn fixture() -> Fixture {
        let path = vector_path("verify/testcases/access-token.json");
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "read {}: {e} (run `cargo run --example gen_verify_fixtures`)",
                path.display()
            )
        });
        serde_json::from_str(&raw).expect("parse access-token.json fixture")
    }

    fn reason_of(name: &str) -> RejectReason {
        match name {
            "signature" => RejectReason::Signature,
            "wrong_typ" => RejectReason::WrongTyp,
            "wrong_issuer" => RejectReason::WrongIssuer,
            "expired" => RejectReason::Expired,
            "wrong_audience" => RejectReason::WrongAudience,
            other => panic!("unknown reason {other:?} in fixture"),
        }
    }

    #[test]
    fn matches_spec_fixture() {
        let fx = fixture();
        assert!(!fx.cases.is_empty());

        for case in &fx.cases {
            let result = check_access_token(
                verify_signature(&case.token, &fx.jwks),
                &fx.configured_issuer,
                &fx.configured_audience,
                fx.now,
            );
            match case.outcome.as_str() {
                "ok" => {
                    let claims = result
                        .unwrap_or_else(|e| panic!("case {:?} should verify: {e}", case.name));
                    assert_eq!(Some(claims), case.claims.clone(), "case {:?}", case.name);
                }
                "rejected" => {
                    let err = result
                        .err()
                        .unwrap_or_else(|| panic!("case {:?} should be rejected", case.name));
                    let want =
                        reason_of(case.reason.as_deref().expect("reason on a rejected case"));
                    assert_eq!(err, want, "case {:?}", case.name);
                }
                other => panic!("unknown expected outcome {other:?} in case {:?}", case.name),
            }
        }
    }
}
