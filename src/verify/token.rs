//! Verifying a centarisone access token. Contract: `contract/auth/verify/access-token.md`.

use serde_json::Value;
use thiserror::Error;

use super::claims::{AccessClaims, is_expired, is_not_yet_valid, seconds};
use crate::core::{CoreError, HttpFetch, Issuer, JwtOutcome, now_secs};

/// RFC 9068: a centarisone access token's JWT header `typ`.
const ACCESS_TOKEN_TYP: &str = "at+jwt";

/// The first check that an access token did not pass.
#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum RejectReason {
    #[error("signature did not verify (unknown kid, unsupported alg, or bad signature)")]
    Signature,
    #[error("typ is not at+jwt")]
    WrongTyp,
    #[error("iss does not match the configured issuer")]
    WrongIssuer,
    #[error("exp is not in the future")]
    Expired,
    #[error("nbf is in the future")]
    NotYetValid,
    /// `aud` is the token's project number. A correctly-signed token issued for a different
    /// project must not verify here.
    #[error("aud does not match the configured audience (project number)")]
    WrongAudience,
    /// All of the above is right, but another claim is absent, empty or of a wrong type.
    #[error("a claim is absent or of a wrong type")]
    MalformedClaims,
    /// Only at a sign-in, a refresh or `client_credentials`: the token is for another client.
    #[error("client_id is not ours")]
    WrongClient,
    /// Only at a sign-in or `client_credentials`: the token is not for the expected `sub`.
    #[error("sub is not the expected one")]
    WrongSubject,
}

#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// An API answers 401.
    #[error("token rejected: {0}")]
    Rejected(#[from] RejectReason),
    /// The keys could not be read, or the verifier is set up wrong. It says nothing about the
    /// token: an API answers 503.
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
    let JwtOutcome::Ok {
        typ, mut claims, ..
    } = outcome
    else {
        return Err(RejectReason::Signature);
    };
    if typ.as_deref() != Some(ACCESS_TOKEN_TYP) {
        return Err(RejectReason::WrongTyp);
    }
    let is = |name: &str, want: &str| claims.get(name).and_then(Value::as_str) == Some(want);
    if !is("iss", configured_issuer) {
        return Err(RejectReason::WrongIssuer);
    }
    if !is("aud", expected_audience) {
        return Err(RejectReason::WrongAudience);
    }
    if is_expired(&claims, now) {
        return Err(RejectReason::Expired);
    }
    if is_not_yet_valid(&claims, now) {
        return Err(RejectReason::NotYetValid);
    }

    // serde takes `null` for an absent claim, and no fraction for a whole number.
    if ["email", "name", "org_id"]
        .map(|name| claims.get(name))
        .contains(&Some(&Value::Null))
    {
        return Err(RejectReason::MalformedClaims);
    }
    for name in ["exp", "iat"] {
        let seconds = seconds(&claims, name).ok_or(RejectReason::MalformedClaims)?;
        claims[name] = seconds.into();
    }
    serde_json::from_value::<AccessClaims>(claims)
        .ok()
        .filter(|claims| !claims.sub.is_empty() && !claims.client_id.is_empty())
        .ok_or(RejectReason::MalformedClaims)
}

/// Verifies centarisone access tokens. The discovery document is read on the first check and kept
/// for an hour, the keys for 5 minutes. Threads can share one.
pub struct Verifier {
    issuer: Box<dyn CheckSignature>,
    /// Every token's `aud` must equal this exactly.
    audience: String,
}

trait CheckSignature: Send + Sync {
    fn check(&self, token: &str) -> Result<(JwtOutcome, String), CoreError>;
}

impl<Http: Send + Sync> CheckSignature for Issuer<Http> {
    fn check(&self, token: &str) -> Result<(JwtOutcome, String), CoreError> {
        Issuer::check(self, token)
    }
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    /// `audience` is this product's project number. No request goes out here, so an API can start
    /// while CentarisOne is down. [`CoreError::InvalidConfig`] when `issuer_url` is not `https` or
    /// `audience` is empty.
    pub fn new(
        issuer_url: &str,
        audience: impl Into<String>,
        http: impl HttpFetch + Send + Sync + 'static,
    ) -> Result<Self, VerifyError> {
        let audience = audience.into();
        if audience.is_empty() {
            return Err(CoreError::InvalidConfig("the audience is empty").into());
        }
        Ok(Self {
            issuer: Box::new(Issuer::new(issuer_url, http)?),
            audience,
        })
    }

    pub fn verify_access_token(&self, token: &str) -> Result<AccessClaims, VerifyError> {
        let (outcome, iss) = self.issuer.check(token)?;
        Ok(check_access_token(
            outcome,
            &iss,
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
            "not_yet_valid" => RejectReason::NotYetValid,
            "malformed_claims" => RejectReason::MalformedClaims,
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

    fn check(change: Value) -> Result<AccessClaims, RejectReason> {
        let mut claims = serde_json::json!({
            "iss": "i", "sub": "s", "aud": "a", "exp": 11, "iat": 1, "jti": "SENTINEL",
            "client_id": "c", "scope": "", "sid": "SENTINEL", "email": "SENTINEL",
        });
        for (name, value) in change.as_object().unwrap() {
            claims[name] = value.clone();
        }
        let outcome = JwtOutcome::Ok {
            kid: "k".into(),
            typ: Some("at+jwt".into()),
            claims,
        };
        check_access_token(outcome, "i", "a", 10)
    }

    #[test]
    fn a_time_may_have_a_fraction_and_null_is_a_wrong_type() {
        use serde_json::json;
        assert_eq!(check(json!({"exp": 10.5, "iat": 1.5})).unwrap().iat, 1);
        let refused = [
            (json!({"exp": null}), RejectReason::Expired),
            (json!({"nbf": 10.5}), RejectReason::NotYetValid),
            (json!({"nbf": null}), RejectReason::NotYetValid),
            (json!({"email": null}), RejectReason::MalformedClaims),
            (json!({"roles": null}), RejectReason::MalformedClaims),
        ];
        for (change, want) in refused {
            assert_eq!(check(change.clone()).unwrap_err(), want, "{change}");
        }
    }

    #[test]
    fn debug_output_shows_no_email_session_or_token_id() {
        let claims = check(serde_json::json!({})).unwrap();
        assert!(!format!("{claims:?}").contains("SENTINEL"));
    }
}
