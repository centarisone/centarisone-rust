//! What is accepted as the ID token of a sign-in. Contract: `contract/auth/verify/id-token.md`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::core::{JwtOutcome, ct_str_eq};

/// The claims of an ID token that passed every check.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
}

impl std::fmt::Debug for IdClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdClaims")
            .field("iss", &self.iss)
            .field("sub", &self.sub)
            .field("aud", &self.aud)
            .field("exp", &self.exp)
            .field("nonce", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// The first check that an ID token did not pass.
#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum IdTokenReason {
    #[error("the signature did not verify with a key of the issuer")]
    Signature,
    #[error("typ is not that of an ID token")]
    WrongTyp,
    #[error("iss is not the configured issuer")]
    WrongIssuer,
    #[error("aud is not our client_id")]
    WrongAudience,
    #[error("exp is not in the future")]
    Expired,
    #[error("nonce is not that of this attempt")]
    WrongNonce,
    #[error("sub is absent or empty")]
    NoSubject,
}

pub(crate) fn check_id_token(
    outcome: JwtOutcome,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<IdClaims, IdTokenReason> {
    let JwtOutcome::Ok { typ, claims, .. } = outcome else {
        return Err(IdTokenReason::Signature);
    };
    if typ.is_some_and(|typ| typ != "JWT") {
        return Err(IdTokenReason::WrongTyp);
    }
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let owned = |name: &str| text(name).map(str::to_string);
    let number = |name: &str| {
        let value = claims.get(name)?;
        value.as_i64().or_else(|| value.as_f64().map(|n| n as i64))
    };

    let iss = owned("iss")
        .filter(|iss| iss == issuer)
        .ok_or(IdTokenReason::WrongIssuer)?;
    let aud = owned("aud")
        .filter(|aud| aud == client_id)
        .ok_or(IdTokenReason::WrongAudience)?;
    let exp = number("exp")
        .filter(|exp| *exp > now)
        .ok_or(IdTokenReason::Expired)?;
    let nonce = owned("nonce")
        .filter(|got| !got.is_empty() && ct_str_eq(got, nonce))
        .ok_or(IdTokenReason::WrongNonce)?;
    let sub = owned("sub")
        .filter(|sub| !sub.is_empty())
        .ok_or(IdTokenReason::NoSubject)?;

    Ok(IdClaims {
        iss,
        sub,
        aud,
        exp,
        nonce,
        iat: number("iat"),
        auth_time: number("auth_time"),
        sid: owned("sid"),
        email: owned("email"),
        email_verified: claims.get("email_verified").and_then(Value::as_bool),
        name: owned("name"),
        org_id: owned("org_id"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{JwkSet, verify_signature};
    use crate::testing::vectors;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Case {
        name: String,
        token: String,
        outcome: String,
        reason: Option<String>,
        claims: Option<Value>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fixture {
        configured_issuer: String,
        client_id: String,
        nonce: String,
        now: i64,
        jwks: JwkSet,
        cases: Vec<Case>,
    }

    fn name_of(reason: IdTokenReason) -> &'static str {
        match reason {
            IdTokenReason::Signature => "signature",
            IdTokenReason::WrongTyp => "wrong_typ",
            IdTokenReason::WrongIssuer => "wrong_issuer",
            IdTokenReason::WrongAudience => "wrong_audience",
            IdTokenReason::Expired => "expired",
            IdTokenReason::WrongNonce => "wrong_nonce",
            IdTokenReason::NoSubject => "no_subject",
        }
    }

    #[test]
    fn matches_the_contract() {
        let fx: Fixture = vectors("verify/testcases/id-token.json");
        assert!(!fx.cases.is_empty());
        for case in fx.cases {
            let got = check_id_token(
                verify_signature(&case.token, &fx.jwks),
                &fx.configured_issuer,
                &fx.client_id,
                &fx.nonce,
                fx.now,
            );
            match (case.outcome.as_str(), got) {
                ("ok", Ok(claims)) => {
                    let claims = serde_json::to_value(claims).unwrap();
                    assert_eq!(Some(claims), case.claims, "case {:?}", case.name);
                }
                ("rejected", Err(reason)) => {
                    let want = case.reason.as_deref();
                    assert_eq!(Some(name_of(reason)), want, "case {:?}", case.name);
                }
                (outcome, got) => panic!("case {:?}: want {outcome}, got {got:?}", case.name),
            }
        }
    }
}
