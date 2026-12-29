//! `AccessClaims`: the neutral claim set centarisone puts in a user access token. Mirrors
//! `centarisone`'s own `AccessClaims` exactly: never invent a claim not in that contract.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The claims of an access token that passed every check.
///
/// `roles` and `permissions` are the grants without a condition, in the organization `org_id`, as
/// they were when the token was issued. A permission that a deny policy takes away is still in the
/// list, and a grant with a condition is not. A project that uses conditions or policies asks
/// [`check_permission`](super::check_permission) and does not decide from these.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub client_id: String,
    pub scope: String,
    /// Empty for a service account.
    pub sid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

impl std::fmt::Debug for AccessClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessClaims")
            .field("iss", &self.iss)
            .field("sub", &self.sub)
            .field("aud", &self.aud)
            .field("client_id", &self.client_id)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

/// A time claim in whole seconds.
pub(super) fn seconds(claims: &Value, name: &str) -> Option<i64> {
    claims.get(name)?.as_f64().map(|n| n as i64)
}

/// No leeway. A token without a number in `exp` is expired.
pub(super) fn is_expired(claims: &Value, now: i64) -> bool {
    let exp = claims.get("exp").and_then(Value::as_f64);
    exp.is_none_or(|exp| exp <= now as f64)
}

pub(super) fn is_not_yet_valid(claims: &Value, now: i64) -> bool {
    let nbf = claims.get("nbf");
    nbf.is_some_and(|nbf| nbf.as_f64().is_none_or(|nbf| nbf > now as f64))
}
