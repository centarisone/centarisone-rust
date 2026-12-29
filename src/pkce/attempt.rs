use serde::{Deserialize, Serialize};
use url::Url;

use super::challenge::{code_challenge_s256, generate_code_verifier, generate_opaque_token};
use crate::core::{CoreError, ct_str_eq, same_issuer};

/// One sign-in between `begin_login` and the matching `exchange_code`, of either client.
///
/// The callback is another request, so the application stores the attempt with serde until then.
/// Whoever reads it can finish the sign-in, so tie it to the browser that started it, for example
/// with its key in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. Finding it by the `state` of the
/// callback alone is not enough. Use it once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LoginAttempt {
    /// The issuer and client it was made for. Another client refuses it.
    pub issuer: String,
    pub client_id: String,
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    /// Open this in the browser to start the sign-in.
    pub authorize_url: String,
}

impl LoginAttempt {
    pub fn state(&self) -> &str {
        &self.state
    }

    /// Check 1 of a callback: all but the code.
    pub(crate) fn check_callback(
        &self,
        issuer: &str,
        client_id: &str,
        state: &str,
        iss: Option<&str>,
    ) -> Result<(), CallbackRefused> {
        if !same_issuer(&self.issuer, issuer) || self.client_id != client_id {
            return Err(CallbackRefused::OtherClient);
        }
        if state.is_empty() || !ct_str_eq(state, &self.state) {
            return Err(CallbackRefused::State);
        }
        if !iss.is_some_and(|iss| same_issuer(iss, issuer)) {
            return Err(CallbackRefused::Issuer);
        }
        Ok(())
    }
}

impl std::fmt::Debug for LoginAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginAttempt")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

pub(crate) enum CallbackRefused {
    OtherClient,
    State,
    Issuer,
}

pub(crate) const EMPTY_CODE: &str = "code is empty";

/// The `scope` of a sign-in: the caller's own, or the default.
pub(crate) fn scope_text<S: AsRef<str>>(scopes: Option<&[S]>) -> Result<String, &'static str> {
    let Some(scopes) = scopes else {
        return Ok("openid email profile offline_access".into());
    };
    let scopes: Vec<&str> = scopes.iter().map(AsRef::as_ref).collect();
    let scope = scopes.join(" ");
    if scope.split(' ').any(|s| s == "openid") {
        Ok(scope)
    } else {
        Err("scopes do not hold openid")
    }
}

/// The three values that belong to one attempt only.
pub(crate) struct Secrets {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) code_verifier: String,
}

impl Secrets {
    pub(crate) fn generate() -> Self {
        Self {
            state: generate_opaque_token(),
            nonce: generate_opaque_token(),
            code_verifier: generate_code_verifier(64),
        }
    }

    pub(crate) fn into_attempt(
        self,
        authorization_endpoint: &str,
        issuer: &str,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        optional: &[(&str, Option<&str>)],
    ) -> Result<LoginAttempt, CoreError> {
        let mut url = Url::parse(authorization_endpoint)
            .map_err(|_| CoreError::Discovery("authorization_endpoint is not a URL".into()))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", scope)
            .append_pair("state", &self.state)
            .append_pair("nonce", &self.nonce)
            .append_pair("code_challenge", &code_challenge_s256(&self.code_verifier))
            .append_pair("code_challenge_method", "S256")
            .extend_pairs(optional.iter().filter_map(|(k, v)| Some((k, (*v)?))));
        Ok(LoginAttempt {
            issuer: issuer.to_string(),
            client_id: client_id.to_string(),
            state: self.state,
            nonce: self.nonce,
            code_verifier: self.code_verifier,
            redirect_uri: redirect_uri.to_string(),
            authorize_url: url.into(),
        })
    }
}
