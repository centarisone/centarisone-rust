use serde::{Deserialize, Serialize};
use url::Url;

use super::challenge::{code_challenge_s256, generate_code_verifier, generate_opaque_token};
use crate::core::CoreError;

/// One sign-in between `begin_login` and the matching `exchange_code`, of either client.
///
/// The callback is another request, so the application keeps the attempt until then. It
/// serializes with serde, and the fields are public for an application that stores them one by
/// one. Whoever reads it can finish the sign-in: keep it where only this browser's session
/// reaches it, and use it once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginAttempt {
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
}

impl std::fmt::Debug for LoginAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginAttempt")
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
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
            state: self.state,
            nonce: self.nonce,
            code_verifier: self.code_verifier,
            redirect_uri: redirect_uri.to_string(),
            authorize_url: url.into(),
        })
    }
}
