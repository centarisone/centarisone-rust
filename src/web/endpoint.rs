use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use url::form_urlencoded::byte_serialize;

use super::WebError;
use super::client::debug_without_tokens;
use super::config::ServiceConfig;
use crate::core::{
    CoreError, Discovery, HttpFetchBasic, HttpResponse, Issuer, TokenAnswer, now_secs, read_tokens,
    sent,
};
use crate::verify::{AccessClaims, RejectReason, check_access_token};

/// A token for the application's own service account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceToken {
    pub access_token: String,
    pub expires_in: Option<i64>,
    pub access_claims: AccessClaims,
}

debug_without_tokens!(ServiceToken);

/// What every client with a secret shares.
pub(super) struct TokenEndpoint<Http> {
    client_id: String,
    project_number: String,
    authorization: String,
    pub(super) issuer: Issuer<Http>,
}

impl<Http: HttpFetchBasic + Send + Sync + 'static> TokenEndpoint<Http> {
    pub(super) fn new(config: &ServiceConfig, http: Http) -> Result<Self, WebError> {
        config.check()?;
        Ok(Self {
            client_id: config.client_id.clone(),
            project_number: config.project_number.clone(),
            authorization: basic_authorization(&config.client_id, &config.client_secret),
            issuer: Issuer::new(&config.issuer, http).map_err(before_sending)?,
        })
    }

    pub(super) fn client_credentials(&self) -> Result<ServiceToken, WebError> {
        let answer = self.ask(&[("grant_type", "client_credentials")])?;
        let access_claims = self.check_access(&answer.access_token, Some(&self.client_id))?;
        Ok(ServiceToken {
            expires_in: answer.expires_in(),
            access_token: answer.access_token,
            access_claims,
        })
    }

    pub(super) fn ask(&self, form: &[(&str, &str)]) -> Result<TokenAnswer, WebError> {
        let discovery = self.issuer.prepare().map_err(before_sending)?;
        let url = &discovery.token_endpoint;
        Ok(read_tokens(url, &sent(self.post(url, form))?)?)
    }

    pub(super) fn discovery(&self) -> Result<Arc<Discovery>, WebError> {
        self.issuer.discovery().map_err(before_sending)
    }

    pub(super) fn post(&self, url: &str, form: &[(&str, &str)]) -> Result<HttpResponse, CoreError> {
        let http = &self.issuer.http;
        http.post_form_basic(url, &self.authorization, form)
    }

    pub(super) fn check_access(
        &self,
        token: &str,
        sub: Option<&str>,
    ) -> Result<AccessClaims, WebError> {
        let (outcome, issuer) = self.issuer.check_new(token).map_err(after_sending)?;
        let claims = check_access_token(outcome, &issuer, &self.project_number, now_secs())
            .and_then(|claims| {
                if claims.client_id != self.client_id {
                    Err(RejectReason::WrongClient)
                } else if sub.is_some_and(|sub| sub != claims.sub) {
                    Err(RejectReason::WrongSubject)
                } else {
                    Ok(claims)
                }
            });
        claims.map_err(WebError::AccessTokenRefused)
    }
}

pub(super) fn before_sending(e: CoreError) -> WebError {
    WebError::from_core(e, false)
}

pub(super) fn after_sending(e: CoreError) -> WebError {
    WebError::from_core(e, true)
}

/// `client_secret_basic` (RFC 6749 §2.3.1): each part is form-encoded before the two are joined.
fn basic_authorization(client_id: &str, client_secret: &str) -> String {
    let encode = |s: &str| byte_serialize(s.as_bytes()).collect::<String>();
    let pair = format!("{}:{}", encode(client_id), encode(client_secret));
    format!("Basic {}", B64.encode(pair))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vectors;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BasicCase {
        name: String,
        client_id: String,
        client_secret: String,
        authorization: String,
    }

    #[test]
    fn basic_authentication_matches_the_contract() {
        let cases: Vec<BasicCase> = vectors("pkce/testcases/basic-auth.json");
        assert!(!cases.is_empty());
        for case in cases {
            let got = basic_authorization(&case.client_id, &case.client_secret);
            assert_eq!(got, case.authorization, "case {:?}", case.name);
        }
    }
}
