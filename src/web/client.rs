use std::sync::Arc;

use serde::{Deserialize, Serialize};
use url::Url;

use super::config::{WebConfig, is_number};
use super::endpoint::{ServiceToken, TokenEndpoint, after_sending, before_sending};
use super::{LoginAttempt, WebError};
use crate::core::{
    CoreError, Discovery, HttpFetchBasic, UNEXPECTED_200, issuer_base, now_secs, read_refusal, sent,
};
use crate::pkce::{EMPTY_CODE, Secrets, scope_text};
use crate::verify::{AccessClaims, IdClaims, check_id_token};

/// What the application can ask for at the start of a sign-in. `default()` asks for nothing; set
/// the fields on it.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct LoginOptions {
    /// 16 digits: the organization to sign in to.
    pub organization_number: Option<String>,
    /// In place of `openid email profile offline_access`. Must hold `openid`.
    pub scopes: Option<Vec<String>>,
    pub idp_hint: Option<String>,
    pub login_hint: Option<String>,
    pub prompt: Option<String>,
}

/// A finished sign-in. Both tokens passed every check.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SignIn {
    pub access_token: String,
    pub id_token: String,
    /// Only when `offline_access` was given.
    pub refresh_token: Option<String>,
    /// Seconds, when the answer says it. `access_claims.exp` always has the time.
    pub expires_in: Option<i64>,
    pub access_claims: AccessClaims,
    pub id_claims: IdClaims,
}

/// Store `refresh_token` before anything else: the old one is used up.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RefreshedTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: Option<i64>,
    pub access_claims: AccessClaims,
}

macro_rules! debug_without_tokens {
    ($($name:ident),+) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("sub", &self.access_claims.sub)
                    .field("expires_in", &self.expires_in)
                    .finish_non_exhaustive()
            }
        }
    )+};
}
debug_without_tokens!(SignIn, RefreshedTokens);
pub(super) use debug_without_tokens;

/// Signs people in to one web application.
pub struct WebClient<Http> {
    config: WebConfig,
    endpoint: TokenEndpoint<Http>,
}

impl<Http> std::fmt::Debug for WebClient<Http> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<Http: HttpFetchBasic + Send + Sync + 'static> WebClient<Http> {
    /// Checks `config`. No request goes out, so an application can start while CentarisOne is
    /// down. Make one at start-up and share it: it keeps the discovery document and the keys.
    pub fn new(config: WebConfig, http: Http) -> Result<Self, WebError> {
        config.check()?;
        Ok(Self {
            endpoint: TokenEndpoint::new(&config.service(), http)?,
            config,
        })
    }

    /// Asks CentarisOne now, for at most 3 seconds. Call it before a sign-in or a sign-out, so that
    /// you can show a message of your own when it is down. `true` says that CentarisOne answers, not
    /// that it ended a session.
    pub fn is_available(&self) -> bool {
        self.endpoint.issuer.is_available()
    }

    /// Makes an attempt. Store it for this browser, then redirect to its `authorize_url`.
    pub fn begin_login(&self, options: &LoginOptions) -> Result<LoginAttempt, WebError> {
        make_attempt(
            Secrets::generate(),
            || Ok(self.discovery()?.authorization_endpoint.clone()),
            &self.config,
            options,
        )
    }

    /// Whether a callback belongs to `attempt`, for one that carries `error` in place of `code`.
    /// Until it passes, ignore the callback and keep the attempt: anyone can make such a link.
    pub fn check_callback(
        &self,
        attempt: &LoginAttempt,
        state: &str,
        iss: Option<&str>,
    ) -> Result<(), WebError> {
        let client_id = &self.config.client_id;
        Ok(attempt.check_callback(self.endpoint.issuer.base(), client_id, state, iss)?)
    }

    /// Finishes a sign-in with what the callback carried. A callback without `iss` is refused.
    /// The code is sent once: after an error the person starts again, unless it is
    /// [`WebError::Unavailable`] with `request_sent: false`. Give the browser a new session ID
    /// after a success.
    pub fn exchange_code(
        &self,
        attempt: &LoginAttempt,
        code: &str,
        state: &str,
        iss: Option<&str>,
    ) -> Result<SignIn, WebError> {
        self.check_callback(attempt, state, iss)?;
        refuse_empty(code, EMPTY_CODE)?;

        let answer = self.endpoint.ask(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &attempt.redirect_uri),
            ("code_verifier", &attempt.code_verifier),
        ])?;
        let expires_in = answer.expires_in();
        let id_token = answer.id_token.ok_or(UNEXPECTED_200)?;
        let (outcome, issuer) = self
            .endpoint
            .issuer
            .check_new(&id_token)
            .map_err(after_sending)?;
        let id_claims = check_id_token(
            outcome,
            &issuer,
            &self.config.client_id,
            &attempt.nonce,
            now_secs(),
        )
        .map_err(WebError::IdTokenRefused)?;
        let access_claims = self
            .endpoint
            .check_access(&answer.access_token, Some(&id_claims.sub))?;
        Ok(SignIn {
            access_token: answer.access_token,
            id_token,
            refresh_token: answer.refresh_token.filter(|t| !t.is_empty()),
            expires_in,
            access_claims,
            id_claims,
        })
    }

    /// Trades a refresh token for new tokens. It is sent once, and using it a second time ends
    /// the whole sign-in: let one refresh run at a time for each sign-in, and store the new
    /// refresh token before anything else. After an error the person signs in again, unless it is
    /// [`WebError::Unavailable`] with `request_sent: false`.
    pub fn refresh(&self, refresh_token: &str) -> Result<RefreshedTokens, WebError> {
        refuse_empty(refresh_token, "refresh_token is empty")?;
        let answer = self.endpoint.ask(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])?;
        let expires_in = answer.expires_in();
        let new_refresh_token = answer
            .refresh_token
            .filter(|t| !t.is_empty() && t != refresh_token)
            .ok_or(UNEXPECTED_200)?;
        let access_claims = self.endpoint.check_access(&answer.access_token, None)?;
        Ok(RefreshedTokens {
            access_token: answer.access_token,
            refresh_token: new_refresh_token,
            expires_in,
            access_claims,
        })
    }

    /// Ends a refresh token, and the sign-in with it.
    pub fn revoke(&self, refresh_token: &str) -> Result<(), WebError> {
        refuse_empty(refresh_token, "refresh_token is empty")?;
        let discovery = self.discovery()?;
        let url = discovery
            .revocation_endpoint
            .as_ref()
            .ok_or(WebError::MissingEndpoint("revocation_endpoint"))?;
        let form = [
            ("token", refresh_token),
            ("token_type_hint", "refresh_token"),
        ];
        let resp = sent(self.endpoint.post(url, &form))?;
        if resp.status == 200 {
            Ok(())
        } else {
            Err(read_refusal(url, &resp).into())
        }
    }

    /// The address that ends the sign-in at CentarisOne, for the browser. It can hold the ID
    /// token, so keep it out of logs.
    pub fn sign_out_url(
        &self,
        id_token: Option<&str>,
        return_to: Option<&str>,
        state: Option<&str>,
    ) -> Result<String, WebError> {
        let discovery = self.discovery()?;
        let endpoint = discovery
            .end_session_endpoint
            .as_ref()
            .ok_or(WebError::MissingEndpoint("end_session_endpoint"))?;
        sign_out_address(endpoint, &self.config.client_id, id_token, return_to, state)
    }

    /// A token for the application's own service account.
    pub fn client_credentials(&self) -> Result<ServiceToken, WebError> {
        self.endpoint.client_credentials()
    }

    fn discovery(&self) -> Result<Arc<Discovery>, WebError> {
        self.endpoint.discovery()
    }
}

fn refuse_empty(value: &str, why: &'static str) -> Result<(), WebError> {
    if value.is_empty() {
        return Err(WebError::InvalidArgument(why));
    }
    Ok(())
}

fn make_attempt(
    secrets: Secrets,
    authorization_endpoint: impl FnOnce() -> Result<String, WebError>,
    config: &WebConfig,
    options: &LoginOptions,
) -> Result<LoginAttempt, WebError> {
    let organization_number = options.organization_number.as_deref();
    if organization_number.is_some_and(|n| !is_number(n)) {
        return Err(WebError::InvalidArgument(
            "organization_number is not 16 digits",
        ));
    }
    let scope = scope_text(options.scopes.as_deref()).map_err(WebError::InvalidArgument)?;
    let optional = [
        ("organization_number", organization_number),
        ("idp_hint", options.idp_hint.as_deref()),
        ("login_hint", options.login_hint.as_deref()),
        ("prompt", options.prompt.as_deref()),
    ];
    secrets
        .into_attempt(
            &authorization_endpoint()?,
            issuer_base(&config.issuer).map_err(before_sending)?,
            &config.client_id,
            &config.redirect_uri,
            &scope,
            &optional,
        )
        .map_err(before_sending)
}

fn sign_out_address(
    endpoint: &str,
    client_id: &str,
    id_token: Option<&str>,
    return_to: Option<&str>,
    state: Option<&str>,
) -> Result<String, WebError> {
    let mut url = Url::parse(endpoint).map_err(|_| {
        before_sending(CoreError::Discovery(
            "end_session_endpoint is not a URL".into(),
        ))
    })?;
    let optional = [
        ("id_token_hint", id_token),
        ("post_logout_redirect_uri", return_to),
        ("state", state),
    ];
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .extend_pairs(optional.iter().filter_map(|(k, v)| Some((k, (*v)?))));
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vectors;
    use std::collections::BTreeMap;

    /// Fails on a parameter that is there twice.
    fn params(address: &str) -> BTreeMap<String, String> {
        let url = Url::parse(address).unwrap();
        let mut params = BTreeMap::new();
        for (k, v) in url.query_pairs() {
            assert!(params.insert(k.into_owned(), v.into_owned()).is_none());
        }
        params
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AuthorizeCase {
        name: String,
        input: AuthorizeInput,
        params: Option<BTreeMap<String, String>>,
        #[serde(default)]
        error: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AuthorizeInput {
        authorization_endpoint: String,
        client_id: String,
        redirect_uri: String,
        state: String,
        nonce: String,
        code_verifier: String,
        organization_number: Option<String>,
        scope: Option<String>,
        idp_hint: Option<String>,
        login_hint: Option<String>,
        prompt: Option<String>,
    }

    #[test]
    fn authorize_addresses_match_the_contract() {
        let cases: Vec<AuthorizeCase> = vectors("pkce/testcases/authorize-url.json");
        assert!(!cases.is_empty());
        for AuthorizeCase {
            name,
            input,
            params: want,
            error,
        } in cases
        {
            let got = make_attempt(
                Secrets {
                    state: input.state,
                    nonce: input.nonce,
                    code_verifier: input.code_verifier,
                },
                || Ok(input.authorization_endpoint.clone()),
                &WebConfig::new(
                    "https://auth.example.com",
                    input.client_id,
                    "secret",
                    input.redirect_uri,
                    "1234567890123456",
                ),
                &LoginOptions {
                    organization_number: input.organization_number,
                    scopes: input
                        .scope
                        .map(|s| s.split(' ').map(str::to_string).collect()),
                    idp_hint: input.idp_hint,
                    login_hint: input.login_hint,
                    prompt: input.prompt,
                },
            );
            assert_eq!(got.is_err(), error, "case {name:?}");
            assert_eq!(want.is_none(), error, "case {name:?}");
            if let Ok(attempt) = got {
                let address = &attempt.authorize_url;
                assert!(address.starts_with(&format!("{}?", input.authorization_endpoint)));
                assert_eq!(Some(params(address)), want, "case {name:?}");
            }
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SignOutCase {
        name: String,
        input: SignOutInput,
        params: BTreeMap<String, String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SignOutInput {
        end_session_endpoint: String,
        client_id: String,
        id_token: Option<String>,
        return_to: Option<String>,
        state: Option<String>,
    }

    #[test]
    fn sign_out_addresses_match_the_contract() {
        let cases: Vec<SignOutCase> = vectors("pkce/testcases/sign-out-url.json");
        assert!(!cases.is_empty());
        for case in cases {
            let input = case.input;
            let address = sign_out_address(
                &input.end_session_endpoint,
                &input.client_id,
                input.id_token.as_deref(),
                input.return_to.as_deref(),
                input.state.as_deref(),
            )
            .unwrap();
            assert!(address.starts_with(&format!("{}?", input.end_session_endpoint)));
            assert_eq!(params(&address), case.params, "case {:?}", case.name);
        }
    }
}
