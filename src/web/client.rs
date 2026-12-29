use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use url::Url;
use url::form_urlencoded::byte_serialize;

use super::config::{WebConfig, is_number};
use super::{LoginAttempt, WebError};
use crate::core::{
    CoreError, HttpFetchBasic, HttpResponse, Issuer, TokenAnswer, TokenError, ct_str_eq, now_secs,
    read_refusal, read_tokens, verify_with_cache,
};
use crate::pkce::Secrets;
use crate::verify::{AccessClaims, IdClaims, RejectReason, check_access_token, check_id_token};

const DEFAULT_SCOPE: &str = "openid email profile offline_access";

/// What the application can ask for at the start of a sign-in. `default()` asks for nothing.
#[derive(Debug, Clone, Default)]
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
pub struct RefreshedTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: Option<i64>,
    pub access_claims: AccessClaims,
}

/// A token for the application's own service account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceToken {
    pub access_token: String,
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
debug_without_tokens!(SignIn, RefreshedTokens, ServiceToken);

/// Signs people in to one web application.
pub struct WebClient<Http> {
    config: WebConfig,
    authorization: String,
    issuer: Issuer<Http>,
}

impl<Http> std::fmt::Debug for WebClient<Http> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<Http: HttpFetchBasic + Send + Sync + 'static> WebClient<Http> {
    /// Checks `config`, then reads the issuer's discovery document. Make one at start-up and
    /// share it: it caches the keys.
    pub fn new(config: WebConfig, http: Http) -> Result<Self, WebError> {
        config.check()?;
        Ok(Self {
            authorization: basic_authorization(&config.client_id, &config.client_secret),
            issuer: Issuer::discover(&config.issuer, http)?,
            config,
        })
    }

    /// Makes an attempt. Store it, then send the browser to its `authorize_url`. No request goes
    /// out.
    pub fn begin_login(&self, options: &LoginOptions) -> Result<LoginAttempt, WebError> {
        make_attempt(
            Secrets::generate(),
            &self.issuer.discovery.authorization_endpoint,
            &self.config.client_id,
            &self.config.redirect_uri,
            options,
        )
    }

    /// Finishes a sign-in with what the callback carried: `code`, `state`, and `iss` when it is
    /// there. The code is sent once; after any error the person starts again.
    pub fn exchange_code(
        &self,
        attempt: &LoginAttempt,
        code: &str,
        state: &str,
        iss: Option<&str>,
    ) -> Result<SignIn, WebError> {
        if state.is_empty() || !ct_str_eq(state, &attempt.state) {
            return Err(WebError::StateMismatch);
        }
        if iss.is_some_and(|iss| !self.issuer.is_named_by(iss)) {
            return Err(WebError::IssuerMismatch);
        }
        refuse_empty(code, "code is empty")?;

        let answer = self.request_tokens(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &attempt.redirect_uri),
            ("code_verifier", &attempt.code_verifier),
        ])?;
        let expires_in = answer.expires_in();
        let id_token = answer.id_token.ok_or(UNEXPECTED_200)?;
        let id_claims = check_id_token(
            verify_with_cache(&id_token, &self.issuer.keys)?,
            &self.issuer.discovery.issuer,
            &self.config.client_id,
            &attempt.nonce,
            now_secs(),
        )
        .map_err(WebError::IdTokenRefused)?;
        let access_claims = self.check_access(&answer.access_token, Some(&id_claims.sub))?;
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
    /// refresh token before anything else. When the call fails after the token was sent, for
    /// example because the new access token is refused, the person signs in again.
    pub fn refresh(&self, refresh_token: &str) -> Result<RefreshedTokens, WebError> {
        refuse_empty(refresh_token, "refresh_token is empty")?;
        let answer = self.request_tokens(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])?;
        let expires_in = answer.expires_in();
        let refresh_token = answer
            .refresh_token
            .filter(|t| !t.is_empty())
            .ok_or(UNEXPECTED_200)?;
        let access_claims = self.check_access(&answer.access_token, None)?;
        Ok(RefreshedTokens {
            access_token: answer.access_token,
            refresh_token,
            expires_in,
            access_claims,
        })
    }

    /// Ends a refresh token, and the sign-in with it.
    pub fn revoke(&self, refresh_token: &str) -> Result<(), WebError> {
        refuse_empty(refresh_token, "refresh_token is empty")?;
        let url = self
            .issuer
            .discovery
            .revocation_endpoint
            .as_ref()
            .ok_or(WebError::MissingEndpoint("revocation_endpoint"))?;
        let form = [
            ("token", refresh_token),
            ("token_type_hint", "refresh_token"),
        ];
        let resp = self.post(url, &form)?;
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
        let endpoint = self
            .issuer
            .discovery
            .end_session_endpoint
            .as_ref()
            .ok_or(WebError::MissingEndpoint("end_session_endpoint"))?;
        sign_out_address(endpoint, &self.config.client_id, id_token, return_to, state)
    }

    /// A token for the application's own service account.
    pub fn client_credentials(&self) -> Result<ServiceToken, WebError> {
        let answer = self.request_tokens(&[("grant_type", "client_credentials")])?;
        let access_claims =
            self.check_access(&answer.access_token, Some(&self.config.client_id))?;
        Ok(ServiceToken {
            expires_in: answer.expires_in(),
            access_token: answer.access_token,
            access_claims,
        })
    }

    fn request_tokens(&self, form: &[(&str, &str)]) -> Result<TokenAnswer, WebError> {
        self.issuer.keys.warm()?;
        let url = &self.issuer.discovery.token_endpoint;
        Ok(read_tokens(url, &self.post(url, form)?)?)
    }

    fn post(&self, url: &str, form: &[(&str, &str)]) -> Result<HttpResponse, CoreError> {
        let http = &self.issuer.http;
        http.post_form_basic(url, &self.authorization, form)
    }

    fn check_access(&self, token: &str, sub: Option<&str>) -> Result<AccessClaims, WebError> {
        let outcome = verify_with_cache(token, &self.issuer.keys)?;
        let claims = check_access_token(
            outcome,
            &self.issuer.discovery.issuer,
            &self.config.project_number,
            now_secs(),
        )
        .and_then(|claims| {
            if claims.client_id != self.config.client_id {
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

const UNEXPECTED_200: TokenError = TokenError::Unexpected {
    status: 200,
    oauth_error: None,
};

fn refuse_empty(value: &str, why: &'static str) -> Result<(), WebError> {
    if value.is_empty() {
        return Err(WebError::InvalidArgument(why));
    }
    Ok(())
}

fn make_attempt(
    secrets: Secrets,
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    options: &LoginOptions,
) -> Result<LoginAttempt, WebError> {
    let organization_number = options.organization_number.as_deref();
    if organization_number.is_some_and(|n| !is_number(n)) {
        return Err(WebError::InvalidArgument(
            "organization_number is not 16 digits",
        ));
    }
    let scope = match &options.scopes {
        Some(scopes) => scopes.join(" "),
        None => DEFAULT_SCOPE.to_string(),
    };
    if !scope.split(' ').any(|s| s == "openid") {
        return Err(WebError::InvalidArgument("scopes do not hold openid"));
    }
    let optional = [
        ("organization_number", organization_number),
        ("idp_hint", options.idp_hint.as_deref()),
        ("login_hint", options.login_hint.as_deref()),
        ("prompt", options.prompt.as_deref()),
    ];
    Ok(secrets.into_attempt(
        authorization_endpoint,
        client_id,
        redirect_uri,
        &scope,
        &optional,
    )?)
}

fn sign_out_address(
    endpoint: &str,
    client_id: &str,
    id_token: Option<&str>,
    return_to: Option<&str>,
    state: Option<&str>,
) -> Result<String, WebError> {
    let mut url = Url::parse(endpoint)
        .map_err(|_| CoreError::Discovery("end_session_endpoint is not a URL".into()))?;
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
                &input.authorization_endpoint,
                &input.client_id,
                &input.redirect_uri,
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
