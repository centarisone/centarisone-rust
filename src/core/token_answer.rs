//! What a token endpoint answered. Contract: `contract/auth/pkce/web-client.md`.

use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

use super::{CoreError, HttpResponse, json_object};

/// Why the token endpoint gave no tokens. Never holds the body of the answer.
#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The code or refresh token is used, expired or revoked: the person signs in again.
    #[error("invalid_grant: the person must sign in again")]
    InvalidGrant,
    #[error("invalid_client: the client_id or the client secret is wrong")]
    InvalidClient,
    /// CentarisOne cannot be reached, or answered with 429 or 5xx.
    #[error("CentarisOne is not available: {source}")]
    Unavailable {
        source: CoreError,
        /// `false`: nothing is used up, and the call can be made again. `true`: the request with
        /// the code or refresh token went out, which may have used it up. Never send it again;
        /// the person signs in again.
        request_sent: bool,
    },
    #[error("unexpected answer (status {status}, OAuth error {})", oauth_error.unwrap_or("not given"))]
    Unexpected {
        status: u16,
        /// The OAuth `error`, when it is one of the registered codes.
        oauth_error: Option<&'static str>,
    },
}

/// A 200 that misses something.
pub(crate) const UNEXPECTED_200: TokenError = TokenError::Unexpected {
    status: 200,
    oauth_error: None,
};

/// A code outside this list is not shown, because an answer could put anything there.
const OAUTH_ERRORS: [&str; 15] = [
    "access_denied",
    "account_selection_required",
    "consent_required",
    "interaction_required",
    "invalid_client",
    "invalid_grant",
    "invalid_request",
    "invalid_scope",
    "invalid_target",
    "login_required",
    "server_error",
    "temporarily_unavailable",
    "unauthorized_client",
    "unsupported_grant_type",
    "unsupported_response_type",
];

pub(crate) fn known_oauth_error(error: &str) -> Option<&'static str> {
    OAUTH_ERRORS.into_iter().find(|known| *known == error)
}

#[derive(Deserialize)]
pub(crate) struct TokenAnswer {
    pub(crate) access_token: String,
    token_type: String,
    #[serde(default)]
    pub(crate) id_token: Option<String>,
    #[serde(default)]
    pub(crate) refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Value,
}

impl TokenAnswer {
    pub(crate) fn expires_in(&self) -> Option<i64> {
        self.expires_in.as_i64().filter(|secs| *secs >= 0)
    }
}

/// What became of a request with a code or a refresh token.
pub(crate) fn sent(result: Result<HttpResponse, CoreError>) -> Result<HttpResponse, TokenError> {
    result.map_err(|e| match e {
        CoreError::AnswerTooLarge { status, .. } if !is_overloaded(status) => {
            TokenError::Unexpected {
                status,
                oauth_error: None,
            }
        }
        source => TokenError::Unavailable {
            request_sent: !matches!(source, CoreError::NotSent { .. }),
            source,
        },
    })
}

fn is_overloaded(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

pub(crate) fn read_tokens(url: &str, resp: &HttpResponse) -> Result<TokenAnswer, TokenError> {
    if resp.status != 200 {
        return Err(read_refusal(url, resp));
    }
    json_object::<TokenAnswer>(&resp.body)
        .ok()
        .filter(|a| !a.access_token.is_empty() && a.token_type.eq_ignore_ascii_case("bearer"))
        .ok_or(UNEXPECTED_200)
}

/// For an answer that is not a success.
pub(crate) fn read_refusal(url: &str, resp: &HttpResponse) -> TokenError {
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
    }

    if is_overloaded(resp.status) {
        return TokenError::Unavailable {
            source: CoreError::HttpStatus {
                url: url.to_string(),
                status: resp.status,
            },
            request_sent: true,
        };
    }
    let oauth_error = json_object::<Refusal>(&resp.body)
        .ok()
        .and_then(|r| known_oauth_error(&r.error));
    match oauth_error {
        Some("invalid_grant") if (400..500).contains(&resp.status) => TokenError::InvalidGrant,
        Some("invalid_client") if (400..500).contains(&resp.status) => TokenError::InvalidClient,
        _ => TokenError::Unexpected {
            status: resp.status,
            oauth_error,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vectors;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Case {
        name: String,
        status: u16,
        body: String,
        outcome: String,
        access_token: Option<String>,
        id_token: Option<String>,
        refresh_token: Option<String>,
        expires_in: Option<i64>,
    }

    #[test]
    fn matches_the_contract() {
        let cases: Vec<Case> = vectors("pkce/testcases/token-response.json");
        assert!(!cases.is_empty());
        for case in cases {
            let resp = HttpResponse {
                status: case.status,
                body: case.body,
            };
            let got = read_tokens("https://auth.example.com/token", &resp);
            let outcome = match &got {
                Ok(answer) => {
                    assert_eq!(Some(&answer.access_token), case.access_token.as_ref());
                    assert_eq!(answer.id_token, case.id_token, "case {:?}", case.name);
                    assert_eq!(answer.refresh_token, case.refresh_token);
                    assert_eq!(answer.expires_in(), case.expires_in);
                    "tokens"
                }
                Err(TokenError::InvalidGrant) => "invalid_grant",
                Err(TokenError::InvalidClient) => "invalid_client",
                Err(TokenError::Unavailable { .. }) => "unavailable",
                Err(TokenError::Unexpected { .. }) => "unexpected",
            };
            assert_eq!(outcome, case.outcome, "case {:?}", case.name);
        }
    }

    #[test]
    fn a_request_that_did_not_go_out_used_nothing_up() {
        let (url, reason) = (String::new(), String::new());
        let failures = [
            (
                CoreError::NotSent {
                    url: url.clone(),
                    reason: reason.clone(),
                },
                false,
            ),
            (CoreError::Fetch { url, reason }, true),
        ];
        for (failure, went_out) in failures {
            match sent(Err(failure)) {
                Err(TokenError::Unavailable { request_sent, .. }) => {
                    assert_eq!(request_sent, went_out);
                }
                other => panic!("got {other:?}"),
            }
        }
    }

    #[test]
    fn a_list_is_no_token_answer() {
        let resp = HttpResponse {
            status: 200,
            body: r#"["at","Bearer",null,null,900]"#.into(),
        };
        assert!(read_tokens("https://auth.example.com/token", &resp).is_err());
    }

    #[test]
    fn an_unknown_oauth_error_is_not_shown() {
        let resp = HttpResponse {
            status: 400,
            body: r#"{"error":"SENTINEL"}"#.into(),
        };
        let err = read_refusal("https://auth.example.com/token", &resp);
        assert!(!format!("{err} {err:?}").contains("SENTINEL"));
    }
}
