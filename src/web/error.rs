use thiserror::Error;

use crate::core::{CoreError, TokenError};
use crate::verify::{IdTokenReason, RejectReason};

/// Holds no secret, code, verifier or token, so it can go to a log.
#[derive(Debug, Clone, Error)]
pub enum WebError {
    #[error("the configuration is refused: {0}")]
    InvalidConfig(&'static str),
    /// No request went out.
    #[error("an argument is refused: {0}")]
    InvalidArgument(&'static str),
    /// The callback is not for this attempt. No request went out.
    #[error("state is not that of this attempt")]
    StateMismatch,
    /// The callback named another issuer (RFC 9207). No request went out.
    #[error("the callback's iss is not the configured issuer")]
    IssuerMismatch,
    #[error("id token refused: {0}")]
    IdTokenRefused(IdTokenReason),
    #[error("access token refused: {0}")]
    AccessTokenRefused(RejectReason),
    /// The code or refresh token is used, expired or revoked: the person signs in again.
    #[error("invalid_grant: the person must sign in again")]
    InvalidGrant,
    #[error("invalid_client: the client_id or the client secret is wrong")]
    InvalidClient,
    /// CentarisOne cannot be reached, or answered with 429 or 5xx. A code or refresh token that
    /// was given to the call may be used up; never send it again.
    #[error("CentarisOne is not available: {0}")]
    Unavailable(CoreError),
    #[error("unexpected answer (status {status}, OAuth error {})", oauth_error.unwrap_or("not given"))]
    Unexpected {
        status: u16,
        /// The OAuth `error`, when it is one of the registered codes.
        oauth_error: Option<&'static str>,
    },
    #[error("discovery names no {0}")]
    MissingEndpoint(&'static str),
    /// Discovery or the keys cannot be used.
    #[error(transparent)]
    Core(CoreError),
}

impl From<CoreError> for WebError {
    fn from(e: CoreError) -> Self {
        if e.is_unavailable() {
            Self::Unavailable(e)
        } else {
            Self::Core(e)
        }
    }
}

impl From<TokenError> for WebError {
    fn from(e: TokenError) -> Self {
        match e {
            TokenError::InvalidGrant => Self::InvalidGrant,
            TokenError::InvalidClient => Self::InvalidClient,
            TokenError::Unavailable(e) => Self::Unavailable(e),
            TokenError::Unexpected {
                status,
                oauth_error,
            } => Self::Unexpected {
                status,
                oauth_error,
            },
        }
    }
}
