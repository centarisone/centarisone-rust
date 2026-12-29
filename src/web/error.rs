use thiserror::Error;

use crate::core::{CoreError, TokenError};
use crate::pkce::CallbackRefused;
use crate::verify::{IdTokenReason, RejectReason};

/// Holds no secret, code, verifier or token, so it can go to a log.
#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum WebError {
    #[error("the configuration is refused: {0}")]
    InvalidConfig(&'static str),
    /// No request went out.
    #[error("an argument is refused: {0}")]
    InvalidArgument(&'static str),
    /// The attempt was made for another issuer or `client_id`. No request went out.
    #[error("the attempt is not one of this client")]
    AttemptMismatch,
    /// The callback is not for this attempt. No request went out.
    #[error("state is not that of this attempt")]
    StateMismatch,
    /// The callback named another issuer, or none (RFC 9207). No request went out.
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
    #[error("discovery names no {0}")]
    MissingEndpoint(&'static str),
    /// The discovery document is of another issuer.
    #[error(transparent)]
    Core(CoreError),
}

impl WebError {
    pub(super) fn from_core(e: CoreError, request_sent: bool) -> Self {
        match e {
            CoreError::InvalidConfig(why) => Self::InvalidConfig(why),
            source if source.is_unavailable() => Self::Unavailable {
                source,
                request_sent,
            },
            other => Self::Core(other),
        }
    }
}

impl From<CallbackRefused> for WebError {
    fn from(refused: CallbackRefused) -> Self {
        match refused {
            CallbackRefused::OtherClient => Self::AttemptMismatch,
            CallbackRefused::State => Self::StateMismatch,
            CallbackRefused::Issuer => Self::IssuerMismatch,
        }
    }
}

impl From<TokenError> for WebError {
    fn from(e: TokenError) -> Self {
        match e {
            TokenError::InvalidGrant => Self::InvalidGrant,
            TokenError::InvalidClient => Self::InvalidClient,
            TokenError::Unavailable {
                source,
                request_sent,
            } => Self::Unavailable {
                source,
                request_sent,
            },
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
