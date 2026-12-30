//! What the other modules share: OIDC discovery, the key cache with one refresh on an unknown
//! `kid`, JWT signature checks, and the HTTP client. A product uses [`crate::web`],
//! [`crate::pkce`] or [`crate::verify`].

mod discovery;
mod document;
mod fetch;
mod issuer;
mod jwks;
mod jwt;
mod probe;
mod token_answer;
mod util;

pub use discovery::{Discovery, parse_discovery};
#[cfg(feature = "ureq-fetch")]
pub use fetch::UreqFetch;
pub use fetch::{HttpFetch, HttpFetchBasic, HttpResponse, MAX_ANSWER_BYTES};
pub use jwks::{CachedJwks, Jwk, JwkSet};
pub use jwt::{JwtOutcome, header_kid, verify_signature};
pub use token_answer::TokenError;

pub(crate) use issuer::{Issuer, issuer_base, same_issuer};
pub(crate) use token_answer::{
    TokenAnswer, UNEXPECTED_200, known_oauth_error, read_refusal, read_tokens, sent,
};
pub(crate) use util::{ct_str_eq, https_or_local, json_object, now_secs};

use jwt::verify_with;

use thiserror::Error;

#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum CoreError {
    /// Something given at construction. No request went out.
    #[error("the configuration is refused: {0}")]
    InvalidConfig(&'static str),
    #[error("failed to parse discovery document: {0}")]
    Discovery(String),
    #[error("failed to parse JWKS: {0}")]
    Jwks(String),
    /// The request got no answer. An own [`HttpFetch`] keeps headers and bodies out of `reason`.
    #[error("http fetch of {url} failed: {reason}")]
    Fetch { url: String, reason: String },
    /// The request did not go out, so nothing is used up.
    #[error("http fetch of {url} was not sent: {reason}")]
    NotSent { url: String, reason: String },
    #[error("http fetch of {url} returned status {status}")]
    HttpStatus { url: String, status: u16 },
    #[error("the answer of {url} is larger than {MAX_ANSWER_BYTES} bytes")]
    AnswerTooLarge { url: String, status: u16 },
    /// Another caller is fetching the keys, and it takes too long to wait for.
    #[error("the keys are still being fetched")]
    KeysPending,
    #[error("no key found for kid {0:?} after refresh")]
    UnknownKid(Option<String>),
    /// OIDC Discovery 1.0 §4.3: a discovery document's `issuer` must equal the URL it was
    /// fetched from.
    #[error("discovery issuer {discovered:?} does not match the configured issuer {configured:?}")]
    IssuerMismatch {
        configured: String,
        discovered: String,
    },
}

impl CoreError {
    /// What was needed from CentarisOne could not be read, or came from another issuer. It says
    /// nothing about the token or the person: an API answers its own caller with 503. Only
    /// [`VerifyError::Rejected`](crate::verify::VerifyError::Rejected) means 401.
    pub fn is_unavailable(&self) -> bool {
        match self {
            Self::Fetch { .. }
            | Self::NotSent { .. }
            | Self::HttpStatus { .. }
            | Self::AnswerTooLarge { .. }
            | Self::Discovery(_)
            | Self::Jwks(_)
            | Self::KeysPending
            | Self::IssuerMismatch { .. } => true,
            Self::InvalidConfig(_) | Self::UnknownKid(_) => false,
        }
    }
}
