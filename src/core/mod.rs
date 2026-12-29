//! What the other modules share: OIDC discovery, the key cache with one refresh on an unknown
//! `kid`, JWT signature checks, and the HTTP client. A product uses [`crate::web`],
//! [`crate::pkce`] or [`crate::verify`].

mod discovery;
mod fetch;
mod issuer;
mod jwks;
mod jwt;
mod token_answer;
mod util;

pub use discovery::{Discovery, parse_discovery};
#[cfg(feature = "ureq-fetch")]
pub use fetch::UreqFetch;
pub use fetch::{HttpFetch, HttpFetchBasic, HttpResponse, MAX_ANSWER_BYTES};
pub use jwks::{CachedJwks, Jwk, JwkSet};
pub use jwt::{JwtOutcome, header_kid, verify_signature};
pub use token_answer::TokenError;

pub(crate) use issuer::{Issuer, JwksFetch};
pub(crate) use jwt::verify_with_cache;
pub(crate) use token_answer::{TokenAnswer, read_refusal, read_tokens};
pub(crate) use util::{ct_str_eq, is_https_or_local, json_object, now_secs};

use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum CoreError {
    #[error("failed to parse discovery document: {0}")]
    Discovery(String),
    #[error("failed to parse JWKS: {0}")]
    Jwks(String),
    /// The request got no answer. An own [`HttpFetch`] keeps headers and bodies out of `reason`.
    #[error("http fetch of {url} failed: {reason}")]
    Fetch { url: String, reason: String },
    #[error("http fetch of {url} returned status {status}")]
    HttpStatus { url: String, status: u16 },
    #[error("the answer of {url} is larger than {MAX_ANSWER_BYTES} bytes")]
    AnswerTooLarge { url: String },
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
    /// CentarisOne cannot be reached, or answered with 429 or 5xx. It says nothing about the
    /// token or the person: an API answers its own caller with 503, not 401.
    pub fn is_unavailable(&self) -> bool {
        match self {
            Self::Fetch { .. } => true,
            Self::HttpStatus { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}
