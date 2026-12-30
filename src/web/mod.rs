//! For a server that keeps a client secret: sign-in, and tokens of its own service account. Contract:
//! `contract/auth/pkce/web-client.md`.
//!
//! The clients store no token and set no cookie. Threads can share one.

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

mod client;
mod config;
mod endpoint;
mod error;
mod service;

pub use crate::pkce::LoginAttempt;
pub use client::{LoginOptions, RefreshedTokens, SignIn, WebClient};
pub use config::{ServiceConfig, WebConfig, allows_web_redirect};
pub use endpoint::ServiceToken;
pub use error::WebError;
pub use service::ServiceClient;
