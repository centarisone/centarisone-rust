//! For a server that keeps a client secret: sign-in, and tokens of its own service account. Contract:
//! `contract/auth/pkce/web-client.md`.
//!
//! The clients store no token and set no cookie. Threads can share one.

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
