//! Sign-in for a web application, whose server keeps a client secret. Contract:
//! `contract/auth/pkce/web-client.md`.
//!
//! The client stores no token and sets no cookie. Threads can share one.

mod client;
mod config;
mod error;

pub use crate::pkce::LoginAttempt;
pub use client::{LoginOptions, RefreshedTokens, ServiceToken, SignIn, WebClient};
pub use config::{WebConfig, allows_web_redirect};
pub use error::WebError;
