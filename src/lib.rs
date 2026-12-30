//! The CentarisOne SDK for Rust.
//!
//! - [`web`]: sign-in for a web application, and tokens for a service. Both keep a client secret.
//! - [`pkce`]: sign-in for a program on the person's own machine, without a secret.
//! - [`verify`]: checks access tokens in an API, and asks for a permission.
//! - [`core`]: what the three share: discovery, the key cache, signatures and the HTTP client.
//!
//! Every call blocks. The README says how an async application uses it.

pub mod core;
pub mod pkce;
pub mod verify;
pub mod web;

#[cfg(all(doctest, feature = "ureq-fetch", feature = "token-store"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

#[cfg(test)]
pub(crate) mod testing;
