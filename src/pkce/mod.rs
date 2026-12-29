//! Sign-in with the authorization code and PKCE (S256) for a program on the person's own machine,
//! which cannot hold a secret. Contract: `contract/auth/pkce/pkce-flow.md`.

mod attempt;
mod challenge;
mod flow;
mod loopback;
mod redirect;
#[cfg(feature = "token-store")]
mod store;

pub use attempt::LoginAttempt;
pub use challenge::{code_challenge_s256, generate_code_verifier, generate_opaque_token};
pub use flow::{PkceClient, PkceError, TokenSet};
pub use loopback::{LoopbackError, Redirected, bind_loopback, wait_for_redirect};
pub use redirect::{allows_redirect, is_literal_localhost, is_loopback_http_uri};
#[cfg(feature = "token-store")]
pub use store::{InMemoryTokenStore, StoreError, TokenStore};

pub(crate) use attempt::{CallbackRefused, EMPTY_CODE, Secrets, scope_text};
