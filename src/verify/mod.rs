//! Checks a centarisone access token (keys, `typ`, `iss`, `aud`, `exp`) in an API, and calls
//! `/api/v1/authz/check` for decisions that need conditions or a policy. The checks of an ID
//! token are here too; the clients in [`crate::web`] and [`crate::pkce`] apply them.

mod authz;
mod claims;
mod id_token;
mod token;

pub use authz::{CheckError, Decision, Reason, Resource, check_permission};
pub use claims::AccessClaims;
pub use id_token::{IdClaims, IdTokenReason, Organization};
pub use token::{RejectReason, Verifier, VerifyError};

pub(crate) use id_token::check_id_token;
pub(crate) use token::check_access_token;
