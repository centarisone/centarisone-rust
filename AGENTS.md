# centarisone-rust

One crate, `centarisone`: sign-in, token checks and permission checks for CentarisOne. The [README](README.md) has the modules, the features and the commands. The quality bar is [CONSTRAINTS.md](CONSTRAINTS.md).

## Rules

- `contract/auth/` is a copy of `openapi/auth/` in the hub. Never edit it here: change the hub, then run `make contract-refresh`. Every vector file needs a test, and its number of cases stands in `tests/contract.rs`.
- Nothing async in the crate, and no HTTP client outside the `ureq-fetch` feature.
- A type that holds a token, secret, code, verifier, nonce or state has a `Debug` written by hand. A new call or error joins `tests/sign_in/secrets.rs`.
- A request with a code or a refresh token is sent once.
- Few comments, only when the code cannot say why. Docs in plain English.
- release-please sets the version and the changelog. Never edit them or push a tag by hand.

## Boundaries

- Ask first: a new dependency, storing tokens in the SDK, a helper for one web framework, and changes to `state`, `nonce` or redirect address checks.
- Never: a client secret in the desktop client, an algorithm other than RS256, a claim that is not in the contract.
