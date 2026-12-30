# Constraints

The quality bar of `centarisone-rust`, enforced by CI on every PR.

## Floor (always enforced)

- `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings` and the same with `--no-default-features`, `cargo test --all-features`, `cargo test --no-default-features`, `cargo doc` without warnings, `cargo audit --deny yanked`.
- `contract/auth/` is the contract: every case of every vector file passes, and every file matches `contract/SHA256SUMS`. It is a copy: change `openapi/auth/` first, then run `make contract-refresh`. A new vector file needs a test, and `tests/contract.rs` has its number of cases.
- No test removed, skipped or made easier without the owner. No new lint suppression without a reason comment. `unsafe_code` stays forbidden.
- This file is not weakened to make a change pass.
- release-please sets the version and the changelog. Do not edit them, and do not push a tag by hand.
- The owner decides on a new dependency, on tokens kept in the SDK, on a helper for one web framework, and on a change to the checks of `state`, `nonce` or the redirect address.
- Nothing in the crate is async. There is no HTTP client outside the `ureq-fetch` feature.

## Sign-in (`web`, `pkce`)

- `state`, `nonce` and `code_verifier` come from a CSPRNG and belong to one attempt. A `state`, `iss` or `nonce` that does not match is a hard failure; for `state` and `iss` no request goes out.
- No client secret in the desktop client.
- No secret, code, verifier, nonce, state or token in a log, an error or debug output. A type that holds one has a `Debug` written by hand, and a new call or error joins `tests/sign_in/secrets.rs`.
- Token storage is the credential store of the operating system where there is one. No plaintext file is ever a silent default.

## Token checks (`verify`)

- A token with an unknown `kid`, a past `exp`, a wrong `iss` or `aud`, or a signature that does not verify is refused. RS256 is the only algorithm. The SDK reads no claim that is not in the contract. The keys are read again on an unknown `kid`, at most once in 10 seconds for all of them.
- The only requests during a check are for the keys and, to find them, the discovery document. Both are cached with a bounded TTL.

## Requests (`core`)

- Making a client sends no request. The issuer is `https`, but for the three local hosts.
- Every request has a time limit that covers TLS, every answer a size limit. No redirect is followed. No code or refresh token is sent twice.

## Exceptions

None.
