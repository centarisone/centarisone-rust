# CentarisOne Rust SDK

Official Rust SDK for CentarisOne. It signs people in, gets tokens for a service account, checks access tokens and asks for permission decisions. It has no client for the management API.

Status: in development. No version is released yet.

Docs: [Constraints](CONSTRAINTS.md) · [Contract](contract/auth/README.md)

| Module | For |
| --- | --- |
| `web` | A web application or a service, whose server keeps a client secret |
| `pkce` | Sign-in for a program on the person's own machine, without a secret |
| `verify` | An API that checks access tokens and asks for a permission |
| `core` | What the three share: discovery, the key cache, signatures and the HTTP client |

## Requirements

- Rust 1.99 or later (`edition = "2024"`, `rust-version = "1.99"`).
- A CentarisOne application with its client ID, client secret, callback address and project number.

## Install

Before the first release, add a Git commit to `Cargo.toml`:

```toml
[dependencies]
centarisone = { git = "https://github.com/centarisone/centarisone-rust", rev = "<commit>" }
```

After the first release, add the crate from crates.io:

```toml
[dependencies]
centarisone = "0.1"
```

## Web application

For an application with a server that keeps a client secret. Every `rust,no_run` example in this README compiles under `cargo test --doc`.

```rust,no_run
use centarisone::core::UreqFetch;
use centarisone::web::{LoginAttempt, LoginOptions, WebClient, WebConfig, WebError};

# fn put(_key: &str, _attempt: String) {}
# fn peek(_key: &str) -> Option<String> { None }
# fn take(_key: &str) -> Option<String> { None }
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (state, iss, code, error) = ("", None, None::<&str>, None::<&str>);
# let (new_random_key, key_from_cookie) = ("", "");
// Once, at start-up. No request goes out, so it works while CentarisOne is down.
let client = WebClient::new(
    WebConfig::new(
        std::env::var("CENTARISONE_ISSUER")?,
        std::env::var("CENTARISONE_CLIENT_ID")?,
        std::env::var("CENTARISONE_CLIENT_SECRET")?,
        "https://app.example.com/callback",
        std::env::var("CENTARISONE_PROJECT_NUMBER")?,
    ),
    UreqFetch::default(),
)?;

// Check reachability before starting a sign-in (at most 3 seconds).
if !client.is_available() {
    println!("CentarisOne is unavailable.");
    return Ok(());
}

// Start: tie the attempt to this browser, then redirect to `attempt.authorize_url`.
let attempt = client.begin_login(&LoginOptions::default())?;
put(new_random_key, serde_json::to_string(&attempt)?);
let cookie = format!(
    "sign_in={new_random_key}; Path=/callback; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
);

// Callback, in another request: the key comes from the cookie, the rest from the address.
let Some(stored) = peek(key_from_cookie) else { return Ok(()) };
let attempt: LoginAttempt = serde_json::from_str(&stored)?;
client.check_callback(&attempt, state, iss)?;
// Take the attempt out of the store in one step: a callback that arrives twice finds none.
if take(key_from_cookie).is_none() {
    return Ok(());
}
if let Some(error) = error {
    println!("the sign-in was refused: {error}");
    return Ok(());
}
let signed_in = match client.exchange_code(&attempt, code.unwrap_or_default(), state, iss) {
    Ok(signed_in) => signed_in,
    Err(WebError::Unavailable { request_sent: false, .. }) => {
        println!("503: try again");
        return Ok(());
    }
    Err(e) => {
        println!("start the sign-in again: {e}");
        return Ok(());
    }
};
println!("new session ID for {}", signed_in.id_claims.sub);

// Later: renew, revoke and sign out.
if let Some(refresh_token) = signed_in.refresh_token.as_deref() {
    let renewed = client.refresh(refresh_token)?;
    assert_eq!(renewed.access_claims.sub, signed_in.id_claims.sub);
    // Store `renewed.refresh_token` before anything else.
    client.revoke(&renewed.refresh_token)?;
}
let sign_out = client.sign_out_url(
    Some(&signed_in.id_token),
    Some("https://app.example.com/bye"),
    None,
)?;
# let _ = (cookie, sign_out);
# Ok(())
# }
```

### What the application does

The SDK stores nothing and sets no cookie.

- **Tie the attempt to the browser that started it:** store it under a random key and put that key in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. Never look up an attempt by `state` alone.
- **Take the attempt out of the store in one step** after `check_callback` and before `exchange_code`.
- **Give the browser a new session ID** after the sign-in, and store tokens encrypted on the server.
- **Run one `refresh` at a time per sign-in**, store the new refresh token first, and compare `renewed.access_claims.sub` with the signed-in person.
- **Rate-limit routes that call `is_available`.** Each call can send a request and hold a worker for up to 3 seconds.

### When CentarisOne cannot be reached

`WebError::Unavailable` has `request_sent`. The desktop client has the same in `PkceError::Token(TokenError::Unavailable { .. })`.

- `false`: the code or refresh token did not go out. Nothing is used up, so you can retry.
- `true`: it went out and may be used up. Never send it again; the person signs in again.

### Async applications

Every call blocks its thread, including a token check when keys are fetched. In an async server such as axum, share the client in an `Arc` and run calls inside `spawn_blocking`:

```rust,ignore
let client = client.clone(); // Arc<WebClient<UreqFetch>>
let signed_in = tokio::task::spawn_blocking(move || {
    client.exchange_code(&attempt, &code, &state, iss.as_deref())
})
.await??;
```

- `begin_login`, `exchange_code`, `refresh`, `revoke`, `sign_out_url`, `client_credentials`, `is_available`, `verify_access_token` and `check_permission` can send a request. `new` and `check_callback` never do.
- Refresh **and store the new refresh token** inside one detached `tokio::spawn` task so a client disconnect cannot lose a rotated token.

## Service

A job or an API that signs nobody in uses the service account of its own application. It needs no redirect address.

```rust,no_run
use centarisone::core::UreqFetch;
use centarisone::web::{ServiceClient, ServiceConfig};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let service = ServiceClient::new(
    ServiceConfig::new(
        std::env::var("CENTARISONE_ISSUER")?,
        std::env::var("CENTARISONE_CLIENT_ID")?,
        std::env::var("CENTARISONE_CLIENT_SECRET")?,
        std::env::var("CENTARISONE_PROJECT_NUMBER")?,
    ),
    UreqFetch::default(),
)?;
let token = service.client_credentials()?;
let authorization = format!("Bearer {}", token.access_token);
# let _ = authorization;
# Ok(())
# }
```

The SDK keeps no token and there is no refresh token. Ask again before `access_claims.exp`. `WebClient` has `client_credentials` too.

## API

Check access tokens locally with `Verifier`, and call `check_permission` when your project uses conditions or policies.

```rust,no_run
use centarisone::core::UreqFetch;
use centarisone::verify::{CheckError, Resource, Verifier, VerifyError, check_permission};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let bearer_token = "";
let issuer = std::env::var("CENTARISONE_ISSUER")?;
let project = std::env::var("CENTARISONE_PROJECT_NUMBER")?;
// Once, at start-up. No request goes out.
let verifier = Verifier::new(&issuer, &project, UreqFetch::default())?;
// Permission checks get an HTTP client of their own.
let permission_http = UreqFetch::default();

// For each request, check the token first:
let claims = match verifier.verify_access_token(bearer_token) {
    Ok(claims) => claims,
    Err(VerifyError::Rejected(reason)) => {
        println!("401: {reason}");
        return Ok(());
    }
    Err(e) => {
        println!("503, CentarisOne cannot be reached: {e}");
        return Ok(());
    }
};

// Then, for a decision that needs conditions or a policy:
let outlet = Resource::new("outlet", "o1");
match check_permission(&permission_http, &issuer, bearer_token, "stock.update", Some(&outlet), None) {
    Ok(decision) if decision.allowed => println!("{} may update", claims.sub),
    Ok(_) | Err(CheckError::Forbidden) => println!("403"),
    Err(CheckError::Unauthorized) => println!("401"),
    Err(CheckError::Unexpected { status: 429 | 500.., .. }) => println!("503"),
    Err(CheckError::Core(e)) => println!("503, no answer: {e}"),
    Err(e) => println!("500: {e}"),
}
# Ok(())
# }
```

- **Answer 503, not 401, when the keys cannot be read.** The token may be good.
- **Give `check_permission` its own `UreqFetch::default()`**, not a clone of the one used by `Verifier` or `WebClient`.
- **`roles` and `permissions` in the claims** hold unconditional grants for `org_id` at token issue time. They do not reflect deny policies or conditional grants; call `check_permission` when your project uses them.

## Desktop application

No client secret. The browser returns to `127.0.0.1` or `[::1]`, never to `localhost`.

```rust,no_run
use std::time::Duration;
use centarisone::core::UreqFetch;
use centarisone::pkce::{LoopbackError, PkceClient, bind_loopback, wait_for_redirect};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let client = PkceClient::new(
    &std::env::var("CENTARISONE_ISSUER")?,
    &std::env::var("CENTARISONE_CLIENT_ID")?,
    UreqFetch::default(),
)?;
let (listener, redirect_uri) = bind_loopback("/callback")?;
let attempt = client.begin_login(&redirect_uri, None)?;

// Open `attempt.authorize_url` in the browser, then:
let back = match wait_for_redirect(&listener, &attempt, Duration::from_secs(120)) {
    Err(LoopbackError::Refused { oauth_error }) => {
        println!("the sign-in was refused: {oauth_error:?}");
        return Ok(());
    }
    other => other?,
};
let (tokens, claims) =
    client.exchange_code(&attempt, &back.code, &back.state, back.iss.as_deref())?;
println!("signed in: {}, for {:?} s", claims.sub, tokens.expires_in);
# Ok(())
# }
```

`wait_for_redirect` answers 404 to stray requests and keeps waiting until the deadline. Implement `TokenStore` on the operating system credential store; `InMemoryTokenStore` does not persist across restarts.

## Errors

No error holds a secret, code, verifier, nonce, state or token.

| Error | Meaning |
| --- | --- |
| `WebError::AttemptMismatch`, `StateMismatch`, `IssuerMismatch` | The callback does not match the attempt or issuer. No request went out. |
| `WebError::IdTokenRefused`, `AccessTokenRefused`, `VerifyError::Rejected` | A token check failed with a typed reason. |
| `WebError::InvalidGrant`, `TokenError::InvalidGrant` | The code or refresh token no longer works. The person signs in again. |
| `WebError::InvalidClient`, `TokenError::InvalidClient` | The client ID or client secret is wrong. |
| `WebError::Unavailable`, `VerifyError::Core`, `CheckError::Core` | CentarisOne could not be reached, or answered 429 or 5xx. `request_sent` says whether the code or refresh token may be used up. |
| `CheckError::Unauthorized`, `CheckError::Forbidden` | `check_permission` refused the token (401) or organization access (403). |
| `WebError::Unexpected`, `MissingEndpoint`, `InvalidConfig`, `InvalidArgument` | An unexpected answer, missing discovery endpoint, or wrong setting. |

## Features

Both features are on by default.

| Feature | Gives |
| --- | --- |
| `ureq-fetch` | `UreqFetch`, a blocking HTTP client |
| `token-store` | `TokenStore` and `InMemoryTokenStore` for the desktop client |

### The HTTP client

- `UreqFetch::default()` allows 10 seconds for a whole request (DNS, connection, TLS and answer); `UreqFetch::with_timeout` sets another duration.
- It reads at most 1 MiB, follows no redirect, sends nothing twice, trusts public CAs only and ignores `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`.
- At most 64 requests run at the same time across clones (`UreqFetch::with_max_running` sets another limit).
- To bring your own HTTP client, disable `ureq-fetch` and implement `HttpFetch` (and `HttpFetchBasic` for `web`).

## From the crates of `centarisone-auth`

Change the dependency and path: `centarisone_core` is `centarisone::core`, `centarisone_verify` is `centarisone::verify`, `centarisone_pkce` is `centarisone::pkce`. Discovery is read on first use, `exchange_code` requires `iss` and checks all ID token claims, `TokenStore` returns `Result`, and `Verifier` returns `VerifyError::Core` when keys cannot be read.

## Checks

[CONSTRAINTS.md](CONSTRAINTS.md) defines the quality bar. CI runs:

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo audit --deny yanked
make contract-verify
```

`make contract-refresh` copies the contract from `HUB=../openapi`. `make fixtures` regenerates the signed test vectors.

## Release

1. Merge the release-please pull request after its checks pass.
2. Approve the `release` environment when the tag workflow asks for approval.
3. If the cause is temporary, run the failed jobs again. If the code or workflow is wrong, merge a `fix:` pull request, release the next version and delete the GitHub release of the failed one.
