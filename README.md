# CentarisOne Rust SDK

Sign-in, token checks and permission checks for CentarisOne in Rust. In development, not published yet.

| Module | For |
| --- | --- |
| `web` | Sign-in for a web application, whose server keeps a client secret |
| `pkce` | Sign-in for a program on the person's own machine, without a secret |
| `verify` | An API that checks access tokens and asks for a permission |
| `core` | What the three share: discovery, the key cache, signatures and the HTTP client |

The behavior is the shared contract in [`contract/auth/`](contract/auth/README.md).

## Web application

```rust,no_run
use centarisone::core::UreqFetch;
use centarisone::web::{LoginAttempt, LoginOptions, WebClient, WebConfig, WebError};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (code, state, iss) = ("", "", None);
// Once, at start-up. It reads the issuer's discovery document.
let client = WebClient::new(
    WebConfig {
        issuer: "https://auth.example.com".into(),
        client_id: std::env::var("CENTARISONE_CLIENT_ID")?,
        client_secret: std::env::var("CENTARISONE_CLIENT_SECRET")?,
        redirect_uri: "https://app.example.com/callback".into(),
        project_number: "1234567890123456".into(),
    },
    UreqFetch,
)?;

// Start: store the attempt for this browser, then redirect to `attempt.authorize_url`.
let attempt = client.begin_login(&LoginOptions::default())?;
let stored = serde_json::to_string(&attempt)?;

// Callback, in another request: `code`, `state` and `iss` come from the address.
let attempt: LoginAttempt = serde_json::from_str(&stored)?;
match client.exchange_code(&attempt, code, state, iss) {
    Ok(signed_in) => println!("signed in: {}", signed_in.id_claims.sub),
    Err(WebError::InvalidGrant | WebError::StateMismatch) => println!("start again"),
    Err(WebError::Unavailable(e)) => println!("try later: {e}"),
    Err(e) => return Err(e.into()),
}
# Ok(())
# }
```

After sign-in: `refresh`, `revoke`, `sign_out_url`, and `client_credentials` for the application's own service account.

### What the application does

The SDK stores nothing and sets no cookie.

- **Keep the attempt** until the callback, where only this browser's session reaches it, and delete it when the callback comes. It serializes with serde, and its fields are public. It holds secrets.
- **Store the tokens** on the server, encrypted. Never send the refresh token to the browser.
- **Let one refresh run at a time for each sign-in**, and store the new refresh token before anything else. Using an old one again ends the whole sign-in. When `refresh` fails after the token was sent, the person may have to sign in again; `InvalidGrant` always means that.

### Async applications

Every call blocks its thread, also a token check when the keys must be read again. In an async application, for example with axum, share the client in an `Arc` and call it through `spawn_blocking`:

```rust,ignore
let client = client.clone(); // Arc<WebClient<UreqFetch>>
let signed_in = tokio::task::spawn_blocking(move || {
    client.exchange_code(&attempt, &code, &state, iss.as_deref())
})
.await??;
```

- Make the client in `spawn_blocking` too: `new` sends a request.
- axum drops a handler when the browser disconnects. A refresh that already went out still uses up the old token, so refresh **and store the result** in one `tokio::spawn` task, and let the handler wait for that task.

## Desktop application

```rust,no_run
use std::time::Duration;
use centarisone::core::UreqFetch;
use centarisone::pkce::{PkceClient, bind_loopback, wait_for_redirect};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let client = PkceClient::new("https://auth.example.com", "my-client-id", UreqFetch)?;
let (listener, redirect_uri) = bind_loopback("/callback")?; // always 127.0.0.1
let attempt = client.begin_login(&redirect_uri, &["openid", "email"])?;

// Open `attempt.authorize_url` in the browser, then:
let redirected = wait_for_redirect(&listener, Duration::from_secs(120))?;
let (tokens, claims) = client.exchange_redirect(&attempt, &redirected)?;
println!("signed in: {}, for {} s", claims.sub, tokens.expires_in);
# Ok(())
# }
```

Keep the tokens in the credential store of the operating system: implement `TokenStore` on it. The `InMemoryTokenStore` that comes with the SDK is gone after a restart. An application with its own listener fills a `Redirected` itself, with `iss` when the redirect has it.

## API

```rust,no_run
use centarisone::core::UreqFetch;
use centarisone::verify::{Resource, Verifier, VerifyError, check_permission};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let bearer_token = "";
let issuer = "https://auth.example.com";
// Once, at start-up. The second argument is your project number.
let verifier = Verifier::new(issuer, "1234567890123456", UreqFetch)?;

match verifier.verify_access_token(bearer_token) {
    Ok(claims) => println!("{} may enter", claims.sub),
    Err(VerifyError::Rejected(reason)) => println!("answer 401: {reason}"),
    Err(VerifyError::Core(e)) => println!("the keys cannot be read, answer 503: {e}"),
}

// For a decision that needs conditions or a policy:
let outlet = Resource { kind: "outlet", id: "o1", attributes: serde_json::json!({}) };
let decision = check_permission(
    &UreqFetch, issuer, bearer_token, "stock.update", outlet, serde_json::json!({}),
)?;
println!("allowed: {}", decision.allowed);
# Ok(())
# }
```

## Features

Both are on by default.

| Feature | Gives |
| --- | --- |
| `ureq-fetch` | `UreqFetch`, a blocking HTTP client: 10 seconds for a request, 1 MiB for an answer, no redirect, no retry, no proxy, and the public certificate authorities only |
| `token-store` | `TokenStore` and `InMemoryTokenStore` for the desktop client |

To use another HTTP client, turn `ureq-fetch` off and implement `HttpFetch`, and `HttpFetchBasic` for the web client. Its documentation lists what the implementation must hold to: above all no redirect and no retry.

## From the crates of `centarisone-auth`

Change the dependency and the path: `centarisone_core` is `centarisone::core`, `centarisone_verify` is `centarisone::verify`, `centarisone_pkce` is `centarisone::pkce`. What else changed:

- `PkceClient` takes only an `https` issuer; `http` only for `127.0.0.1`, `[::1]` and `localhost`.
- An ID token is also checked for type, issuer, audience, expiry and subject.
- `Verifier` returns `VerifyError::Core`, not `Rejected(Signature)`, when the keys cannot be read.
- `PkceClient` returns `PkceError::Token` when the token endpoint refuses or cannot be reached.
- `Redirected` has `iss`, `Discovery` has two optional endpoints, and some error enums have new variants.

## Development

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo audit --deny yanked
```

`make contract-refresh` copies the contract from a checkout of the `openapi` hub (`HUB=../openapi`, and `HUB_REF=<commit>` for one commit) and writes `contract/SHA256SUMS` and `contract/HUB_COMMIT`. It deletes nothing: when a file left the hub, the tests name it. `make fixtures` writes the vectors with signed tokens again.
