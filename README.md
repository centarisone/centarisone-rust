# CentarisOne Rust SDK

Sign-in, token checks and permission checks for CentarisOne in Rust. In development, not published yet.

| Module | For |
| --- | --- |
| `web` | A web application or a service, whose server keeps a client secret |
| `pkce` | Sign-in for a program on the person's own machine, without a secret |
| `verify` | An API that checks access tokens and asks for a permission |
| `core` | What the three share: discovery, the key cache, signatures and the HTTP client |

The behavior is the shared contract in [`contract/auth/`](contract/auth/README.md).

## Web application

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
        "https://auth.example.com",
        std::env::var("CENTARISONE_CLIENT_ID")?,
        std::env::var("CENTARISONE_CLIENT_SECRET")?,
        "https://app.example.com/callback",
        "1234567890123456", // the project number
    ),
    UreqFetch::default(),
)?;

// Start: tie the attempt to this browser, then redirect to `attempt.authorize_url`.
let attempt = client.begin_login(&LoginOptions::default())?;
put(new_random_key, serde_json::to_string(&attempt)?);
let cookie = format!(
    "sign_in={new_random_key}; Path=/callback; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
);

// Callback, in another request: the key comes from the cookie, the rest from the address.
let Some(stored) = peek(key_from_cookie) else { return Ok(()) }; // start again
let attempt: LoginAttempt = serde_json::from_str(&stored)?;
client.check_callback(&attempt, state, iss)?; // on an error: ignore the callback
// Take the attempt out of the store in one step: a callback that comes twice finds none.
if take(key_from_cookie).is_none() {
    return Ok(());
}
if let Some(error) = error {
    println!("the sign-in was refused: {error}");
    return Ok(());
}
match client.exchange_code(&attempt, code.unwrap_or_default(), state, iss) {
    Ok(signed_in) => println!("new session ID for {}", signed_in.id_claims.sub),
    Err(WebError::Unavailable { request_sent: false, .. }) => println!("503: try again"),
    Err(e) => println!("start the sign-in again: {e}"),
}
# let _ = cookie;
# Ok(())
# }
```

After sign-in: `refresh`, `revoke`, `sign_out_url`, `client_credentials` for the application's own service account, and `is_available`, which asks CentarisOne for at most 3 seconds. Call it before a sign-in, to show a message of your own, and before you end your own session, so that a person is not signed out on one side only. It does not say that CentarisOne ended the session. If people share a computer, decide if a sign-out must also work while CentarisOne is down: it then ends your session, and the next sign-in can go through without a question. Each call can send a request and hold a worker for 3 seconds, so give an open route that calls it a rate limit.

### What the application does

The SDK stores nothing and sets no cookie.

- **Tie the attempt to the browser that started it**: store it under a random key, and put that key in a cookie that is `HttpOnly`, `Secure` and `SameSite=Lax`. Finding it by the `state` of the callback alone is not enough: then a link from somebody else signs the person in to that somebody's account. The attempt serializes with serde, and it holds secrets.
- **Take the attempt out of the store in one step**, after `check_callback` and before `exchange_code`. A browser can send a callback twice, and sending its code a second time would end the sign-in.
- **Give the browser a new session ID** after the sign-in.
- **Store the tokens** on the server, encrypted. Never send the refresh token to the browser.
- **Let one refresh run at a time for each sign-in**, and store the new refresh token before anything else. Using an old one again ends the whole sign-in.

### When CentarisOne cannot be reached

`WebError::Unavailable` has `request_sent`. The desktop client has the same in `PkceError::Token(TokenError::Unavailable { .. })`.

- `false`: the code or refresh token did not go out. Nothing is used up; make the same call again. After a failure the SDK waits one second before it asks again. The attempt is out of the store by then, so keep it in the handler, or put it back for the next request.
- `true`: it went out and may be used up. Never send it again; the person signs in again.

### Async applications

Every call blocks its thread, also a token check when the keys must be read again. In an async application, for example with axum, share the client in an `Arc` and call it through `spawn_blocking`:

```rust,ignore
let client = client.clone(); // Arc<WebClient<UreqFetch>>
let signed_in = tokio::task::spawn_blocking(move || {
    client.exchange_code(&attempt, &code, &state, iss.as_deref())
})
.await??;
```

- `begin_login`, `exchange_code`, `refresh`, `revoke`, `sign_out_url`, `client_credentials`, `is_available`, `verify_access_token` and `check_permission` can send a request. `new` and `check_callback` never do.
- axum drops a handler when the browser disconnects. A refresh that already went out still uses up the old token, so refresh **and store the result** in one `tokio::spawn` task, and let the handler wait for that task. Storing the new refresh token must not be cancelled.

## Service

A job or an API that signs nobody in uses the service account of its own application. It needs no redirect address.

```rust,no_run
use centarisone::core::UreqFetch;
use centarisone::web::{ServiceClient, ServiceConfig};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let service = ServiceClient::new(
    ServiceConfig::new(
        "https://auth.example.com",
        std::env::var("CENTARISONE_CLIENT_ID")?,
        std::env::var("CENTARISONE_CLIENT_SECRET")?,
        "1234567890123456", // the project number
    ),
    UreqFetch::default(),
)?;
let token = service.client_credentials()?;
let authorization = format!("Bearer {}", token.access_token);
# let _ = authorization;
# Ok(())
# }
```

The SDK keeps no token, and there is no refresh token: ask again before `access_claims.exp`, in seconds since 1970. A `WebClient` has `client_credentials` too.

## Desktop application

```rust,no_run
use std::time::Duration;
use centarisone::core::UreqFetch;
use centarisone::pkce::{LoopbackError, PkceClient, bind_loopback, wait_for_redirect};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let client = PkceClient::new("https://auth.example.com", "my-client-id", UreqFetch::default())?;
let (listener, redirect_uri) = bind_loopback("/callback")?; // always 127.0.0.1
let attempt = client.begin_login(&redirect_uri, None)?; // the default scopes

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

`wait_for_redirect` answers 404 to everything that is not the callback of this attempt and goes on waiting until the time is over. An application with its own listener does the same, calls `check_callback` for a callback with `error`, and gives `code`, `state` and `iss` to `exchange_code`.

Keep the tokens in the credential store of the operating system: implement `TokenStore` on it. The `InMemoryTokenStore` that comes with the SDK is gone after a restart. Its calls return a `Result`, so that a locked keychain is not taken for a signed-out person.

## API

```rust,no_run
use centarisone::core::UreqFetch;
use centarisone::verify::{CheckError, Resource, Verifier, VerifyError, check_permission};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let bearer_token = "";
let issuer = "https://auth.example.com";
// Once, at start-up. The second argument is your project number. No request goes out.
let verifier = Verifier::new(issuer, "1234567890123456", UreqFetch::default())?;
// Permission checks get an HTTP client of their own.
let permission_http = UreqFetch::default();

// For each request, the token first:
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
let (http, outlet) = (&permission_http, Some(&outlet));
match check_permission(http, issuer, bearer_token, "stock.update", outlet, None) {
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

- **Answer 503, not 401, when the keys cannot be read.** The token may be good, and a 401 makes the caller throw it away.
- **Give `check_permission` its own `UreqFetch::default()`**, not a clone of the one that the verifier or a sign-in client has. A client runs 64 requests at the same time, so permission checks that hang would block key fetches and refreshes.
- **A key ID that is not known** makes the verifier read the keys again, with 10 seconds between the end of one such read and the start of the next. While it runs, checks with a known key go on. Others wait for it until it has been running for 2 seconds, and then get the 503 case. Only the check that started it waits until it ends, at most the time limit of the HTTP client: more would need a background thread.
- **`roles` and `permissions` in the claims** are the grants without a condition, in the organization `org_id`, as they were when the token was issued. They never see a deny policy or a conditional grant: a permission that a policy takes away is still in the list. A project that uses conditions or policies asks `check_permission`.

## Features

Both are on by default.

| Feature | Gives |
| --- | --- |
| `ureq-fetch` | `UreqFetch`, a blocking HTTP client |
| `token-store` | `TokenStore` and `InMemoryTokenStore` for the desktop client |

### The HTTP client

- `UreqFetch::default()` allows 10 seconds for a whole request, `UreqFetch::with_timeout` another time. The limit covers DNS, the connection, TLS and the answer.
- It reads at most 1 MiB of an answer, follows no redirect, sends nothing twice and trusts the public certificate authorities only.
- It ignores `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`: a proxy from the environment would carry codes and tokens. An application that needs a proxy brings its own client.
- Each request runs on a thread of its own. A call that ran out of time leaves that thread to end by itself.
- At most 64 requests run at the same time, counted over all clones and with the ones that ran out of time. One more is refused at once and not sent, so `request_sent` is `false`. `UreqFetch::with_max_running` sets another number.

To use another HTTP client, turn `ureq-fetch` off and implement `HttpFetch`, and `HttpFetchBasic` for the web client. Its documentation lists what the implementation must hold to: above all no redirect and no retry.

## From the crates of `centarisone-auth`

Change the dependency and the path: `centarisone_core` is `centarisone::core`, `centarisone_verify` is `centarisone::verify`, `centarisone_pkce` is `centarisone::pkce`. What else changed:

- The issuer is `https`; `http` only for `127.0.0.1`, `[::1]` and `localhost`. An empty audience or `client_id` is refused.
- `PkceClient::new` and `Verifier::new` send no request. Discovery is read on first use and kept for an hour.
- `begin_login` takes `Option<&[&str]>`: `None` is `openid email profile offline_access`, and an own list must hold `openid`.
- `exchange_code` takes the `iss` of the callback, which is required, and also returns the claims of the ID token. The ID token is also checked for type, issuer, audience, times and subject.
- `wait_for_redirect` takes the attempt. `LoginAttempt` names its issuer and `client_id`.
- `PkceClient` returns `PkceError::Token` when the token endpoint refuses or cannot be reached. `TokenSet::expires_in` is optional.
- `PkceError::MissingIdToken` and `MalformedTokenResponse` are gone: such an answer is `TokenError::Unexpected`. So is `Core`: a discovery document of another issuer is `TokenError::Unavailable`.
- `TokenStore` returns `Result`.
- `Verifier` returns `VerifyError::Core`, not `Rejected(Signature)`, when the keys cannot be read. There are two more checks: `NotYetValid`, and required claims that are empty.
- `check_permission` takes `Option`s for `resource` and `context`.
- `UreqFetch` is made with `default()` or `with_timeout()`. `HttpResponse`, `Resource` and the web configuration are made with `new`, and enums and results are `#[non_exhaustive]`.

## Development

[CONSTRAINTS.md](CONSTRAINTS.md) has the rules of the code. CI runs these checks:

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

## Release

1. Merge the release-please pull request after its checks pass.
2. Approve the `release` environment when the tag workflow asks for approval.
3. If the cause is temporary, run the failed jobs again. If the code or workflow is wrong, merge a pull request with a title that starts with `fix:`, because other types open no release pull request. Then release the next version and delete the GitHub release of the failed one. A version already uploaded to the registry can never be uploaded again.
