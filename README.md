# CentarisOne Rust SDK

Official Rust SDK for CentarisOne. It signs people in, gets tokens for a service account, checks access tokens and asks for permission decisions. It has no client for the management API.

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

The crate is [`centarisone` on crates.io](https://crates.io/crates/centarisone). Add it with Cargo:

```bash
cargo add centarisone
```

Or write it in `Cargo.toml`:

```toml
[dependencies]
centarisone = "0.1"
```

Before 1.0, a minor version can change the API. `"0.1"` stays on 0.1.x.

To install an unreleased commit from GitHub:

```toml
[dependencies]
centarisone = { git = "https://github.com/centarisone/centarisone-rust", rev = "<commit>" }
```

The web application example also needs `serde_json = "1"` in `[dependencies]`.

## Web application

For an application with a server that keeps a client secret. Every `rust,no_run` example in this README compiles under `cargo test --doc`.

```rust,no_run
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use centarisone::core::{HttpFetchBasic, UreqFetch};
use centarisone::web::{LoginAttempt, LoginOptions, WebClient, WebConfig, WebError};

const ATTEMPT_TTL: Duration = Duration::from_secs(600);
const MAX_ATTEMPTS: usize = 1000;
const RENEW_BEFORE_SECS: i64 = 30;

#[derive(Clone)]
pub struct Session {
    pub sub: String,
    pub access_token: String,
    pub refresh_token: String,
    pub id_token: String,
    pub expires_at: i64,
}

struct SessionEntry {
    refresh_lock: Mutex<()>,
    session: Mutex<Session>,
}

// Replace these maps with a shared store such as a database or Redis.
#[derive(Default)]
pub struct Store {
    attempts: Mutex<HashMap<String, (String, Instant)>>,
    sessions: Mutex<HashMap<String, Arc<SessionEntry>>>,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl Store {
    fn put_attempt(&self, key: String, raw: String, expires_at: Instant) -> bool {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        attempts.retain(|_, (_, exp)| *exp > now);
        if !attempts.contains_key(&key) && attempts.len() >= MAX_ATTEMPTS {
            return false;
        }
        attempts.insert(key, (raw, expires_at));
        true
    }

    fn peek_attempt(&self, key: &str) -> Option<String> {
        let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        match attempts.get(key) {
            Some((raw, exp)) if *exp > Instant::now() => Some(raw.clone()),
            _ => {
                attempts.remove(key);
                None
            }
        }
    }

    fn take_attempt(&self, key: &str) -> Option<(String, Instant)> {
        let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        match attempts.remove(key) {
            Some((raw, exp)) if exp > Instant::now() => Some((raw, exp)),
            _ => None,
        }
    }

    pub fn put_session(&self, id: String, session: Session) {
        let entry = Arc::new(SessionEntry {
            refresh_lock: Mutex::new(()),
            session: Mutex::new(session),
        });
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, entry);
    }

    fn remove_if_same(&self, id: &str, entry: &Arc<SessionEntry>) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.get(id).is_some_and(|e| Arc::ptr_eq(e, entry)) {
            sessions.remove(id);
        }
    }
}

pub fn build_client() -> Result<WebClient<UreqFetch>, Box<dyn std::error::Error>> {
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
    Ok(client)
}

pub fn start_login<H: HttpFetchBasic + Send + Sync + 'static>(
    client: &WebClient<H>,
    store: &Store,
    new_random_key: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    if !client.is_available() {
        return Err("CentarisOne is unavailable.".into());
    }
    let attempt = client.begin_login(&LoginOptions::default())?;
    let raw = serde_json::to_string(&attempt)?;
    if !store.put_attempt(new_random_key.to_string(), raw, Instant::now() + ATTEMPT_TTL) {
        return Err("Too many pending sign-ins.".into());
    }
    let cookie = format!(
        "sign_in={new_random_key}; Path=/callback; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
    );
    Ok((attempt.authorize_url, cookie))
}

pub fn end_session<H: HttpFetchBasic + Send + Sync + 'static>(
    client: &WebClient<H>,
    store: &Store,
    session_id: &str,
) {
    let removed = store
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(session_id);
    if let Some(entry) = removed {
        let rt = entry
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .refresh_token
            .clone();
        if !rt.is_empty() && let Err(err) = client.revoke(&rt) {
            eprintln!("refresh token not revoked: {err}");
        }
    }
}

pub struct Callback<'a> {
    pub key_from_cookie: &'a str,
    pub code: Option<&'a str>,
    pub state: &'a str,
    pub iss: Option<&'a str>,
    pub error: Option<&'a str>,
}

pub fn handle_callback<H: HttpFetchBasic + Send + Sync + 'static>(
    client: &WebClient<H>,
    store: &Store,
    cb: &Callback<'_>,
    previous_session_id: Option<&str>,
    new_session_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let Some(stored) = store.peek_attempt(cb.key_from_cookie) else {
        return Err("Missing or expired sign-in attempt.".into());
    };
    let attempt: LoginAttempt = serde_json::from_str(&stored)?;
    client.check_callback(&attempt, cb.state, cb.iss)?;
    let Some((taken_raw, expires_at)) = store.take_attempt(cb.key_from_cookie) else {
        return Err("Attempt already used.".into());
    };
    if let Some(err) = cb.error {
        return Err(format!("Sign-in was refused: {err}").into());
    }
    if let Some(prev) = previous_session_id {
        end_session(client, store, prev);
    }
    let signed_in = match client.exchange_code(&attempt, cb.code.unwrap_or_default(), cb.state, cb.iss) {
        Ok(signed_in) => signed_in,
        Err(err @ WebError::Unavailable { request_sent: false, .. }) => {
            if expires_at > Instant::now() {
                store.put_attempt(cb.key_from_cookie.to_string(), taken_raw, expires_at);
            }
            return Err(err.into());
        }
        Err(err) => return Err(err.into()),
    };
    store.put_session(
        new_session_id.to_string(),
        Session {
            sub: signed_in.id_claims.sub,
            access_token: signed_in.access_token,
            refresh_token: signed_in.refresh_token.unwrap_or_default(),
            id_token: signed_in.id_token,
            expires_at: signed_in.access_claims.exp,
        },
    );
    Ok(new_session_id.to_string())
}

pub fn live_session<H: HttpFetchBasic + Send + Sync + 'static>(
    client: &WebClient<H>,
    store: &Store,
    session_id: &str,
) -> Result<Option<Session>, WebError> {
    let Some(entry) = store
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(session_id)
        .cloned()
    else {
        return Ok(None);
    };
    let cur = entry.session.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if cur.expires_at > now_secs() + RENEW_BEFORE_SECS {
        return Ok(Some(cur));
    }

    let _guard = entry.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
    let still_present = store
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(session_id)
        .is_some_and(|e| Arc::ptr_eq(e, &entry));
    if !still_present {
        return Ok(None);
    }
    let cur = entry.session.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if cur.expires_at > now_secs() + RENEW_BEFORE_SECS {
        return Ok(Some(cur));
    }

    match client.refresh(&cur.refresh_token) {
        Ok(renewed) => {
            if renewed.access_claims.sub != cur.sub {
                store.remove_if_same(session_id, &entry);
                return Ok(None);
            }
            let updated = Session {
                sub: cur.sub,
                access_token: renewed.access_token,
                refresh_token: renewed.refresh_token,
                id_token: cur.id_token,
                expires_at: renewed.access_claims.exp,
            };
            let sessions = store.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if !sessions.get(session_id).is_some_and(|e| Arc::ptr_eq(e, &entry)) {
                return Ok(None);
            }
            *entry.session.lock().unwrap_or_else(|e| e.into_inner()) = updated.clone();
            Ok(Some(updated))
        }
        Err(err @ WebError::InvalidClient)
        | Err(err @ WebError::Unavailable { request_sent: false, .. }) => Err(err),
        Err(_) => {
            store.remove_if_same(session_id, &entry);
            Ok(None)
        }
    }
}

pub fn sign_out<H: HttpFetchBasic + Send + Sync + 'static>(
    client: &WebClient<H>,
    store: &Store,
    session_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    if !client.is_available() {
        return Err("CentarisOne is unavailable. You are still signed in.".into());
    }
    let id_token = store
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(session_id)
        .map(|e| e.session.lock().unwrap_or_else(|e| e.into_inner()).id_token.clone());
    let url = client.sign_out_url(
        id_token.as_deref(),
        Some("https://app.example.com/bye"),
        None,
    )?;
    end_session(client, store, session_id);
    Ok(url)
}
```

The per-session mutex works inside one process. With more than one server, use a lock in your shared store instead. Read the session again inside the lock, and update it only if it still exists. If CentarisOne is down, waiting renewals try one after another, and your application sets its own time limit.

If CentarisOne is down, do not clear the local session alone. On a shared computer, the session at CentarisOne stays open, so the next sign-in passes without a password.

### What the application does

The SDK stores nothing and sets no cookie.

- **Tie the attempt to the browser that started it:** store it under a random key and put that key in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. Never look up an attempt by `state` alone.
- **Take the attempt out of the store in one step** after `check_callback` and before `exchange_code`.
- **Give the browser a new session ID** after the sign-in, and store tokens encrypted on the server.
- **Run one `refresh` at a time per sign-in**, store the new refresh token first, and compare `renewed.access_claims.sub` with the signed-in person.
- **Rate-limit routes that call `is_available`.** Each call can send a request and hold a worker for up to 3 seconds.
- **Limit the login route for each address**, because a full store refuses new sign-ins.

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

pub fn authorization_header() -> Result<String, Box<dyn std::error::Error>> {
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
    Ok(format!("Bearer {}", token.access_token))
}
```

The SDK keeps no token and there is no refresh token. Ask again before `access_claims.exp`. `WebClient` has `client_credentials` too.

## API

Check access tokens locally with `Verifier`, and call `check_permission` when your project uses conditions or policies.

```rust,no_run
use centarisone::core::UreqFetch;
use centarisone::verify::{CheckError, Resource, Verifier, VerifyError, check_permission};

pub fn update_stock(bearer_token: &str) -> Result<u16, Box<dyn std::error::Error>> {
    let issuer = std::env::var("CENTARISONE_ISSUER")?;
    let project = std::env::var("CENTARISONE_PROJECT_NUMBER")?;
    let verifier = Verifier::new(&issuer, &project, UreqFetch::default())?;
    let permission_http = UreqFetch::default();

    let claims = match verifier.verify_access_token(bearer_token) {
        Ok(claims) => claims,
        Err(VerifyError::Rejected(_)) => return Ok(401),
        Err(_) => return Ok(503),
    };

    let outlet = Resource::new("outlet", "o1");
    match check_permission(&permission_http, &issuer, bearer_token, "stock.update", Some(&outlet), None) {
        Ok(decision) if decision.allowed => {
            println!("{} may update", claims.sub);
            Ok(200)
        }
        Ok(_) | Err(CheckError::Forbidden) => Ok(403),
        Err(CheckError::Unauthorized) => Ok(401),
        Err(CheckError::Unexpected { status: 429 | 500.., .. }) | Err(CheckError::Core(_)) => Ok(503),
        Err(_) => Ok(500),
    }
}
```

- **Answer 503, not 401, when the keys cannot be read.** The token may be good.
- **Give `check_permission` its own `UreqFetch::default()`**, not a clone of the one used by `Verifier` or `WebClient`.
- **`roles` and `permissions` in the claims** hold unconditional grants for `org_id` at token issue time. They do not reflect deny policies or conditional grants; call `check_permission` when your project uses them.

## Desktop application

No client secret. The browser returns to `127.0.0.1` or `[::1]`, never to `localhost`.

```rust,no_run
use std::time::Duration;

use centarisone::core::HttpFetch;
use centarisone::pkce::{LoopbackError, PkceClient, TokenSet, bind_loopback, wait_for_redirect};
use centarisone::verify::IdClaims;

pub fn desktop_sign_in<H: HttpFetch + Send + Sync + 'static>(
    client: &PkceClient<H>,
    open_url: impl FnOnce(&str),
    timeout: Duration,
) -> Result<(TokenSet, IdClaims), Box<dyn std::error::Error>> {
    let (listener, redirect_uri) = bind_loopback("/callback")?;
    let attempt = client.begin_login(&redirect_uri, None)?;
    open_url(&attempt.authorize_url);
    let back = match wait_for_redirect(&listener, &attempt, timeout) {
        Err(LoopbackError::Refused { oauth_error }) => {
            return Err(format!("sign-in was refused: {oauth_error:?}").into());
        }
        other => other?,
    };
    let pair = client.exchange_code(&attempt, &back.code, &back.state, back.iss.as_deref())?;
    Ok(pair)
}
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
