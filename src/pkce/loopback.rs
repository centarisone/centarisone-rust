//! A blocking listener for the redirect, for a caller that does not want to write its own. Plain
//! `std::net::TcpListener`, no `tokio`: a desktop app may have no async runtime. An application
//! with its own listener gives `code`, `state` and `iss` to
//! [`PkceClient::exchange_code`](super::PkceClient::exchange_code).

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use url::{Url, form_urlencoded};

use super::LoginAttempt;
use crate::core::{ct_str_eq, known_oauth_error};

/// The cookies of every program on this machine's `127.0.0.1` can be in a request.
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 64;

/// What the redirect's query string carried.
#[derive(Clone)]
#[non_exhaustive]
pub struct Redirected {
    pub code: String,
    pub state: String,
    /// The issuer that answered (RFC 9207), when the redirect names it.
    pub iss: Option<String>,
}

impl std::fmt::Debug for Redirected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redirected")
            .field("code", &"<redacted>")
            .field("state", &"<redacted>")
            .field("iss", &self.iss)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoopbackError {
    #[error("failed to bind a loopback port: {0}")]
    Bind(std::io::Error),
    #[error("timed out waiting for the redirect")]
    Timeout,
    /// The callback of this attempt came with `error` in place of a code: CentarisOne or the
    /// person refused the sign-in, for example with `access_denied`.
    #[error("the sign-in was refused (OAuth error {})", oauth_error.unwrap_or("not known"))]
    Refused {
        /// The OAuth `error`, when it is one of the registered codes.
        oauth_error: Option<&'static str>,
    },
    #[error("the redirect_uri of the attempt is not an address")]
    BadRedirectUri,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Binds `127.0.0.1:0` (OS picks a free port) and returns the listener plus the redirect URI a
/// [`super::PkceClient::begin_login`] call should use — the literal IP, per
/// `contract/auth/pkce/redirect-uri.md`, never `localhost`.
pub fn bind_loopback(path: &str) -> Result<(TcpListener, String), LoopbackError> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .map_err(LoopbackError::Bind)?;
    let port = listener.local_addr().map_err(LoopbackError::Bind)?.port();
    Ok((listener, format!("http://127.0.0.1:{port}{path}")))
}

/// Waits up to `timeout` for the callback of `attempt`: a `GET` on the path of its `redirect_uri`
/// with its `state`. Anything else gets a 404 and the wait goes on, so another program on the
/// machine cannot end the sign-in. Call this after opening `attempt.authorize_url` in the browser.
pub fn wait_for_redirect(
    listener: &TcpListener,
    attempt: &LoginAttempt,
    timeout: Duration,
) -> Result<Redirected, LoopbackError> {
    let deadline = Instant::now().checked_add(timeout);
    let path = Url::parse(&attempt.redirect_uri)
        .map_err(|_| LoopbackError::BadRedirectUri)?
        .path()
        .to_string();
    listener.set_nonblocking(true)?;
    let mut open: Vec<Connection> = vec![];
    loop {
        let mut idle = true;
        match listener.accept() {
            Ok((stream, _)) => {
                idle = false;
                if open.len() == MAX_CONNECTIONS {
                    open.remove(0);
                }
                if stream.set_nonblocking(true).is_ok() {
                    open.push(Connection {
                        stream,
                        received: vec![],
                    });
                }
            }
            Err(e) => match e.kind() {
                ErrorKind::WouldBlock
                | ErrorKind::Interrupted
                | ErrorKind::ConnectionAborted
                | ErrorKind::ConnectionReset => {}
                _ => return Err(e.into()),
            },
        }

        let mut waiting = vec![];
        for mut connection in open {
            match connection.read() {
                Progress::Nothing => waiting.push(connection),
                Progress::Some => {
                    idle = false;
                    waiting.push(connection);
                }
                Progress::Request => {
                    idle = false;
                    let callback = read_callback(&connection.received, &path, attempt);
                    connection.answer(callback.is_some());
                    if let Some(result) = callback {
                        return result;
                    }
                }
                Progress::Refused => connection.answer(false),
                Progress::Closed => {}
            }
        }
        open = waiting;

        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(LoopbackError::Timeout);
        }
        if idle {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

struct Connection {
    stream: TcpStream,
    received: Vec<u8>,
}

enum Progress {
    Nothing,
    Some,
    Request,
    Refused,
    Closed,
}

impl Connection {
    /// Never waits.
    fn read(&mut self) -> Progress {
        let mut chunk = [0; 4096];
        match self.stream.read(&mut chunk) {
            Ok(0) => Progress::Closed,
            Ok(n) => {
                self.received.extend_from_slice(&chunk[..n]);
                if self.received.windows(4).any(|w| w == b"\r\n\r\n") {
                    Progress::Request
                } else if self.received.len() > MAX_REQUEST_BYTES {
                    Progress::Refused
                } else {
                    Progress::Some
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Progress::Nothing
            }
            Err(_) => Progress::Closed,
        }
    }

    fn answer(mut self, found: bool) {
        let (status, text) = if found {
            ("200 OK", "You can close this tab.")
        } else {
            ("404 Not Found", "Not found.")
        };
        let body = format!("<html><body>{text}</body></html>");
        let answer = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        );
        // The sign-in does not depend on whether the browser still reads this.
        let _ = self.stream.write_all(answer.as_bytes());
    }
}

/// `None` when the request is not the callback of `attempt`.
fn read_callback(
    request: &[u8],
    path: &str,
    attempt: &LoginAttempt,
) -> Option<Result<Redirected, LoopbackError>> {
    let request = String::from_utf8_lossy(request);
    let target = request
        .lines()
        .next()?
        .strip_prefix("GET ")?
        .strip_suffix(" HTTP/1.1")?;
    let (got_path, query) = target.split_once('?')?;
    if got_path != path {
        return None;
    }

    let names = ["code", "state", "iss", "error"];
    let mut values: [Option<String>; 4] = Default::default();
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        if let Some(at) = names.iter().position(|known| *known == name)
            && values[at].replace(value.into_owned()).is_some()
        {
            return None;
        }
    }
    let [code, state, iss, error] = values;
    let state = state.filter(|state| !state.is_empty() && ct_str_eq(state, &attempt.state))?;
    match (code, error) {
        (Some(code), None) => Some(Ok(Redirected { code, state, iss })),
        (None, Some(error)) => {
            let checked =
                attempt.check_callback(&attempt.issuer, &attempt.client_id, &state, iss.as_deref());
            checked.ok()?;
            Some(Err(LoopbackError::Refused {
                oauth_error: known_oauth_error(&error),
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkce::Secrets;

    const GOOD: &str = "GET /callback?code=abc123&state=xyz789 HTTP/1.1\r\n\r\n";

    fn attempt(redirect_uri: &str) -> LoginAttempt {
        let secrets = Secrets {
            state: "xyz789".into(),
            nonce: "n".into(),
            code_verifier: "v".into(),
        };
        let issuer = "https://auth.example.com";
        let endpoint = "https://auth.example.com/authorize";
        secrets
            .into_attempt(endpoint, issuer, "app", redirect_uri, "openid", &[])
            .unwrap()
    }

    /// Opens a connection for each request, in this order, then waits for the callback.
    fn wait_after(
        requests: &[&[u8]],
        limit: Duration,
    ) -> (Result<Redirected, LoopbackError>, Vec<TcpStream>) {
        let (listener, uri) = bind_loopback("/callback").expect("bind");
        let open = requests
            .iter()
            .map(|request| {
                let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                client.write_all(request).unwrap();
                client
            })
            .collect();
        (wait_for_redirect(&listener, &attempt(&uri), limit), open)
    }

    fn redirect_with(request: &str) -> Result<Redirected, LoopbackError> {
        wait_after(&[request.as_bytes()], Duration::from_millis(300)).0
    }

    #[test]
    fn round_trips_a_redirect() {
        let (listener, redirect_uri) = bind_loopback("/callback").expect("bind");
        assert!(redirect_uri.starts_with("http://127.0.0.1:"));
        assert!(redirect_uri.ends_with("/callback"));

        let addr = listener.local_addr().unwrap();
        let attempt = attempt(&redirect_uri);
        let handle = std::thread::spawn(move || {
            wait_for_redirect(&listener, &attempt, Duration::from_secs(5))
        });

        // Simulate the browser hitting the redirect URI after the user logs in.
        std::thread::sleep(Duration::from_millis(50));
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .write_all(
                b"GET /callback?code=abc123&state=xyz789 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .unwrap();
        let mut buf = String::new();
        client.read_to_string(&mut buf).unwrap();
        assert!(buf.starts_with("HTTP/1.1 200 "));

        let redirected = handle.join().unwrap().expect("should parse the redirect");
        assert_eq!(redirected.code, "abc123");
        assert_eq!(redirected.state, "xyz789");
    }

    #[test]
    fn times_out_when_nothing_arrives() {
        let (got, _) = wait_after(&[], Duration::from_millis(100));
        assert!(matches!(got, Err(LoopbackError::Timeout)));
    }

    #[test]
    fn decodes_the_query_and_reads_the_issuer() {
        let got = redirect_with(
            "GET /callback?code=a%2Bb+c&state=xyz789&iss=https%3A%2F%2Fauth.example.com HTTP/1.1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(got.code, "a+b c");
        assert_eq!(got.iss.as_deref(), Some("https://auth.example.com"));
    }

    #[test]
    fn a_broken_escape_does_not_panic() {
        let request = "GET /callback?code=%a\u{e9}&state=xyz789 HTTP/1.1\r\n\r\n";
        assert!(redirect_with(request).is_ok());
    }

    #[test]
    fn a_connection_that_sends_nothing_does_not_block_for_ever() {
        assert!(matches!(redirect_with(""), Err(LoopbackError::Timeout)));
    }

    #[test]
    fn what_is_not_the_callback_gets_a_404_and_does_not_end_the_wait() {
        let others = [
            "GET /favicon.ico HTTP/1.1\r\n\r\n",
            "GET /other?code=c&state=xyz789 HTTP/1.1\r\n\r\n",
            "POST /callback?code=c&state=xyz789 HTTP/1.1\r\n\r\n",
            "HEAD /callback?code=c&state=xyz789 HTTP/1.1\r\n\r\n",
            "GET /callback HTTP/1.1\r\n\r\n",
            "GET /callback?code=c HTTP/1.1\r\n\r\n",
            "GET /callback?code=c&state= HTTP/1.1\r\n\r\n",
            "GET /callback?code=c&state=another HTTP/1.1\r\n\r\n",
            "GET /callback?state=xyz789 HTTP/1.1\r\n\r\n",
            "GET /callback?code=c&state=xyz789&state=xyz789 HTTP/1.1\r\n\r\n",
            "GET /callback?code=c&code=d&state=xyz789 HTTP/1.1\r\n\r\n",
            "GET /callback?code=c&error=access_denied&state=xyz789 HTTP/1.1\r\n\r\n",
            "GET /callback?error=access_denied&state=another HTTP/1.1\r\n\r\n",
            "GET /callback?error=access_denied&state=xyz789 HTTP/1.1\r\n\r\n",
            "GET /callback?error=access_denied&state=xyz789&iss=https://x HTTP/1.1\r\n\r\n",
            "\r\n\r\n",
            "\u{e9}\r\n\r\n",
        ];
        let mut requests: Vec<&[u8]> = others.iter().map(|r| r.as_bytes()).collect();
        requests.push(GOOD.as_bytes());
        let (got, open) = wait_after(&requests, Duration::from_secs(5));
        assert_eq!(got.unwrap().code, "abc123");
        for (request, mut client) in others.iter().zip(open) {
            let mut answer = String::new();
            client.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with("HTTP/1.1 404 "), "{request}: {answer}");
        }
    }

    #[test]
    fn silent_connections_do_not_hold_up_the_real_one() {
        let mut requests: Vec<&[u8]> = vec![b""; MAX_CONNECTIONS + 10];
        requests.push(b"GET /callback?code=c");
        requests.push(GOOD.as_bytes());
        let start = Instant::now();
        let (got, _open) = wait_after(&requests, Duration::from_secs(20));
        assert_eq!(got.unwrap().code, "abc123");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn one_deadline_covers_a_connection_that_keeps_sending() {
        let (listener, uri) = bind_loopback("/callback").expect("bind");
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        std::thread::spawn(move || {
            while client.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = Instant::now();
        let got = wait_for_redirect(&listener, &attempt(&uri), Duration::from_millis(300));
        assert!(matches!(got, Err(LoopbackError::Timeout)));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn a_request_without_an_end_is_refused() {
        let endless = vec![b'x'; MAX_REQUEST_BYTES + 5000];
        let (got, _) = wait_after(&[&endless, GOOD.as_bytes()], Duration::from_secs(5));
        assert!(got.is_ok());
    }

    #[test]
    fn the_longest_time_limit_does_not_panic() {
        let (got, _) = wait_after(&[GOOD.as_bytes()], Duration::MAX);
        assert!(got.is_ok());
    }

    #[test]
    fn a_refused_sign_in_is_reported_as_such() {
        for (error, want) in [("access_denied", Some("access_denied")), ("SENTINEL", None)] {
            let got = redirect_with(&format!(
                "GET /callback?error={error}&state=xyz789&iss=https%3A%2F%2Fauth.example.com HTTP/1.1\r\n\r\n",
            ));
            let Err(LoopbackError::Refused { oauth_error }) = got else {
                panic!("{error}: got {got:?}")
            };
            assert_eq!(oauth_error, want);
        }
    }

    #[test]
    fn debug_output_shows_no_code_and_no_state() {
        let mut got = redirect_with(GOOD).unwrap();
        got.code = "SENTINEL".into();
        got.state = "SENTINEL".into();
        assert!(!format!("{got:?}").contains("SENTINEL"));
    }
}
