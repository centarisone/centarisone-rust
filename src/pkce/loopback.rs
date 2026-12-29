//! A convenience blocking loopback redirect listener, for a caller that doesn't want to wire up
//! its own. Plain `std::net::TcpListener`, no `tokio`: a desktop app may have no async runtime.
//!
//! Low-level callers (who already run their own loopback listener, or get the redirect result
//! some other way) should call [`super::PkceClient::exchange_redirect`] directly instead.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::time::Duration;

/// The longest request line that is read. A code and a state are far shorter.
const MAX_REQUEST_LINE: u64 = 16 * 1024;

/// What the redirect's query string carried.
#[derive(Clone)]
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
pub enum LoopbackError {
    #[error("failed to bind a loopback port: {0}")]
    Bind(std::io::Error),
    #[error("timed out waiting for the redirect")]
    Timeout,
    #[error("the redirect request could not be parsed")]
    Malformed,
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

/// Blocks until exactly one redirect request arrives (or `timeout` elapses), answers it with a
/// minimal "you can close this tab" page, and returns what it carried. Call this
/// after opening `attempt.authorize_url` in the user's browser.
pub fn wait_for_redirect(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<Redirected, LoopbackError> {
    accept_with_timeout(listener, timeout)
}

fn accept_with_timeout(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<Redirected, LoopbackError> {
    listener.set_nonblocking(true)?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _addr)) => {
                stream.set_nonblocking(false)?;
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                stream.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
                return handle_connection(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return Err(LoopbackError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn handle_connection(stream: std::net::TcpStream) -> Result<Redirected, LoopbackError> {
    let mut reader = BufReader::new(stream.try_clone()?).take(MAX_REQUEST_LINE);
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => LoopbackError::Timeout,
            _ => e.into(),
        })?;

    // "GET /callback?code=...&state=... HTTP/1.1"
    let path_and_query = request_line
        .split_whitespace()
        .nth(1)
        .ok_or(LoopbackError::Malformed)?;
    let query = path_and_query.split_once('?').map(|(_, q)| q).unwrap_or("");

    let mut code = None;
    let mut state = None;
    let mut iss = None;
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        match &*k {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "iss" => iss = Some(v.into_owned()),
            _ => {}
        }
    }

    let mut writer = stream;
    let body = "<html><body>You can close this tab.</body></html>";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    writer.write_all(response.as_bytes())?;

    Ok(Redirected {
        code: code.ok_or(LoopbackError::Malformed)?,
        state: state.ok_or(LoopbackError::Malformed)?,
        iss,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpStream;

    #[test]
    fn round_trips_a_redirect() {
        let (listener, redirect_uri) = bind_loopback("/callback").expect("bind");
        assert!(redirect_uri.starts_with("http://127.0.0.1:"));
        assert!(redirect_uri.ends_with("/callback"));

        let addr = listener.local_addr().unwrap();
        let handle =
            std::thread::spawn(move || wait_for_redirect(&listener, Duration::from_secs(5)));

        // Simulate the browser hitting the redirect URI after the user logs in.
        std::thread::sleep(Duration::from_millis(50));
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .write_all(
                b"GET /callback?code=abc123&state=xyz789 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .unwrap();
        let mut buf = String::new();
        client.read_to_string(&mut buf).ok();

        let redirected = handle.join().unwrap().expect("should parse the redirect");
        assert_eq!(redirected.code, "abc123");
        assert_eq!(redirected.state, "xyz789");
    }

    #[test]
    fn times_out_when_nothing_arrives() {
        let (listener, _uri) = bind_loopback("/callback").expect("bind");
        let err = wait_for_redirect(&listener, Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, LoopbackError::Timeout));
    }

    fn redirect_with(request: &[u8]) -> Result<Redirected, LoopbackError> {
        let (listener, _uri) = bind_loopback("/callback").expect("bind");
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).expect("connect");
        client.write_all(request).unwrap();
        wait_for_redirect(&listener, Duration::from_millis(500))
    }

    #[test]
    fn decodes_the_query_and_reads_the_issuer() {
        let got = redirect_with(
            b"GET /callback?code=a%2Bb+c&state=x&iss=https%3A%2F%2Fauth.example.com HTTP/1.1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(got.code, "a+b c");
        assert_eq!(got.iss.as_deref(), Some("https://auth.example.com"));
    }

    #[test]
    fn a_broken_escape_does_not_panic() {
        let request = "GET /callback?code=%a\u{e9}&state=x HTTP/1.1\r\n\r\n";
        assert!(redirect_with(request.as_bytes()).is_ok());
    }

    #[test]
    fn a_connection_that_sends_nothing_does_not_block_for_ever() {
        assert!(matches!(redirect_with(b""), Err(LoopbackError::Timeout)));
    }

    #[test]
    fn debug_output_shows_no_code_and_no_state() {
        let got = redirect_with(b"GET /?code=SENTINEL&state=SENTINEL HTTP/1.1\r\n\r\n").unwrap();
        assert!(!format!("{got:?}").contains("SENTINEL"));
    }
}
