//! The one seam between the SDK and the network. Every module takes [`HttpFetch`], so an
//! application or a test can give its own.
//!
//! It is synchronous on purpose: a desktop application has no async runtime, and none is forced
//! on it.

use super::CoreError;

/// The most that is read of one answer: 1 MiB.
pub const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// A response that reached the server: status and body are the caller's to interpret. Only a
/// request that never got a response (DNS, connection, timeout, TLS) is a [`CoreError::Fetch`].
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Without the body, which can hold tokens.
impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .finish()
    }
}

/// A minimal synchronous HTTP client. An own implementation must hold to this, because the SDK
/// cannot check it:
///
/// - It follows no redirect: a 3xx is returned as it is.
/// - It sends a request once. A code or refresh token works once.
/// - It has a time limit, and reads at most [`MAX_ANSWER_BYTES`] of an answer.
/// - It writes no header, form or body to a log or into an error.
pub trait HttpFetch {
    fn get(&self, url: &str) -> Result<HttpResponse, CoreError>;

    /// `form` is sent as `application/x-www-form-urlencoded`.
    fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<HttpResponse, CoreError>;

    /// `body` is sent as `application/json` with `Authorization: Bearer <bearer_token>`.
    fn post_json_bearer(
        &self,
        url: &str,
        bearer_token: &str,
        body: &str,
    ) -> Result<HttpResponse, CoreError>;
}

/// What the web client needs on top of [`HttpFetch`]: a form with the client's own credentials.
pub trait HttpFetchBasic: HttpFetch {
    /// As [`HttpFetch::post_form`], with `authorization` as the whole `Authorization` header.
    fn post_form_basic(
        &self,
        url: &str,
        authorization: &str,
        form: &[(&str, &str)],
    ) -> Result<HttpResponse, CoreError>;
}

/// The default [`HttpFetch`], built on `ureq` (blocking, no async runtime): 10 seconds for a
/// whole request, no redirect, no retry, and [`MAX_ANSWER_BYTES`] of an answer.
#[cfg(feature = "ureq-fetch")]
#[derive(Debug, Clone, Copy, Default)]
pub struct UreqFetch;

#[cfg(feature = "ureq-fetch")]
mod with_ureq {
    use std::io::Read as _;
    use std::sync::LazyLock;
    use std::time::Duration;

    use super::{CoreError, HttpFetch, HttpFetchBasic, HttpResponse, MAX_ANSWER_BYTES, UreqFetch};

    // ureq sends a request again when a connection from its pool turns out to be closed.
    static AGENT: LazyLock<ureq::Agent> = LazyLock::new(|| agent(Duration::from_secs(10)));

    pub(super) fn agent(limit: Duration) -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout(limit)
            .redirects(0)
            .max_idle_connections(0)
            .try_proxy_from_env(false)
            .user_agent(concat!("centarisone-rust/", env!("CARGO_PKG_VERSION")))
            .build()
    }

    impl HttpFetch for UreqFetch {
        fn get(&self, url: &str) -> Result<HttpResponse, CoreError> {
            answer(url, AGENT.get(url).call())
        }

        fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<HttpResponse, CoreError> {
            answer(url, AGENT.post(url).send_form(form))
        }

        fn post_json_bearer(
            &self,
            url: &str,
            bearer_token: &str,
            body: &str,
        ) -> Result<HttpResponse, CoreError> {
            let request = AGENT
                .post(url)
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {bearer_token}"));
            answer(url, request.send_string(body))
        }
    }

    impl HttpFetchBasic for UreqFetch {
        fn post_form_basic(
            &self,
            url: &str,
            authorization: &str,
            form: &[(&str, &str)],
        ) -> Result<HttpResponse, CoreError> {
            let request = AGENT.post(url).set("Authorization", authorization);
            answer(url, request.send_form(form))
        }
    }

    pub(super) fn answer(
        url: &str,
        result: Result<ureq::Response, ureq::Error>,
    ) -> Result<HttpResponse, CoreError> {
        let resp = match result {
            Ok(resp) | Err(ureq::Error::Status(_, resp)) => resp,
            Err(ureq::Error::Transport(e)) => {
                // The other messages can hold a header line, and with it a token.
                let reason = match e.kind() {
                    ureq::ErrorKind::Dns | ureq::ErrorKind::ConnectionFailed => e.to_string(),
                    kind => kind.to_string(),
                };
                return Err(failed(url, reason));
            }
        };
        let status = resp.status();
        let mut body = Vec::new();
        resp.into_reader()
            .take(MAX_ANSWER_BYTES as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|e| failed(url, e.kind().to_string()))?;
        if body.len() > MAX_ANSWER_BYTES {
            return Err(CoreError::AnswerTooLarge {
                url: url.to_string(),
            });
        }
        Ok(HttpResponse {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }

    fn failed(url: &str, reason: String) -> CoreError {
        CoreError::Fetch {
            url: url.to_string(),
            reason,
        }
    }
}

#[cfg(all(test, feature = "ureq-fetch"))]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    /// Answers one request with `head`, then one byte every 50 ms.
    fn slow_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
                .unwrap();
            while stream.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        url
    }

    #[test]
    fn the_time_limit_covers_an_answer_that_never_ends() {
        let url = slow_server();
        let start = Instant::now();
        let result = with_ureq::answer(
            &url,
            with_ureq::agent(Duration::from_millis(500))
                .get(&url)
                .call(),
        );
        assert!(matches!(result, Err(CoreError::Fetch { .. })));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_header_that_cannot_be_sent_is_not_in_the_error() {
        let err = UreqFetch
            .post_json_bearer("http://127.0.0.1:9/", "SENTINEL\r\nX: y", "{}")
            .unwrap_err();
        assert!(!format!("{err} {err:?}").contains("SENTINEL"));
    }

    #[test]
    fn an_answer_that_is_cut_off_is_a_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n{}")
                .unwrap();
        });
        assert!(matches!(UreqFetch.get(&url), Err(CoreError::Fetch { .. })));
    }
}
