//! The one seam between the SDK and the network. Every module takes [`HttpFetch`], so an
//! application or a test can give its own.
//!
//! It is synchronous on purpose: a desktop application has no async runtime, and none is forced
//! on it.

use std::sync::Arc;
#[cfg(feature = "ureq-fetch")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "ureq-fetch")]
use std::time::Duration;

use super::CoreError;

/// The most that is read of one answer: 1 MiB.
pub const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// A response that reached the server: status and body are the caller's to interpret. A
/// request without a response is a [`CoreError::NotSent`] when it surely did not go out (DNS,
/// connection, TLS handshake), and a [`CoreError::Fetch`] when it may have (timeout, broken
/// connection).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

impl HttpResponse {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
        }
    }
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
/// - It has a time limit, for the connection and TLS too, and reads at most
///   [`MAX_ANSWER_BYTES`] of an answer.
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

impl<T: HttpFetch + ?Sized> HttpFetch for Arc<T> {
    fn get(&self, url: &str) -> Result<HttpResponse, CoreError> {
        (**self).get(url)
    }

    fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<HttpResponse, CoreError> {
        (**self).post_form(url, form)
    }

    fn post_json_bearer(
        &self,
        url: &str,
        bearer_token: &str,
        body: &str,
    ) -> Result<HttpResponse, CoreError> {
        (**self).post_json_bearer(url, bearer_token, body)
    }
}

impl<T: HttpFetchBasic + ?Sized> HttpFetchBasic for Arc<T> {
    fn post_form_basic(
        &self,
        url: &str,
        authorization: &str,
        form: &[(&str, &str)],
    ) -> Result<HttpResponse, CoreError> {
        (**self).post_form_basic(url, authorization, form)
    }
}

/// The default [`HttpFetch`], built on `ureq` (blocking, no async runtime): 10 seconds for a
/// request, no redirect, no retry, [`MAX_ANSWER_BYTES`] of an answer, and no proxy from the
/// environment. At most 64 requests run at the same time; one more is refused at once as
/// [`CoreError::NotSent`]. A clone shares the settings and that limit.
#[cfg(feature = "ureq-fetch")]
#[derive(Clone)]
pub struct UreqFetch {
    agent: ureq::Agent,
    limit: Duration,
    max_running: usize,
    running: Arc<AtomicUsize>,
}

#[cfg(feature = "ureq-fetch")]
mod with_ureq {
    use std::io::Read as _;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{
        Arc, AtomicUsize, CoreError, HttpFetch, HttpFetchBasic, HttpResponse, MAX_ANSWER_BYTES,
        Ordering, UreqFetch,
    };

    /// One running request. It counts until the request ends, also when nobody waits for it any
    /// more, and also when it panics.
    struct Running(Arc<AtomicUsize>);

    impl Drop for Running {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    impl Default for UreqFetch {
        fn default() -> Self {
            Self::with_timeout(Duration::from_secs(10))
        }
    }

    impl std::fmt::Debug for UreqFetch {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("UreqFetch")
                .field("timeout", &self.limit)
                .field("max_running", &self.max_running)
                .finish_non_exhaustive()
        }
    }

    impl UreqFetch {
        /// `limit` is for a whole request: DNS, connection, TLS and answer. There is always one:
        /// it is kept between a millisecond and an hour.
        pub fn with_timeout(limit: Duration) -> Self {
            let limit = limit.clamp(Duration::from_millis(1), Duration::from_secs(3600));
            // ureq connects and sends again when a connection from its pool turns out to be closed.
            let agent = ureq::AgentBuilder::new()
                .timeout(limit)
                .redirects(0)
                .max_idle_connections(0)
                .try_proxy_from_env(false)
                .user_agent(concat!("centarisone-rust/", env!("CARGO_PKG_VERSION")))
                .build();
            Self {
                agent,
                limit,
                max_running: 64,
                running: Arc::default(),
            }
        }

        /// How many requests may run at the same time, in place of 64 and at least 1. Set it before
        /// cloning: the result counts its own requests. A request that ran out of time counts until
        /// its connection ends.
        pub fn with_max_running(self, max_running: usize) -> Self {
            Self {
                max_running: max_running.max(1),
                running: Arc::default(),
                ..self
            }
        }

        fn start(&self) -> Option<Running> {
            self.running
                .try_update(Ordering::AcqRel, Ordering::Acquire, |running| {
                    (running < self.max_running).then_some(running + 1)
                })
                .ok()?;
            Some(Running(self.running.clone()))
        }

        /// ureq's own limit covers neither DNS nor a TLS handshake that comes byte by byte, so
        /// the request runs on a thread that nobody waits for longer than the limit.
        pub(super) fn run(
            &self,
            url: &str,
            send: impl FnOnce(&ureq::Agent, &str) -> Result<HttpResponse, CoreError> + Send + 'static,
        ) -> Result<HttpResponse, CoreError> {
            let not_sent = |reason: String| CoreError::NotSent {
                url: url.to_string(),
                reason,
            };
            let running = self
                .start()
                .ok_or_else(|| not_sent("too many requests are running".into()))?;
            let (done, wait) = mpsc::channel();
            let (agent, address) = (self.agent.clone(), url.to_string());
            std::thread::Builder::new()
                .name("centarisone-http".into())
                .spawn(move || {
                    let running = running;
                    let answer = send(&agent, &address);
                    // Before the caller goes on, who may send the next request at once.
                    drop(running);
                    let _ = done.send(answer);
                })
                .map_err(|e| not_sent(e.kind().to_string()))?;
            // ureq's own limit first: it knows whether the request went out.
            let limit = self.limit + Duration::from_millis(100);
            wait.recv_timeout(limit).unwrap_or_else(|e| {
                Err(failed(
                    url,
                    match e {
                        mpsc::RecvTimeoutError::Timeout => "the time limit is over".into(),
                        mpsc::RecvTimeoutError::Disconnected => "the request stopped".into(),
                    },
                ))
            })
        }
    }

    impl HttpFetch for UreqFetch {
        fn get(&self, url: &str) -> Result<HttpResponse, CoreError> {
            self.run(url, |agent, url| answer(url, agent.get(url).call()))
        }

        fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<HttpResponse, CoreError> {
            let form = owned(form);
            self.run(url, move |agent, url| {
                answer(url, agent.post(url).send_form(&borrowed(&form)))
            })
        }

        fn post_json_bearer(
            &self,
            url: &str,
            bearer_token: &str,
            body: &str,
        ) -> Result<HttpResponse, CoreError> {
            let (authorization, body) = (format!("Bearer {bearer_token}"), body.to_string());
            self.run(url, move |agent, url| {
                let request = agent
                    .post(url)
                    .set("Content-Type", "application/json")
                    .set("Authorization", &authorization);
                answer(url, request.send_string(&body))
            })
        }
    }

    impl HttpFetchBasic for UreqFetch {
        fn post_form_basic(
            &self,
            url: &str,
            authorization: &str,
            form: &[(&str, &str)],
        ) -> Result<HttpResponse, CoreError> {
            let (authorization, form) = (authorization.to_string(), owned(form));
            self.run(url, move |agent, url| {
                let request = agent.post(url).set("Authorization", &authorization);
                answer(url, request.send_form(&borrowed(&form)))
            })
        }
    }

    fn owned(form: &[(&str, &str)]) -> Vec<(String, String)> {
        form.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn borrowed(form: &[(String, String)]) -> Vec<(&str, &str)> {
        form.iter().map(|(k, v)| (&**k, &**v)).collect()
    }

    fn answer(
        url: &str,
        sent: Result<ureq::Response, ureq::Error>,
    ) -> Result<HttpResponse, CoreError> {
        let resp = match sent {
            Ok(resp) | Err(ureq::Error::Status(_, resp)) => resp,
            Err(ureq::Error::Transport(e)) => {
                return Err(match e.kind() {
                    // ureq 2.12 gives these two only before it writes the request.
                    ureq::ErrorKind::Dns | ureq::ErrorKind::ConnectionFailed => {
                        CoreError::NotSent {
                            url: url.to_string(),
                            reason: e.to_string(),
                        }
                    }
                    // Its message can hold a header line, and with it a token.
                    kind => failed(url, kind.to_string()),
                });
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
                status,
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

    /// Takes one connection, sends `first`, then `drip` every 50 ms.
    fn slow_server(scheme: &str, first: &'static [u8], drip: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("{scheme}://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(stream.read(&mut [0; 4096]).unwrap() > 0);
            stream.write_all(first).unwrap();
            while stream.write_all(drip).is_ok() {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        url
    }

    #[test]
    fn the_time_limit_covers_the_answer_and_the_tls_handshake() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n";
        let tls_record = b"\x16\x03\x03\x3f\xff";
        for url in [
            slow_server("http", head, b"x"),
            slow_server("https", tls_record, b"\x02"),
        ] {
            let start = Instant::now();
            let result = UreqFetch::with_timeout(Duration::from_millis(500)).get(&url);
            assert!(matches!(result, Err(CoreError::Fetch { .. })), "{url}");
            assert!(start.elapsed() < Duration::from_secs(8), "{url}");
        }
    }

    #[test]
    fn requests_that_nobody_waits_for_any_more_are_limited() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = stop.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, stopped) = (stream.unwrap(), stopped.clone());
                std::thread::spawn(move || {
                    let _ = stream.write_all(b"\x16\x03\x03\x3f\xff");
                    while !stopped.load(Ordering::SeqCst) && stream.write_all(b"\x02").is_ok() {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                });
            }
        });

        let http = UreqFetch::with_timeout(Duration::from_millis(100)).with_max_running(3);
        for _ in 0..3 {
            let got = http.clone().get(&url);
            assert!(matches!(got, Err(CoreError::Fetch { .. })));
        }
        let start = Instant::now();
        for _ in 0..50 {
            let got = http.clone().get(&url);
            assert!(matches!(got, Err(CoreError::NotSent { .. })));
        }
        assert!(start.elapsed() < Duration::from_secs(3), "refused at once");

        stop.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(10);
        while http
            .run("u", |_, _| Ok(HttpResponse::new(200, "")))
            .is_err()
        {
            assert!(Instant::now() < deadline, "ended requests make room");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_finished_request_makes_room_at_once_also_after_a_panic() {
        let http = UreqFetch::default().with_max_running(1);
        for _ in 0..200 {
            assert!(http.run("u", |_, _| Ok(HttpResponse::new(200, ""))).is_ok());
        }
        let got = http.run("u", |_, _| panic!("a broken request"));
        assert!(matches!(got, Err(CoreError::Fetch { .. })));
        assert!(http.run("u", |_, _| Ok(HttpResponse::new(200, ""))).is_ok());
    }

    #[test]
    fn any_time_limit_can_be_given() {
        for limit in [Duration::ZERO, Duration::MAX] {
            let result = UreqFetch::with_timeout(limit).get("http://127.0.0.1:1/");
            assert!(result.unwrap_err().is_unavailable());
        }
    }

    #[test]
    fn a_connection_that_cannot_be_made_sent_nothing() {
        let http = UreqFetch::default();
        let no_host = format!("http://{}.invalid/", "a".repeat(64));
        for url in ["http://127.0.0.1:1/", &no_host] {
            let result = http.post_form(url, &[("code", "c")]);
            assert!(matches!(result, Err(CoreError::NotSent { .. })), "{url}");
        }
    }

    #[test]
    fn a_broken_connection_after_the_request_may_have_sent_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // A second try would now be refused.
            drop(listener);
            assert!(stream.read(&mut [0; 4096]).unwrap() > 0);
        });
        let result = UreqFetch::default().post_form(&url, &[("code", "c")]);
        assert!(matches!(result, Err(CoreError::Fetch { .. })), "{result:?}");
    }

    #[test]
    fn a_silent_server_sent_nothing_only_before_the_handshake_ends() {
        for (scheme, sent) in [("https", false), ("http", true)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("{scheme}://{}/", listener.local_addr().unwrap());
            let http = UreqFetch::with_timeout(Duration::from_millis(200));
            for _ in 0..5 {
                let result = http.post_form(&url, &[("code", "c")]);
                let may_be_sent = matches!(result, Err(CoreError::Fetch { .. }));
                assert_eq!(may_be_sent, sent, "{result:?}");
            }
        }
    }

    /// ureq connects again when a connection from its pool breaks, and then a refused connection
    /// would not mean that nothing went out.
    #[test]
    fn no_connection_is_used_twice() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                count.fetch_add(1, Ordering::SeqCst);
                let mut stream = stream.unwrap();
                std::thread::spawn(move || {
                    while stream.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
                    }
                });
            }
        });
        let http = UreqFetch::default();
        for _ in 0..3 {
            assert!(http.get(&url).is_ok());
        }
        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_header_that_cannot_be_sent_is_not_in_the_error() {
        let err = UreqFetch::default()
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
        assert!(matches!(
            UreqFetch::default().get(&url),
            Err(CoreError::Fetch { .. })
        ));
    }
}
