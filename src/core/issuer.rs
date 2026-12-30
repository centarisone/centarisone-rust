use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use super::document::Document;
use super::util::https_or_local;
use super::{
    CachedJwks, CoreError, Discovery, HttpFetch, JwkSet, JwtOutcome, parse_discovery, verify_with,
};

/// How long the keys are used before they are read again: 5 minutes, as centarisone documents.
const JWKS_CACHE_TTL_SECS: u64 = 300;

/// A person waits for this answer.
const AVAILABLE_LIMIT: Duration = Duration::from_secs(3);

type JwksFetch = Box<dyn Fn() -> Result<JwkSet, CoreError> + Send + Sync>;

/// One issuer: its discovery document and its keys, both read when they are first needed.
pub(crate) struct Issuer<Http> {
    /// As configured, without a `/` at the end.
    base: String,
    pub(crate) http: Arc<Http>,
    document: Arc<Document>,
    keys: CachedJwks<JwksFetch>,
}

impl<Http: HttpFetch + Send + Sync + 'static> Issuer<Http> {
    /// Makes no request.
    pub(crate) fn new(issuer_url: &str, http: Http) -> Result<Self, CoreError> {
        let base = issuer_base(issuer_url)?.to_string();
        let http = Arc::new(http);

        let (configured, http_for_document) = (base.clone(), http.clone());
        let document = Arc::new(Document::new(Box::new(move || {
            read_document(&*http_for_document, &configured)
        })));
        let (document_for_keys, http_for_keys) = (document.clone(), http.clone());
        let fetch: JwksFetch = Box::new(move || {
            let jwks_uri = &document_for_keys.get()?.jwks_uri;
            JwkSet::from_json(&get(&*http_for_keys, jwks_uri)?)
        });
        Ok(Self {
            base,
            http,
            document,
            keys: CachedJwks::new(JWKS_CACHE_TTL_SECS, fetch),
        })
    }

    /// Asks the issuer now, whatever is in the cache.
    pub(crate) fn is_available(&self) -> bool {
        let (http, base) = (self.http.clone(), self.base.clone());
        let (done, answer) = mpsc::channel();
        // `HttpFetch` has no limit for one request, so it runs on a thread of its own.
        let started = thread::Builder::new()
            .name("centarisone-available".into())
            .spawn(move || done.send(read_document(&*http, &base).is_ok()));
        started.is_ok() && answer.recv_timeout(AVAILABLE_LIMIT).unwrap_or(false)
    }
}

impl<Http> Issuer<Http> {
    pub(crate) fn base(&self) -> &str {
        &self.base
    }

    pub(crate) fn discovery(&self) -> Result<Arc<Discovery>, CoreError> {
        self.document.get()
    }

    /// Reads all that is needed to check a token. Called before a code or refresh token goes out,
    /// so that none is spent for an answer that cannot be checked.
    pub(crate) fn prepare(&self) -> Result<Arc<Discovery>, CoreError> {
        let discovery = self.discovery()?;
        self.keys.warm()?;
        Ok(discovery)
    }

    /// The signature check, and the `iss` that the token must have. With fresh keys it neither
    /// reads nor waits for the discovery document.
    pub(crate) fn check(&self, token: &str) -> Result<(JwtOutcome, String), CoreError> {
        Ok(self.with_iss(verify_with(token, |kid| self.keys.find(kid))?))
    }

    /// As [`check`](Self::check), only for a token that just came from the token endpoint: it
    /// waits longer for a new key. A token that anyone can send never comes here.
    pub(crate) fn check_new(&self, token: &str) -> Result<(JwtOutcome, String), CoreError> {
        let find = |kid: &str| self.keys.find_for_new_token(kid);
        Ok(self.with_iss(verify_with(token, find)?))
    }

    fn with_iss(&self, outcome: JwtOutcome) -> (JwtOutcome, String) {
        // The address of the keys came from a document, so one is known when a signature is good.
        let known = self.document.known();
        let iss = known.map_or_else(|| self.base.clone(), |document| document.issuer.clone());
        (outcome, iss)
    }
}

/// `issuer_url` without a `/` at the end, when tokens and secrets may go there.
pub(crate) fn issuer_base(issuer_url: &str) -> Result<&str, CoreError> {
    let url = https_or_local(issuer_url).ok_or(CoreError::InvalidConfig(
        "the issuer is not an https address without a user name",
    ))?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(CoreError::InvalidConfig(
            "the issuer has a query or a fragment",
        ));
    }
    Ok(without_last_slash(issuer_url))
}

/// For the `iss` of a document or a callback. The `iss` of a token has no such room.
pub(crate) fn same_issuer(a: &str, b: &str) -> bool {
    without_last_slash(a) == without_last_slash(b)
}

fn without_last_slash(url: &str) -> &str {
    url.strip_suffix('/').unwrap_or(url)
}

fn read_document(http: &impl HttpFetch, base: &str) -> Result<Discovery, CoreError> {
    let url = format!("{base}/.well-known/openid-configuration");
    let discovery = parse_discovery(&get(http, &url)?)?;
    if same_issuer(&discovery.issuer, base) {
        Ok(discovery)
    } else {
        Err(CoreError::IssuerMismatch {
            configured: base.to_string(),
            discovered: discovery.issuer,
        })
    }
}

fn get(http: &impl HttpFetch, url: &str) -> Result<String, CoreError> {
    let resp = http.get(url)?;
    if (200..300).contains(&resp.status) {
        Ok(resp.body)
    } else {
        Err(CoreError::HttpStatus {
            url: url.to_string(),
            status: resp.status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vectors;
    use serde_json::Value;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn a_token_check_with_fresh_keys_does_not_wait_for_discovery() {
        let vector: Value = vectors("core/testcases/jwt-verify.json");
        let keys = JwkSet::from_json(&vector["jwks"].to_string()).unwrap();
        let good = &vector["cases"].as_array().unwrap()[0];
        assert_eq!(good["outcome"], "ok");
        let token = good["token"].as_str().unwrap();

        let now = Arc::new(AtomicU64::new(0));
        let clock = now.clone();
        let (reading, is_reading) = mpsc::channel();
        let (finish, may_finish) = mpsc::channel::<()>();
        let may_finish = Mutex::new(may_finish);
        let reads = AtomicU64::new(0);
        let read = move || {
            if reads.fetch_add(1, Ordering::SeqCst) > 0 {
                reading.send(()).unwrap();
                let wait = may_finish
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
                assert!(wait.is_ok(), "a caller waited for the document");
            }
            Ok(Discovery {
                issuer: "https://auth.example.com/".into(),
                authorization_endpoint: String::new(),
                token_endpoint: String::new(),
                jwks_uri: String::new(),
                revocation_endpoint: None,
                end_session_endpoint: None,
            })
        };
        let document = Arc::new(Document::with_clock(
            Box::new(read),
            Box::new(move || clock.load(Ordering::SeqCst)),
        ));
        let for_keys = document.clone();
        let fetch: JwksFetch = Box::new(move || {
            for_keys.get()?;
            Ok(keys.clone())
        });
        let issuer = Issuer {
            base: "https://auth.example.com".into(),
            http: Arc::new(()),
            document,
            keys: CachedJwks::new(JWKS_CACHE_TTL_SECS, fetch),
        };
        assert!(issuer.check(token).is_ok());

        now.store(3600, Ordering::SeqCst);
        assert!(issuer.check(token).is_ok());
        assert!(
            is_reading.try_recv().is_err(),
            "the check read the document"
        );
        std::thread::scope(|s| {
            s.spawn(|| issuer.discovery().unwrap());
            is_reading.recv().unwrap();
            let (outcome, iss) = issuer.check(token).unwrap();
            assert!(matches!(outcome, JwtOutcome::Ok { .. }));
            assert_eq!(iss, "https://auth.example.com/");
            assert!(issuer.discovery().is_ok(), "the others use the old one");
            finish.send(()).unwrap();
        });
    }
}
