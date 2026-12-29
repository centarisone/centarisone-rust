//! JWKS parsing and a bounded-TTL cache that refreshes once on an unknown `kid`. Contract:
//! `contract/auth/core/jwks-cache.md`.

use std::collections::HashSet;
use std::sync::Mutex;

use serde::Deserialize;
use serde_json::Value;

use super::util::lock;
use super::{CoreError, json_object};

/// One RSA signing key as published in a JWK Set. Only the fields `centarisone` publishes for
/// an RS256 key are kept; others are ignored.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kid: String,
    pub kty: String,
    #[serde(default)]
    pub alg: Option<String>,
    /// Base64url (no padding) modulus.
    pub n: String,
    /// Base64url (no padding) public exponent.
    pub e: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
pub struct JwkSet {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    /// Leaves out a key of another type (RFC 7517 §5), so that a new kind of key stops nobody.
    pub fn from_json(json: &str) -> Result<Self, CoreError> {
        #[derive(Deserialize)]
        struct Raw {
            keys: Vec<Value>,
        }
        let raw: Raw = json_object(json).map_err(|e| CoreError::Jwks(e.to_string()))?;
        Ok(Self {
            keys: raw
                .keys
                .into_iter()
                .filter_map(|key| serde_json::from_value::<Jwk>(key).ok())
                .filter(|key| key.kty == "RSA")
                .collect(),
        })
    }

    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|k| k.kid == kid)
    }
}

struct Cached {
    fetched_at_secs: u64,
    set: JwkSet,
    /// `kid`s that a lookup already found to be absent from `set`: the same unknown `kid` causes
    /// no second fetch.
    confirmed_missing: HashSet<String>,
}

/// Unknown `kid`s come from whoever sends tokens, so their number is bounded.
const MAX_CONFIRMED_MISSING: usize = 1024;

#[derive(Default)]
struct State {
    cached: Option<Cached>,
    fetch_count: usize,
    attempts: u64,
    last_failure: Option<CoreError>,
}

/// A JWKS cache in front of a fetcher. `F` returns the current set from `jwks_uri` (typically an
/// [`HttpFetch::get`](super::HttpFetch::get) + [`JwkSet::from_json`]); the cache decides *when*
/// to call it. Threads can share it: one fetch runs at a time, and a lookup that the cached set
/// answers never waits for it.
pub struct CachedJwks<F> {
    fetch: F,
    ttl_secs: u64,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<State>,
    fetching: Mutex<()>,
}

impl<F: Fn() -> Result<JwkSet, CoreError>> CachedJwks<F> {
    pub fn new(ttl_secs: u64, fetch: F) -> Self {
        Self::with_clock(ttl_secs, fetch, real_clock)
    }

    /// Same as [`new`](Self::new) but with an injectable clock, so a test can move time forward
    /// without sleeping. Not meant for product code.
    pub fn with_clock(
        ttl_secs: u64,
        fetch: F,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Self {
        Self {
            fetch,
            ttl_secs,
            clock: Box::new(clock),
            state: Mutex::default(),
            fetching: Mutex::new(()),
        }
    }

    pub fn fetch_count(&self) -> usize {
        lock(&self.state).fetch_count
    }

    /// Looks up `kid`, with one fetch when the cache is empty or stale, or when this `kid` was
    /// never looked up in the cached set.
    pub fn find(&self, kid: &str) -> Result<Jwk, CoreError> {
        self.load(|c| c.set.find(kid).is_some() || c.confirmed_missing.contains(kid))?;

        let mut state = lock(&self.state);
        if let Some(cached) = state.cached.as_mut() {
            if let Some(jwk) = cached.set.find(kid) {
                return Ok(jwk.clone());
            }
            if cached.confirmed_missing.len() >= MAX_CONFIRMED_MISSING {
                cached.confirmed_missing.clear();
            }
            cached.confirmed_missing.insert(kid.to_string());
        }
        Err(CoreError::UnknownKid(Some(kid.to_string())))
    }

    /// Fetches when the cache is empty or stale. Called before a code or refresh token is spent,
    /// so that keys that cannot be read do not cost the person their sign-in.
    pub(crate) fn warm(&self) -> Result<(), CoreError> {
        self.load(|_| true)
    }

    /// Fetches once, unless a fresh set is `enough`.
    fn load(&self, enough: impl Fn(&Cached) -> bool) -> Result<(), CoreError> {
        let attempts_seen = {
            let state = lock(&self.state);
            if self.answers(&state, &enough) {
                return Ok(());
            }
            state.attempts
        };

        let _turn = lock(&self.fetching);
        {
            let state = lock(&self.state);
            if self.answers(&state, &enough) {
                return Ok(());
            }
            // The fetch this caller waited for failed: a queue does not try it one by one.
            if state.attempts != attempts_seen
                && let Some(failure) = &state.last_failure
            {
                return Err(failure.clone());
            }
        }

        let now = (self.clock)();
        let fetched = (self.fetch)();
        let mut state = lock(&self.state);
        state.attempts += 1;
        let set = match fetched {
            Ok(set) => set,
            Err(e) => {
                state.last_failure = Some(e.clone());
                return Err(e);
            }
        };
        state.last_failure = None;
        state.fetch_count += 1;
        let mut confirmed_missing = state
            .cached
            .take()
            .map(|c| c.confirmed_missing)
            .unwrap_or_default();
        confirmed_missing.retain(|kid| set.find(kid).is_none());
        state.cached = Some(Cached {
            fetched_at_secs: now,
            set,
            confirmed_missing,
        });
        Ok(())
    }

    fn answers(&self, state: &State, enough: impl Fn(&Cached) -> bool) -> bool {
        let now = (self.clock)();
        state.cached.as_ref().is_some_and(|c| {
            // A clock that went back makes the set stale, not fresh for ever.
            now.checked_sub(c.fetched_at_secs)
                .is_some_and(|age| age < self.ttl_secs)
                && enough(c)
        })
    }
}

fn real_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vector_path;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    #[derive(serde::Deserialize)]
    struct Step {
        at_secs: u64,
        lookup_kid: String,
        expect_fetch_count: usize,
        expect_found: bool,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        ttl_secs: u64,
        fetches: Vec<Vec<String>>,
        steps: Vec<Step>,
    }

    fn fixture_path() -> std::path::PathBuf {
        vector_path("core/testcases/jwks-cache.json")
    }

    fn set_of(kids: &[String]) -> JwkSet {
        JwkSet {
            keys: kids
                .iter()
                .map(|kid| Jwk {
                    kid: kid.clone(),
                    kty: "RSA".into(),
                    alg: Some("RS256".into()),
                    n: "n".into(),
                    e: "AQAB".into(),
                })
                .collect(),
        }
    }

    #[test]
    fn matches_spec_fixture() {
        let raw = fs::read_to_string(fixture_path()).expect("read core/testcases/jwks-cache.json");
        let cases: Vec<Case> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty());

        for case in cases {
            let call_idx = AtomicU64::new(0);
            let fetches = case.fetches.clone();
            let fetch = move || -> Result<JwkSet, CoreError> {
                let i = call_idx.fetch_add(1, Ordering::SeqCst) as usize;
                Ok(set_of(&fetches[i]))
            };
            let now = std::sync::Arc::new(AtomicU64::new(0));
            let now_for_clock = now.clone();
            let cache = CachedJwks::with_clock(case.ttl_secs, fetch, move || {
                now_for_clock.load(Ordering::SeqCst)
            });

            for step in &case.steps {
                now.store(step.at_secs, Ordering::SeqCst);
                let found = cache.find(&step.lookup_kid).is_ok();
                assert_eq!(
                    found, step.expect_found,
                    "case {:?} step at {}",
                    case.name, step.at_secs
                );
                assert_eq!(
                    cache.fetch_count(),
                    step.expect_fetch_count,
                    "case {:?} step at {}",
                    case.name,
                    step.at_secs
                );
            }
        }
    }

    #[test]
    fn a_key_of_another_type_is_left_out() {
        let set = JwkSet::from_json(
            r#"{"keys":[{"kid":"ec","kty":"EC","crv":"P-256","x":"x","y":"y"},
                {"kid":"a","kty":"RSA","n":"n","e":"AQAB"}]}"#,
        )
        .unwrap();
        assert_eq!(set.keys.len(), 1);
        assert!(set.find("a").is_some());
        assert!(JwkSet::from_json(r#"{"error":"x"}"#).is_err());
    }

    #[test]
    fn many_threads_cause_one_fetch() {
        let cache = CachedJwks::new(300, || {
            std::thread::sleep(Duration::from_millis(100));
            Ok(set_of(&["a".into()]))
        });
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| assert!(cache.find("a").is_ok()));
            }
        });
        assert_eq!(cache.fetch_count(), 1);
    }

    #[test]
    fn threads_that_waited_share_a_failure() {
        let calls = AtomicU64::new(0);
        let all_ready = std::sync::Barrier::new(8);
        let cache = CachedJwks::new(300, || {
            calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(300));
            Err(CoreError::Jwks("down".into()))
        });
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    all_ready.wait();
                    assert!(matches!(cache.find("a"), Err(CoreError::Jwks(_))));
                });
            }
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(cache.find("a").is_err());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a later lookup tries again"
        );
    }

    #[test]
    fn a_known_key_does_not_wait_for_a_slow_fetch() {
        let (started, has_started) = std::sync::mpsc::channel();
        let (finish, may_finish) = std::sync::mpsc::channel::<()>();
        let may_finish = Mutex::new(may_finish);
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || {
            if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                started.send(()).unwrap();
                let wait = lock(&may_finish).recv_timeout(Duration::from_secs(10));
                assert!(wait.is_ok(), "the known key waited for the fetch");
            }
            Ok(set_of(&["a".into()]))
        });
        assert!(cache.find("a").is_ok());
        std::thread::scope(|s| {
            s.spawn(|| assert!(cache.find("unknown").is_err()));
            has_started.recv().unwrap();
            assert!(cache.find("a").is_ok());
            finish.send(()).unwrap();
        });
    }

    #[test]
    fn a_fetch_that_panics_does_not_stop_the_cache() {
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || {
            assert!(calls.fetch_add(1, Ordering::SeqCst) > 0, "the first fetch");
            Ok(set_of(&["a".into()]))
        });
        std::thread::scope(|s| assert!(s.spawn(|| cache.find("a")).join().is_err()));
        assert!(cache.find("a").is_ok());
    }

    #[test]
    fn the_list_of_unknown_kids_is_bounded() {
        let cache = CachedJwks::new(300, || Ok(set_of(&["a".into()])));
        for i in 0..(2 * MAX_CONFIRMED_MISSING + 5) {
            assert!(cache.find(&format!("unknown-{i}")).is_err());
        }
        let state = lock(&cache.state);
        let missing = &state.cached.as_ref().unwrap().confirmed_missing;
        assert!(missing.len() <= MAX_CONFIRMED_MISSING);
    }
}
