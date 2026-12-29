//! JWKS parsing and a bounded-TTL cache that refreshes once on an unknown `kid`. Contract:
//! `contract/auth/core/jwks-cache.md`.

use std::collections::HashSet;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::Deserialize;
use serde_json::Value;

use super::util::{Failure, lock, unix_secs};
use super::{CoreError, json_object};

/// One RSA signing key as published in a JWK Set. Only the fields `centarisone` publishes for
/// an RS256 key are kept; others are ignored.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
pub struct JwkSet {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    /// Keeps the keys that can verify an RS256 signature. Another kind of key is no error
    /// (RFC 7517 §5), so that a new one stops nobody.
    pub fn from_json(json: &str) -> Result<Self, CoreError> {
        #[derive(Deserialize)]
        struct Raw {
            keys: Vec<Value>,
        }
        let raw: Raw = json_object(json).map_err(|e| CoreError::Jwks(e.to_string()))?;
        Ok(Self {
            keys: raw.keys.into_iter().filter_map(usable_key).collect(),
        })
    }

    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|k| k.kid == kid)
    }
}

fn usable_key(key: Value) -> Option<Jwk> {
    if key.get("use").is_some_and(|u| u != "sig") {
        return None;
    }
    let mut key: Jwk = serde_json::from_value(key).ok()?;
    let modulus = B64.decode(&key.n).ok()?;
    let zeros = modulus.iter().take_while(|byte| **byte == 0).count();
    let modulus = &modulus[zeros..];
    let bits = modulus.len() * 8 - modulus.first()?.leading_zeros() as usize;
    key.n = B64.encode(modulus);
    let usable = key.kty == "RSA"
        && key.alg.as_deref().is_none_or(|alg| alg == "RS256")
        && (2048..=8192).contains(&bits)
        && B64.decode(&key.e).is_ok_and(|e| !e.is_empty());
    usable.then_some(key)
}

fn unknown_kid(kid: &str) -> CoreError {
    CoreError::UnknownKid(Some(kid.to_string()))
}

/// No key of the issuer has such a `kid`.
fn is_impossible(kid: &str) -> bool {
    kid.is_empty() || kid.len() > MAX_KID_BYTES
}

/// Unknown `kid`s come from whoever sends tokens, so what they cause is limited.
const MAX_KID_BYTES: usize = 256;
const MAX_CONFIRMED_MISSING: usize = 1000;
const UNKNOWN_KID_PAUSE_SECS: u64 = 10;
const UNKNOWN_KID_WAIT: Duration = Duration::from_secs(2);

struct Cached {
    fetched_at_secs: u64,
    set: JwkSet,
    /// `kid`s that a fetch already showed to be absent from `set`: they cause no second fetch.
    confirmed_missing: HashSet<String>,
}

#[derive(Default)]
struct State {
    cached: Option<Cached>,
    failure: Option<Failure>,
    /// How many fetches were started, and since when the last of them runs.
    fetches_started: u64,
    running_since: Option<Instant>,
    /// When the last fetch that an unknown `kid` caused came to its end.
    unknown_kid_fetch_ended_at: Option<u64>,
}

impl State {
    fn fetch_is_running(&self) -> bool {
        self.running_since.is_some()
    }

    fn fetches_ended(&self) -> u64 {
        self.fetches_started - u64::from(self.fetch_is_running())
    }

    fn key(&self, kid: &str) -> Option<Jwk> {
        self.cached.as_ref()?.set.find(kid).cloned()
    }

    /// For a `kid` that is not in the set. When the last fetch failed, nobody knows whether it is
    /// new.
    fn not_found(&self, kid: &str) -> CoreError {
        match &self.failure {
            Some(failure) => failure.error(),
            None => unknown_kid(kid),
        }
    }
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
    fetch_ended: Condvar,
}

/// The one fetch that runs. It ends here also when the fetcher panics.
struct Turn<'a, F: Fn() -> Result<JwkSet, CoreError>> {
    cache: &'a CachedJwks<F>,
    for_unknown_kid: bool,
    fetcher_returned: bool,
}

impl<F: Fn() -> Result<JwkSet, CoreError>> Drop for Turn<'_, F> {
    fn drop(&mut self) {
        let now = (self.cache.clock)();
        let mut state = lock(&self.cache.state);
        state.running_since = None;
        if !self.fetcher_returned {
            let stopped = CoreError::Jwks("the fetch did not finish".into());
            state.failure = Some(Failure::new(&stopped));
        }
        if self.for_unknown_kid {
            state.unknown_kid_fetch_ended_at = Some(now);
        }
        self.cache.fetch_ended.notify_all();
    }
}

impl<F: Fn() -> Result<JwkSet, CoreError>> CachedJwks<F> {
    pub fn new(ttl_secs: u64, fetch: F) -> Self {
        Self::with_clock(ttl_secs, fetch, unix_secs)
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
            fetch_ended: Condvar::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn fetch_count(&self) -> usize {
        lock(&self.state).fetches_ended() as usize
    }

    /// Looks up `kid`. An unknown one causes a fetch, but the next such fetch, for all unknown
    /// ones together, starts 10 seconds after that one ended; in between a `kid` is unknown at
    /// once. A lookup that needs a fetch waits for the one that runs, but while the cached set is
    /// fresh nobody waits for a fetch that has been running for 2 seconds. The caller that started
    /// the fetch waits until it ends, so the fetcher needs a time limit.
    ///
    /// [`CoreError::UnknownKid`] is about the token; any other error means that the keys could
    /// not be read.
    pub fn find(&self, kid: &str) -> Result<Jwk, CoreError> {
        if is_impossible(kid) {
            return Err(CoreError::UnknownKid(None));
        }
        if self.warm()? {
            return self.look_up_in_new_set(kid);
        }

        let now = (self.clock)();
        let state = lock(&self.state);
        if let Some(cached) = &state.cached {
            if let Some(jwk) = cached.set.find(kid) {
                return Ok(jwk.clone());
            }
            if cached.confirmed_missing.contains(kid) {
                return Err(unknown_kid(kid));
            }
        }
        if let Some(e) = state.failure.as_ref().and_then(Failure::still_counts) {
            return Err(e);
        }
        if state.fetch_is_running() {
            return self.wait_for_the_running_fetch(state, kid);
        }
        let pausing = state
            .unknown_kid_fetch_ended_at
            .is_some_and(|at| is_within(now, at, UNKNOWN_KID_PAUSE_SECS));
        if pausing {
            return Err(state.not_found(kid));
        }
        self.fetch_set(self.start_fetch(state, true))?;
        self.look_up_in_new_set(kid)
    }

    /// As [`find`](Self::find) for a token that just came from the token endpoint. The code or
    /// refresh token is used up by then, and nobody else can put a made-up `kid` there, so neither
    /// the 2 seconds nor the 10 seconds hold: it waits for the whole fetch, and an unknown `kid`
    /// gets one fetch that started after this call.
    pub(super) fn find_for_new_token(&self, kid: &str) -> Result<Jwk, CoreError> {
        if is_impossible(kid) {
            return Err(CoreError::UnknownKid(None));
        }
        let started_before = lock(&self.state).fetches_started;
        self.warm()?;
        loop {
            let state = lock(&self.state);
            if let Some(jwk) = state.key(kid) {
                return Ok(jwk);
            }
            if state.fetches_ended() > started_before {
                return Err(state.not_found(kid));
            }
            if state.fetch_is_running() {
                drop(self.wait_until_ended(state));
                continue;
            }
            if let Some(e) = state.failure.as_ref().and_then(Failure::still_counts) {
                return Err(e);
            }
            self.fetch_set(self.start_fetch(state, false))?;
        }
    }

    fn wait_until_ended<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.fetch_ended
            .wait_while(state, |state| state.fetch_is_running())
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Right after a rotation many good tokens carry a `kid` that only this fetch brings. The
    /// limit keeps made-up ones from holding every worker of an API when the fetch hangs.
    fn wait_for_the_running_fetch(
        &self,
        state: MutexGuard<'_, State>,
        kid: &str,
    ) -> Result<Jwk, CoreError> {
        let running = state.running_since.map(|since| since.elapsed());
        let left = UNKNOWN_KID_WAIT.saturating_sub(running.unwrap_or_default());
        let (state, wait) = self
            .fetch_ended
            .wait_timeout_while(state, left, |state| state.fetch_is_running())
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(jwk) = state.key(kid) {
            return Ok(jwk);
        }
        if wait.timed_out() {
            return Err(CoreError::KeysPending);
        }
        Err(state.not_found(kid))
    }

    /// Fetches when the cache is empty or stale. `true` when the set is newer than this call.
    pub(super) fn warm(&self) -> Result<bool, CoreError> {
        let now = (self.clock)();
        let state = lock(&self.state);
        if self.is_fresh(&state, now) {
            return Ok(false);
        }
        let state = self.wait_until_ended(state);
        if self.is_fresh(&state, (self.clock)()) {
            return Ok(true);
        }
        if let Some(e) = state.failure.as_ref().and_then(Failure::still_counts) {
            return Err(e);
        }
        self.fetch_set(self.start_fetch(state, false))?;
        Ok(true)
    }

    fn start_fetch(&self, mut state: MutexGuard<'_, State>, for_unknown_kid: bool) -> Turn<'_, F> {
        state.fetches_started += 1;
        state.running_since = Some(Instant::now());
        Turn {
            cache: self,
            for_unknown_kid,
            fetcher_returned: false,
        }
    }

    fn fetch_set(&self, mut turn: Turn<'_, F>) -> Result<(), CoreError> {
        let now = (self.clock)();
        let fetched = (self.fetch)();
        turn.fetcher_returned = true;
        let fetched = fetched.and_then(|set| {
            if set.keys.is_empty() {
                return Err(CoreError::Jwks("no usable RSA key".into()));
            }
            Ok(set)
        });
        let mut state = lock(&self.state);
        let set = match fetched {
            Ok(set) => set,
            Err(e) => {
                state.failure = Some(Failure::new(&e));
                return Err(e);
            }
        };
        state.failure = None;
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

    fn look_up_in_new_set(&self, kid: &str) -> Result<Jwk, CoreError> {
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
        Err(unknown_kid(kid))
    }

    fn is_fresh(&self, state: &State, now: u64) -> bool {
        state
            .cached
            .as_ref()
            .is_some_and(|c| is_within(now, c.fetched_at_secs, self.ttl_secs))
    }
}

/// A clock that went back ends the time, so that nothing stays fresh for ever.
fn is_within(now: u64, since: u64, secs: u64) -> bool {
    now.checked_sub(since).is_some_and(|age| age < secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vector_path;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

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

    fn key(kid: &str, change: Value) -> Value {
        let mut key = serde_json::json!({
            "kid": kid, "kty": "RSA", "n": B64.encode([255; 256]), "e": "AQAB",
        });
        for (name, value) in change.as_object().unwrap() {
            key[name] = value.clone();
        }
        key
    }

    #[test]
    fn a_key_that_cannot_verify_is_left_out() {
        use serde_json::json;
        let keys = [
            key("a", json!({})),
            key("b", json!({"use": "sig", "alg": "RS256"})),
            key("enc", json!({"use": "enc"})),
            key("other-alg", json!({"alg": "RS512"})),
            key("short", json!({"n": "AQAB"})),
            key("not-base64", json!({"n": "=="})),
            json!({"kid": "ec", "kty": "EC", "crv": "P-256", "x": "x", "y": "y"}),
            json!("x"),
        ];
        let set = JwkSet::from_json(&json!({"keys": keys}).to_string()).unwrap();
        let kids: Vec<&str> = set.keys.iter().map(|k| &*k.kid).collect();
        assert_eq!(kids, ["a", "b"]);
        assert!(JwkSet::from_json(r#"{"error":"x"}"#).is_err());
    }

    #[test]
    fn zero_bytes_before_the_modulus_do_not_count() {
        let modulus = |zeros: usize, first: u8, bytes: usize| {
            let mut n = vec![0; zeros];
            n.push(first);
            n.resize(zeros + bytes, 255);
            B64.encode(n)
        };
        let set = |n: String| {
            let keys = [key("a", serde_json::json!({"n": n}))];
            JwkSet::from_json(&serde_json::json!({"keys": keys}).to_string()).unwrap()
        };
        for (first, bytes) in [(0x80, 256), (0xff, 1024)] {
            let stored = &set(modulus(3, first, bytes)).keys[0].n;
            assert_eq!(*stored, modulus(0, first, bytes));
        }
        for (zeros, first, bytes) in [(1, 0xff, 255), (0, 0x7f, 256), (0, 1, 1025)] {
            assert!(set(modulus(zeros, first, bytes)).keys.is_empty());
        }
        assert!(set(B64.encode([0; 300])).keys.is_empty());
    }

    #[test]
    fn a_set_without_a_usable_key_is_a_failure_and_the_old_set_stays() {
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || match calls.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(set_of(&["a".into()])),
            _ => Ok(JwkSet::default()),
        });
        assert!(cache.find("a").is_ok());
        assert!(matches!(cache.find("b"), Err(CoreError::Jwks(_))));
        assert!(matches!(cache.find("c"), Err(CoreError::Jwks(_))));
        assert!(cache.find("a").is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn an_empty_or_long_kid_causes_no_fetch() {
        let cache = CachedJwks::new(300, || Ok(set_of(&["a".into()])));
        for kid in ["", &"k".repeat(MAX_KID_BYTES + 1)] {
            for got in [cache.find(kid), cache.find_for_new_token(kid)] {
                assert!(matches!(got, Err(CoreError::UnknownKid(_))));
            }
        }
        assert_eq!(cache.fetch_count(), 0);
    }

    #[test]
    fn lookups_during_a_fetch_take_its_answer_and_start_no_other() {
        let (started, has_started) = std::sync::mpsc::channel();
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(set_of(&["a".into()]));
            }
            started.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            Ok(set_of(&["a".into(), "b".into()]))
        });
        assert!(cache.find("a").is_ok());
        std::thread::scope(|s| {
            s.spawn(|| assert!(cache.find("b").is_ok()));
            has_started.recv().unwrap();
            for _ in 0..10 {
                s.spawn(|| assert!(cache.find("b").is_ok()));
            }
            s.spawn(|| {
                let got = cache.find("made-up");
                assert!(matches!(got, Err(CoreError::UnknownKid(_))));
            });
        });
        assert_eq!(cache.fetch_count(), 2);
    }

    #[test]
    fn lookups_during_a_fetch_that_fails_get_its_failure() {
        let (started, has_started) = std::sync::mpsc::channel();
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(set_of(&["a".into()]));
            }
            started.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            Err(CoreError::Jwks("down".into()))
        });
        assert!(cache.find("a").is_ok());
        std::thread::scope(|s| {
            for _ in 0..5 {
                s.spawn(|| assert!(matches!(cache.find("b"), Err(CoreError::Jwks(_)))));
            }
            has_started.recv().unwrap();
            assert!(cache.find("a").is_ok());
        });
        assert_eq!(cache.fetch_count(), 2);
    }

    #[test]
    fn a_hanging_fetch_holds_made_up_kids_for_two_seconds_and_good_ones_not_at_all() {
        let (started, has_started) = std::sync::mpsc::channel();
        let (finish, may_finish) = std::sync::mpsc::channel::<()>();
        let may_finish = Mutex::new(may_finish);
        let calls = AtomicU64::new(0);
        let now = std::sync::Arc::new(AtomicU64::new(100));
        let clock = now.clone();
        let fetch = || {
            if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                started.send(()).unwrap();
                let wait = lock(&may_finish).recv_timeout(Duration::from_secs(10));
                assert!(wait.is_ok(), "a lookup waited until the fetch ended");
            }
            Ok(set_of(&["a".into()]))
        };
        let cache = CachedJwks::with_clock(300, fetch, move || clock.load(Ordering::SeqCst));
        assert!(cache.find("a").is_ok());
        std::thread::scope(|s| {
            s.spawn(|| assert!(cache.find("made-up").is_err()));
            has_started.recv().unwrap();
            let start = Instant::now();
            let waiting: Vec<_> = (0..8)
                .map(|i| {
                    let cache = &cache;
                    s.spawn(move || cache.find(&format!("made-up-{i}")).unwrap_err())
                })
                .collect();
            while start.elapsed() < Duration::from_millis(500) {
                let before = Instant::now();
                assert!(cache.find("a").is_ok());
                assert!(before.elapsed() < Duration::from_secs(1));
                std::thread::sleep(Duration::from_millis(20));
            }
            for lookup in waiting {
                let e = lookup.join().unwrap();
                assert!(matches!(e, CoreError::KeysPending) && e.is_unavailable());
            }
            assert!(start.elapsed() < Duration::from_secs(8));
            now.store(108, Ordering::SeqCst);
            finish.send(()).unwrap();
        });

        now.store(117, Ordering::SeqCst);
        let got = cache.find("later");
        assert!(matches!(got, Err(CoreError::UnknownKid(_))));
        assert_eq!(cache.fetch_count(), 2, "9 seconds after the end");
        now.store(118, Ordering::SeqCst);
        assert!(cache.find("later").is_err());
        assert_eq!(cache.fetch_count(), 3);
    }

    #[test]
    fn a_hanging_fetch_holds_a_queue_of_made_up_kids_for_two_seconds_in_all() {
        let (finish, may_finish) = std::sync::mpsc::channel::<()>();
        let may_finish = Mutex::new(may_finish);
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || {
            if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                let _ = lock(&may_finish).recv_timeout(Duration::from_secs(10));
            }
            Ok(set_of(&["a".into()]))
        });
        assert!(cache.find("a").is_ok());
        let next = AtomicU64::new(0);
        let start = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    while let i @ 0..100 = next.fetch_add(1, Ordering::SeqCst) {
                        assert!(cache.find(&format!("made-up-{i}")).is_err());
                    }
                });
            }
            while next.load(Ordering::SeqCst) < 100 && start.elapsed() < Duration::from_secs(9) {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(cache.find("a").is_ok());
            let took = start.elapsed();
            finish.send(()).unwrap();
            assert!(took < Duration::from_secs(7), "took {took:?}");
        });
        assert_eq!(cache.fetch_count(), 2);
    }

    #[test]
    fn during_the_pause_a_failed_fetch_does_not_make_a_kid_unknown() {
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || match calls.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(set_of(&["a".into()])),
            _ => Err(CoreError::Jwks("down".into())),
        });
        assert!(cache.find("a").is_ok());
        assert!(matches!(cache.find("b"), Err(CoreError::Jwks(_))));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(matches!(cache.find("b"), Err(CoreError::Jwks(_))));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "the pause still holds");
    }

    #[test]
    fn a_fetch_that_panics_is_a_failure_for_those_who_waited() {
        let (started, has_started) = std::sync::mpsc::channel();
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(set_of(&["a".into()]));
            }
            started.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            panic!("a broken client")
        });
        assert!(cache.find("a").is_ok());
        std::thread::scope(|s| {
            let first = s.spawn(|| cache.find("b"));
            has_started.recv().unwrap();
            let waited = cache.find("b").unwrap_err();
            assert!(waited.is_unavailable(), "{waited}");
            assert!(first.join().is_err());
        });
    }

    /// The second fetch, which brings no "b", takes 2.5 seconds; the others bring it.
    #[test]
    fn a_new_token_waits_for_the_whole_fetch_and_gets_one_of_its_own() {
        let (started, has_started) = std::sync::mpsc::channel();
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || match calls.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(set_of(&["a".into()])),
            1 => {
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(2500));
                Ok(set_of(&["a".into()]))
            }
            _ => Ok(set_of(&["a".into(), "b".into()])),
        });
        assert!(cache.find("a").is_ok());
        std::thread::scope(|s| {
            s.spawn(|| cache.find("b"));
            has_started.recv().unwrap();
            for _ in 0..4 {
                s.spawn(|| assert!(cache.find_for_new_token("b").is_ok()));
            }
        });
        assert_eq!(cache.fetch_count(), 3, "the four share one");
    }

    #[test]
    fn a_new_token_is_not_held_back_by_the_pause_or_the_list_of_missing_kids() {
        let calls = AtomicU64::new(0);
        let cache = CachedJwks::new(300, || match calls.fetch_add(1, Ordering::SeqCst) {
            0 | 1 => Ok(set_of(&["a".into()])),
            _ => Ok(set_of(&["a".into(), "b".into()])),
        });
        assert!(cache.find("a").is_ok());
        assert!(cache.find("b").is_err());
        assert!(cache.find("b").is_err());
        assert_eq!(cache.fetch_count(), 2);
        assert!(cache.find_for_new_token("b").is_ok());
        assert_eq!(cache.fetch_count(), 3);

        let got = cache.find_for_new_token("c");
        assert!(matches!(got, Err(CoreError::UnknownKid(_))));
        assert_eq!(cache.fetch_count(), 4, "one fetch and no more");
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
        std::thread::sleep(Duration::from_millis(1100));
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
        std::thread::sleep(Duration::from_millis(1100));
        assert!(cache.find("a").is_ok());
    }

    #[test]
    fn the_list_of_unknown_kids_is_bounded() {
        let now = AtomicU64::new(0);
        let clock = move || now.fetch_add(UNKNOWN_KID_PAUSE_SECS, Ordering::SeqCst);
        let cache = CachedJwks::with_clock(u64::MAX, || Ok(set_of(&["a".into()])), clock);
        for i in 0..(2 * MAX_CONFIRMED_MISSING + 5) {
            assert!(cache.find(&format!("unknown-{i}")).is_err());
        }
        let state = lock(&cache.state);
        let missing = &state.cached.as_ref().unwrap().confirmed_missing;
        assert!((1..=MAX_CONFIRMED_MISSING).contains(&missing.len()));
    }
}
