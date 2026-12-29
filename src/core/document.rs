use std::sync::{Arc, Mutex, TryLockError};

use super::util::{Failure, lock, unix_secs};
use super::{CoreError, Discovery};

const LASTS_SECS: u64 = 3600;
const RETRY_SECS: u64 = 60;

type Read = Box<dyn Fn() -> Result<Discovery, CoreError> + Send + Sync>;

#[derive(Default)]
struct State {
    found: Option<Found>,
    failure: Option<Failure>,
}

struct Found {
    document: Arc<Discovery>,
    since: u64,
    lasts: u64,
}

/// The discovery document: read on first use, kept for an hour, and kept on when it cannot be
/// read again. One read runs at a time, and nobody waits for it while an old document is there.
pub(super) struct Document {
    read: Read,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<State>,
    reading: Mutex<()>,
}

impl Document {
    pub(super) fn new(read: Read) -> Self {
        Self::with_clock(read, Box::new(unix_secs))
    }

    pub(super) fn with_clock(read: Read, clock: Box<dyn Fn() -> u64 + Send + Sync>) -> Self {
        Self {
            read,
            clock,
            state: Mutex::default(),
            reading: Mutex::new(()),
        }
    }

    pub(super) fn get(&self) -> Result<Arc<Discovery>, CoreError> {
        let (old, fresh) = self.found();
        let _turn = match old {
            Some(document) if fresh => return Ok(document),
            Some(document) => match self.reading.try_lock() {
                Ok(turn) => turn,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => return Ok(document),
            },
            None => lock(&self.reading),
        };

        let (old, fresh) = self.found();
        if let Some(document) = &old
            && fresh
        {
            return Ok(document.clone());
        }
        if let Some(e) = lock(&self.state)
            .failure
            .as_ref()
            .and_then(Failure::still_counts)
        {
            return Err(e);
        }

        let since = (self.clock)();
        let read = (self.read)();
        let mut state = lock(&self.state);
        let (document, lasts) = match (read, old) {
            (Ok(document), _) => (Arc::new(document), LASTS_SECS),
            (Err(_), Some(old)) => (old, RETRY_SECS),
            (Err(e), None) => {
                state.failure = Some(Failure::new(&e));
                return Err(e);
            }
        };
        state.found = Some(Found {
            document: document.clone(),
            since,
            lasts,
        });
        Ok(document)
    }

    /// The last document that was read, however old. Never waits for a read.
    pub(super) fn known(&self) -> Option<Arc<Discovery>> {
        self.found().0
    }

    fn found(&self) -> (Option<Arc<Discovery>>, bool) {
        let now = (self.clock)();
        let state = lock(&self.state);
        let Some(found) = &state.found else {
            return (None, false);
        };
        let age = now.checked_sub(found.since);
        let fresh = age.is_some_and(|age| age < found.lasts);
        (Some(found.document.clone()), fresh)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    #[test]
    fn it_is_kept_for_an_hour_and_the_old_one_outlives_a_failure() {
        let now = Arc::new(AtomicU64::new(1000));
        let up = Arc::new(AtomicBool::new(true));
        let reads = Arc::new(AtomicU64::new(0));
        let (clock, is_up, count) = (now.clone(), up.clone(), reads.clone());
        let document = Document::with_clock(
            Box::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                if !is_up.load(Ordering::SeqCst) {
                    return Err(CoreError::Discovery("down".into()));
                }
                Ok(Discovery {
                    issuer: "https://auth.example.com".into(),
                    authorization_endpoint: String::new(),
                    token_endpoint: String::new(),
                    jwks_uri: String::new(),
                    revocation_endpoint: None,
                    end_session_endpoint: None,
                })
            }),
            Box::new(move || clock.load(Ordering::SeqCst)),
        );
        // (time, is the issuer up, reads so far)
        let steps = [
            (1000, true, 1),
            (4599, true, 1),
            (4600, false, 2),
            (4659, false, 2),
            (4660, false, 3),
            (4719, true, 3),
            (4720, true, 4),
            (8319, true, 4),
            (10, true, 5),
        ];
        for (at, is_up, want) in steps {
            now.store(at, Ordering::SeqCst);
            up.store(is_up, Ordering::SeqCst);
            assert!(document.get().is_ok(), "at {at}");
            assert_eq!(reads.load(Ordering::SeqCst), want, "at {at}");
        }
    }
}
