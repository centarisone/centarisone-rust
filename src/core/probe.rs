use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(3);
/// A request that still runs after this is given up, and the next caller starts another.
const GIVE_UP: Duration = Duration::from_secs(10);

/// Whether the issuer answers now. One request runs at a time, shared by all callers, so that they
/// do not pile up while the issuer hangs. Nobody waits for one that has been running for `WAIT`.
#[derive(Default)]
pub(super) struct Probe(Mutex<Option<Arc<Running>>>);

struct Running {
    started: Instant,
    answer: Mutex<Option<bool>>,
    ended: Condvar,
}

impl Probe {
    pub(super) fn is_good(&self, ask: impl FnOnce() -> bool + Send + 'static) -> bool {
        self.join_or_start(ask).wait()
    }

    fn join_or_start(&self, ask: impl FnOnce() -> bool + Send + 'static) -> Arc<Running> {
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = last.as_ref().filter(|r| r.can_be_joined()) {
            return running.clone();
        }
        let running = Running::start(ask);
        *last = Some(running.clone());
        running
    }
}

impl Running {
    fn start(ask: impl FnOnce() -> bool + Send + 'static) -> Arc<Self> {
        let running = Arc::new(Self {
            started: Instant::now(),
            answer: Mutex::new(None),
            ended: Condvar::new(),
        });
        let ours = running.clone();
        // `HttpFetch` takes no time limit, so the request has a thread of its own.
        let thread = thread::Builder::new()
            .name("centarisone-available".into())
            .spawn(move || ours.end(catch_unwind(AssertUnwindSafe(ask)).unwrap_or(false)));
        if thread.is_err() {
            running.end(false);
        }
        running
    }

    fn can_be_joined(&self) -> bool {
        let answer = self.answer.lock().unwrap_or_else(PoisonError::into_inner);
        answer.is_none() && self.started.elapsed() < GIVE_UP
    }

    fn end(&self, good: bool) {
        *self.answer.lock().unwrap_or_else(PoisonError::into_inner) = Some(good);
        self.ended.notify_all();
    }

    fn wait(&self) -> bool {
        let left = WAIT.saturating_sub(self.started.elapsed());
        let answer = self.answer.lock().unwrap_or_else(PoisonError::into_inner);
        let (answer, _) = self
            .ended
            .wait_timeout_while(answer, left, |answer| answer.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        answer.unwrap_or(false)
    }
}
