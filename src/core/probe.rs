use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use super::util::lock;

const WAIT: Duration = Duration::from_secs(3);

/// Whether the issuer answers now. All callers within `WAIT` share one request, so that they do not
/// pile up while the issuer hangs. After that it is given up, and the next caller starts another.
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
        let mut last = lock(&self.0);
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
        let answer = lock(&self.answer);
        answer.is_none() && self.started.elapsed() < WAIT
    }

    fn end(&self, good: bool) {
        *lock(&self.answer) = Some(good);
        self.ended.notify_all();
    }

    fn wait(&self) -> bool {
        let left = WAIT.saturating_sub(self.started.elapsed());
        let answer = lock(&self.answer);
        let (answer, _) = self
            .ended
            .wait_timeout_while(answer, left, |answer| answer.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        answer.unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn one_lost_request_does_not_answer_for_later_callers() {
        let probe = Probe::default();
        let (finish, may_finish) = mpsc::channel::<()>();
        let start = Instant::now();
        thread::scope(|s| {
            let first = s.spawn(|| probe.is_good(move || may_finish.recv().is_ok()));
            thread::sleep(Duration::from_secs(1));
            assert!(!probe.is_good(|| true), "it joins the request that runs");
            assert!(start.elapsed() < Duration::from_millis(3500));
            assert!(!first.join().unwrap());
        });
        assert!(probe.is_good(|| true));
        drop(finish);
    }

    #[test]
    fn a_panic_is_a_no_at_once() {
        let probe = Probe::default();
        let start = Instant::now();
        assert!(!probe.is_good(|| panic!("the transport is broken")));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(probe.is_good(|| true));
    }
}
