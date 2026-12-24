//! VM control requests whose caller can wait for the outcome.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};

/// The event loop's side of a request, see [`waited_ctl`].
#[derive(Debug)]
pub struct WaitedCtl {
    claimed: Arc<AtomicBool>,
    outcome: Sender<Result<(), String>>,
}

/// The caller's side of a request, see [`waited_ctl`].
pub struct CtlWaiter {
    claimed: Arc<AtomicBool>,
    outcome: Receiver<Result<(), String>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WaitError {
    /// The event loop did not start the request in time, and never will.
    TimedOut,
    /// The event loop went away without completing the request.
    Disconnected,
    Failed(String),
}

/// Create a request. The first side to claim it decides its fate: the event loop
/// carries it out, or the caller gives up and withdraws it. A caller that is told its
/// request timed out therefore knows that the request cannot take effect later. A caller
/// that does not wait drops its side, and the request is carried out all the same.
pub fn waited_ctl() -> (WaitedCtl, CtlWaiter) {
    let claimed = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = bounded(1);
    (
        WaitedCtl {
            claimed: claimed.clone(),
            outcome: sender,
        },
        CtlWaiter {
            claimed,
            outcome: receiver,
        },
    )
}

impl WaitedCtl {
    /// Carry out the request, unless it was withdrawn.
    pub fn run(self, operation: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        if self.claimed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let result = operation();
        let _ = self.outcome.send(result.clone());
        result
    }
}

impl CtlWaiter {
    /// Wait for the outcome. The request is withdrawn if it has not started within
    /// `timeout`. Once started it cannot be called back, so it is waited for.
    pub fn wait(self, timeout: Duration) -> Result<(), WaitError> {
        let result = match self.outcome.recv_timeout(timeout) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => {
                if !self.claimed.swap(true, Ordering::AcqRel) {
                    return Err(WaitError::TimedOut);
                }
                self.outcome.recv().map_err(|_| WaitError::Disconnected)?
            }
            Err(RecvTimeoutError::Disconnected) => return Err(WaitError::Disconnected),
        };
        result.map_err(WaitError::Failed)
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::thread;

    use super::*;

    #[test]
    fn outcome_reaches_the_caller() {
        for (result, expected) in [
            (Ok(()), Ok(())),
            (Err("no".to_string()), Err(WaitError::Failed("no".into()))),
        ] {
            let (request, waiter) = waited_ctl();
            assert_eq!(request.run(|| result.clone()), result);
            assert_eq!(waiter.wait(Duration::ZERO), expected);
        }
    }

    #[test]
    fn request_is_carried_out_without_a_waiter() {
        let (request, _) = waited_ctl();
        let mut ran = false;
        request
            .run(|| {
                ran = true;
                Ok(())
            })
            .unwrap();
        assert!(ran);
    }

    #[test]
    fn timed_out_request_is_never_carried_out() {
        let (request, waiter) = waited_ctl();
        assert_eq!(waiter.wait(Duration::ZERO), Err(WaitError::TimedOut));
        assert_eq!(request.run(|| panic!("the request was withdrawn")), Ok(()));
    }

    #[test]
    fn started_request_is_waited_for_past_the_timeout() {
        let (request, waiter) = waited_ctl();
        let (started_tx, started_rx) = bounded(0);
        let (resume_tx, resume_rx) = bounded::<()>(0);
        let event_loop = thread::spawn(move || {
            request.run(|| {
                started_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
                Ok(())
            })
        });
        started_rx.recv().unwrap();

        let caller = thread::spawn(move || waiter.wait(Duration::ZERO));
        // Gives a caller that wrongly times out the time to do so; it cannot make a
        // correct one fail.
        thread::sleep(Duration::from_millis(20));
        assert!(!caller.is_finished());

        resume_tx.send(()).unwrap();
        assert_eq!(caller.join().unwrap(), Ok(()));
        assert_eq!(event_loop.join().unwrap(), Ok(()));
    }

    #[test]
    fn abandoned_request_does_not_block_the_caller() {
        let (request, waiter) = waited_ctl();
        drop(request);
        assert_eq!(waiter.wait(Duration::MAX), Err(WaitError::Disconnected));

        let (request, waiter) = waited_ctl();
        let run = AssertUnwindSafe(|| request.run(|| panic!("event loop panics")));
        assert!(catch_unwind(run).is_err());
        assert_eq!(waiter.wait(Duration::ZERO), Err(WaitError::Disconnected));
    }

    #[test]
    fn only_one_side_claims_a_request() {
        for _ in 0..1000 {
            let (request, waiter) = waited_ctl();
            let event_loop = thread::spawn(move || {
                let mut ran = false;
                request
                    .run(|| {
                        ran = true;
                        Ok(())
                    })
                    .unwrap();
                ran
            });
            let withdrawn = waiter.wait(Duration::ZERO) == Err(WaitError::TimedOut);
            assert_ne!(event_loop.join().unwrap(), withdrawn);
        }
    }
}
