// Copyright 2026, Red Hat Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! A value that stays on the thread that created it.

use std::mem::ManuallyDrop;
use std::thread::{self, ThreadId};

/// Holds a value that may only be used and dropped on the thread that created
/// it, inside an owner that may move between threads.
///
/// The value is reached only through [`ThreadBound::get_mut`], which panics on
/// any other thread. Dropping the wrapper on another thread leaks the value
/// instead of dropping it there.
pub struct ThreadBound<T> {
    value: ManuallyDrop<T>,
    thread: ThreadId,
}

// SAFETY: the value is only touched on `thread`: `get_mut` checks the current
// thread, and `drop` leaks the value anywhere else. Moving the wrapper moves
// the value's bytes, which does not use it.
unsafe impl<T> Send for ThreadBound<T> {}

impl<T> ThreadBound<T> {
    /// Binds `value` to the current thread.
    pub fn new(value: T) -> Self {
        Self {
            value: ManuallyDrop::new(value),
            thread: thread::current().id(),
        }
    }

    /// The value. Panics on a thread other than the one that created it.
    pub fn get_mut(&mut self) -> &mut T {
        assert!(
            thread::current().id() == self.thread,
            "a thread-bound value was used on another thread"
        );
        &mut self.value
    }
}

impl<T> Drop for ThreadBound<T> {
    fn drop(&mut self) {
        if thread::current().id() == self.thread {
            // SAFETY: the value is dropped once, here, on its own thread.
            unsafe { ManuallyDrop::drop(&mut self.value) }
        } else {
            log::warn!("leaking a thread-bound value dropped on another thread");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counted(Arc<AtomicUsize>);

    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn drops_on_its_own_thread() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut bound = ThreadBound::new(Counted(drops.clone()));
        bound.get_mut();
        drop(bound);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn leaks_when_dropped_on_another_thread() {
        let drops = Arc::new(AtomicUsize::new(0));
        let bound = ThreadBound::new(Counted(drops.clone()));
        thread::spawn(move || drop(bound)).join().unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn rejects_use_on_another_thread() {
        let bound = ThreadBound::new(0u32);
        let result = thread::spawn(move || {
            let mut bound = bound;
            let used = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                *bound.get_mut() += 1;
            }));
            used.is_err()
        })
        .join()
        .unwrap();
        assert!(result);
    }
}
