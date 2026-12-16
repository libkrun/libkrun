use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) struct SendQueue {
    buf: VecDeque<u8>,
    limit: usize,
    /// Bytes this queue may still claim from the shared device budget.
    budget: Arc<AtomicUsize>,
}

#[derive(Debug)]
pub(super) enum EnqueueError {
    Capacity,
    Budget,
    Alloc,
}

impl SendQueue {
    pub(super) fn new(limit: usize, budget: Arc<AtomicUsize>) -> Self {
        SendQueue {
            buf: VecDeque::new(),
            limit,
            budget,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(super) fn remaining(&self) -> usize {
        self.limit - self.buf.len()
    }

    pub(super) fn push(&mut self, data: &[u8]) -> Result<(), EnqueueError> {
        if data.len() > self.remaining() {
            return Err(EnqueueError::Capacity);
        }
        // Claim from the budget before touching the queue, so a failed push
        // never leaks accounting. The claim is a compare-and-swap: subtracting
        // first and rolling back on refusal would transiently wrap the
        // counter, letting a concurrent claim read it as unlimited budget.
        let claimed = self
            .budget
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                (data.len() <= left).then(|| left - data.len())
            })
            .is_ok();
        if !claimed {
            return Err(EnqueueError::Budget);
        }
        if let Err(error) = self.reserve(data.len()) {
            self.budget.fetch_add(data.len(), Ordering::Relaxed);
            return Err(error);
        }
        self.buf.extend(data);
        Ok(())
    }

    fn reserve(&mut self, incoming: usize) -> Result<(), EnqueueError> {
        let required = self.buf.len() + incoming;
        if required > self.buf.capacity() {
            let capacity = required.max(self.buf.capacity() * 2).min(self.limit);
            self.buf
                .try_reserve_exact(capacity - self.buf.len())
                .map_err(|_| EnqueueError::Alloc)?;
        }
        Ok(())
    }

    pub(super) fn front(&self, max: usize) -> &[u8] {
        let (front, _) = self.buf.as_slices();
        &front[..front.len().min(max)]
    }

    pub(super) fn consume(&mut self, count: usize) {
        self.buf.drain(..count);
        self.budget.fetch_add(count, Ordering::Relaxed);
    }

    pub(super) fn clear(&mut self) {
        self.budget.fetch_add(self.buf.len(), Ordering::Relaxed);
        self.buf = VecDeque::new();
    }
}

impl Drop for SendQueue {
    fn drop(&mut self) {
        self.budget.fetch_add(self.buf.len(), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;

    use super::{EnqueueError, SendQueue};

    #[test]
    fn send_queue_accounts_against_the_shared_budget() {
        let budget = Arc::new(AtomicUsize::new(1024));
        let mut a = SendQueue::new(4096, budget.clone());
        let mut b = SendQueue::new(4096, budget.clone());

        a.push(&[0u8; 600]).unwrap();
        assert_eq!(budget.load(Ordering::Relaxed), 424);
        assert!(matches!(b.push(&[0u8; 600]), Err(EnqueueError::Budget)));
        assert_eq!(budget.load(Ordering::Relaxed), 424);

        a.consume(100);
        assert_eq!(budget.load(Ordering::Relaxed), 524);
        b.push(&[0u8; 500]).unwrap();
        assert_eq!(budget.load(Ordering::Relaxed), 24);

        a.clear();
        assert_eq!(budget.load(Ordering::Relaxed), 524);
        drop(a);
        drop(b);
        assert_eq!(budget.load(Ordering::Relaxed), 1024);

        // A queue larger than the whole budget cannot claim it all.
        let mut c = SendQueue::new(4096, Arc::new(AtomicUsize::new(64)));
        assert!(matches!(c.push(&[0u8; 65]), Err(EnqueueError::Budget)));
        assert!(c.is_empty());
    }

    #[test]
    fn concurrent_claims_never_exceed_the_budget() {
        const TOTAL: usize = 256;
        let budget = Arc::new(AtomicUsize::new(TOTAL));
        let queues = (0..4)
            .map(|_| Arc::new(Mutex::new(SendQueue::new(4096, budget.clone()))))
            .collect::<Vec<_>>();
        let stop = Arc::new(AtomicBool::new(false));

        let monitor = {
            let budget = budget.clone();
            let stop = stop.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    assert!(budget.load(Ordering::Relaxed) <= TOTAL);
                }
            })
        };

        // A big claim can only fail while a small claim from another queue is
        // outstanding; that overlap is exactly where a subtract-then-rollback
        // claim would let the small claim read the wrapped counter as
        // unlimited budget.
        let start = Arc::new(Barrier::new(4));
        let handles: Vec<_> = queues
            .into_iter()
            .zip([224, 64, 224, 64])
            .map(|(queue, chunk)| {
                let start = start.clone();
                thread::spawn(move || {
                    let data = vec![0u8; chunk];
                    start.wait();
                    for _ in 0..20_000 {
                        let mut queue = queue.lock().unwrap();
                        if queue.push(&data).is_ok() {
                            queue.consume(chunk);
                        }
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        monitor.join().unwrap();

        assert_eq!(budget.load(Ordering::Relaxed), TOTAL);
    }
}
