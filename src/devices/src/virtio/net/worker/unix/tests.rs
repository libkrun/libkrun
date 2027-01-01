use std::collections::VecDeque;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use utils::eventfd::{EFD_NONBLOCK, EventFd};
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use super::*;
use crate::virtio::device::{InterruptHandler, InterruptType};
use crate::virtio::queue::tests::VirtQueue;
use crate::virtio::{DeviceQueue, Queue};

#[derive(Default)]
struct Interrupts(AtomicUsize);

impl InterruptHandler for Interrupts {
    fn try_signal(&self, interrupt: InterruptType) -> Result<(), crate::Error> {
        assert!(matches!(interrupt, InterruptType::UsedQueue));
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Default)]
struct BackendState {
    writes: VecDeque<Result<(), WriteError>>,
    finishes: VecDeque<Result<(), WriteError>>,
    pending: Option<Vec<u8>>,
    completed: Vec<Vec<u8>>,
}

struct ScriptedBackend(Arc<Mutex<BackendState>>);

impl NetBackend for ScriptedBackend {
    fn read_frame(&mut self, _: &mut [u8]) -> Result<usize, ReadError> {
        Err(ReadError::NothingRead)
    }

    fn write_frame(&mut self, _: usize, buf: &mut [u8]) -> Result<(), WriteError> {
        let mut state = self.0.lock().unwrap();
        assert!(
            state.pending.is_none(),
            "overwrote a partially written frame"
        );
        let result = state.writes.pop_front().expect("unexpected frame write");
        match result {
            Ok(()) => state.completed.push(buf.to_vec()),
            Err(WriteError::PartialWrite) => state.pending = Some(buf.to_vec()),
            _ => {}
        }
        result
    }

    fn has_unfinished_write(&self) -> bool {
        self.0.lock().unwrap().pending.is_some()
    }

    fn try_finish_write(&mut self, _: usize, buf: &[u8]) -> Result<(), WriteError> {
        let mut state = self.0.lock().unwrap();
        let Some(pending) = &state.pending else {
            return Ok(());
        };
        assert_eq!(buf, pending);
        let result = state
            .finishes
            .pop_front()
            .expect("retried a blocked partial write without returning to the event loop");
        if result.is_ok() {
            let frame = state.pending.take().unwrap();
            state.completed.push(frame);
        }
        result
    }

    fn raw_socket_fd(&self) -> RawFd {
        unreachable!("these tests drive queue and socket events directly")
    }
}

struct TestWorker<'a> {
    worker: NetWorker,
    tx: VirtQueue<'a>,
    backend: Arc<Mutex<BackendState>>,
    interrupts: Arc<Interrupts>,
    frames: [Vec<u8>; 2],
}

impl<'a> TestWorker<'a> {
    fn new(mem: &'a GuestMemoryMmap, event_idx: bool) -> Self {
        Self::with_frames(
            mem,
            event_idx,
            [vec![0x11; VNET_HDR_LEN + 64], vec![0x22; VNET_HDR_LEN + 64]],
        )
    }

    fn with_frames(mem: &'a GuestMemoryMmap, event_idx: bool, frames: [Vec<u8>; 2]) -> Self {
        let tx = VirtQueue::new(GuestAddress(0), mem, 8);
        let mut queue = tx.create_queue();
        queue.set_event_idx(event_idx);
        for (i, frame) in frames.iter().enumerate() {
            let addr = 0x1000 + i as u64 * 0x10000;
            mem.write_slice(frame, GuestAddress(addr)).unwrap();
            tx.dtable[i].set(addr, frame.len() as u32, 0, 0);
            tx.avail.ring[i].set(i as u16);
        }
        tx.avail.idx.set(2);
        let backend = Arc::new(Mutex::new(BackendState::default()));
        let interrupts = Arc::new(Interrupts::default());
        let worker = NetWorker {
            rx_q: DeviceQueue::new(Queue::new(8), Arc::new(EventFd::new(EFD_NONBLOCK).unwrap())),
            tx_q: DeviceQueue::new(queue, Arc::new(EventFd::new(EFD_NONBLOCK).unwrap())),
            interrupt: InterruptTransport::from_handler(interrupts.clone()),
            mem: mem.clone(),
            backend: Box::new(ScriptedBackend(backend.clone())),
            rx_frame_buf: [0; MAX_BUFFER_SIZE],
            rx_frame_buf_len: 0,
            rx_has_deferred_frame: false,
            tx_iovec: Vec::new(),
            tx_frame_buf: [0; MAX_BUFFER_SIZE],
            tx_frame_len: 0,
            tx_has_deferred_frame: false,
            tx_write_failing: false,
        };
        Self {
            worker,
            tx,
            backend,
            interrupts,
            frames,
        }
    }

    fn defer_first_frame(&mut self) {
        self.worker.tx_q.queue.pop(&self.worker.mem).unwrap();
        self.worker
            .tx_q
            .queue
            .add_used(&self.worker.mem, 0, 0)
            .unwrap();
        self.worker.tx_frame_len = self.frames[0].len();
        self.worker.tx_frame_buf[..self.frames[0].len()].copy_from_slice(&self.frames[0]);
        self.backend.lock().unwrap().pending = Some(self.frames[0].clone());
    }
}

#[test]
fn partial_write_yields_and_resumes_in_order() {
    for event_idx in [false, true] {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
        let mut t = TestWorker::new(&mem, event_idx);
        t.backend
            .lock()
            .unwrap()
            .writes
            .extend([Err(WriteError::PartialWrite), Ok(())]);

        t.worker.process_tx_loop();
        assert!(t.worker.tx_has_deferred_frame);
        assert_eq!(t.tx.used.idx.get(), 1);
        assert_eq!(t.interrupts.0.load(Ordering::SeqCst), 1);
        assert_eq!(t.worker.tx_q.queue.next_avail.0, 1);

        // The guest owns the completed descriptor again; continuation must use
        // the buffered frame, not memory the guest can now overwrite.
        mem.write_slice(&vec![0xff; t.frames[0].len()], GuestAddress(0x1000))
            .unwrap();
        for result in [
            Err(WriteError::NothingWritten),
            Err(WriteError::PartialWrite),
        ] {
            t.backend.lock().unwrap().finishes.push_back(result);
            t.worker.process_backend_socket_writeable();
            assert_eq!(t.tx.used.idx.get(), 1);
            assert_eq!(t.worker.tx_q.queue.next_avail.0, 1);
            assert!(t.backend.lock().unwrap().completed.is_empty());
        }
        t.backend.lock().unwrap().finishes.push_back(Ok(()));
        t.worker.process_backend_socket_writeable();
        assert!(!t.worker.tx_has_deferred_frame);
        assert_eq!(t.tx.used.idx.get(), 2);
        assert_eq!(t.backend.lock().unwrap().completed, t.frames);
    }
}

#[test]
fn guest_kick_yields_while_a_partial_write_remains_blocked() {
    for result in [
        Err(WriteError::NothingWritten),
        Err(WriteError::PartialWrite),
    ] {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
        let mut t = TestWorker::new(&mem, true);
        t.defer_first_frame();
        t.backend.lock().unwrap().finishes.push_back(result);
        t.worker.tx_q.event.write(1).unwrap();
        t.worker.process_tx_queue_event();
        assert!(t.worker.tx_has_deferred_frame);
        assert_eq!(t.tx.used.idx.get(), 1);
        assert_eq!(t.worker.tx_q.queue.next_avail.0, 1);
    }
}

#[test]
fn nothing_written_keeps_the_descriptor_available() {
    let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
    let mut t = TestWorker::new(&mem, true);
    t.backend
        .lock()
        .unwrap()
        .writes
        .push_back(Err(WriteError::NothingWritten));
    t.worker.process_tx_loop();
    assert!(t.worker.tx_has_deferred_frame);
    assert_eq!(t.tx.used.idx.get(), 0);
    assert_eq!(t.worker.tx_q.queue.next_avail.0, 0);
    assert_eq!(t.interrupts.0.load(Ordering::SeqCst), 0);
}

#[test]
fn write_error_without_pending_frame_keeps_processing_queued_entries() {
    for event_idx in [false, true] {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
        let mut t = TestWorker::new(&mem, event_idx);
        t.backend
            .lock()
            .unwrap()
            .writes
            .extend([Err(WriteError::Internal(nix::Error::EIO)), Ok(())]);

        t.worker.process_tx_loop();

        assert!(!t.worker.tx_has_deferred_frame);
        assert!(!t.worker.tx_write_failing);
        assert_eq!(t.worker.tx_q.queue.next_avail.0, 2);
        assert_eq!(t.tx.used.idx.get(), 2);
        assert_eq!(t.tx.used.ring[0].get().id, 0);
        assert_eq!(t.tx.used.ring[1].get().id, 1);
        assert_eq!(t.interrupts.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            t.backend.lock().unwrap().completed,
            vec![t.frames[1].clone()]
        );
    }
}

#[test]
fn failed_writes_return_every_descriptor_to_the_guest() {
    for event_idx in [false, true] {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
        let mut t = TestWorker::new(&mem, event_idx);
        t.backend.lock().unwrap().writes.extend([
            Err(WriteError::Internal(nix::Error::EIO)),
            Err(WriteError::ProcessNotRunning),
        ]);

        t.worker.process_tx_loop();

        assert!(t.worker.tx_write_failing);
        assert_eq!(t.worker.tx_q.queue.next_avail.0, 2);
        assert_eq!(t.tx.used.idx.get(), 2);
        assert_eq!(t.interrupts.0.load(Ordering::SeqCst), 1);
        assert!(t.backend.lock().unwrap().completed.is_empty());

        // The guest can reuse the descriptors once the backend works again.
        t.tx.avail.ring[2].set(0);
        t.tx.avail.ring[3].set(1);
        t.tx.avail.idx.set(4);
        t.backend.lock().unwrap().writes.extend([Ok(()), Ok(())]);

        t.worker.process_tx_loop();

        assert!(!t.worker.tx_write_failing);
        assert_eq!(t.tx.used.idx.get(), 4);
        assert_eq!(t.backend.lock().unwrap().completed, t.frames);
    }
}

#[test]
fn partial_write_errors_do_not_spin_or_arm_a_retry() {
    for error in [
        WriteError::ProcessNotRunning,
        WriteError::Internal(nix::Error::EIO),
    ] {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
        let mut t = TestWorker::new(&mem, true);
        t.defer_first_frame();
        t.backend.lock().unwrap().finishes.push_back(Err(error));
        t.worker.process_tx_loop();
        assert!(!t.worker.tx_has_deferred_frame);
        assert_eq!(t.tx.used.idx.get(), 1);
        assert_eq!(t.worker.tx_q.queue.next_avail.0, 1);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn unixstream_partial_write_preserves_frame_boundaries() {
    use std::io::{ErrorKind, Read};
    use std::os::unix::net::UnixStream;

    use nix::sys::socket::{setsockopt, sockopt};

    let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
    let mut t = TestWorker::with_frames(
        &mem,
        true,
        [
            vec![0x11; VNET_HDR_LEN + 65500],
            vec![0x22; VNET_HDR_LEN + 64],
        ],
    );
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let control = socket.try_clone().unwrap();
    t.worker.backend = Box::new(Unixstream::new(socket.into()));
    // Override Unixstream's enlarged send buffer so one frame cannot fit.
    setsockopt(&control, sockopt::SndBuf, &4096).unwrap();
    peer.set_nonblocking(true).unwrap();

    assert!(matches!(
        t.worker.process_tx(),
        Err(TxError::Backend(WriteError::PartialWrite))
    ));
    assert_eq!(t.tx.used.idx.get(), 1);
    assert!(t.worker.backend.has_unfinished_write());
    assert!(matches!(
        t.worker.process_tx(),
        Err(TxError::Backend(WriteError::NothingWritten))
    ));
    assert_eq!(t.worker.tx_q.queue.next_avail.0, 1);

    let mut expected = Vec::new();
    for frame in &t.frames {
        let payload = &frame[VNET_HDR_LEN..];
        expected.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        expected.extend_from_slice(payload);
    }
    let mut received = Vec::new();
    let mut buf = [0; 4096];
    // Keep retries bounded even if the worker would spin on a full socket.
    for _ in 0..128 {
        loop {
            match peer.read(&mut buf) {
                Ok(0) => panic!("unexpected EOF"),
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("reading backend stream: {e}"),
            }
        }
        if received.len() == expected.len() {
            break;
        }
        match t.worker.process_tx() {
            Ok(())
            | Err(TxError::Backend(WriteError::PartialWrite | WriteError::NothingWritten)) => {}
            Err(error) => panic!("processing TX: {error:?}"),
        }
    }
    assert_eq!(received, expected);
    assert_eq!(t.tx.used.idx.get(), 2);
    assert!(!t.worker.backend.has_unfinished_write());
}
