# virtio-blk multiqueue design

| | |
|---|---|
| **Status** | Implemented (branch `virtio-multiqueue`) |
| **Date** | December 2026 |
| **Scope** | `src/devices/src/virtio/block`, virtio PCI/MMIO transports, `BlockDevice` public API, tests, benchmarks |

## 1. Summary

Replace the virtio-blk device model's single-request-queue architecture — one dispatcher
thread with an optional worker pool completing reads out of order — with a
`VIRTIO_BLK_F_MQ` multiqueue architecture: one dedicated worker thread per request
virtqueue, each executing that queue's requests synchronously, with per-queue kick
eventfds (already in place) and per-queue MSI-X vectors on the PCI transport.

Parallelism moves from a host-side pool attached to one ring to the queue dimension,
which is where the guest block layer already wants it: Linux maps each request
virtqueue 1:1 to a blk-mq hardware queue, one per guest CPU, and (since v4.11) places
per-queue interrupt-affinity hints so completions can be delivered on the vCPU that
submitted the I/O.

This document is derived from the OASIS virtio specification and from libkrun's own
abstractions. No GPL-licensed implementation (e.g. QEMU) was consulted or referenced.
The per-queue-thread shape matches the block multiqueue implementations of the
license-compatible projects Cloud Hypervisor and Firecracker (both Apache-2.0),
each of which serves every virtqueue from a dedicated host worker thread.

## 2. Current architecture

All file references are to the current tree.

* `src/devices/src/virtio/block/mod.rs` declares `NUM_QUEUES = 1` and a single
  `QUEUE_CONFIG = [QueueConfig::new(256)]`.
* `src/devices/src/virtio/block/device.rs` — `Block::new()` builds the device with
  features `VIRTIO_F_VERSION_1 | SEG_MAX | DISCARD | WRITE_ZEROES | EVENT_IDX`
  (+ `FLUSH`/`RO` as applicable). The config-space struct `VirtioBlkConfig` already
  carries the spec-layout `num_queues: u16` field (offset 34) but leaves it at 0, and
  `VIRTIO_BLK_F_MQ` is not offered. `activate()` destructures exactly one
  `DeviceQueue` and spawns a single `BlockWorker` thread.
* `src/devices/src/virtio/block/worker.rs` — `BlockWorker` owns the one
  `DeviceQueue` plus an epoll loop over three fds: the queue kick eventfd, the stop
  eventfd, and (when enabled) the read-completion eventfd. When `parallel_reads` is
  enabled, a `ReadPool` of 2–8 threads executes `VIRTIO_BLK_T_IN` requests into
  host bounce buffers (bounded process-wide by a 64 MiB permit budget), completing
  them out of order; writes, flushes, discards and write-zeroes always execute
  synchronously on the dispatcher thread.
* `src/devices/src/virtio/pci.rs` — MSI-X table is hard-capped at
  `MSIX_TABLE_SIZE = 2`: one config vector plus one vector shared by every queue
  (see the comment there: "Devices signal used buffers without saying which queue
  they belong to"). `queue_vectors` is already tracked per queue and configured by
  the guest through `common_cfg::QUEUE_MSIX_VECTOR`.
* `src/devices/src/virtio/mmio.rs` — single shared IRQ line; per-queue interrupt
  steering is not possible on this transport.
* Public API: `BlockDevice` builder in `src/libkrun/src/api/device_builders.rs` with
  `set_parallel_reads()` / `set_read_pool_size()`, exported to C as
  `krun_block_device_set_parallel_reads` / `krun_block_device_set_read_pool_size`.

The framework is already queue-count agnostic: `VirtioTransportState` builds
per-queue kick eventfds from `queue_config().len()`, `VirtioDevice::activate`
receives `Vec<DeviceQueue>`, the PCI common config already reports
`num_queues = queue_config.len()` at `common_cfg::NUMBER_OF_QUEUES`, and per-queue
virtio-pci kicks are delivered exit-free through KVM ioeventfds. The block device is
the only piece that assumes one queue.

```
current (single queue + read pool):

      guest (every vCPU)
            │ all submissions
            ▼
      ┌─────────────┐        single MSI-X vector
      │ virtqueue 0 │◄────────────────────────── (PCI)
      └──────┬──────┘
        kick │ eventfd
             ▼
   ┌──────────────────┐  jobs (ReadJob)   ┌────────────────┐
   │ block worker     │──────────────────▶│ ReadPool       │
   │ (dispatcher)     │◀──────────────────│ 2–8 threads    │
   │ writes/flush     │  completions evfd │ out-of-order   │
   └──────────────────┘                   └────────────────┘
```

## 3. Motivation

1. **Guest-side funnel.** With one virtqueue, Linux's blk-mq maps every hardware
   queue (one per CPU) onto a single ring: all submissions and completions contend
   on the same avail/used rings, and completions arrive on one interrupt vector
   regardless of which vCPU submitted the I/O.
2. **Host-side funnel.** All requests pass through one dispatcher thread. Reads pay
   a channel round trip plus a host bounce buffer plus a completion eventfd wakeup
   when pooled; writes and flushes never leave the dispatcher thread at all — a
   single slow host write serializes the whole device.
3. **Complexity.** The out-of-order read pool carries a significant correctness and
   maintenance burden: descriptor snapshotting (guest-memory aliasing), a
   process-wide 64 MiB buffer budget, drain-on-flush logic, and shutdown draining
   (see `worker.rs`, and the review history of the read-pool rework).

Multiqueue addresses all three with less machinery: the guest spreads I/O across
per-CPU queues, each queue thread executes requests synchronously with zero-copy
access to guest memory (as today's serialized path already does), and completions
are signaled on the completing queue's own MSI-X vector.

## 4. Specification requirements

Grounded in the OASIS virtio specification (v1.2 CS01 and later; see Appendix A for
the history of the MQ fields).

* **Feature bit 12, `VIRTIO_BLK_F_MQ`** (spec 5.2.3): the device supports more than
  one request virtqueue.
* **Config space** (spec 5.2.4): `le16 num_queues` at offset 34 of
  `virtio_blk_config`, immediately after `u8 writeback` (offset 32) and one reserved
  byte (offset 33). libkrun's `VirtioBlkConfig` already matches this layout and
  field name (the kernel uapi also names it `num_queues`; `num_request_queues` is
  the Linux *module parameter*, not a spec field name).
* **Virtqueues** (spec 5.2.2): the device has N request virtqueues when `F_MQ` is
  negotiated, N = 1 otherwise. virtio-blk has no separate control virtqueue; every
  queue is a request queue.
* **Driver behavior** (spec 5.2.5): the driver uses queue 0 when `F_MQ` is not
  negotiated; otherwise it may distribute requests over queues 0..N-1. Linux maps
  each virtqueue to one blk-mq hardware queue and caps the count at the guest's
  possible CPU count.
* **Completion order** (spec 2.6, 5.2, 5.2.6): the device is not required to
  complete requests in submission order. `VIRTIO_F_IN_ORDER` is not offered, so
  per-queue in-order completion (a consequence of synchronous execution) is
  conformant.
* **Flush** (spec 5.2.6.2): a write becomes *stable* once completed and a flush
  **sent after that completion** itself completes; if the device is backed by
  persistent storage it MUST commit stable writes before reporting flush
  completion. A flush on one queue therefore must persist writes completed on *any*
  queue before the flush was sent — the cross-queue rule this design must uphold.
* **MSI-X** (spec 4.1.4.3, 4.1.5.1.2): the driver assigns the config vector via
  `config_msix_vector` and per-queue vectors via `queue_msix_vector` (with
  `queue_select`). A device SHOULD support between 2 and 0x800 vectors and MUST
  support mapping any event to any valid vector; mapping many queues to one vector
  is legal. If a queue's vector is `VIRTIO_MSI_NO_VECTOR`, the device MUST NOT
  deliver an interrupt for that queue (spec 4.1.5.3.1) — the queue still executes
  requests.

Guest support: Linux since v3.17 (multiqueue virtio_blk), per-virtqueue interrupt
affinity since v4.11. FreeBSD's virtio_blk(4) does **not** support multiqueue
(single virtqueue through 15.x; DragonFlyBSD added MQ in Dec 2025) — such guests
never negotiate `F_MQ` and simply use queue 0.

## 5. Proposed architecture

```
proposed (one thread per request queue):

   guest vCPU0      vCPU1      vCPU2      vCPU3
       │              │          │          │   per-CPU blk-mq hctx
       ▼              ▼          ▼          ▼
   virtqueue 0    virtqueue 1  vq 2       vq 3
       │ kick         │          │          │   per-queue eventfd (ioeventfd)
       ▼              ▼          ▼          ▼
   block worker 0  worker 1    worker 2   worker 3     1 thread / queue,
       │              │          │          │           synchronous execution
       └──── Arc<DiskProperties> (imago, RwLock) ──────┘
       │              │          │          │
       ▼              ▼          ▼          ▼
   MSI-X vector 1   vector 2   vector 3   vector 4     per-queue irq (PCI)
```

Per queue: a kick eventfd (existing), a worker thread, a stop eventfd, and (on PCI)
a dedicated MSI-X vector. Shared across queues: the guest memory mapping, the
`InterruptTransport` handle, the `DiskProperties` (imago `FormatAccess` behind an
`Arc<RwLock<..>>`), and the device config space (immutable after activation).

## 6. Detailed design

### 6.1 Queue count and feature negotiation

`Block::new()` gains a `num_queues: usize` parameter, clamped to
`1..=MAX_NUM_QUEUES` (`MAX_NUM_QUEUES = 63`; see 6.5 for the cap's origin).

* `mod.rs`: the `NUM_QUEUES`/`QUEUE_CONFIG` statics are replaced by a per-instance
  `Vec<QueueConfig>` owned by `Block` (`vec![QueueConfig::new(QUEUE_SIZE); n]`).
  `queue_config()` already returns `&[QueueConfig]`, so the transport, the PCI
  common config (`NUMBER_OF_QUEUES`), MSI-X `queue_vectors` sizing, and per-queue
  ioeventfd registration all follow automatically.
* `avail_features` gains `1 << VIRTIO_BLK_F_MQ` **iff** `num_queues > 1`.
* `config.num_queues` is populated with `num_queues as u16` whenever
  `num_queues > 1` (left at 0 otherwise, as today). The field is only defined for
  guests that negotiate `F_MQ`, but populating it unconditionally is harmless and
  matches the kernel uapi layout.

Queue count is fixed for the lifetime of the `Block`; the transport snapshots
`queue_config()` at registration and again on reset, so the count cannot change
after the device is registered.

### 6.2 Device and worker structure

`BlockWorker` becomes `BlockQueueWorker`: the same epoll-driven loop, minus the read
pool, instantiated once per queue.

```rust
// worker.rs (sketch)
pub struct BlockQueueWorker {
    queue_index: u16,
    device_queue: DeviceQueue,
    interrupt: InterruptTransport,
    mem: GuestMemoryMmap,
    disk: Arc<DiskProperties>,
    stop_fd: EventFd,
}
```

`activate()` in `device.rs`:

```rust
// sketch
let disk = Arc::new(self.disk.take() ... );
let mut workers = Vec::with_capacity(self.num_queues);
for (queue_index, device_queue) in queues.into_iter().enumerate() {
    let worker = BlockQueueWorker::new(
        queue_index as u16,
        device_queue,
        interrupt.clone(),
        mem.clone(),
        disk.clone(),
        self.worker_stopfds[queue_index].try_clone().unwrap(),
    );
    workers.push(worker.run());
}
self.worker_threads = workers;
```

`activate()` validates `queues.len() == num_queues` (same defensive
`ActivateError::BadActivate` pattern as today). `reset()` writes 1 to **every**
stop eventfd and joins every handle.

The event loop keeps today's shape: wait on epoll; on kick, run the
notification-suppressed drain loop; on stop, exit. `dispatch_request()` loses the
read-pool branch and becomes parse → execute → complete, with the
"reserve the last writable byte for status" logic (which protects coalesced
data+status descriptors) retained unchanged. `process_request()` — the shared
implementation of IN/OUT/FLUSH/GET_ID/DISCARD/WRITE_ZEROES including the
`sector.checked_mul(512)` overflow rejections — is unchanged and shared by all
queue workers.

Two small behavior changes inside the loop:

* **Batched completion signaling.** Today `complete_request()` signals an interrupt
  per request. The worker instead counts completions and, after the drain loop,
  makes a single `needs_notification()` check and one interrupt per batch (the
  pattern already used by `process_read_completions()`). With `EVENT_IDX` the
  per-queue `used_event` suppresses most of even that.
* **Used-ring length for non-read requests.** Today the serialized write path
  reports `data_len + 1` even though only the 1 status byte is written into the
  device-writable region — an over-report the spec forbids (§2.7.8.2: the device
  MUST write at least `len` bytes; Linux ignores the value). The refactor reports
  `1` for writes/flush/discard/write-zeroes and `data_len + 1` for reads, which is
  exact.

### 6.3 Shared backend state and concurrency

* `DiskProperties` moves behind an `Arc`, cloned into every queue worker. Its
  contents (`Arc<RwLock<FormatAccess<..>>>`, `nsectors`, `image_id`, `cache_type`)
  are all shareable, and its `Drop` flush-on-teardown semantics are preserved (it
  drops when the last worker thread has joined and the device is gone).
* imago lock discipline drives the concurrency contract:
  * `read`/`readv`/`writev`/`write_zeroes`/`flush`/`sync` take `&self` → queue
    workers hold the RwLock **read** side and execute concurrently. This is the
    common case: guest RAM scatter/gather happens directly through
    `Reader`/`Writer`, so there are no host-side bounce buffers and no budget to
    enforce.
  * `discard_to_any`/`discard_to_zero` take `&mut self` → the worker takes the
    RwLock **write** side; discards/unmap-write-zeroes serialize against all
    queues. They are rare operations; correctness over concurrency.
* Multiple threads issuing positional reads/writes on the same image is safe by
  construction (imago's `&self` API), and is exactly the concurrency the read pool
  already exercised.

### 6.4 Flush, discard and write-zeroes across queues

The cross-queue flush rule (§4) is satisfied naturally by the shared backend:

* A write completes only after `writev` returns, at which point the data is in the
  host page cache / imago's committed state. Any later `flush`+`sync` on the same
  underlying storage — from whichever queue thread executes it — commits those
  bytes. A flush sent after a write completed therefore persists that write,
  regardless of the queue it executes on.
* The current implementation takes the RwLock **write** side for flush (excluding
  in-flight reads/writes), which is strictly stronger than the spec requires. Keep
  the exclusive flush in the initial implementation. A follow-up may switch to the
  read side (imago's `flush`/`sync` take `&self`) to avoid flush latency absorbing
  concurrently executing writes; the spec argument above shows this remains
  correct because only *completed* writes need durability.
* Discard/write-zeroes ordering relative to concurrent writes is unchanged from
  the serialized path today: each request is applied atomically under the imago
  lock it requires, and "write zeroes reads back as zeroes after completion"
  (§5.2.6.2) holds per request. The read pool's drain-before-discard machinery was
  only needed because pool threads could reorder *within* one queue; per-queue
  synchronous execution makes each queue's ordering trivially submission-ordered.

### 6.5 Interrupt delivery

Today `InterruptTransport::try_signal_used_queue()` reaches
`PciInterrupt::signal(UsedQueue)` → `MsixState::signal_queues()`, which fires every
distinct queue vector. With a 2-entry table the guest must share one vector for all
queues, so this is one interrupt — but with per-queue vectors it would interrupt
every queue on every completion.

**Queue-aware signaling.** Extend the interrupt path with an optional queue index:

```rust
// device.rs (sketch)
pub(crate) trait InterruptHandler: Send + Sync {
    fn try_signal(&self, interrupt: InterruptType) -> Result<(), crate::Error>;

    /// Signal a used-ring update on a specific virtqueue. Transports that
    /// cannot steer interrupts per queue fall back to the shared signal.
    fn try_signal_queue(&self, queue_index: u16) -> Result<(), crate::Error> {
        self.try_signal(InterruptType::UsedQueue)
    }
}

impl InterruptTransport {
    pub fn try_signal_used_queue_on(&self, queue_index: u16) -> Result<(), crate::Error> {
        self.0.try_signal_queue(queue_index)
    }
}
```

* `PciInterrupt` overrides `try_signal_queue`: with MSI-X enabled it signals
  `queue_vectors[queue_index]` — a no-op for `VIRTIO_MSI_NO_VECTOR`, which is
  exactly what spec 4.1.5.3.1 requires for an unmapped queue; with MSI-X disabled
  it takes the ISR/INTx path identical to `signal(UsedQueue)`.
* `MmioInterrupt` uses the default: the single shared IRQ line, which is correct —
  the guest's virtio-mmio interrupt handler walks all virtqueues' used rings.
  Per-queue steering is a PCI-only benefit.
* Existing devices keep calling `try_signal_used_queue()` unchanged
  (`signal_queues()` remains the fallback implementation).

**MSI-X table sizing.** `MSIX_TABLE_SIZE` becomes per-device
`1 + num_queues` (config vector plus one vector per queue):

* `MsixState.table` becomes `Vec<MsixTableEntry>` sized `1 + num_queues`;
  `MSIX_TABLE_LEN`, the `MESSAGE_CONTROL` reported size (currently
  `MSIX_TABLE_SIZE - 1`), and `validated_vector()`'s bound all derive from it.
  `PciInterrupt::new()` already receives the queue count. The spec's SHOULD range
  for vector counts is 2..=0x800 (4.1.5.1.2.1), so any size in that window is
  conformant.
* The pending-bit array stays a single qword (`MSIX_PBA_LEN`), which bounds the
  table at 64 vectors — hence `MAX_NUM_QUEUES = 63`. Rationale: the guest driver
  caps its hardware queues at the guest's possible CPU count anyway, so 63 queues
  already covers every realistic vCPU count libkrun runs. Growing the PBA
  dynamically is a trivial follow-up if ever needed.
* The comment documenting the 2-vector rationale in `pci.rs` is updated: the block
  device now *does* say which queue completed.
* The guest remains free to program fewer or shared vectors (including
  `VIRTIO_MSI_NO_VECTOR`); `try_signal_queue` then degenerates gracefully.

With per-queue vectors, Linux ≥ v4.11 sets the affinity of each virtqueue's
interrupt to the vCPUs whose blk-mq hardware queue maps onto it, so completions
land on (or near) the submitting vCPU.

### 6.6 Notifications (kicks)

No changes required. `VirtioTransportState::create_queue_evts()` already builds one
eventfd per queue from `queue_config().len()`; the PCI transport registers one KVM
ioeventfd per queue at `NOTIFY_CFG_OFFSET + i * NOTIFY_OFF_MULTIPLIER`; the MMIO
transport delivers queue-indexed notifies to the right eventfd. Each queue worker's
epoll simply waits on its own `DeviceQueue::event`.

### 6.7 Device lifecycle and shutdown

* **Activation** (on `DRIVER_OK`): spawn one worker per queue, as in 6.2. All N
  threads are spawned unconditionally, even if the guest only enabled queue 0
  (a non-`F_MQ` guest): idle epoll-blocked threads are negligible, and spawning
  lazily on first kick would misbehave if a driver ever enabled a queue after
  `DRIVER_OK`.
* **Shutdown/reset**: one **stop eventfd per queue worker** (owned by `Block`,
  cloned into its worker). `reset()` writes 1 to each and joins all threads.

  A single shared stop eventfd is *not* safe with multiple waiters: the first
  `read()` consumes the counter, so a thread that was still processing a kick
  (not yet parked in `epoll_wait`) would find the fd no longer readable and block
  forever, hanging `reset()`. One fd per worker keeps one-writer/one-reader
  semantics per fd.
* **Re-activation**: as today, `reset()` returns the device to `Inactive` and the
  transport recreates queues from `queue_config()`; stop fds and kick fds are
  reused across activation cycles (same invariant the transport already documents
  for `queue_evts`).
* **Thread naming**: `block worker {i}` — keeps the `block worker` prefix that
  external `/proc`-based monitoring uses to identify block workers.
* **Panic containment**: unchanged from today (a panicked worker stalls its queue;
  `reset()` logs the poisoned join). Hardening (e.g. tearing down the VM on worker
  panic) is deliberately out of scope.

### 6.8 Public API

`BlockDevice` gains:

```rust
/// Set the number of virtio request queues (VIRTIO_BLK_F_MQ).
///
/// Values are clamped to 1..=63. Queues only take effect for guests whose
/// drivers negotiate multiqueue; other guests use the first queue.
pub fn set_num_queues(&mut self, num_queues: usize) { ... }
```

exported through ffier as `krun_block_device_set_num_queues(handle, size)`
(regenerate with `make gen-libkrun-bindings`), following the
`krun_block_device_set_read_pool_size` shape.

**Default**: `num_queues = 1` initially — bit-for-bit behavior for existing users.
The recommended follow-up (see §12) is to default to `min(vcpu_count, 63)` once
benchmarks land; the vCPU count is reachable at attach time by adding an
`AttachContext::vcpu_count()` accessor (`Vmm::vcpus_handles` already tracks it),
which is a non-breaking addition per `AttachContext`'s documented stability rules.

**Read-pool API**: `set_parallel_reads()` / `set_read_pool_size()` are superseded.
Recommended: keep both as documented no-ops for one release cycle, then remove.
(Alternative: remove them outright if the v2 API is still considered
pre-stability — see §12.)

### 6.9 Platform matrix

| Platform | Kicks | Interrupts | Notes |
|---|---|---|---|
| Linux x86_64, PCI transport | per-queue ioeventfd (exit-free) | per-queue MSI-X vectors | full benefit; v4.11+ guest affinity |
| Linux x86_64, MMIO transport | per-queue eventfd via notify register | single shared IRQ | correct, no per-queue steering |
| Linux aarch64/riscv64 (MMIO) | per-queue eventfd | single shared IRQ | same as above |
| Windows x86_64 (WHP PCI) | exit-based notify | per-queue MSI-X vectors | works; kicks cost VM exits as today |
| macOS (HVF, MMIO) | per-queue eventfd | single shared IRQ | works; `CacheType::auto` unchanged |

vhost-user-blk is unaffected: it is a separate device with its own multiqueue
negotiation through the vhost-user protocol.

## 7. What gets removed

With per-queue workers, the following become dead and are deleted:

* `ReadPool`, `ReadJob`, `ReadCompletion`, `write_read_completion()`
* `ReadBufferPermit`, `AVAILABLE_READ_BUFFER_BYTES`, the 64 MiB budget and
  `allocate_read_buffer()` — the pool's host bounce buffers were the only reason
  guest-controlled descriptor counts could grow host memory; the multiqueue path
  scatters directly into guest memory, so the DoS surface shrinks rather than grows
* `resolve_read_pool_size()` and the `parallel_reads` / `read_pool_size` plumbing
  through `Block::new()`
* the empty `src/devices/src/virtio/block/event_handler.rs` (leftover from an older
  layout)

The public setters remain as deprecated no-ops for one cycle (§6.8).

## 8. Correctness analysis

* **Completion order**: any order is permitted (spec §2.6, §5.2, §5.2.6;
  `VIRTIO_F_IN_ORDER` not offered). Per-queue submission order is a subset.
* **Cross-queue flush**: upheld by shared-storage semantics; see §6.4.
* **Same-sector races across queues**: the spec imposes no read-after-write
  coherence across requests; guests build ordering from completions, which per-queue
  synchronous execution preserves (a completion is emitted only after the host-side
  effect is applied).
* **Error paths**: unchanged — any `RequestError` completes the request with
  `VIRTIO_BLK_S_IOERR`; read-only images reject writes through imago; sector
  offset overflow is rejected before any offset arithmetic (kept from the
  `checked_mul(512)` hardening).
* **Config space**: `num_queues` at offset 34 matches the layout the virtio v1.2+
  spec and the Linux uapi use (Appendix A); the reserved byte at offset 33 stays
  zero as §5.2.5.2 requires (the in-tree struct ends at `write_zeroes_may_unmap`,
  offset 56 — guests only read fields guarded by features they negotiated), and
  un-negotiating guests never read the field.
* **Feature/queue interaction**: the device presents N virtqueues in the transport
  regardless of negotiation (queue count is not negotiated; features are). Guests
  that do not negotiate `F_MQ` enable only queue 0 — standard driver behavior,
  since queue discovery is driver-driven.
* **MSI-X semantics**: per-queue `queue_msix_vector` read-back returns
  `VIRTIO_MSI_NO_VECTOR` for vectors outside the table; masked/pending vectors and
  the PBA behave as today, now with a larger table.

## 9. Performance analysis

Expected gains (to be validated, §10):

* **Removal of the single-ring funnel**: per-CPU submission rings eliminate
  avail/used-ring cacheline bouncing between vCPUs and let blk-mq keep per-CPU
  request batches local.
* **Writes become parallel**: today every write executes on the one dispatcher
  thread; with N queues, up to N writes execute concurrently (imago `&self`).
* **Reads lose the pool overhead** (channel hops, bounce-buffer copies, completion
  eventfd wakeups) at the price of in-queue serialization.
* **Interrupt targeting**: per-queue vectors + guest affinity put completions on
  the submitting vCPU instead of a shared vector.
* **Fewer wakeups**: batched completion signaling + `EVENT_IDX`.

Known tradeoffs:

* **Per-queue queue depth is 1**. A workload issuing deep I/O from a single guest
  CPU (one blk-mq hctx) gets serialized host execution — throughput bounded by
  per-op latency — where the read pool used to parallelize reads within the single
  queue. For page-cache-backed images (libkrun's dominant case) per-op latency is
  microseconds and this is not expected to matter; for direct-I/O images it may.
  Mitigations: more queues (guest parallelism scales with vCPUs), and per-queue
  async I/O (io_uring) as future work — explicitly out of scope here. For
  calibration: the guest keeps up to 128 requests outstanding per queue by default
  (256-entry ring, halved because libkrun does not offer
  `VIRTIO_RING_F_INDIRECT_DESC` — its `Queue` cannot follow indirect tables), all
  of which the queue thread drains serially.
* **Flush under the exclusive lock** briefly stalls all queues (unchanged from
  today; see §6.4 for the read-lock follow-up).
* **Resource cost**: ~7 KiB of guest RAM per queue (256-descriptor rings) and one
  host thread (default 2 MiB stack, virtually untouched) per queue. At 63 queues
  worst case: ~450 KiB guest RAM, 63 mostly-idle threads. Thread stack size tuning
  can be revisited if `scripts/resource-audit` shows RSS impact.

## 10. Testing plan

**Unit tests** (`cargo test -p krun-devices --features blk`):

* config space: `read_config` at offset 34 returns `num_queues`; full-layout
  snapshot test of `VirtioBlkConfig`.
* feature negotiation: `F_MQ` offered iff `num_queues > 1`; `num_queues` clamping.
* `activate` with N queues spawns N workers; every queue processes requests from
  its own ring (adapt the existing `worker.rs` tests that drive `dispatch_request`
  against a `VirtQueue` harness; add a two-queue case proving completions land on
  the right rings and the right interrupt path is invoked).
* shutdown: stop fds wake and join all workers.
* flush across queues: write via worker A, flush via worker B, assert durability
  (direct-IO backing file, reopened).
* MSI-X (extend the existing `pci.rs` test module): reported table size = 1 + N;
  per-queue vector programming; `try_signal_queue(i)` fires only vector i;
  masked-vector pending behavior; out-of-table vector rejection at the new bound.

**Integration test**: new `tests/test_cases/src/test_virtio_blk_mq.rs` modeled on
`test_virtio_blk_irq.rs` / `test_virtio_pci.rs`: PCI transport, 4 vCPUs, data disk
with `num_queues = 4`; the guest asserts `/sys/block/vda/mq` hardware-queue count,
verifies per-queue vectors in `/proc/interrupts`, and runs buffered + direct I/O
with `fsync` before exiting. Run with
`make test FFI=0 TEST=virtio-blk-mq EXTRA_LIBPATH_Linux=/usr/local/lib64`.

Note: CI currently runs workspace `cargo test` without the `blk` feature, so block
unit tests only execute locally — fixing that (feature matrix or `--features blk`)
should land alongside.

**Benchmark**: follow-up work. `scripts/bench-blk.py` lives on an unmerged
parallel-reads branch; the queue-count dimension (1/2/4/8) is added to the
standalone blk benchmark when that lands, on the same paired-statistics
methodology. Until then, benchmark manually with fio `numjobs`/`iodepth` sweeps
over `num_queues`. Success criteria: no regression at `num_queues = 1` versus
today's serialized path, and scaling with queue count for multi-CPU workloads
(the read-pool baseline numbers for four-reader random 4 KiB are on record for
comparison).

## 11. Implementation plan

Commit series (each compiles, passes `cargo fmt`/clippy and tests; DCO +
`Assisted-by` trailers per repo conventions):

1. `virtio/blk: drop the read pool` — delete the pool machinery (§7), make all
   request types execute synchronously on the worker thread, fix used-ring lengths
   for non-read requests, delete the empty `event_handler.rs` and the stale
   `test_utils.rs`; `BlockDevice`'s parallel-read setters become documented no-ops.
   Behavior change: parallel reads are serialized until step 2 lands (default-off
   feature).
2. `virtio/blk: support multiple request queues` — `num_queues` plumbing through
   `Block` (`Vec<QueueConfig>`, `F_MQ` feature, config field), per-queue
   `BlockQueueWorker` with per-queue stop fds and batched completion signaling,
   `InterruptHandler::try_signal_queue` + `InterruptTransport` wrapper with the
   default shared fallback, queue-aware `reset()`. Default `num_queues = 1`.
3. `virtio/pci: per-queue MSI-X vectors` — dynamic table size (1 + N, capped by
   `MAX_NUM_QUEUES = 63`), per-device `MESSAGE_CONTROL`/PBA bounds, PCI override of
   `try_signal_queue`; extend the MSI-X tests.
4. `api: add krun_block_device_set_num_queues` — builder setter, ffier export,
   `make gen-libkrun-bindings`, deprecation notes on the parallel-reads setters.
5. `tests: virtio-blk multiqueue coverage` — integration test case; the
   benchmark queue dimension is follow-up work (see §10).
6. `docs: document virtio-blk multiqueue` — update `docs/workloads.md` and link
   this design.

## 12. Open questions

1. **Default queue count.** Recommendation: ship with default 1, then flip to
   `min(vcpu_count, 63)` in a follow-up once §10's benchmarks are in. The flip is
   the single largest behavior lever and deserves its own benchmarked PR.
2. **Fate of `krun_block_device_set_parallel_reads` / `set_read_pool_size`.** No-op
   deprecation for one cycle (recommended) vs. immediate removal if the v2 C API is
   still pre-stability.
3. **Flush lock mode.** Keep the exclusive-lock flush initially; consider the
   read-lock flush (imago supports `&self` flush/sync; spec argument in §6.4) as a
   measured follow-up.
4. **PBA beyond 64 vectors** (drop the 63-queue cap) — only if a real use for
   >63-queue guests appears.
5. **Per-queue async I/O (io_uring)** to restore deep-queue-depth parallelism for
   single-hctx direct-I/O workloads — future work, out of scope.

## Appendix A: config space layout and spec history

`virtio_blk_config` as exposed by this device (offsets in bytes, little-endian):

| off | size | field | guard |
|---|---|---|---|
| 0 | 8 | `capacity` | always |
| 8 | 4 | `size_max` | `F_SIZE_MAX` |
| 12 | 4 | `seg_max` | `F_SEG_MAX` |
| 16 | 4 | `geometry` | `F_GEOMETRY` |
| 20 | 4 | `blk_size` | `F_BLK_SIZE` |
| 24 | 8 | `topology` | `F_TOPOLOGY` |
| 32 | 1 | `writeback` | `F_CONFIG_WCE` |
| 33 | 1 | `unused0` | padding, MUST be 0 (§5.2.5.2) |
| 34 | 2 | `num_queues` | `F_MQ` (bit 12) |
| 36 | 12 | discard fields | `F_DISCARD` |
| 48 | 8 | write-zeroes fields | `F_WRITE_ZEROES` |
| 56 | 1 | `write_zeroes_may_unmap` | `F_WRITE_ZEROES` |

Spec history worth knowing when reviewing guest logs: `VIRTIO_BLK_F_MQ` and the
config field `num_queues` were *not* present in the OASIS virtio 1.0/1.1 texts —
the kernel uapi header was the de-facto definition (Linux support dates to v3.17,
2014; the spec source gained the field in Sept 2019). It was first published in
the virtio v1.2 cycle (CS01, 2022) and its type corrected to `le16` in 2024; the
current published stage is v1.4 CS01. Do not confuse the block config field with
the transport-level `num_queues` in `virtio_pci_common_cfg` (spec 4.1.4.3), which
libkrun's PCI transport already reports at `common_cfg::NUMBER_OF_QUEUES`.

## Appendix B: guest driver behavior (Linux)

* v3.13: virtio_blk converted to blk-mq (single hardware queue).
* v3.17: `VIRTIO_BLK_F_MQ` support. The driver reads `num_queues` via
  `virtio_cread_feature` (falling back to 1, and failing probe if MQ is
  advertised with 0 queues) and originally used that count uncapped; since 2019
  it is capped by the CPU count, and current kernels compute
  `min(num_queues, blk_mq_num_possible_queues())`, further bounded by the
  `num_request_queues` module parameter (0 = unlimited).
* Each hardware queue is bound 1:1 to a virtqueue; the block layer maps each CPU
  to exactly one hardware queue, following the per-vq affinity masks.
* v4.11: the driver programs per-virtqueue MSI-X vectors and sets their IRQ
  affinity hints so completions are handled on the submitting vCPU — the
  guest-side half of the per-queue-vector benefit in §6.5.
* Default per-queue depth: "fill the ring" — the negotiated ring size, halved
  when `VIRTIO_RING_F_INDIRECT_DESC` is not offered (libkrun's case: 128
  outstanding requests per 256-entry ring); overridable with the `queue_depth`
  module parameter. `poll_queues` can carve dedicated polling queues out of the
  count.
* `/sys/block/vdX/mq/` exposes the resulting hardware-queue count (used by the
  integration test in §10); `/proc/interrupts` shows one vector per queue when
  steering is active.
