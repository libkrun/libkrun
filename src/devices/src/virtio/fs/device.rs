#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
use std::cmp;
use std::io::Write;
use std::mem::offset_of;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use utils::eventfd::{EFD_NONBLOCK, EventFd};
#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;
use virtio_bindings::{virtio_config::VIRTIO_F_VERSION_1, virtio_ring::VIRTIO_RING_F_EVENT_IDX};
use vm_memory::{ByteValued, GuestMemoryMmap, GuestRegionMmap};

use super::super::{
    ActivateError, ActivateResult, DeviceQueue, DeviceShm, DeviceState, FsError, Queue,
    QueueConfig, VirtioDevice, VirtioShmRegion,
};
use super::ExportTable;
use super::augment_fs::AugmentFs;
use super::descriptor_utils::{Reader, Writer};
use super::inode_alloc::InodeAllocator;
use super::null_fs::NullFs;
use super::passthrough::{self, PassthroughFs};
use super::read_only::PassthroughFsRo;
use super::server::Server;
use super::virtual_entry::VirtualDirEntry;
use super::worker::{FsServer, FsWorker};
use super::{CachePolicy, PermissionSemantics, defs, defs::uapi};
use crate::BusWriteAction;
use crate::virtio::InterruptTransport;

// The passthrough backends' default attribute timeout.
const DEFAULT_ATTR_TIMEOUT: Duration = Duration::from_secs(5);
const SYNC_FEATURE: u64 = 1 << uapi::VIRTIO_FS_F_SYNC;

#[derive(Copy, Clone)]
#[repr(C, packed)]
struct VirtioFsConfig {
    tag: [u8; 36],
    num_request_queues: u32,
    notify_buf_size: u32,
    num_sync_queues: u32,
}

impl Default for VirtioFsConfig {
    fn default() -> Self {
        VirtioFsConfig {
            tag: [0; 36],
            num_request_queues: 0,
            notify_buf_size: 0,
            num_sync_queues: 0,
        }
    }
}

unsafe impl ByteValued for VirtioFsConfig {}

struct FsSyncRuntime {
    active: AtomicBool,
    mem: GuestMemoryMmap,
    server: Arc<FsServer>,
    allow_idmap: bool,
    shm_region: Option<DeviceShm>,
    #[cfg(target_os = "macos")]
    map_sender: Option<Sender<WorkerMessage>>,
}

impl FsSyncRuntime {
    fn process_queue(&self, queue: &mut Queue) {
        while let Some(head) = queue.pop(&self.mem) {
            let reader = Reader::new(&self.mem, head.clone())
                .map_err(FsError::QueueReader)
                .unwrap();
            let writer = Writer::new(&self.mem, head.clone())
                .map_err(FsError::QueueWriter)
                .unwrap();

            let len = match self.server.handle_message(
                reader,
                writer,
                self.allow_idmap,
                self.shm_region.as_ref().map(|shm| &shm.region),
                #[cfg(target_os = "macos")]
                &self.map_sender,
            ) {
                Ok(len) => len,
                Err(e) => {
                    error!("error handling message: {e:?}");
                    0
                }
            };

            if let Err(e) = queue.add_used(&self.mem, head.index, len as u32) {
                error!("failed to add used elements to the queue: {e:?}");
            }
        }
    }
}

struct FsSyncQueue {
    // Dispatch must not wait for an executing queue while holding the transport lock.
    ready: bool,
    queue: Mutex<Queue>,
    runtime: Arc<FsSyncRuntime>,
}

impl BusWriteAction for FsSyncQueue {
    fn execute(&self) {
        let mut queue = self.queue.lock().unwrap();
        // A notification may have been selected before reset but not yet executed.
        if !self.runtime.active.load(Ordering::Acquire) {
            return;
        }

        loop {
            queue.disable_notification(&self.runtime.mem).unwrap();
            self.runtime.process_queue(&mut queue);
            if !queue.enable_notification(&self.runtime.mem).unwrap() {
                break;
            }
        }
    }
}

pub struct Fs {
    avail_features: u64,
    acked_features: u64,
    device_state: DeviceState,
    config: VirtioFsConfig,
    queue_configs: Vec<QueueConfig>,
    allow_idmap: bool,
    // Attribute timeout restored when switching back to LinuxComplete.
    cached_attr_timeout: Duration,
    shm_region: Option<DeviceShm>,
    passthrough_cfg: Option<passthrough::Config>,
    read_only: bool,
    virtual_entries: Vec<VirtualDirEntry<'static>>,
    worker_thread: Option<JoinHandle<()>>,
    worker_stopfd: EventFd,
    exit_code: Option<Arc<AtomicI32>>,
    #[cfg(target_os = "macos")]
    map_sender: Option<Sender<WorkerMessage>>,
    sync_queues: Vec<Arc<FsSyncQueue>>,
    sync_runtime: Option<Arc<FsSyncRuntime>>,
}

impl Fs {
    pub fn new(
        fs_id: String,
        semantics: PermissionSemantics,
        shared_dir: Option<PathBuf>,
        read_only: bool,
        virtual_entries: Vec<VirtualDirEntry<'static>>,
    ) -> super::Result<Fs> {
        let avail_features = (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_RING_F_EVENT_IDX);

        let tag = fs_id.into_bytes();
        let mut config = VirtioFsConfig::default();
        config.tag[..tag.len()].copy_from_slice(tag.as_slice());
        config.num_request_queues = 1u32.to_le();

        let fs_cfg = shared_dir.map(|root_dir| passthrough::Config {
            root_dir,
            ..Default::default()
        });

        let allow_idmap = matches!(semantics, PermissionSemantics::LinuxComplete);

        let mut fs = Fs {
            avail_features,
            acked_features: 0,
            device_state: DeviceState::Inactive,
            config,
            queue_configs: vec![QueueConfig::new(defs::QUEUE_SIZE); defs::REQ_INDEX + 1],
            allow_idmap,
            cached_attr_timeout: DEFAULT_ATTR_TIMEOUT,
            shm_region: None,
            passthrough_cfg: fs_cfg,
            read_only,
            virtual_entries,
            worker_thread: None,
            worker_stopfd: EventFd::new(EFD_NONBLOCK).map_err(FsError::EventFd)?,
            exit_code: None,
            #[cfg(target_os = "macos")]
            map_sender: None,
            sync_queues: Vec::new(),
            sync_runtime: None,
        };
        if !fs.set_permission_semantics(semantics) && fs.passthrough_cfg.is_some() {
            return Err(FsError::UnsupportedPermissionSemantics);
        }
        Ok(fs)
    }

    /// Set the synchronous queue count before creating the MMIO transport.
    pub fn set_num_sync_queues(&mut self, count: u32) {
        self.config.num_sync_queues = count.to_le();
        self.queue_configs.resize(
            self.first_sync_queue() + count as usize,
            QueueConfig::new_sync(defs::QUEUE_SIZE, SYNC_FEATURE),
        );
        if count != 0 {
            self.avail_features |= SYNC_FEATURE;
        } else {
            self.avail_features &= !SYNC_FEATURE;
        }
    }

    pub fn id(&self) -> &str {
        defs::FS_DEV_ID
    }

    /// Configure an externally owned SHM window. The caller must keep the
    /// mapping alive while the device and its worker can access it.
    pub fn set_shm_region(&mut self, shm_region: VirtioShmRegion) {
        self.shm_region = Some(shm_region.into());
    }

    pub fn set_shm_mapping(&mut self, mapping: Arc<GuestRegionMmap>) {
        self.shm_region = Some(mapping.into());
    }

    pub fn set_permission_semantics(&mut self, semantics: PermissionSemantics) -> bool {
        if cfg!(target_os = "linux") && matches!(semantics, PermissionSemantics::LinuxSimplified) {
            return false;
        }
        if cfg!(not(any(target_os = "macos", target_os = "linux")))
            && matches!(semantics, PermissionSemantics::LinuxSimplifiedFixedOwner)
        {
            return false;
        }
        let Some(cfg) = self.passthrough_cfg.as_mut() else {
            return false;
        };
        let complete = matches!(semantics, PermissionSemantics::LinuxComplete);
        cfg.semantics = semantics;
        // Requester ownership is context-dependent, so attributes cannot be cached.
        cfg.attr_timeout = if matches!(semantics, PermissionSemantics::LinuxSimplified) {
            Duration::ZERO
        } else {
            self.cached_attr_timeout
        };
        cfg.xattr = complete;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            cfg.fixed_owner = None;
        }
        self.allow_idmap = complete;
        true
    }

    /// Sets the owner that `LinuxSimplifiedFixedOwner` reports; fails in any other mode.
    pub fn set_fixed_owner(&mut self, uid: u32, gid: u32) -> bool {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(cfg) = self.passthrough_cfg.as_mut()
            && matches!(
                cfg.semantics,
                PermissionSemantics::LinuxSimplifiedFixedOwner
            )
        {
            cfg.fixed_owner = Some((uid, gid));
            return true;
        }
        let _ = (uid, gid);
        false
    }

    /// Whether the device is in `LinuxSimplifiedFixedOwner` mode with no owner set.
    pub fn lacks_fixed_owner(&self) -> bool {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(cfg) = self.passthrough_cfg.as_ref() {
            return matches!(
                cfg.semantics,
                PermissionSemantics::LinuxSimplifiedFixedOwner
            ) && cfg.fixed_owner.is_none();
        }
        false
    }

    pub fn set_cache_policy(&mut self, policy: CachePolicy) -> bool {
        let Some(cfg) = self.passthrough_cfg.as_mut() else {
            return false;
        };
        cfg.cache_policy = policy;
        true
    }

    pub fn set_cache_timeouts(&mut self, entry_timeout: Duration, attr_timeout: Duration) -> bool {
        let Some(cfg) = self.passthrough_cfg.as_mut() else {
            return false;
        };
        cfg.entry_timeout = entry_timeout;
        self.cached_attr_timeout = attr_timeout;
        // Requester ownership is context-dependent, so attributes stay uncached.
        if !matches!(cfg.semantics, PermissionSemantics::LinuxSimplified) {
            cfg.attr_timeout = attr_timeout;
        }
        true
    }

    pub fn set_export_table(&mut self, export_table: ExportTable) -> Option<u64> {
        static FS_UNIQUE_ID: AtomicU64 = AtomicU64::new(0);

        let cfg = self.passthrough_cfg.as_mut()?;
        cfg.export_fsid = FS_UNIQUE_ID.fetch_add(1, Ordering::Relaxed);
        cfg.export_table = Some(export_table);

        Some(cfg.export_fsid)
    }

    pub fn add_virtual_entry(&mut self, entry: VirtualDirEntry<'static>) {
        self.virtual_entries.push(entry);
    }

    pub fn set_exit_code(&mut self, exit_code: Arc<AtomicI32>) {
        self.exit_code = Some(exit_code);
    }

    #[cfg(target_os = "macos")]
    pub fn set_map_sender(&mut self, map_sender: Sender<WorkerMessage>) {
        self.map_sender = Some(map_sender);
    }

    fn first_sync_queue(&self) -> usize {
        defs::REQ_INDEX + u32::from_le(self.config.num_request_queues) as usize
    }

    fn sync_enabled(&self) -> bool {
        self.acked_features & SYNC_FEATURE != 0
    }

    fn config_bytes(&self) -> &[u8] {
        let config = self.config.as_slice();
        if self.avail_features & SYNC_FEATURE != 0 {
            config
        } else {
            &config[..offset_of!(VirtioFsConfig, notify_buf_size)]
        }
    }
}

impl VirtioDevice for Fs {
    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features
    }

    fn device_type(&self) -> u32 {
        uapi::VIRTIO_ID_FS
    }

    fn device_name(&self) -> &str {
        "fs"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &self.queue_configs
    }

    fn config_len(&self) -> Option<u32> {
        Some(self.config_bytes().len() as u32)
    }

    fn read_config(&self, offset: u64, mut data: &mut [u8]) {
        let config_slice = self.config_bytes();
        let config_len = config_slice.len() as u64;
        if offset >= config_len {
            error!("Failed to read config space");
            return;
        }
        if let Some(end) = offset.checked_add(data.len() as u64) {
            // This write can't fail, offset and end are checked against config_len.
            data.write_all(&config_slice[offset as usize..cmp::min(end, config_len) as usize])
                .unwrap();
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        warn!(
            "fs: guest driver attempted to write device config (offset={:x}, len={:x})",
            offset,
            data.len()
        );
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        if self.worker_thread.is_some() {
            panic!("virtio_fs: worker thread already exists");
        }

        let mut queues = queues;
        let sync_queues = queues.split_off(self.first_sync_queue());

        // Extract queues and eventfds from DeviceQueues.
        let mut worker_queues = Vec::with_capacity(queues.len());
        let mut queue_evts = Vec::with_capacity(queues.len());
        for dq in queues {
            worker_queues.push(dq.queue);
            queue_evts.push(dq.event);
        }

        let inode_alloc = Arc::new(InodeAllocator::new());
        let virtual_entries = self.virtual_entries.clone();
        let server = match &self.passthrough_cfg {
            Some(cfg) if self.read_only => {
                let inner =
                    PassthroughFsRo::new(cfg.clone(), inode_alloc.clone()).map_err(|e| {
                        error!("virtio_fs: failed to create passthrough fs: {e}");
                        ActivateError::BadActivate
                    })?;
                FsServer::ReadOnly(Server::new(AugmentFs::new(
                    inner,
                    &inode_alloc,
                    virtual_entries,
                    self.exit_code.clone(),
                )))
            }
            Some(cfg) => {
                let inner = PassthroughFs::new(cfg.clone(), inode_alloc.clone()).map_err(|e| {
                    error!("virtio_fs: failed to create passthrough fs: {e}");
                    ActivateError::BadActivate
                })?;
                FsServer::ReadWrite(Server::new(AugmentFs::new(
                    inner,
                    &inode_alloc,
                    virtual_entries,
                    self.exit_code.clone(),
                )))
            }
            None => FsServer::Null(Server::new(AugmentFs::new(
                NullFs,
                &inode_alloc,
                virtual_entries,
                self.exit_code.clone(),
            ))),
        };
        let server = Arc::new(server);
        if self.sync_enabled() {
            let runtime = Arc::new(FsSyncRuntime {
                active: AtomicBool::new(true),
                mem: mem.clone(),
                server: server.clone(),
                allow_idmap: self.allow_idmap,
                shm_region: self.shm_region.clone(),
                #[cfg(target_os = "macos")]
                map_sender: self.map_sender.clone(),
            });
            self.sync_queues = sync_queues
                .into_iter()
                .map(|dq| {
                    Arc::new(FsSyncQueue {
                        ready: dq.queue.ready,
                        queue: Mutex::new(dq.queue),
                        runtime: runtime.clone(),
                    })
                })
                .collect();
            self.sync_runtime = Some(runtime);
        }

        let worker = FsWorker::new(
            worker_queues,
            queue_evts,
            interrupt.clone(),
            mem.clone(),
            self.allow_idmap,
            self.shm_region.clone(),
            server,
            self.worker_stopfd.try_clone().unwrap(),
            #[cfg(target_os = "macos")]
            self.map_sender.clone(),
        );
        self.worker_thread = Some(worker.run());

        self.device_state = DeviceState::Activated(mem, interrupt);
        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn shm_region(&self) -> Option<&VirtioShmRegion> {
        self.shm_region.as_ref().map(|shm| &shm.region)
    }

    fn reset(&mut self) -> bool {
        if let Some(runtime) = &self.sync_runtime {
            runtime.active.store(false, Ordering::Release);
        }
        // Stop admission on every queue before waiting for in-flight handlers.
        for queue in &self.sync_queues {
            drop(queue.queue.lock().unwrap());
        }
        if let Some(worker) = self.worker_thread.take() {
            let _ = self.worker_stopfd.write(1);
            if let Err(e) = worker.join() {
                error!("error waiting for worker thread: {e:?}");
            }
        }
        self.sync_queues.clear();
        self.sync_runtime = None;
        self.acked_features = 0;
        self.device_state = DeviceState::Inactive;
        true
    }

    fn sync_queue(&self, queue_idx: u32) -> Option<Arc<dyn BusWriteAction>> {
        if !self.sync_enabled() || !self.is_activated() {
            return None;
        }
        let index = (queue_idx as usize).checked_sub(self.first_sync_queue())?;
        let queue = self.sync_queues.get(index)?;
        if !queue.ready {
            return None;
        }
        Some(queue.clone())
    }
}

#[cfg(test)]
#[path = "device_tests.rs"]
mod sync_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn filesystem(shared_dir: Option<PathBuf>) -> Fs {
        Fs::new(
            "shared".to_owned(),
            PermissionSemantics::LinuxComplete,
            shared_dir,
            false,
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn permission_changes_update_ownership_caching_and_idmap_support() {
        let mut fs = filesystem(Some("/".into()));
        for semantics in [
            PermissionSemantics::LinuxSimplified,
            PermissionSemantics::LinuxComplete,
        ] {
            assert!(fs.set_permission_semantics(semantics));
            let cfg = fs.passthrough_cfg.as_ref().unwrap();
            if matches!(semantics, PermissionSemantics::LinuxComplete) {
                assert!(matches!(cfg.semantics, PermissionSemantics::LinuxComplete));
                assert_eq!(cfg.attr_timeout, Duration::from_secs(5));
                assert!(cfg.xattr);
                assert!(fs.allow_idmap);
            } else {
                assert!(matches!(
                    cfg.semantics,
                    PermissionSemantics::LinuxSimplified
                ));
                assert_eq!(cfg.attr_timeout, Duration::ZERO);
                assert!(!cfg.xattr);
                assert!(!fs.allow_idmap);
            }
        }
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn fixed_owner_semantics_keep_attributes_cacheable() {
        let mut fs = filesystem(Some("/".into()));
        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxSimplifiedFixedOwner));
        assert!(fs.lacks_fixed_owner());
        assert!(fs.set_fixed_owner(1234, 5678));
        assert!(!fs.lacks_fixed_owner());
        let cfg = fs.passthrough_cfg.as_ref().unwrap();
        assert_eq!(cfg.fixed_owner, Some((1234, 5678)));
        assert_eq!(cfg.attr_timeout, Duration::from_secs(5));
        assert!(!cfg.xattr);
        assert!(!fs.allow_idmap);
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn fixed_owner_is_rejected_in_other_semantics() {
        let mut fs = filesystem(Some("/".into()));
        let other_semantics: &[PermissionSemantics] = if cfg!(target_os = "linux") {
            &[PermissionSemantics::LinuxComplete]
        } else {
            &[
                PermissionSemantics::LinuxComplete,
                PermissionSemantics::LinuxSimplified,
            ]
        };
        for &semantics in other_semantics {
            assert!(fs.set_permission_semantics(semantics));
            assert!(!fs.set_fixed_owner(1234, 5678));
            assert!(!fs.lacks_fixed_owner());
            assert_eq!(fs.passthrough_cfg.as_ref().unwrap().fixed_owner, None);
        }
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn changing_semantics_clears_the_fixed_owner() {
        let mut fs = filesystem(Some("/".into()));
        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxSimplifiedFixedOwner));
        assert!(fs.set_fixed_owner(1234, 5678));
        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxComplete));
        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxSimplifiedFixedOwner));
        assert!(fs.lacks_fixed_owner());
    }

    #[test]
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn fixed_owner_semantics_are_rejected_off_macos_and_linux() {
        let mut fs = filesystem(Some("/".into()));
        assert!(!fs.set_permission_semantics(PermissionSemantics::LinuxSimplifiedFixedOwner));
        assert!(!fs.set_fixed_owner(1234, 5678));
        assert!(!fs.lacks_fixed_owner());
    }

    #[test]
    fn null_filesystems_reject_permission_changes() {
        let mut fs = filesystem(None);
        assert!(!fs.set_permission_semantics(PermissionSemantics::LinuxSimplified));
        assert!(fs.allow_idmap);
        assert!(fs.passthrough_cfg.is_none());
    }

    #[test]
    fn cache_policy_changes_preserve_permission_options() {
        let mut fs = filesystem(Some("/".into()));
        assert_eq!(
            fs.passthrough_cfg.as_ref().unwrap().cache_policy,
            CachePolicy::Auto
        );
        let attr_timeout = Duration::from_millis(123);
        fs.passthrough_cfg.as_mut().unwrap().attr_timeout = attr_timeout;

        for policy in [
            CachePolicy::Never,
            CachePolicy::Always,
            CachePolicy::KeepUnchanged,
            CachePolicy::Auto,
        ] {
            assert!(fs.set_cache_policy(policy));
            let cfg = fs.passthrough_cfg.as_ref().unwrap();
            assert_eq!(cfg.cache_policy, policy);
            assert!(matches!(cfg.semantics, PermissionSemantics::LinuxComplete));
            assert_eq!(cfg.attr_timeout, attr_timeout);
            assert!(cfg.xattr);
            assert!(fs.allow_idmap);
        }
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn permission_changes_preserve_cache_policy() {
        let mut fs = filesystem(Some("/".into()));
        assert!(fs.set_cache_policy(CachePolicy::Always));

        for semantics in [
            PermissionSemantics::LinuxSimplified,
            PermissionSemantics::LinuxComplete,
        ] {
            assert!(fs.set_permission_semantics(semantics));
            assert_eq!(
                fs.passthrough_cfg.as_ref().unwrap().cache_policy,
                CachePolicy::Always
            );
        }
    }

    #[test]
    fn cache_timeouts_apply_and_survive_permission_changes() {
        let mut fs = filesystem(Some("/".into()));
        let entry_timeout = Duration::from_millis(250);
        let attr_timeout = Duration::ZERO;
        assert!(fs.set_cache_timeouts(entry_timeout, attr_timeout));
        let cfg = fs.passthrough_cfg.as_ref().unwrap();
        assert_eq!(cfg.entry_timeout, entry_timeout);
        assert_eq!(cfg.attr_timeout, attr_timeout);
        assert_eq!(cfg.cache_policy, CachePolicy::Auto);

        assert!(fs.set_cache_policy(CachePolicy::Never));
        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxComplete));
        let cfg = fs.passthrough_cfg.as_ref().unwrap();
        assert_eq!(cfg.entry_timeout, entry_timeout);
        assert_eq!(cfg.attr_timeout, attr_timeout);
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn simplified_semantics_keep_attributes_uncached() {
        let mut fs = filesystem(Some("/".into()));
        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxSimplified));
        let attr_timeout = Duration::from_millis(123);
        assert!(fs.set_cache_timeouts(Duration::from_secs(1), attr_timeout));
        assert_eq!(
            fs.passthrough_cfg.as_ref().unwrap().attr_timeout,
            Duration::ZERO
        );

        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxComplete));
        assert_eq!(
            fs.passthrough_cfg.as_ref().unwrap().attr_timeout,
            attr_timeout
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn fixed_owner_semantics_use_the_cache_timeouts() {
        let mut fs = filesystem(Some("/".into()));
        let attr_timeout = Duration::from_millis(123);
        assert!(fs.set_cache_timeouts(Duration::from_secs(1), attr_timeout));
        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxSimplifiedFixedOwner));
        assert_eq!(
            fs.passthrough_cfg.as_ref().unwrap().attr_timeout,
            attr_timeout
        );
    }

    #[test]
    fn null_filesystems_reject_cache_timeouts() {
        let mut fs = filesystem(None);
        assert!(!fs.set_cache_timeouts(Duration::ZERO, Duration::ZERO));
        assert!(fs.passthrough_cfg.is_none());
    }

    #[test]
    fn null_filesystems_reject_cache_policy_changes() {
        let mut fs = filesystem(None);
        for policy in [CachePolicy::Never, CachePolicy::Auto, CachePolicy::Always] {
            assert!(!fs.set_cache_policy(policy));
        }
        assert!(fs.allow_idmap);
        assert!(fs.passthrough_cfg.is_none());
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn constructors_apply_the_selected_permission_semantics() {
        let fs = Fs::new(
            "shared".to_owned(),
            PermissionSemantics::LinuxSimplified,
            Some("/".into()),
            false,
            Vec::new(),
        )
        .unwrap();
        let cfg = fs.passthrough_cfg.as_ref().unwrap();
        assert!(matches!(
            cfg.semantics,
            PermissionSemantics::LinuxSimplified
        ));
        assert_eq!(cfg.attr_timeout, Duration::ZERO);
        assert!(!cfg.xattr);
        assert!(!fs.allow_idmap);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn unsupported_permission_changes_preserve_configuration() {
        let mut fs = filesystem(Some("/".into()));
        let attr_timeout = Duration::from_millis(123);
        fs.passthrough_cfg.as_mut().unwrap().attr_timeout = attr_timeout;

        assert!(!fs.set_permission_semantics(PermissionSemantics::LinuxSimplified));

        let cfg = fs.passthrough_cfg.as_ref().unwrap();
        assert!(matches!(cfg.semantics, PermissionSemantics::LinuxComplete));
        assert_eq!(cfg.attr_timeout, attr_timeout);
        assert!(cfg.xattr);
        assert!(fs.allow_idmap);
        assert!(fs.set_permission_semantics(PermissionSemantics::LinuxComplete));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn constructors_reject_unsupported_permission_semantics() {
        let result = Fs::new(
            "shared".to_owned(),
            PermissionSemantics::LinuxSimplified,
            Some("/".into()),
            false,
            Vec::new(),
        );

        assert!(matches!(
            result,
            Err(FsError::UnsupportedPermissionSemantics)
        ));
    }
}
