use std::collections::HashMap;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use std::ffi::CString;
use std::io::IsTerminal;
use std::marker::PhantomData;
#[cfg(feature = "blk")]
use std::num::NonZeroUsize;
#[cfg(all(any(feature = "net", feature = "gpu"), not(target_os = "windows")))]
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
#[cfg(not(target_os = "windows"))]
use std::os::fd::{AsRawFd, BorrowedFd};
#[cfg(all(feature = "net", target_os = "windows"))]
use std::os::windows::io::OwnedSocket;
#[cfg(target_os = "windows")]
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, Mutex};

use crate::vmm::Vmm;
#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "windows")
))]
use crate::vmm::builder::attach_pci_device;
use crate::vmm::builder::{attach_mmio_device, setup_terminal_raw_mode};
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
use devices::display::MAX_DISPLAYS;
#[cfg(any(feature = "gpu", all(feature = "vhost-user", target_os = "linux")))]
use devices::display::NoopDisplayBackend;
use devices::legacy::IrqChip;
#[cfg(all(feature = "gpu", target_os = "linux"))]
use devices::virtio::CrossDomainChannel;
#[cfg(not(feature = "tee"))]
use devices::virtio::balloon::FreePageReportingMode;
#[cfg(feature = "blk")]
use devices::virtio::block::{DiskFormat, SyncMode};
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use devices::virtio::fs::virtual_entry::{VirtualDirEntry, VirtualEntry, VirtualEntryContent};
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub use devices::virtio::fs::{CachePolicy, PermissionSemantics};
#[cfg(feature = "gpu")]
use devices::virtio::gpu::GpuBackendConfig;
#[cfg(all(feature = "gpu", target_os = "linux"))]
use devices::virtio::gpu::GpuError;
use devices::virtio::{PortDescription, VirtioDevice, VirtioShmRegion, VmmExitObserver, port_io};
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
use krun_display::DisplayBackend;
#[cfg(feature = "gpu")]
use krun_display::DisplayFeatures;
#[cfg(all(unix, feature = "input"))]
use krun_input::InputBackend;
use polly::event_manager::{EventManager, Subscriber};
use vm_memory::GuestMemoryMmap;
#[cfg(any(feature = "gpu", not(any(feature = "tee", feature = "aws-nitro"))))]
use vm_memory::GuestRegionMmap;

use super::error::ConfigurationError;
use super::export_bitflags;

/// Maps the failure of an operating system call to a [`ConfigurationError`] that says
/// what libkrun was trying to do.
fn os_error<E: std::fmt::Display>(action: &'static str) -> impl FnOnce(E) -> ConfigurationError {
    move |e| ConfigurationError::Internal(format!("cannot {action}: {e}").into())
}

/// Requirements a device declares before the VM's memory and legacy devices are configured.
/// `#[non_exhaustive]` allows adding new fields in minor releases.
#[derive(Default)]
#[non_exhaustive]
pub struct DeviceRequirements {
    /// Size of shared memory (DAX) window needed, if any.
    pub shm_size: Option<usize>,
    // TODO: unify fs and gpu shm into a single SHM abstraction
    /// GPU shared memory size, if this is a GPU device.
    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    pub gpu_shm: Option<usize>,
    /// Whether this device needs process-shareable memory (vhost-user).
    pub process_shareable_memory: bool,
    /// Supplies the guest RTC, suppressing any legacy or implicit RTC.
    pub replaces_legacy_rtc: bool,
    /// Set by a device that replaces ranges of guest RAM with fresh memory to give it back to
    /// the host: the size of the blocks that it replaces. On macOS, that only frees the memory
    /// if RAM is mapped in blocks of that size, which the VMM then does. If devices ask for
    /// several sizes, the VMM uses the smallest.
    #[cfg(target_os = "macos")]
    pub guest_ram_block_size: Option<u64>,
}

/// Context provided to devices during attachment.
///
/// This struct wraps internal VMM state and exposes a stable set of capability
/// methods. Adding new methods is a non-breaking (semver-minor) change.
/// Devices call these methods in their [`AttachDevice::attach`] implementation
/// instead of interacting with VMM internals directly.
///
/// `'ctx` borrows the VMM for one attach call. The context is invariant in
/// `'vmm` so a device attached through it cannot borrow resources that live
/// only for the duration of that call.
#[allow(clippy::type_complexity)]
pub struct AttachContext<'ctx, 'vmm> {
    _runtime: PhantomData<fn(&'vmm ()) -> &'vmm ()>,
    vmm: &'ctx mut Vmm,
    event_manager: &'ctx mut EventManager,
    intc: IrqChip,
    device_index: usize,
    #[cfg_attr(any(feature = "tee", feature = "aws-nitro"), allow(dead_code))]
    num_sync_queues: u32,
    register_fn: Box<
        dyn Fn(&mut Vmm, IrqChip, Arc<Mutex<dyn VirtioDevice>>) -> Result<(), ConfigurationError>
            + 'ctx,
    >,
    #[cfg(target_os = "macos")]
    map_sender: Option<crossbeam_channel::Sender<utils::worker_message::WorkerMessage>>,
}

impl<'ctx, 'vmm> AttachContext<'ctx, 'vmm> {
    pub(crate) fn new_mmio(
        vmm: &'ctx mut Vmm,
        event_manager: &'ctx mut EventManager,
        intc: IrqChip,
        device_index: usize,
        vcpu_count: u8,
        #[cfg(target_os = "macos")] map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Self {
        Self {
            _runtime: PhantomData,
            vmm,
            event_manager,
            intc,
            device_index,
            num_sync_queues: u32::from(vcpu_count),
            register_fn: Box::new(|vmm, intc, device| {
                attach_mmio_device(vmm, intc, device).map_err(|e| {
                    ConfigurationError::Internal(
                        format!("cannot register the device on the MMIO bus: {e}").into(),
                    )
                })?;
                Ok(())
            }),
            #[cfg(target_os = "macos")]
            map_sender,
        }
    }

    #[cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    ))]
    pub(crate) fn new_pci(
        vmm: &'ctx mut Vmm,
        event_manager: &'ctx mut EventManager,
        intc: IrqChip,
        device_index: usize,
    ) -> Self {
        Self {
            _runtime: PhantomData,
            vmm,
            event_manager,
            intc,
            device_index,
            // PCI notifications do not have an inline queue dispatch path.
            num_sync_queues: 0,
            register_fn: Box::new(|vmm, intc, device| {
                attach_pci_device(vmm, intc, device).map_err(|e| {
                    ConfigurationError::Internal(
                        format!("cannot register the device on the PCI bus: {e}").into(),
                    )
                })?;
                Ok(())
            }),
            #[cfg(target_os = "macos")]
            map_sender: None,
        }
    }

    /// Register a virtio device on the transport bus.
    ///
    /// The actual transport (MMIO or PCI) is determined by which
    /// [`DeviceManager`] the device was added to.
    pub fn register(
        &mut self,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<(), ConfigurationError> {
        (self.register_fn)(self.vmm, self.intc.clone(), device)
    }

    /// Subscribe a device to the event loop for epoll-based I/O.
    pub fn subscribe_events(
        &mut self,
        subscriber: Arc<Mutex<dyn Subscriber>>,
    ) -> Result<(), ConfigurationError> {
        self.event_manager.add_subscriber(subscriber).map_err(|e| {
            ConfigurationError::Internal(
                format!("cannot add the device to the event loop: {e:?}").into(),
            )
        })
    }

    /// Register a cleanup callback invoked on VM shutdown.
    pub fn push_exit_observer(&mut self, observer: Arc<Mutex<dyn VmmExitObserver>>) {
        self.vmm.exit_observers.push(observer);
    }

    /// The VM's exit code. Devices (e.g. virtiofs) can write to this
    /// to communicate an exit code to the host.
    pub fn exit_code(&self) -> &Arc<AtomicI32> {
        &self.vmm.exit_code
    }

    /// The VM's guest memory map.
    pub fn guest_memory(&self) -> &GuestMemoryMmap {
        &self.vmm.guest_memory
    }

    /// The resolved SHM region for the current device index, if one was
    /// allocated based on [`DeviceRequirements::shm_size`].
    /// Use [`Self::shm_mapping`] to retain the backing in a worker.
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    pub fn resolved_shm_region(&self) -> Option<ResolvedShmRegion> {
        self.shm_mapping().map(|region| region.as_ref().into())
    }

    /// The backing for this device's SHM window. A worker can retain a clone
    /// for as long as it uses the host address.
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    pub fn shm_mapping(&self) -> Option<&Arc<GuestRegionMmap>> {
        self.vmm.shm_manager.fs_region(self.device_index)
    }

    /// The resolved GPU SHM region, if GPU or vhost-user is enabled and a region was allocated.
    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    pub fn resolved_gpu_shm_region(&self) -> Option<ResolvedShmRegion> {
        self.gpu_shm_mapping().map(|region| region.as_ref().into())
    }

    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    pub fn gpu_shm_mapping(&self) -> Option<&Arc<GuestRegionMmap>> {
        self.vmm.shm_manager.gpu_region()
    }

    /// The index of the current device within its device manager.
    pub fn device_index(&self) -> usize {
        self.device_index
    }

    /// Register a SIGWINCH signal handler that writes to the given fd.
    /// Typically used by the console device.
    #[cfg(target_os = "linux")]
    pub fn register_sigwinch(&mut self, fd: RawFd) -> Result<(), ConfigurationError> {
        crate::vmm::signal_handler::register_sigwinch_handler(fd)
            .map_err(os_error("register the SIGWINCH handler"))
    }

    /// Set up terminal raw mode for the given fd, registering a cleanup
    /// observer to restore the terminal on VM shutdown.
    #[cfg(not(target_os = "windows"))]
    pub fn setup_terminal_raw_mode(&mut self, fd: BorrowedFd<'_>) {
        setup_terminal_raw_mode(self.vmm, Some(fd), false);
    }

    #[cfg(windows)]
    pub fn setup_terminal_raw_mode(&mut self, handle: BorrowedHandle<'_>) {
        setup_terminal_raw_mode(self.vmm, Some(handle), false, true);
    }

    /// Get the macOS memory mapping channel sender, if available.
    /// Used by GPU and Fs devices for DAX memory mapping on macOS.
    #[cfg(target_os = "macos")]
    pub fn map_sender(
        &self,
    ) -> Option<crossbeam_channel::Sender<utils::worker_message::WorkerMessage>> {
        self.map_sender.clone()
    }

    /// The size of the blocks that the VMM mapped guest RAM in, which it does for a device that
    /// declares [`DeviceRequirements::guest_ram_block_size`]. It can fail to, in which case
    /// this is `None`, the VM still starts, and the device must not replace guest RAM.
    #[cfg(target_os = "macos")]
    pub fn guest_ram_block_size(&self) -> Option<u64> {
        self.vmm.ram_block_size
    }

    /// Append a string to the kernel command line.
    /// Used by devices that need to pass parameters to the guest kernel
    /// (e.g., vsock TSI flags).
    pub fn append_kernel_cmdline(&mut self, s: &str) {
        self.vmm
            .kernel_cmdline
            .insert_str(s)
            .unwrap_or_else(|e| log::error!("failed to append '{s}' to cmdline: {e}"));
    }
}

/// A resolved shared memory region with both host and guest addresses.
///
/// The VMM owns the backing mapping. This value contains only the address and
/// size information for the window.
pub struct ResolvedShmRegion {
    /// Host virtual address of the start of the SHM region.
    pub host_addr: u64,
    /// Guest physical address of the start of the SHM region.
    pub guest_addr: u64,
    /// Size of the SHM region in bytes.
    pub size: usize,
}

#[cfg(any(feature = "gpu", not(any(feature = "tee", feature = "aws-nitro"))))]
impl From<&GuestRegionMmap> for ResolvedShmRegion {
    fn from(region: &GuestRegionMmap) -> Self {
        let region = VirtioShmRegion::from(region);
        Self {
            host_addr: region.host_addr,
            guest_addr: region.guest_addr,
            size: region.size,
        }
    }
}

impl From<ResolvedShmRegion> for VirtioShmRegion {
    fn from(r: ResolvedShmRegion) -> Self {
        VirtioShmRegion {
            host_addr: r.host_addr,
            guest_addr: r.guest_addr,
            size: r.size,
        }
    }
}

/// Trait implemented by devices that can be attached to a VM.
///
/// Only libkrun's built-in devices can implement this sealed trait. We may
/// open it to custom devices once the requirements for safely registering
/// devices and managing their resources are better understood.
///
/// ```compile_fail,E0277
/// use krun::AttachDevice;
///
/// struct CustomDevice;
///
/// impl<'vmm> AttachDevice<'vmm> for CustomDevice {}
/// ```
#[cfg_attr(feature = "ffi", ffier::export(no_vtable))]
pub trait AttachDevice<'vmm>: sealed::Device + Send + 'vmm {
    /// Declare requirements before guest memory is created.
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements::default()
    }

    /// Attach this device to the VM.
    ///
    /// The device should:
    /// 1. Perform any device-specific setup using `ctx` methods
    /// 2. Call [`ctx.register()`](AttachContext::register) to register on the transport bus
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext<'_, 'vmm>)
    -> Result<(), ConfigurationError>;
}

mod sealed {
    use super::{ConfigurationError, DeviceRequirements, EventManager, IrqChip, Vmm};

    pub trait Device {}

    pub trait Sealed {
        /// Collect requirements from all devices (called before guest memory creation).
        fn requirements(&self) -> Vec<DeviceRequirements>;

        /// Whether this manager registers devices on the PCI bus.
        fn uses_pci(&self) -> bool {
            false
        }

        /// Attach all devices using the given VMM context.
        fn attach_all(
            self: Box<Self>,
            vmm: &mut Vmm,
            event_manager: &mut EventManager,
            intc: IrqChip,
            vcpu_count: u8,
            #[cfg(target_os = "macos")] map_sender: Option<
                crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
            >,
        ) -> Result<(), ConfigurationError>;
    }
}

/// A device manager that owns a set of devices and knows how to attach them
/// to a VM using a specific transport (MMIO or PCI).
///
/// This trait is sealed — only libkrun-provided managers can implement it.
/// The seal may be lifted in a future major version.
#[cfg_attr(feature = "ffi", ffier::export(no_vtable))]
pub trait DeviceManager<'vmm>: sealed::Sealed + Send + 'vmm {
    /// Add a device to this manager, preserving the order devices are added.
    #[cfg_attr(feature = "ffi", ffier(index = 0))]
    fn add(&mut self, device: impl AttachDevice<'vmm>)
    where
        Self: Sized;
}

/// Device manager using the virtio-mmio transport.
///
/// Devices added to this manager will be registered on the MMIO bus
/// during VM construction.
#[derive(Default)]
pub struct MmioDeviceManager<'vmm> {
    devices: Vec<Box<dyn AttachDevice<'vmm> + 'vmm>>,
}

/// Device manager using the modern virtio-pci transport.
///
/// Available on x86_64 Linux and Windows hosts. The VM must enable ACPI with
/// [`VmmBuilder::acpi`](crate::api::vmm_builder::VmmBuilder::acpi).
#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "windows")
))]
#[derive(Default)]
pub struct PciDeviceManager<'vmm> {
    devices: Vec<Box<dyn AttachDevice<'vmm> + 'vmm>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, invariant('vmm)))]
impl<'vmm> MmioDeviceManager<'vmm> {
    /// Create an empty device manager.
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'vmm> DeviceManager<'vmm> for MmioDeviceManager<'vmm> {
    fn add(&mut self, device: impl AttachDevice<'vmm>) {
        self.devices.push(Box::new(device));
    }
}

impl sealed::Sealed for MmioDeviceManager<'_> {
    fn requirements(&self) -> Vec<DeviceRequirements> {
        self.devices.iter().map(|d| d.requirements()).collect()
    }

    fn attach_all(
        self: Box<Self>,
        vmm: &mut Vmm,
        event_manager: &mut EventManager,
        intc: IrqChip,
        vcpu_count: u8,
        #[cfg(target_os = "macos")] map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Result<(), ConfigurationError> {
        for (i, device) in self.devices.into_iter().enumerate() {
            let mut ctx = AttachContext::new_mmio(
                vmm,
                event_manager,
                intc.clone(),
                i,
                vcpu_count,
                #[cfg(target_os = "macos")]
                map_sender.clone(),
            );
            device.attach(&mut ctx)?;
        }
        Ok(())
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(
        send,
        invariant('vmm),
        cfg = "all(target_arch = \"x86_64\", any(target_os = \"linux\", target_os = \"windows\"))"
    )
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    ))
)]
impl<'vmm> PciDeviceManager<'vmm> {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(
        cfg = "all(target_arch = \"x86_64\", any(target_os = \"linux\", target_os = \"windows\"))"
    )
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "windows")
    ))
)]
impl<'vmm> DeviceManager<'vmm> for PciDeviceManager<'vmm> {
    fn add(&mut self, device: impl AttachDevice<'vmm>) {
        self.devices.push(Box::new(device));
    }
}

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "windows")
))]
impl sealed::Sealed for PciDeviceManager<'_> {
    fn requirements(&self) -> Vec<DeviceRequirements> {
        self.devices
            .iter()
            .map(|device| device.requirements())
            .collect()
    }

    fn uses_pci(&self) -> bool {
        true
    }

    fn attach_all(
        self: Box<Self>,
        vmm: &mut Vmm,
        event_manager: &mut EventManager,
        intc: IrqChip,
        _vcpu_count: u8,
        #[cfg(target_os = "macos")] _map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Result<(), ConfigurationError> {
        for (index, device) in self.devices.into_iter().enumerate() {
            let mut ctx = AttachContext::new_pci(vmm, event_manager, intc.clone(), index);
            device.attach(&mut ctx)?;
        }
        Ok(())
    }
}

/// A set of virtual filesystem entries to overlay on a virtiofs device.
///
/// Entries are synthetic files/directories that exist only in memory,
/// overlaid on top of the real (or null) host filesystem. They are
/// visible to the guest but do not exist on the host.
///
/// The VM borrows the bytes without copying them.
///
/// An overlay can borrow data for the VM's lifetime.
///
/// ```
/// # use krun::{ConfigurationError, DeviceManager, FsDevice, FsOverlay, MmioDeviceManager};
/// fn add_file<'vmm>(
///     devices: &mut MmioDeviceManager<'vmm>,
///     data: &'vmm [u8],
/// ) -> Result<(), ConfigurationError> {
///     let mut overlay = FsOverlay::new();
///     overlay.add_file(b"data", data, 0o644, false)?;
///     let mut fs = FsDevice::new_null("share")?;
///     fs.set_overlay(overlay);
///     devices.add(fs);
///     Ok(())
/// }
/// ```
///
/// A buffer local to the function would be dropped before the VM uses it.
///
/// ```compile_fail,E0597
/// # use krun::{ConfigurationError, DeviceManager, FsDevice, FsOverlay, MmioDeviceManager};
/// fn add_file<'vmm>(devices: &mut MmioDeviceManager<'vmm>) -> Result<(), ConfigurationError> {
///     let data = vec![1; 100];
///     let mut overlay = FsOverlay::new();
///     overlay.add_file(b"data", &data, 0o644, false)?;
///     let mut fs = FsDevice::new_null("share")?;
///     fs.set_overlay(overlay);
///     devices.add(fs);
///     Ok(())
/// }
/// ```
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
#[derive(Default)]
pub struct FsOverlay<'vmm> {
    entries: Vec<VirtualDirEntry<'vmm>>,
    exit_code_ioctl: bool,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(
        covariant('vmm),
        cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))"
    )
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'vmm> FsOverlay<'vmm> {
    /// Create a new empty overlay.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a virtual directory entry.
    ///
    /// `path` may contain `/` separators for nested entries (e.g. `"etc/nested"`).
    /// Intermediate directories must already exist in the overlay.
    pub fn add_dir(&mut self, path: &[u8], mode: u32) -> Result<(), ConfigurationError> {
        let entry = VirtualEntry {
            mode,
            one_shot: false,
            content: VirtualEntryContent::Dir {
                children: Vec::new(),
            },
        };
        self.add_at_path(path, entry)
    }

    /// Add a virtual file entry.
    ///
    /// `path` may contain `/` separators for nested entries (e.g. `"etc/nested/file.txt"`).
    /// Intermediate directories must already exist in the overlay.
    pub fn add_file(
        &mut self,
        path: &[u8],
        data: &'vmm [u8],
        mode: u32,
        one_shot: bool,
    ) -> Result<(), ConfigurationError> {
        let entry = VirtualEntry {
            mode,
            one_shot,
            content: VirtualEntryContent::File { data },
        };
        self.add_at_path(path, entry)
    }

    /// Enable or disable the virtiofs exit-code ioctl (`0x7602`) on this overlay.
    ///
    /// Disabled by default. When enabled, the ioctl reports the VM's exit status
    /// from the mount's root directory (`/`). It accepts guest UID 0, or guest
    /// PID 1 when FUSE omits the UID because idmapped mounts are enabled.
    /// `krun-init`'s `Config::apply` enables this automatically.
    pub fn set_exit_code_ioctl(&mut self, enabled: bool) {
        self.exit_code_ioctl = enabled;
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl<'vmm> FsOverlay<'vmm> {
    /// Consume the overlay and return the raw virtual directory entries.
    pub(crate) fn into_entries(self) -> Vec<VirtualDirEntry<'vmm>> {
        self.entries
    }

    fn add_at_path(
        &mut self,
        path: &[u8],
        entry: VirtualEntry<'vmm>,
    ) -> Result<(), ConfigurationError> {
        let path = path.strip_prefix(b"/").unwrap_or(path);
        let components: Vec<_> = path.split(|&byte| byte == b'/').collect();
        let invalid = |why: &str| {
            ConfigurationError::invalid_arg("path", format!("overlay path {path:?} {why}"))
        };
        let (leaf, parents) = components.split_last().ok_or_else(|| invalid("is empty"))?;

        if leaf.is_empty() {
            return Err(invalid("does not end in a name"));
        }
        let leaf_name = CString::new(*leaf).map_err(|_| invalid("contains a NUL byte"))?;

        let target = resolve_parent_dirs(&mut self.entries, parents)?;
        target.push(VirtualDirEntry {
            name: leaf_name,
            entry,
        });
        Ok(())
    }
}

/// A virtio-fs (virtiofs) shared filesystem device.
///
/// Exposes a host directory to the guest as a shared filesystem.
/// The `tag` is used by the guest to mount the filesystem
/// (e.g. `mount -t virtiofs /dev/root /mnt`).
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub struct FsDevice<'vmm> {
    pub(crate) inner: Arc<Mutex<devices::virtio::Fs>>,
    #[allow(dead_code)]
    pub(crate) tag: String,
    pub(crate) shm_size: Option<usize>,
    pub(crate) overlay: Option<FsOverlay<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(
        send,
        covariant('vmm),
        cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))"
    )
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'vmm> FsDevice<'vmm> {
    /// Create a new virtiofs device sharing a host directory.
    ///
    /// # Arguments
    ///
    /// - `tag`: the filesystem tag visible to the guest (e.g. `"/dev/root"`).
    /// - `host_path`: the host directory to share.
    pub fn new(tag: &str, host_path: &Path) -> Result<Self, ConfigurationError> {
        Self::new_inner(tag, Some(host_path.to_path_buf()), false)
    }

    /// Create a read-only virtiofs device sharing a host directory.
    pub fn new_read_only(tag: &str, host_path: &Path) -> Result<Self, ConfigurationError> {
        Self::new_inner(tag, Some(host_path.to_path_buf()), true)
    }

    /// Create a virtiofs device with no host directory (NullFs).
    ///
    /// The guest sees an empty filesystem. Use [`FsOverlay`] to build
    /// virtual entries and [`set_overlay`](Self::set_overlay) to attach
    /// them.
    pub fn new_null(tag: &str) -> Result<Self, ConfigurationError> {
        Self::new_inner(tag, None, false)
    }

    /// Set a pre-built [`FsOverlay`] on this device.
    ///
    /// The overlay entries are resolved (applied to the underlying
    /// virtiofs device) during [`attach`](AttachDevice::attach).
    pub fn set_overlay(&mut self, overlay: FsOverlay<'vmm>) {
        self.overlay = Some(overlay);
    }

    /// Set the size of the DAX (direct access) shared memory window.
    ///
    /// When set, the guest can memory-map files from the shared filesystem
    /// directly into its address space, avoiding data copies. If not set,
    /// no DAX window is allocated.
    pub fn set_dax_window_size(&mut self, bytes: u64) {
        self.shm_size = Some(bytes as usize);
    }

    /// Select the permission semantics before attaching this device.
    ///
    /// Defaults to `LinuxComplete`. `LinuxSimplified` disables xattrs and idmaps
    /// and disables attribute caching because ownership depends on the requester.
    /// `LinuxSimplifiedFixedOwner` also disables xattrs and idmaps, but keeps attribute
    /// caching, and needs an owner from [`set_fixed_owner`](Self::set_fixed_owner).
    /// Selecting `LinuxSimplified` on a Linux host, or `LinuxSimplifiedFixedOwner` on a host
    /// other than macOS or Linux, returns `ConfigurationError::InvalidArg` without changing the device configuration.
    /// Selecting the semantics again clears the fixed owner.
    /// A NullFs device has no host permission semantics and returns `ConfigurationError::InvalidArg`.
    pub fn set_permission_semantics(
        &mut self,
        semantics: PermissionSemantics,
    ) -> Result<(), ConfigurationError> {
        if !self
            .inner
            .lock()
            .unwrap()
            .set_permission_semantics(semantics)
        {
            return Err(ConfigurationError::invalid_arg(
                "semantics",
                format!(
                    "{semantics:?} permission semantics are not available for this device on this host"
                ),
            ));
        }
        Ok(())
    }

    /// Set the owner that `LinuxSimplifiedFixedOwner` reports for every file, before attaching
    /// this device.
    ///
    /// The guest sees `uid`:`gid` as the owner of every file, while files are created and
    /// changed on the host as the user running libkrun. Ownership changes from the guest are
    /// not kept. Attaching a device in `LinuxSimplifiedFixedOwner` without an owner fails.
    ///
    /// The guest sees every set-user-ID and set-group-ID file in the directory as owned by `uid`
    /// and `gid`, so with a `uid` of 0 such a file runs as root in the guest. Mount the share
    /// with `nosuid` unless the guest should allow that.
    ///
    /// Returns `ConfigurationError::InvalidArg` unless the permission semantics are `LinuxSimplifiedFixedOwner`.
    pub fn set_fixed_owner(&mut self, uid: u32, gid: u32) -> Result<(), ConfigurationError> {
        if !self.inner.lock().unwrap().set_fixed_owner(uid, gid) {
            return Err(ConfigurationError::invalid_arg(
                "semantics",
                "a fixed owner needs LinuxSimplifiedFixedOwner permission semantics",
            ));
        }
        Ok(())
    }

    /// Select guest file-data caching before attaching this device.
    ///
    /// Defaults to `Auto`, which uses close-to-open consistency. `Never` forwards file-data
    /// I/O to the server without caching it in the guest. `Always` keeps cached file data
    /// across opens and should only be used when the filesystem has exclusive access to
    /// the shared directory. `KeepUnchanged` keeps cached data when the host file's mtime,
    /// ctime and size match the previous open. Writes through a host shared mapping may
    /// only become visible after the host flushes the mapping. Attribute caching is controlled
    /// by the permission semantics. A NullFs device has no host-backed file data and returns
    /// `ConfigurationError::InvalidArg`.
    pub fn set_cache_policy(&mut self, policy: CachePolicy) -> Result<(), ConfigurationError> {
        if !self.inner.lock().unwrap().set_cache_policy(policy) {
            return Err(ConfigurationError::invalid_arg(
                "policy",
                "a NullFs device has no cache policy",
            ));
        }
        Ok(())
    }

    /// Set how long the guest may cache lookups and attributes, before attaching this device.
    ///
    /// Both default to 5000 ms. Files changed outside the guest can look stale until the
    /// timeouts expire: a file that grew on the host is read with its old size. Use 0 for
    /// directories the host modifies while the guest uses them, at the cost of one more
    /// request to the server per lookup or attribute read. With `LinuxSimplified`
    /// attributes are never cached, and `attr_timeout_ms` applies again after switching to
    /// another mode. A NullFs device has no host-backed entries and returns `ConfigurationError::InvalidArg`.
    pub fn set_cache_timeouts(
        &mut self,
        entry_timeout_ms: u32,
        attr_timeout_ms: u32,
    ) -> Result<(), ConfigurationError> {
        if !self.inner.lock().unwrap().set_cache_timeouts(
            std::time::Duration::from_millis(entry_timeout_ms.into()),
            std::time::Duration::from_millis(attr_timeout_ms.into()),
        ) {
            return Err(ConfigurationError::invalid_arg(
                "cache_timeouts",
                "a NullFs device has no cache timeouts",
            ));
        }
        Ok(())
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl<'vmm> FsDevice<'vmm> {
    fn new_inner(
        tag: &str,
        host_path: Option<PathBuf>,
        read_only: bool,
    ) -> Result<Self, ConfigurationError> {
        let fs = devices::virtio::Fs::new(
            tag.to_string(),
            PermissionSemantics::LinuxComplete,
            host_path,
            read_only,
            Vec::new(),
        )
        .map_err(|e| {
            ConfigurationError::Internal(
                format!("cannot create the virtio-fs device: {e:?}").into(),
            )
        })?;

        Ok(Self {
            inner: Arc::new(Mutex::new(fs)),
            tag: tag.to_string(),
            shm_size: None,
            overlay: None,
            _lifetime: PhantomData,
        })
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl sealed::Device for FsDevice<'_> {}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'vmm> AttachDevice<'vmm> for FsDevice<'vmm> {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            shm_size: self.shm_size,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        {
            let mut fs = self.inner.lock().unwrap();
            if fs.lacks_fixed_owner() {
                return Err(ConfigurationError::invalid_arg(
                    "fixed_owner",
                    "LinuxSimplifiedFixedOwner permission semantics need an owner from set_fixed_owner",
                ));
            }
            fs.set_num_sync_queues(ctx.num_sync_queues);
            // Resolve overlay entries and opt-in exit-code ioctl
            if let Some(overlay) = self.overlay {
                if overlay.exit_code_ioctl {
                    fs.set_exit_code(ctx.exit_code().clone());
                }
                // FIXME: The VMM terminates the process on VM exit, so the
                // borrowed overlay data remains valid for the worker lifetime.
                let entries: Vec<VirtualDirEntry<'static>> =
                    unsafe { std::mem::transmute(overlay.into_entries()) };
                for entry in entries {
                    fs.add_virtual_entry(entry);
                }
            }
            // Set up SHM region if allocated
            #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
            if let Some(region) = ctx.shm_mapping() {
                fs.set_shm_mapping(Arc::clone(region));
            }
        }

        ctx.register(self.inner)
    }
}

/// A virtio multiport console device.
///
/// The console provides one or more serial ports to the guest, each
/// backed by a host file descriptor (typically a TTY). The guest kernel
/// sees these as `/dev/hvcN` devices.
///
/// File descriptors passed to the builder are borrowed. They must remain open
/// and valid until the VMM exits.
///
/// Use [`ConsoleDevice::builder`] to configure ports, then
/// [`ConsoleBuilder::build`] to finalize.
#[cfg(not(target_os = "windows"))]
pub struct ConsoleDevice<'vmm> {
    pub(crate) ports: Vec<PortDescription>,
    pub(crate) tty_fds: Vec<BorrowedFd<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

#[cfg(target_os = "windows")]
pub struct ConsoleDevice<'vmm> {
    pub(crate) ports: Vec<PortDescription>,
    pub(crate) tty_fds: Vec<BorrowedHandle<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

/// Fixed terminal size reported to the guest for a console port.
#[cfg_attr(feature = "ffi", ffier::export)]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermSize {
    pub cols: u16,
    pub rows: u16,
}

/// Builder for configuring a [`ConsoleDevice`].
///
/// Add one or more ports with [`add_tty_port`](ConsoleBuilder::add_tty_port),
/// then call [`build`](ConsoleBuilder::build) to create the device.
#[cfg(not(target_os = "windows"))]
pub struct ConsoleBuilder<'vmm> {
    ports: Vec<PortDescription>,
    tty_fds: Vec<BorrowedFd<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

#[cfg(target_os = "windows")]
pub struct ConsoleBuilder<'vmm> {
    ports: Vec<PortDescription>,
    tty_fds: Vec<BorrowedHandle<'vmm>>,
    _lifetime: PhantomData<&'vmm ()>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, covariant('vmm)))]
impl<'vmm> ConsoleDevice<'vmm> {
    /// Create a new console builder.
    pub fn builder() -> ConsoleBuilder<'vmm> {
        ConsoleBuilder {
            ports: Vec::new(),
            tty_fds: Vec::new(),
            _lifetime: PhantomData,
        }
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(covariant('vmm))
)]
impl<'vmm> ConsoleBuilder<'vmm> {
    /// Add a TTY-backed port to the console.
    ///
    /// If the fd refers to a real terminal, raw mode will be enabled on it
    /// when the VM starts, and restored on shutdown.
    ///
    /// # Arguments
    ///
    /// - `name`: the port name visible to the guest (e.g. `"tty0"`).
    /// - `tty_fd`: borrowed fd for the host TTY. It must remain open and valid
    ///   until the VMM exits.
    #[cfg(unix)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_tty_port(
        &mut self,
        name: &str,
        tty_fd: BorrowedFd<'vmm>,
    ) -> Result<&mut Self, ConfigurationError> {
        self.add_tty_port_inner(name, tty_fd)?;
        Ok(self)
    }

    /// Add a port with separate input/output fds; pass `None` to disable a direction.
    /// With `term_size`, the guest sees the port as a console (`/dev/hvcN`) with that fixed
    /// size; the guest numbers hvc devices by port add order.
    /// `name` is still reported to the guest, but a Linux guest does not link it to the hvc
    /// device and refuses to open `/dev/virtio-ports/<name>` for consoles. Without
    /// `term_size`, the port is a data port (`/dev/vportNpM`).
    ///
    /// The descriptors are borrowed and must remain open and valid until the VMM exits.
    #[cfg(unix)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_inout_port(
        &mut self,
        name: &str,
        input_fd: Option<BorrowedFd<'vmm>>,
        output_fd: Option<BorrowedFd<'vmm>>,
        term_size: Option<&TermSize>,
    ) -> Result<&mut Self, ConfigurationError> {
        let port = Self::build_inout_port(name, input_fd, output_fd, term_size)?;
        self.ports.push(port);
        Ok(self)
    }

    /// Build the console device. At least one port must have been added.
    pub fn build(self) -> Result<ConsoleDevice<'vmm>, ConfigurationError> {
        if self.ports.is_empty() {
            return Err(ConfigurationError::invalid_arg(
                "ports",
                "the console has no ports",
            ));
        }
        Ok(ConsoleDevice {
            ports: self.ports,
            tty_fds: self.tty_fds,
            _lifetime: PhantomData,
        })
    }

    /// Set up the default console: port 0 (hvc0) plus named redirect ports.
    ///
    /// Replicates the v1 `krun_add_virtio_console_default` behaviour:
    ///
    /// - If any fd is a terminal, port 0 becomes a full TTY console
    ///   (raw mode enabled), and that fd is NOT added as a redirect port.
    /// - Otherwise, port 0 gets log output and named redirect ports
    ///   (`krun-stdin`, `krun-stdout`, `krun-stderr`) are added.
    ///
    /// The stream descriptors are borrowed and must remain open and valid until
    /// the VMM exits.
    ///
    /// Pass `None` to skip a stream.
    #[cfg(unix)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_default_console(
        &mut self,
        stdin: Option<BorrowedFd<'vmm>>,
        stdout: Option<BorrowedFd<'vmm>>,
        stderr: Option<BorrowedFd<'vmm>>,
    ) -> Result<&mut Self, ConfigurationError> {
        let stdin_is_tty = stdin.as_ref().is_some_and(|fd| fd.is_terminal());
        let stdout_is_tty = stdout.as_ref().is_some_and(|fd| fd.is_terminal());
        let stderr_is_tty = stderr.as_ref().is_some_and(|fd| fd.is_terminal());

        let term_fd = if stdin_is_tty {
            stdin
        } else if stdout_is_tty {
            stdout
        } else if stderr_is_tty {
            stderr
        } else {
            None
        };

        let console_input = if stdin_is_tty {
            if let Some(ref fd) = stdin {
                let raw_fd = fd.as_raw_fd();
                Some(
                    port_io::input_to_raw_fd_dup(raw_fd)
                        .map_err(os_error("duplicate the input descriptor"))?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let console_output = if stdout_is_tty {
            if let Some(ref fd) = stdout {
                let raw_fd = fd.as_raw_fd();
                Some(
                    port_io::output_to_raw_fd_dup(raw_fd)
                        .map_err(os_error("duplicate the output descriptor"))?,
                )
            } else {
                Some(port_io::output_to_log_as_err())
            }
        } else {
            Some(port_io::output_to_log_as_err())
        };

        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> =
            if let Some(tfd) = term_fd {
                Some(port_io::term_fd(tfd.as_raw_fd()).map_err(os_error("set up the terminal"))?)
            } else {
                Some(port_io::term_fixed_size(0, 0))
            };

        let mut ports = Vec::with_capacity(4);
        // Port 0: default console (hvc0)
        ports.push(PortDescription {
            name: "".into(),
            input: console_input,
            output: console_output,
            terminal,
        });

        // Named redirect ports for non-terminal fds
        if stdin.is_some() && !stdin_is_tty {
            ports.push(Self::build_inout_port("krun-stdin", stdin, None, None)?);
        }
        if stdout.is_some() && !stdout_is_tty {
            ports.push(Self::build_inout_port("krun-stdout", None, stdout, None)?);
        }
        if stderr.is_some() && !stderr_is_tty {
            ports.push(Self::build_inout_port("krun-stderr", None, stderr, None)?);
        }

        if let Some(tfd) = term_fd {
            self.tty_fds.push(tfd);
        }
        self.ports.extend(ports);

        Ok(self)
    }

    #[cfg(windows)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_tty_port(
        &mut self,
        name: &str,
        tty_fd: BorrowedHandle<'vmm>,
    ) -> Result<&mut Self, ConfigurationError> {
        self.add_tty_port_inner(name, tty_fd)?;
        Ok(self)
    }

    /// Add a port with separate input/output fds; pass `None` to disable a direction.
    /// With `term_size`, the guest sees the port as a console (`/dev/hvcN`) with that fixed
    /// size; the guest numbers hvc devices by port add order.
    /// `name` is still reported to the guest, but a Linux guest does not link it to the hvc
    /// device and refuses to open `/dev/virtio-ports/<name>` for consoles. Without
    /// `term_size`, the port is a data port (`/dev/vportNpM`).
    ///
    /// The descriptors are borrowed and must remain open and valid until the VMM exits.
    #[cfg(windows)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_inout_port(
        &mut self,
        name: &str,
        input_fd: Option<BorrowedHandle<'vmm>>,
        output_fd: Option<BorrowedHandle<'vmm>>,
        term_size: Option<&TermSize>,
    ) -> Result<&mut Self, ConfigurationError> {
        let port = Self::build_inout_port(name, input_fd, output_fd, term_size)?;
        self.ports.push(port);
        Ok(self)
    }

    #[cfg(windows)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_default_console(
        &mut self,
        stdin: Option<BorrowedHandle<'vmm>>,
        stdout: Option<BorrowedHandle<'vmm>>,
        stderr: Option<BorrowedHandle<'vmm>>,
    ) -> Result<&mut Self, ConfigurationError> {
        let stdin_is_tty = stdin.as_ref().is_some_and(|fd| fd.is_terminal());
        let stdout_is_tty = stdout.as_ref().is_some_and(|fd| fd.is_terminal());
        let stderr_is_tty = stderr.as_ref().is_some_and(|fd| fd.is_terminal());

        let term_handle = if stdout_is_tty {
            stdout
        } else if stderr_is_tty {
            stderr
        } else {
            None
        };

        let console_input = if stdin_is_tty {
            if let Some(ref fd) = stdin {
                Some(
                    port_io::input_to_handle_dup(fd.as_raw_handle())
                        .map_err(os_error("duplicate the input descriptor"))?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let console_output = if stdout_is_tty {
            if let Some(ref fd) = stdout {
                Some(
                    port_io::output_to_handle_dup(fd.as_raw_handle())
                        .map_err(os_error("duplicate the output descriptor"))?,
                )
            } else {
                Some(port_io::output_to_log_as_err())
            }
        } else {
            Some(port_io::output_to_log_as_err())
        };

        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> =
            if let Some(tfd) = term_handle {
                Some(
                    port_io::term_handle(tfd.as_raw_handle())
                        .map_err(os_error("set up the terminal"))?,
                )
            } else {
                Some(port_io::term_fixed_size(0, 0))
            };

        let mut ports = Vec::with_capacity(4);
        // Port 0: default console (hvc0)
        ports.push(PortDescription {
            name: "".into(),
            input: console_input,
            output: console_output,
            terminal,
        });

        // Named redirect ports for non-terminal fds
        if stdin.is_some() && !stdin_is_tty {
            ports.push(Self::build_inout_port("krun-stdin", stdin, None, None)?);
        }
        if stdout.is_some() && !stdout_is_tty {
            ports.push(Self::build_inout_port("krun-stdout", None, stdout, None)?);
        }
        if stderr.is_some() && !stderr_is_tty {
            ports.push(Self::build_inout_port("krun-stderr", None, stderr, None)?);
        }

        if stdin_is_tty && let Some(tfd) = stdin {
            // Raw input mode applies to the console input buffer, not the
            // screen-buffer handle used above to determine window size.
            self.tty_fds.push(tfd);
        }
        self.ports.extend(ports);

        Ok(self)
    }
}

impl<'vmm> ConsoleBuilder<'vmm> {
    #[cfg(unix)]
    fn build_inout_port(
        name: &str,
        input_fd: Option<BorrowedFd<'vmm>>,
        output_fd: Option<BorrowedFd<'vmm>>,
        term_size: Option<&TermSize>,
    ) -> Result<PortDescription, ConfigurationError> {
        let input = input_fd
            .map(|fd| {
                port_io::input_to_raw_fd_dup(fd.as_raw_fd())
                    .map_err(os_error("duplicate the input descriptor"))
            })
            .transpose()?;
        let output = output_fd
            .map(|fd| {
                port_io::output_to_raw_fd_dup(fd.as_raw_fd())
                    .map_err(os_error("duplicate the output descriptor"))
            })
            .transpose()?;
        Ok(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal: term_size.map(|s| -> Box<dyn port_io::PortTerminalProperties> {
                port_io::term_fixed_size(s.cols, s.rows)
            }),
        })
    }

    #[cfg(windows)]
    fn build_inout_port(
        name: &str,
        input_fd: Option<BorrowedHandle<'vmm>>,
        output_fd: Option<BorrowedHandle<'vmm>>,
        term_size: Option<&TermSize>,
    ) -> Result<PortDescription, ConfigurationError> {
        let input = input_fd
            .map(|fd| {
                port_io::input_to_handle_dup(fd.as_raw_handle())
                    .map_err(os_error("duplicate the input descriptor"))
            })
            .transpose()?;
        let output = output_fd
            .map(|fd| {
                port_io::output_to_handle_dup(fd.as_raw_handle())
                    .map_err(os_error("duplicate the output descriptor"))
            })
            .transpose()?;
        Ok(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal: term_size.map(|s| -> Box<dyn port_io::PortTerminalProperties> {
                port_io::term_fixed_size(s.cols, s.rows)
            }),
        })
    }

    #[cfg(not(target_os = "windows"))]
    fn add_tty_port_inner(
        &mut self,
        name: &str,
        tty_fd: BorrowedFd<'vmm>,
    ) -> Result<(), ConfigurationError> {
        let raw_fd = tty_fd.as_raw_fd();

        let input = Some(
            port_io::input_to_raw_fd_dup(raw_fd)
                .map_err(os_error("duplicate the input descriptor"))?,
        );
        let output = Some(
            port_io::output_to_raw_fd_dup(raw_fd)
                .map_err(os_error("duplicate the output descriptor"))?,
        );

        let is_term = tty_fd.is_terminal();
        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> = if is_term
        {
            Some(port_io::term_fd(raw_fd).map_err(os_error("set up the terminal"))?)
        } else {
            None
        };

        if is_term {
            self.tty_fds.push(tty_fd);
        }

        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal,
        });
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn add_tty_port_inner(
        &mut self,
        name: &str,
        tty_fd: BorrowedHandle<'vmm>,
    ) -> Result<(), ConfigurationError> {
        let handle = tty_fd.as_raw_handle();

        let input = Some(
            port_io::input_to_handle_dup(handle)
                .map_err(os_error("duplicate the input descriptor"))?,
        );
        let output = Some(
            port_io::output_to_handle_dup(handle)
                .map_err(os_error("duplicate the output descriptor"))?,
        );

        let is_term = tty_fd.is_terminal();
        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> = if is_term
        {
            Some(port_io::term_handle(handle).map_err(os_error("set up the terminal"))?)
        } else {
            None
        };

        if is_term {
            self.tty_fds.push(tty_fd);
        }

        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal,
        });
        Ok(())
    }
}

impl sealed::Device for ConsoleDevice<'_> {}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'vmm> AttachDevice<'vmm> for ConsoleDevice<'vmm> {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        let console_dev = Arc::new(Mutex::new(
            devices::virtio::Console::new(self.ports).map_err(|e| {
                ConfigurationError::Internal(
                    format!("cannot create the console device: {e:?}").into(),
                )
            })?,
        ));

        ctx.push_exit_observer(console_dev.clone());
        ctx.subscribe_events(console_dev.clone())?;

        #[cfg(target_os = "linux")]
        ctx.register_sigwinch(console_dev.lock().unwrap().get_sigwinch_fd())?;

        ctx.register(console_dev)?;

        for fd in self.tty_fds {
            ctx.setup_terminal_raw_mode(fd);
        }
        Ok(())
    }
}

/// A virtio balloon device for dynamic memory management.
#[cfg(not(feature = "tee"))]
pub struct BalloonDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Balloon>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl BalloonDevice {
    pub fn new() -> Result<Self, ConfigurationError> {
        let balloon = devices::virtio::Balloon::new().map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the balloon device: {e:?}").into())
        })?;
        Ok(Self {
            inner: Arc::new(Mutex::new(balloon)),
        })
    }

    /// Set how memory that the guest reports as free is given back to the host. Defaults to
    /// [`FreePageReportingMode::Default`], which madvise()s it on Linux and macOS, and
    /// discards it with DiscardVirtualMemory() on Windows.
    ///
    /// On macOS, madvise() doesn't release guest memory that the guest has written to.
    /// [`FreePageReportingMode::Replace`] has the VMM replace the reported pages with fresh
    /// memory instead, which does release them. This costs a few system calls per report, and
    /// the guest's next access to each page faults it in again. It also has the VMM map guest
    /// RAM in blocks, one map entry each, and replace whole blocks only. The blocks are 2 MiB
    /// unless [`BalloonDevice::set_reclaim_block_size`] says otherwise, and the VMM has a Linux
    /// guest report blocks of that size, see there. If it can't map RAM like that, the VM
    /// starts anyway and uses [`FreePageReportingMode::Default`].
    /// Other platforms don't implement [`FreePageReportingMode::Replace`], and use
    /// [`FreePageReportingMode::Default`] instead.
    pub fn set_free_page_reporting_mode(&mut self, mode: FreePageReportingMode) {
        #[cfg(target_os = "macos")]
        self.inner
            .lock()
            .unwrap()
            .set_free_page_reporting_mode(mode);
        #[cfg(not(target_os = "macos"))]
        let _ = mode;
    }

    /// Set the size in bytes of the blocks that [`FreePageReportingMode::Replace`] maps guest
    /// RAM in and replaces, which is 2 MiB by default. It must be a power of two and a multiple
    /// of the host's page size.
    ///
    /// The VMM only gives back the reports that are made of whole blocks, so the memory that
    /// the guest has free in smaller pieces stays with the VM. A smaller block gives more of it
    /// back, at the cost of one map entry per block, and of more reports.
    ///
    /// A Linux guest reports blocks of 2 MiB or more unless its command line says otherwise, so
    /// the VMM adds `page_reporting.page_reporting_order` to the command line, after what the
    /// embedder set, with the order of the blocks that it mapped RAM in. The order counts in
    /// guest pages: the VMM reads their size from the header of an arm64 kernel Image, and takes
    /// it to be 4 KiB if the kernel doesn't say. A guest whose pages are larger than that
    /// reports larger blocks, which the VMM gives back too.
    ///
    /// Other platforms give back reports of any size, and ignore this.
    pub fn set_reclaim_block_size(&mut self, block_size: u64) -> Result<(), ConfigurationError> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: sysconf() has no preconditions.
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
            if !block_size.is_power_of_two() || !block_size.is_multiple_of(page_size) {
                return Err(ConfigurationError::invalid_arg(
                    "block_size",
                    format!(
                        "{block_size} is not a power of two and a multiple of the page size {page_size}"
                    ),
                ));
            }
            self.inner
                .lock()
                .unwrap()
                .set_reclaim_block_size(block_size);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = block_size;
        Ok(())
    }
}

#[cfg(not(feature = "tee"))]
impl sealed::Device for BalloonDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl<'vmm> AttachDevice<'vmm> for BalloonDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            #[cfg(target_os = "macos")]
            guest_ram_block_size: {
                let balloon = self.inner.lock().unwrap();
                (balloon.free_page_reporting_mode() == FreePageReportingMode::Replace)
                    .then(|| balloon.reclaim_block_size())
            },
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        #[cfg(target_os = "macos")]
        {
            let mut balloon = self.inner.lock().unwrap();
            balloon.set_guest_ram_block_size(ctx.guest_ram_block_size());
            balloon
                .set_map_sender(ctx.map_sender().expect("macOS requires map_sender"))
                .map_err(|e| {
                    ConfigurationError::Internal(
                        format!("cannot set up the balloon device: {e:?}").into(),
                    )
                })?;
        }
        ctx.subscribe_events(self.inner.clone())?;
        ctx.register(self.inner)
    }
}

/// A virtio entropy source (RNG) device.
#[cfg(not(feature = "tee"))]
pub struct RngDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Rng>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl RngDevice {
    pub fn new() -> Result<Self, ConfigurationError> {
        let rng = devices::virtio::Rng::new().map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the entropy device: {e:?}").into())
        })?;
        Ok(Self {
            inner: Arc::new(Mutex::new(rng)),
        })
    }
}

#[cfg(not(feature = "tee"))]
impl sealed::Device for RngDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl<'vmm> AttachDevice<'vmm> for RngDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        ctx.subscribe_events(self.inner.clone())?;
        ctx.register(self.inner)
    }
}

/// A virtio RTC providing UTC, TAI and monotonic clocks on Linux hosts.
///
/// Adding this device disables the legacy RTC. The guest kernel must have a
/// virtio-rtc driver. On riscv64, the VMM adds this device automatically when
/// no RTC device is supplied.
#[cfg(target_os = "linux")]
pub struct RtcDevice {
    inner: Arc<Mutex<devices::virtio::Rtc>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "target_os = \"linux\""))]
#[cfg_attr(not(feature = "ffi"), cfg(target_os = "linux"))]
impl RtcDevice {
    pub fn new() -> Result<Self, ConfigurationError> {
        let rtc = devices::virtio::Rtc::new().map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the RTC device: {e:?}").into())
        })?;
        Ok(Self {
            inner: Arc::new(Mutex::new(rtc)),
        })
    }
}

#[cfg(target_os = "linux")]
impl sealed::Device for RtcDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "target_os = \"linux\""))]
#[cfg_attr(not(feature = "ffi"), cfg(target_os = "linux"))]
impl<'vmm> AttachDevice<'vmm> for RtcDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            replaces_legacy_rtc: true,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        ctx.subscribe_events(self.inner.clone())?;
        ctx.register(self.inner)
    }
}

export_bitflags! {
    bitflags::bitflags! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct TsiFlags: u32 {
            const HIJACK_INET = 1;
            /// Hijack AF_UNIX sockets. Unsupported on macOS hosts.
            const HIJACK_UNIX = 2;
            /// Return INET TCP publication errors instead of guest-only fallback.
            /// Combine with HIJACK_INET; UNIX and UDP behavior is unchanged.
            const FAIL_ON_TCP_PUBLICATION_ERROR = 4;
        }
    }
}

/// A virtio vsock device for host-guest communication.
pub struct VsockDevice {
    cid: u64,
    tsi_flags: devices::virtio::TsiFlags,
    host_port_map: HashMap<u16, u16>,
    unix_ipc_port_map: HashMap<u32, (PathBuf, bool)>,
    proxy_limit: Option<usize>,
    send_queue_budget: Option<usize>,
}

#[cfg_attr(feature = "ffi", ffier::export(send))]
impl VsockDevice {
    /// Create a new vsock device.
    ///
    /// `tsi_features` is a bitmask of TSI flags ([`TsiFlags::empty`] to disable).
    /// On macOS, requesting [`TsiFlags::HIJACK_UNIX`] returns
    /// [`ConfigurationError::InvalidArg`]. Use [`TsiFlags::HIJACK_INET`] alone to
    /// preserve native guest UNIX sockets while enabling Internet networking.
    pub fn new(cid: u64, tsi_features: TsiFlags) -> Result<Self, ConfigurationError> {
        if cfg!(target_os = "macos") && tsi_features.contains(TsiFlags::HIJACK_UNIX) {
            return Err(ConfigurationError::invalid_arg(
                "tsi_features",
                "TSI cannot hijack UNIX sockets on macOS",
            ));
        }

        let tsi_flags = devices::virtio::TsiFlags::from_bits_truncate(tsi_features.bits());
        Ok(Self {
            cid,
            tsi_flags,
            host_port_map: HashMap::new(),
            unix_ipc_port_map: HashMap::new(),
            proxy_limit: None,
            send_queue_budget: None,
        })
    }

    /// Add a host port forwarding from `guest_port` to `host_port`.
    /// Replaces any existing mapping for `guest_port`.
    pub fn add_port_forward(&mut self, guest_port: u16, host_port: u16) {
        self.host_port_map.insert(guest_port, host_port);
    }

    /// Add a Unix socket port mapping.
    /// Replaces any existing mapping for `port`.
    pub fn add_unix_port(&mut self, port: u32, path: &Path, listen: bool) {
        self.unix_ipc_port_map
            .insert(port, (PathBuf::from(path), listen));
    }

    /// Cap the number of simultaneously live vsock proxies.
    ///
    /// Every proxy holds a host file descriptor, so an uncooperative guest
    /// can otherwise exhaust the descriptors of the whole VMM process.
    /// The limit bounds the proxies the guest creates or requests: when the
    /// cap is reached, guest socket creation fails with `EMFILE`.
    /// Connections accepted from host peers on guest-published listeners
    /// are admitted regardless, as the guest cannot control their number.
    /// A limit of zero, the default, leaves the count unbounded.
    pub fn set_proxy_limit(&mut self, limit: u32) {
        self.proxy_limit = (limit != 0).then_some(limit as usize);
    }

    /// Cap the aggregate bytes stream connections may buffer towards slow
    /// host peers, bounding guest-driven memory growth in the VMM.
    ///
    /// Each connection may legitimately queue up to its credit window, so
    /// the cap only bites when many connections are fully backlogged at
    /// once; a connection refused here is reset, like one overflowing its
    /// own queue. A budget of zero, the default, leaves it unbounded.
    pub fn set_send_queue_budget(&mut self, budget: u64) {
        self.send_queue_budget =
            (budget != 0).then_some(usize::try_from(budget).unwrap_or(usize::MAX));
    }
}

impl sealed::Device for VsockDevice {}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'vmm> AttachDevice<'vmm> for VsockDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        let host_port_map = (!self.host_port_map.is_empty()).then_some(self.host_port_map);
        let unix_ipc_port_map =
            (!self.unix_ipc_port_map.is_empty()).then_some(self.unix_ipc_port_map);

        let vsock = devices::virtio::Vsock::new(
            self.cid,
            host_port_map,
            unix_ipc_port_map,
            self.tsi_flags,
            self.proxy_limit,
            self.send_queue_budget,
        )
        .map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the vsock device: {e:?}").into())
        })?;

        let inner = Arc::new(Mutex::new(vsock));
        ctx.subscribe_events(inner.clone())?;

        ctx.register(inner)?;

        if self
            .tsi_flags
            .contains(devices::virtio::TsiFlags::HIJACK_INET)
        {
            ctx.append_kernel_cmdline("tsi_hijack");
        }
        if self
            .tsi_flags
            .contains(devices::virtio::TsiFlags::HIJACK_UNIX)
        {
            ctx.append_kernel_cmdline("tsi_hijack_unix");
        }

        Ok(())
    }
}

/// A virtio block device backed by a disk image.
#[cfg(feature = "blk")]
pub struct BlockDevice {
    id: String,
    disk_image_path: PathBuf,
    format: DiskFormat,
    is_read_only: bool,
    direct_io: bool,
    sync_mode: SyncMode,
    parallel_reads: bool,
    read_pool_size: Option<NonZeroUsize>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "feature = \"blk\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "blk"))]
impl BlockDevice {
    /// Create a new block device.
    ///
    /// Defaults to read-write (`read_only = false`), cached I/O (`direct_io = false`),
    /// [`SyncMode::Relaxed`], and serialized reads (`parallel_reads = false`).
    pub fn new(
        id: &str,
        disk_image_path: &Path,
        format: DiskFormat,
    ) -> Result<Self, ConfigurationError> {
        Ok(Self {
            id: id.to_string(),
            disk_image_path: disk_image_path.to_path_buf(),
            format,
            is_read_only: false,
            direct_io: false,
            sync_mode: SyncMode::default(),
            parallel_reads: false,
            read_pool_size: None,
        })
    }

    /// Set whether the block device is read-only.
    pub fn set_read_only(&mut self, read_only: bool) {
        self.is_read_only = read_only;
    }

    /// Set whether to bypass the host caches.
    pub fn set_direct_io(&mut self, direct_io: bool) {
        self.direct_io = direct_io;
    }

    /// Set whether to enable VIRTIO_BLK_F_FLUSH.
    ///
    /// On macOS, an additional relaxed sync mode is available, which is enabled by default,
    /// and will not ask the drive to flush its buffered data.
    pub fn set_sync_mode(&mut self, sync_mode: SyncMode) {
        self.sync_mode = sync_mode;
    }

    /// Serve guest reads on a host thread pool with out-of-order completion.
    ///
    /// Disabled by default. Writes, flushes, and discards stay on the device thread.
    /// The pool size is automatic unless overridden with [`set_read_pool_size`](Self::set_read_pool_size).
    pub fn set_parallel_reads(&mut self, enabled: bool) {
        self.parallel_reads = enabled;
    }

    /// Set the requested number of worker threads for parallel reads.
    ///
    /// Only applies when parallel reads are enabled. If the requested size is greater than the
    /// available host parallelism, or it cannot be determined, reads remain serialized. Pass 0
    /// to restore automatic pool sizing.
    pub fn set_read_pool_size(&mut self, size: u32) {
        self.read_pool_size = NonZeroUsize::new(size as usize);
    }
}

#[cfg(feature = "blk")]
impl sealed::Device for BlockDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"blk\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "blk"))]
impl<'vmm> AttachDevice<'vmm> for BlockDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        use devices::virtio::CacheType;

        let block = devices::virtio::Block::new(
            self.id,
            None,
            CacheType::auto(&self.disk_image_path),
            self.disk_image_path,
            self.format,
            self.is_read_only,
            self.direct_io,
            self.sync_mode,
            self.parallel_reads,
            self.read_pool_size,
        )
        .map_err(os_error("create the block device"))?;

        let inner = Arc::new(Mutex::new(block));
        ctx.register(inner)
    }
}

export_bitflags! {
    #[cfg(feature = "net")]
    bitflags::bitflags! {
        /// Flags for virtio-net device constructors.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct NetFlags: u32 {
            /// Send the vfkit magic handshake on a unixgram socket.
            const VFKIT = 1;
            /// Keep the 12-byte virtio-net header (`virtio_net_hdr_v1`) in front of
            /// each frame on a unixgram socket, instead of stripping it on transmit and
            /// zero-filling it on receive, so the peer can handle segmentation and
            /// checksum offload.
            ///
            /// Unixgram only: the unixstream constructors reject it. It can't be
            /// combined with `VFKIT`, because the vfkit protocol (gvproxy
            /// `-listen-vfkit`) expects raw Ethernet frames. The peer must read and
            /// write `virtio_net_hdr_v1`.
            ///
            /// The flag only changes the framing. The guest negotiates offloads only
            /// if the caller also passes the matching virtio-net feature bits
            /// (`VIRTIO_NET_F_HOST_TSO4`, `VIRTIO_NET_F_CSUM`, ...) in `features`.
            const VNET_HDR = 2;
        }
    }
}

/// A virtio network device.
#[cfg(feature = "net")]
pub struct NetDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Net>>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "feature = \"net\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "net"))]
impl NetDevice {
    /// Create a net device backed by a Unix datagram socket path.
    ///
    /// Fails with `ConfigurationError::InvalidArg` if `flags` combines `VNET_HDR` and `VFKIT`.
    #[cfg(unix)]
    pub fn new_unixgram_path(
        id: &str,
        path: &Path,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        if flags.contains(NetFlags::VNET_HDR | NetFlags::VFKIT) {
            return Err(ConfigurationError::invalid_arg(
                "flags",
                "the VNET_HDR and VFKIT flags cannot be combined",
            ));
        }
        Self::new_inner(
            id,
            VirtioNetBackend::UnixgramPath(
                PathBuf::from(path),
                flags.contains(NetFlags::VFKIT),
                flags.contains(NetFlags::VNET_HDR),
            ),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix datagram socket fd.
    ///
    /// Takes ownership of `fd`; the caller must not close it after this call.
    ///
    /// libkrun doesn't change the socket buffer sizes of `fd`. On macOS the
    /// send buffer of a datagram socket limits the largest datagram, so the
    /// caller must size both ends for the largest frame: 65550 bytes by default,
    /// 65562 bytes with `VNET_HDR`, which keeps the 12-byte header in front.
    #[cfg(unix)]
    pub fn new_unixgram_fd(
        id: &str,
        fd: OwnedFd,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixgramFd(fd, flags.contains(NetFlags::VNET_HDR)),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix stream socket path.
    ///
    /// Fails with `ConfigurationError::InvalidArg` if `flags` contains `VNET_HDR`.
    pub fn new_unixstream_path(
        id: &str,
        path: &Path,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::check_stream_flags(flags)?;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixstreamPath(PathBuf::from(path)),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix stream socket fd.
    ///
    /// Takes ownership of `fd`; the caller must not close it after this call.
    ///
    /// Fails with `ConfigurationError::InvalidArg` if `flags` contains `VNET_HDR`.
    #[cfg(unix)]
    pub fn new_unixstream_fd(
        id: &str,
        fd: OwnedFd,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::check_stream_flags(flags)?;
        Self::new_inner(id, VirtioNetBackend::UnixstreamFd(fd), mac, features)
    }

    // FIXME: use #[cfg(target_os = "linux")] on the method once the TAP test
    // backend is Linux-gated too; it still calls this on macOS and relies on
    // the runtime stub below.
    #[cfg(unix)]
    pub fn new_tap(
        id: &str,
        tap_name: &str,
        mac: [u8; 6],
        features: u32,
    ) -> Result<Self, ConfigurationError> {
        #[cfg(target_os = "linux")]
        {
            use devices::virtio::net::device::VirtioNetBackend;
            Self::new_inner(
                id,
                VirtioNetBackend::Tap(tap_name.to_string()),
                mac,
                features,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, tap_name, mac, features);
            Err(ConfigurationError::Internal(
                "TAP devices are only available on Linux".into(),
            ))
        }
    }

    /// Create a net device from a connected Winsock socket. Ownership transfers
    /// to the device even if configuration fails.
    #[cfg(windows)]
    pub fn new_unixstream_handle(
        id: &str,
        socket: OwnedSocket,
        mac: [u8; 6],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, ConfigurationError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::check_stream_flags(flags)?;
        Self::new_inner(id, VirtioNetBackend::UnixstreamFd(socket), mac, features)
    }
}

#[cfg(feature = "net")]
impl NetDevice {
    fn check_stream_flags(flags: NetFlags) -> Result<(), ConfigurationError> {
        if flags.contains(NetFlags::VNET_HDR) {
            return Err(ConfigurationError::invalid_arg(
                "flags",
                "a Unix stream backend does not support the VNET_HDR flag",
            ));
        }
        Ok(())
    }

    fn new_inner(
        id: &str,
        backend: devices::virtio::net::device::VirtioNetBackend,
        mac: [u8; 6],
        features: u32,
    ) -> Result<Self, ConfigurationError> {
        let net =
            devices::virtio::Net::new(id.to_string(), backend, mac, features).map_err(|e| {
                ConfigurationError::Internal(format!("cannot create the net device: {e:?}").into())
            })?;
        Ok(Self {
            inner: Arc::new(Mutex::new(net)),
        })
    }
}

#[cfg(feature = "net")]
impl sealed::Device for NetDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"net\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "net"))]
impl<'vmm> AttachDevice<'vmm> for NetDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        ctx.register(self.inner)
    }
}

/// The display backend's display count, checked against the GPU's
/// scanout limit.
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
fn checked_max_displays(backend: &impl DisplayBackend) -> Result<u32, ConfigurationError> {
    let count = backend.max_displays();
    if count as usize > MAX_DISPLAYS {
        return Err(ConfigurationError::invalid_arg(
            "backend",
            format!("display backend reports {count} displays, the maximum is {MAX_DISPLAYS}"),
        ));
    }
    Ok(count)
}

export_bitflags! {
    #[cfg(feature = "gpu")]
    bitflags::bitflags! {
        /// Guest capsets for a virtio GPU.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct GpuCapset: u64 {
            /// Legacy VirGL capset for OpenGL acceleration (virglrenderer).
            const LEGACY_VIRGL       = 0x002;
            /// VirGL2 for OpenGL acceleration (virglrenderer).
            const VIRGL2             = 0x004;
            /// Both `LEGACY_VIRGL` and `VIRGL2` (virglrenderer).
            const VIRGL              = 0x006;
            /// Gfxstream Vulkan acceleration.
            const GFXSTREAM_VULKAN   = 0x008;
            /// Venus for Vulkan acceleration (virglrenderer). Enables the render server.
            const VENUS              = 0x010;
            /// Cross-domain resource sharing and configured host channels.
            const CROSS_DOMAIN       = 0x020;
            /// DRM native contexts (virglrenderer).
            const DRM                = 0x040;
            const GFXSTREAM_GLES     = 0x100;
        }
    }
}

/// Builds the GPU device for the display backend that was set and registers
/// it. Built where the backend's concrete type is known, so the device holds
/// the backend without boxing it.
#[cfg(feature = "gpu")]
struct GpuAttachArgs {
    backend_config: GpuBackendConfig,
    #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
    export_table: Option<devices::virtio::fs::ExportTable>,
}

#[cfg(feature = "gpu")]
type AttachGpu = Box<
    dyn FnOnce(&mut AttachContext<'_, '_>, GpuAttachArgs) -> Result<(), ConfigurationError> + Send,
>;

#[cfg(feature = "gpu")]
fn attach_gpu(backend: impl DisplayBackend + 'static) -> AttachGpu {
    Box::new(move |ctx, args| {
        let num_scanouts = checked_max_displays(&backend)?;
        if num_scanouts > 0
            && !backend
                .features()
                .contains(DisplayFeatures::BASIC_FRAMEBUFFER)
        {
            return Err(ConfigurationError::invalid_arg(
                "backend",
                "the built-in GPU requires BASIC_FRAMEBUFFER for display output",
            ));
        }
        let gpu = devices::virtio::Gpu::new(
            args.backend_config,
            num_scanouts,
            backend,
            #[cfg(target_os = "macos")]
            ctx.map_sender().expect("macOS requires map_sender for GPU"),
        )
        .map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the GPU device: {e:?}").into())
        })?;

        let inner = Arc::new(Mutex::new(gpu));

        if let Some(region) = ctx.gpu_shm_mapping() {
            inner.lock().unwrap().set_shm_mapping(Arc::clone(region));
        }

        #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
        if let Some(table) = args.export_table {
            inner.lock().unwrap().set_export_table(table);
        }

        ctx.register(inner)
    })
}

/// A virtio GPU device.
#[cfg(feature = "gpu")]
pub struct GpuDevice {
    backend_config: GpuBackendConfig,
    attach: AttachGpu,
    shm_size: usize,
    #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
    export_table: Option<devices::virtio::fs::ExportTable>,
}

#[cfg_attr(feature = "ffi", ffier::export(send, cfg = "feature = \"gpu\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "gpu"))]
impl GpuDevice {
    const DEFAULT_SHM_SIZE: usize = 1 << 33;

    /// Create a GPU device with the requested guest capsets and a no-op display backend.
    ///
    /// An empty mask selects Rutabaga's CPU-backed 2D backend.
    /// `CROSS_DOMAIN` can be used alone or with either renderer.
    /// Virglrenderer capsets require `gpu-virglrenderer`. Gfxstream capsets require
    /// `gpu-gfxstream`. Unknown bits, capsets from both renderers, or a renderer missing
    /// from the build return [`ConfigurationError::InvalidArg`].
    pub fn new(capsets: GpuCapset) -> Result<Self, ConfigurationError> {
        let virglrenderer = GpuCapset::VIRGL | GpuCapset::VENUS | GpuCapset::DRM;
        let gfxstream = GpuCapset::GFXSTREAM_VULKAN | GpuCapset::GFXSTREAM_GLES;
        let has_virglrenderer = capsets.intersects(virglrenderer);
        let has_gfxstream = capsets.intersects(gfxstream);
        if !GpuCapset::all().contains(capsets) {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                format!("unknown GPU capset bits {:#x}", capsets.bits()),
            ));
        }
        if has_gfxstream && has_virglrenderer {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                "GPU capsets mix virglrenderer and gfxstream",
            ));
        }
        if has_virglrenderer && !cfg!(feature = "gpu-virglrenderer") {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                "virglrenderer capsets need the gpu-virglrenderer feature",
            ));
        }
        if has_gfxstream && !cfg!(feature = "gpu-gfxstream") {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                "gfxstream capsets need the gpu-gfxstream feature",
            ));
        }

        Ok(Self {
            backend_config: GpuBackendConfig::new(capsets.bits()),
            attach: attach_gpu(NoopDisplayBackend),
            shm_size: Self::DEFAULT_SHM_SIZE,
            #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
            export_table: None,
        })
    }

    /// Display output requires `DisplayFeatures::BASIC_FRAMEBUFFER`.
    /// The GPU takes ownership of the display backend and drops any previous
    /// backend. It creates the context on the thread that will drive it.
    pub fn set_display_backend(&mut self, backend: impl DisplayBackend + 'static) {
        self.attach = attach_gpu(backend);
    }

    /// Let `fs` hand guest-exported host file descriptors to this GPU backend.
    ///
    /// Required for cross-domain shared memory (X11 sync fences, shared
    /// `/dev/shm`): the guest exports a file from `fs` with the `EXPORT_FD`
    /// ioctl and the backend resolves it by `(fsid, handle)` when it needs the
    /// pages the guest already mapped.
    ///
    /// Requires `CROSS_DOMAIN` in the GPU's capset mask and a host-backed
    /// `FsDevice` (returns `ConfigurationError::InvalidArg` for a NullFs).
    /// The table is created on the first call and shared with every filesystem
    /// passed here, so several filesystems can export through one GPU.
    #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
    pub fn share_cross_domain_fds(
        &mut self,
        fs: &mut FsDevice<'_>,
    ) -> Result<(), ConfigurationError> {
        if !self.backend_config.cross_domain_enabled() {
            return Err(ConfigurationError::invalid_arg(
                "capsets",
                "cross-domain fd sharing needs CROSS_DOMAIN",
            ));
        }
        let table = self.export_table.as_ref().cloned().unwrap_or_default();
        if fs
            .inner
            .lock()
            .unwrap()
            .set_export_table(table.clone())
            .is_none()
        {
            return Err(ConfigurationError::invalid_arg(
                "fs",
                "null filesystems cannot export host file descriptors",
            ));
        }
        if self.export_table.is_none() {
            self.export_table = Some(table);
        }
        Ok(())
    }

    /// Use EGL for the host renderer. Defaults to off.
    pub fn set_use_egl(&mut self, enable: bool) {
        self.backend_config.set_use_egl(enable);
    }

    /// Use GLES for virglrenderer's host context.
    /// For gfxstream, the GLES capset controls GLES support.
    pub fn set_use_gles(&mut self, enable: bool) {
        self.backend_config.set_use_gles(enable);
    }

    pub fn set_use_surfaceless(&mut self, enable: bool) {
        self.backend_config.set_use_surfaceless(enable);
    }

    /// Use the virglrenderer render server. Venus always enables it.
    pub fn set_render_server(&mut self, enable: bool) {
        self.backend_config.set_render_server(enable);
    }

    /// Take ownership of a virglrenderer server descriptor and enable the server.
    /// Pass `None` to clear the descriptor.
    #[cfg(not(target_os = "windows"))]
    pub fn set_render_server_fd(&mut self, fd: Option<OwnedFd>) {
        self.backend_config.set_render_server_fd(fd);
    }

    pub fn set_shm_size(&mut self, bytes: u64) {
        self.shm_size = bytes as usize;
    }

    /// Set or clear one host socket path. Setting a path requires `CROSS_DOMAIN`.
    /// Pass `None` (`KRUN_PATH(NULL)` in C) to clear the path.
    #[cfg(target_os = "linux")]
    pub fn set_cross_domain_channel_path(
        &mut self,
        channel: CrossDomainChannel,
        path: Option<&Path>,
    ) -> Result<(), ConfigurationError> {
        self.backend_config
            .set_cross_domain_channel_path(channel, path.map(Path::to_path_buf))
            .map_err(|_| {
                ConfigurationError::invalid_arg("path", "cross-domain channels need CROSS_DOMAIN")
            })
    }

    /// Discover one Wayland, X11, or PipeWire socket from the host environment.
    /// Setting a path requires `CROSS_DOMAIN`.
    #[cfg(target_os = "linux")]
    pub fn set_cross_domain_channel_from_env(
        &mut self,
        channel: CrossDomainChannel,
    ) -> Result<(), ConfigurationError> {
        self.backend_config
            .set_cross_domain_channel_from_env(channel)
            .map_err(|error| match error {
                GpuError::CrossDomainPathUnavailable => ConfigurationError::Internal(
                    format!("{channel:?} host socket path not found in the environment").into(),
                ),
                _ => ConfigurationError::invalid_arg(
                    "capsets",
                    "cross-domain channels need CROSS_DOMAIN",
                ),
            })
    }

    /// Set or clear the DRM render node for virglrenderer EGL.
    /// Setting a path requires a capset mask without `CROSS_DOMAIN`.
    #[cfg(target_os = "linux")]
    pub fn set_drm_render_node(&mut self, path: Option<&Path>) -> Result<(), ConfigurationError> {
        self.backend_config
            .set_drm_render_node(path.map(Path::to_path_buf))
            .map_err(|_| {
                ConfigurationError::invalid_arg(
                    "path",
                    "a DRM render node cannot be combined with CROSS_DOMAIN",
                )
            })
    }
}

#[cfg(feature = "gpu")]
impl sealed::Device for GpuDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"gpu\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "gpu"))]
impl<'vmm> AttachDevice<'vmm> for GpuDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            gpu_shm: Some(self.shm_size),
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        (self.attach)(
            ctx,
            GpuAttachArgs {
                backend_config: self.backend_config,
                #[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
                export_table: self.export_table,
            },
        )
    }
}

/// A vhost-user device that connects to an external backend via a Unix socket.
///
/// The backend process handles device I/O on behalf of the guest. Because the
/// backend must access guest memory directly, this device requires
/// process-shareable (file-backed) guest memory — the requirement is declared
/// via [`AttachDevice::requirements`] and flows into
/// `create_guest_memory`'s `use_vhost_user` argument automatically.
#[cfg(all(feature = "vhost-user", target_os = "linux"))]
pub struct VhostUserDevice {
    device: devices::virtio::VhostUserDevice,
    shm_size: Option<usize>,
    backend_shm_size: Option<usize>,
    attach: AttachVhostUser,
}

/// Attaches the display backend (if any) and registers the vhost-user device.
/// Built where the backend's concrete type is known.
#[cfg(all(feature = "vhost-user", target_os = "linux"))]
type AttachVhostUser = Box<
    dyn FnOnce(
            &mut AttachContext<'_, '_>,
            devices::virtio::VhostUserDevice,
        ) -> Result<(), ConfigurationError>
        + Send,
>;

#[cfg(all(feature = "vhost-user", target_os = "linux"))]
fn register_vhost_user<F: DisplayBackend + 'static>(
    ctx: &mut AttachContext<'_, '_>,
    device: devices::virtio::VhostUserDevice<F>,
) -> Result<(), ConfigurationError> {
    let inner = Arc::new(Mutex::new(device));
    ctx.subscribe_events(inner.clone())?;
    ctx.register(inner)
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(send, cfg = "all(feature = \"vhost-user\", target_os = \"linux\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(feature = "vhost-user", target_os = "linux"))
)]
impl VhostUserDevice {
    /// Create a new vhost-user device.
    ///
    /// # Arguments
    ///
    /// - `device_type`: virtio device type ID (e.g. 4 for RNG, 32 for Sound).
    /// - `socket_path`: path to the vhost-user Unix domain socket.
    /// - `name`: human-readable name for logging. If empty, defaults to
    ///   `"vhost-user-{device_type}"`.
    /// - `num_queues`: number of queues (0 = query backend via MQ protocol).
    /// - `queue_sizes`: size for each queue (empty slice = use default of 256).
    pub fn new(
        device_type: u32,
        socket_path: &Path,
        name: &str,
        num_queues: u16,
        queue_sizes: &[u16],
    ) -> Result<Self, ConfigurationError> {
        let name = if name.is_empty() {
            format!("vhost-user-{device_type}")
        } else {
            name.to_string()
        };
        let device = devices::virtio::VhostUserDevice::new(
            socket_path,
            device_type,
            name,
            num_queues,
            queue_sizes,
        )
        .map_err(|e| ConfigurationError::Internal(format!("vhost-user: {e}").into()))?;

        let backend_shm_size = if device_type == devices::virtio::vhost_user::VIRTIO_ID_GPU {
            device.query_shmem_size()
        } else {
            None
        };

        Ok(Self {
            device,
            shm_size: None,
            backend_shm_size,
            attach: Box::new(register_vhost_user),
        })
    }

    /// The vhost-user GPU takes ownership of the display backend and drops
    /// any previous backend. It creates the context on the thread that will
    /// drive it.
    pub fn set_display_backend(&mut self, backend: impl DisplayBackend + 'static) {
        self.attach = Box::new(move |ctx, device| {
            checked_max_displays(&backend)?;
            register_vhost_user(ctx, device.with_display_backend(backend))
        });
    }

    pub fn set_shm_size(&mut self, _shmid: u8, size: usize) {
        self.shm_size = Some(size);
    }
}

#[cfg(all(feature = "vhost-user", target_os = "linux"))]
impl sealed::Device for VhostUserDevice {}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "all(feature = \"vhost-user\", target_os = \"linux\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(feature = "vhost-user", target_os = "linux"))
)]
impl<'vmm> AttachDevice<'vmm> for VhostUserDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        let gpu_shm = if self.device.device_type() == devices::virtio::vhost_user::VIRTIO_ID_GPU {
            self.shm_size.or(self.backend_shm_size)
        } else {
            None
        };

        DeviceRequirements {
            process_shareable_memory: true,
            #[cfg(any(feature = "gpu", feature = "vhost-user"))]
            gpu_shm,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        mut self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        let wants_gpu_shm = self.device.device_type() == devices::virtio::vhost_user::VIRTIO_ID_GPU
            && self.shm_size.or(self.backend_shm_size).is_some();

        #[cfg(any(feature = "gpu", feature = "vhost-user"))]
        if wants_gpu_shm && let Some(region) = ctx.resolved_gpu_shm_region() {
            self.device.set_shm_region(region.into());
        }

        (self.attach)(ctx, self.device)
    }
}

#[cfg(all(unix, feature = "input"))]
type AttachInput =
    Box<dyn FnOnce(&mut AttachContext<'_, '_>) -> Result<(), ConfigurationError> + Send>;

/// A virtio input device forwarding host input events to the guest.
#[cfg(all(unix, feature = "input"))]
pub struct InputDevice {
    attach: AttachInput,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(send, cfg = "all(feature = \"input\", unix)")
)]
#[cfg_attr(not(feature = "ffi"), cfg(all(unix, feature = "input")))]
impl InputDevice {
    /// Takes ownership of the input backend.
    pub fn new(backend: impl InputBackend + 'static) -> Self {
        Self {
            attach: Box::new(move |ctx| {
                use devices::virtio::input::Input;
                let device = Input::new(backend).map_err(|e| {
                    ConfigurationError::Internal(
                        format!("cannot create the input device: {e:?}").into(),
                    )
                })?;
                ctx.register(Arc::new(Mutex::new(device)))
            }),
        }
    }

    /// Duplicates a Linux evdev descriptor and sets it to nonblocking mode.
    #[cfg(target_os = "linux")]
    pub fn new_from_fd(input_fd: BorrowedFd<'_>) -> Result<Self, ConfigurationError> {
        use devices::virtio::input::passthrough::PassthroughInputBackend;

        let backend = PassthroughInputBackend::new(input_fd)
            .map_err(os_error("set up the evdev input backend"))?;
        Ok(Self::new(backend))
    }
}

#[cfg(all(feature = "input", unix))]
impl sealed::Device for InputDevice {}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "all(feature = \"input\", unix)"))]
#[cfg_attr(not(feature = "ffi"), cfg(all(unix, feature = "input")))]
impl<'vmm> AttachDevice<'vmm> for InputDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(
        self: Box<Self>,
        ctx: &mut AttachContext<'_, 'vmm>,
    ) -> Result<(), ConfigurationError> {
        (self.attach)(ctx)
    }
}

/// Walk parent directory components in a virtual entry tree, returning the
/// children vec of the deepest parent.
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
fn resolve_parent_dirs<'vmm, 'b>(
    entries: &'b mut Vec<VirtualDirEntry<'vmm>>,
    parents: &[&[u8]],
) -> Result<&'b mut Vec<VirtualDirEntry<'vmm>>, ConfigurationError> {
    let mut current = entries;
    for &component in parents {
        if component.is_empty() {
            return Err(ConfigurationError::invalid_arg(
                "path",
                "an overlay path has an empty component",
            ));
        }
        let dir = current
            .iter_mut()
            .find(|e| e.name.as_c_str().to_bytes() == component)
            .ok_or_else(|| {
                ConfigurationError::invalid_arg(
                    "path",
                    format!("overlay directory {component:?} has not been added"),
                )
            })?;
        match &mut dir.entry.content {
            VirtualEntryContent::Dir { children } => current = children,
            _ => {
                return Err(ConfigurationError::invalid_arg(
                    "path",
                    format!("overlay entry {component:?} is not a directory"),
                ));
            }
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    #[test]
    fn overlay_preserves_non_utf8_names_and_rejects_invalid_paths_atomically() {
        let mut overlay = FsOverlay::new();
        overlay.add_dir(b"/etc-\xff", 0o755).unwrap();
        for path in [
            b"etc-\xff/bad\0name".as_slice(),
            b"etc-\xff//file",
            b"etc-\xff/",
        ] {
            assert!(overlay.add_file(path, b"", 0o644, false).is_err());
        }
        overlay
            .add_file(b"etc-\xff/\xfe", b"contents", 0o644, false)
            .unwrap();
        let entries = overlay.into_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.as_bytes(), b"etc-\xff");
        let VirtualEntryContent::Dir { children } = &entries[0].entry.content else {
            panic!()
        };
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].name.as_bytes(), b"\xfe");
    }

    #[test]
    fn test_vsock_accepts_inet_and_disabled_tsi() {
        for flags in [
            TsiFlags::empty(),
            TsiFlags::HIJACK_INET,
            TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR,
            TsiFlags::HIJACK_INET | TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR,
        ] {
            assert!(VsockDevice::new(3, flags).is_ok(), "flags={flags:?}");
        }
    }

    #[test]
    fn test_vsock_unix_hijacking_host_support() {
        for flags in [
            TsiFlags::HIJACK_UNIX,
            TsiFlags::HIJACK_UNIX | TsiFlags::HIJACK_INET,
            TsiFlags::HIJACK_UNIX | TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR,
            TsiFlags::all(),
        ] {
            let result = VsockDevice::new(3, flags);
            if cfg!(target_os = "macos") {
                assert!(matches!(result, Err(ConfigurationError::InvalidArg(_))));
            } else {
                assert!(result.is_ok(), "flags={flags:?}");
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_balloon_replaces_guest_ram_only_in_the_replace_mode() {
        let mut balloon = BalloonDevice::new().unwrap();
        assert_eq!(balloon.requirements().guest_ram_block_size, None);

        balloon.set_free_page_reporting_mode(FreePageReportingMode::Replace);
        assert_eq!(balloon.requirements().guest_ram_block_size, Some(2 << 20));

        balloon.set_free_page_reporting_mode(FreePageReportingMode::Default);
        assert_eq!(balloon.requirements().guest_ram_block_size, None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_balloon_asks_for_ram_in_blocks_of_the_reclaim_block_size() {
        let mut balloon = BalloonDevice::new().unwrap();
        balloon.set_free_page_reporting_mode(FreePageReportingMode::Replace);

        balloon.set_reclaim_block_size(64 << 10).unwrap();

        assert_eq!(balloon.requirements().guest_ram_block_size, Some(64 << 10));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_balloon_refuses_a_reclaim_block_size_that_is_not_whole_pages() {
        let mut balloon = BalloonDevice::new().unwrap();
        balloon.set_free_page_reporting_mode(FreePageReportingMode::Replace);

        for block_size in [0, 4096, 3 << 20] {
            assert!(
                matches!(
                    balloon.set_reclaim_block_size(block_size),
                    Err(ConfigurationError::InvalidArg(_))
                ),
                "{block_size}"
            );
        }
        assert_eq!(balloon.requirements().guest_ram_block_size, Some(2 << 20));
    }

    #[cfg(unix)]
    #[test]
    fn test_console_add_default_console_is_atomic_on_error() {
        use std::io::pipe;
        use std::os::fd::AsFd;

        let (stdin_r, _stdin_w) = pipe().unwrap();
        let (_stdout_r, stdout_w) = pipe().unwrap();

        let mut builder = ConsoleDevice::builder();
        let bad_stderr = unsafe { BorrowedFd::borrow_raw(i32::MAX) };
        let res = builder.add_default_console(
            Some(stdin_r.as_fd()),
            Some(stdout_w.as_fd()),
            Some(bad_stderr),
        );
        assert!(res.is_err());
        assert!(builder.ports.is_empty());
        assert!(builder.tty_fds.is_empty());

        let (_stderr_r, stderr_w) = pipe().unwrap();
        builder
            .add_default_console(
                Some(stdin_r.as_fd()),
                Some(stdout_w.as_fd()),
                Some(stderr_w.as_fd()),
            )
            .unwrap();
        let console = builder.build().unwrap();
        assert_eq!(console.ports.len(), 4);
    }
}

#[cfg(all(
    test,
    feature = "gpu",
    target_os = "linux",
    not(any(feature = "tee", feature = "aws-nitro"))
))]
mod gpu_cross_domain_tests {
    use std::path::Path;
    use std::sync::Arc;

    use super::{FsDevice, GpuCapset, GpuDevice};
    use crate::api::error::ConfigurationError;

    #[test]
    fn share_cross_domain_fds_validates_capset_and_fs() {
        let mut gpu = GpuDevice::new(GpuCapset::empty()).unwrap();
        let mut fs = FsDevice::new("/dev/root", Path::new("/")).unwrap();
        assert!(matches!(
            gpu.share_cross_domain_fds(&mut fs),
            Err(ConfigurationError::InvalidArg(_))
        ));
        assert!(gpu.export_table.is_none());

        let mut gpu = GpuDevice::new(GpuCapset::CROSS_DOMAIN).unwrap();
        let mut null_fs = FsDevice::new_null("null").unwrap();
        assert!(matches!(
            gpu.share_cross_domain_fds(&mut null_fs),
            Err(ConfigurationError::InvalidArg(_))
        ));
        assert!(gpu.export_table.is_none());

        let mut fs1 = FsDevice::new("fs1", Path::new("/")).unwrap();
        let mut fs2 = FsDevice::new("fs2", Path::new("/")).unwrap();
        gpu.share_cross_domain_fds(&mut fs1).unwrap();
        let first_table = gpu.export_table.as_ref().unwrap().clone();
        gpu.share_cross_domain_fds(&mut fs2).unwrap();
        assert!(Arc::ptr_eq(
            &first_table,
            gpu.export_table.as_ref().unwrap()
        ));
    }
}
#[cfg(all(test, feature = "net", unix))]
mod net_flags_tests {
    use super::{NetDevice, NetFlags};
    use crate::api::error::ConfigurationError;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::path::Path;

    const MAC: [u8; 6] = [0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xee];

    #[test]
    fn dropping_inactive_devices_closes_their_sockets() {
        use std::io::{ErrorKind, Read};

        let (fd, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let device =
            NetDevice::new_unixstream_fd("stream", fd.into(), MAC, 0, NetFlags::empty()).unwrap();
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        drop(device);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);

        let (fd, peer) = UnixDatagram::pair().unwrap();
        let device =
            NetDevice::new_unixgram_fd("gram", fd.into(), MAC, 0, NetFlags::empty()).unwrap();
        peer.send(b"x").unwrap();
        drop(device);
        assert!(peer.send(b"x").is_err());
    }

    #[test]
    fn unixstream_rejects_vnet_hdr() {
        let (fd, _peer) = UnixStream::pair().unwrap();
        let res =
            NetDevice::new_unixstream_fd("net0", OwnedFd::from(fd), MAC, 0, NetFlags::VNET_HDR);
        assert!(matches!(res, Err(ConfigurationError::InvalidArg(_))));
        let res = NetDevice::new_unixstream_path(
            "net0",
            Path::new("/nonexistent"),
            MAC,
            0,
            NetFlags::VNET_HDR,
        );
        assert!(matches!(res, Err(ConfigurationError::InvalidArg(_))));
    }

    #[test]
    fn unixgram_path_rejects_vnet_hdr_with_vfkit() {
        let res = NetDevice::new_unixgram_path(
            "net0",
            Path::new("/nonexistent"),
            MAC,
            0,
            NetFlags::VNET_HDR | NetFlags::VFKIT,
        );
        assert!(matches!(res, Err(ConfigurationError::InvalidArg(_))));
    }

    #[test]
    fn unixgram_fd_accepts_vnet_hdr() {
        let (fd, _peer) = UnixDatagram::pair().unwrap();
        let res = NetDevice::new_unixgram_fd("net0", OwnedFd::from(fd), MAC, 0, NetFlags::VNET_HDR);
        assert!(res.is_ok());
    }
}

#[cfg(all(test, feature = "gpu", unix))]
mod gpu_tests {
    use super::{GpuCapset, GpuDevice};
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn render_server_fd_replacement_closes_previous_fd() {
        let (fd1, mut peer1) = UnixStream::pair().unwrap();
        let (fd2, mut peer2) = UnixStream::pair().unwrap();

        let mut gpu = GpuDevice::new(GpuCapset::empty()).unwrap();
        gpu.set_render_server_fd(Some(OwnedFd::from(fd1)));
        gpu.set_render_server_fd(Some(OwnedFd::from(fd2)));

        let mut buf = [0u8; 1];
        assert_eq!(peer1.read(&mut buf).unwrap(), 0);

        gpu.set_render_server_fd(None);
        assert_eq!(peer2.read(&mut buf).unwrap(), 0);
    }
}
