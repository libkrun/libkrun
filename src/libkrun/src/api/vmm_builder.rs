use std::marker::PhantomData;
#[cfg(not(target_os = "windows"))]
use std::os::fd::{AsRawFd, BorrowedFd};
#[cfg(target_os = "windows")]
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::sync::{Arc, Mutex};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::vmm::VmCtl;
use crate::vmm::Vmm as InnerVmm;
use crate::vmm::resources::SerialConsoleConfig;
use crate::vmm::resources::VmResources;
use crate::vmm::vmm_config::machine_config::VmConfig;
use crossbeam_channel::unbounded;
use polly::event_manager::EventManager;
#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
use utils::eventfd::EventFd;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use utils::pollable_channel::PollableChannelSender;

use super::device_builders::DeviceManager;
use super::error::VmmError;
use super::payload::Payload;

#[derive(Default)]
pub struct VmmBuilder<'a> {
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    payload: Option<Payload>,
    device_manager: Option<Box<dyn DeviceManager<'a> + 'a>>,
    serial_consoles: Vec<SerialConsoleConfig>,
    kernel_console: Option<String>,
    nested_virt: bool,
    reset_exit_code: Option<u8>,
    invariant_tsc: bool,
    split_irqchip: bool,
    transparent_huge_pages: bool,
    acpi: bool,
    smbios_oem_strings: Vec<String>,
    shutdown_support: bool,
    #[cfg(target_os = "macos")]
    restore_from: Option<std::path::PathBuf>,
}

#[cfg_attr(feature = "ffi", ffier::export(invariant('a)))]
impl<'a> VmmBuilder<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn vcpus(mut self, count: u8) -> Result<Self, VmmError> {
        if count == 0 {
            return Err(VmmError::OutOfRange());
        }
        self.vcpus = Some(count);
        Ok(self)
    }

    pub fn ram_mib(mut self, mib: u32) -> Result<Self, VmmError> {
        if mib == 0 {
            return Err(VmmError::OutOfRange());
        }
        self.ram_mib = Some(mib);
        Ok(self)
    }

    pub fn payload(mut self, payload: Payload) -> Self {
        self.payload = Some(payload);
        self
    }

    /// Add devices using their manager's transport.
    ///
    /// PCI devices require ACPI to be enabled with [`VmmBuilder::acpi`].
    pub fn devices(mut self, devices: impl DeviceManager<'a>) -> Self {
        self.device_manager = Some(Box::new(devices));
        self
    }

    pub fn set_kernel_console(mut self, console: &str) -> Self {
        self.kernel_console = Some(console.to_string());
        self
    }

    /// Add a legacy serial console device with the given input and output file descriptors.
    ///
    /// Can be called multiple times to add multiple serial consoles (ttyS0, ttyS1, …).
    /// This is required for FreeBSD guests which use the legacy serial console instead
    /// of the virtio console.
    ///
    /// The descriptors are borrowed, not duplicated. They must remain open and valid
    /// until the VMM exits.
    #[cfg(not(target_os = "windows"))]
    pub fn add_serial_console(
        mut self,
        input_fd: Option<BorrowedFd<'a>>,
        output_fd: Option<BorrowedFd<'a>>,
    ) -> Result<Self, VmmError> {
        let in_fd = input_fd.map_or(-1, |fd| fd.as_raw_fd());
        let out_fd = output_fd.map_or(-1, |fd| fd.as_raw_fd());
        self.serial_consoles.push(SerialConsoleConfig {
            input_fd: in_fd,
            output_fd: out_fd,
        });
        Ok(self)
    }

    /// Add a legacy serial console device with the given Windows handles.
    ///
    /// Can be called multiple times to add multiple serial consoles (ttyS0, ttyS1, …).
    /// The handles are borrowed, not duplicated. They must remain valid until the VMM exits.
    #[cfg(target_os = "windows")]
    pub fn add_serial_console(
        mut self,
        input_handle: Option<BorrowedHandle<'a>>,
        output_handle: Option<BorrowedHandle<'a>>,
    ) -> Result<Self, VmmError> {
        self.serial_consoles.push(SerialConsoleConfig {
            input_handle: input_handle
                .map_or(INVALID_HANDLE_VALUE, |handle| handle.as_raw_handle()),
            output_handle: output_handle
                .map_or(INVALID_HANDLE_VALUE, |handle| handle.as_raw_handle()),
        });
        Ok(self)
    }

    pub fn nested_virt(mut self, enabled: bool) -> Self {
        self.nested_virt = enabled;
        self
    }

    /// Exit the process with `code` when the guest resets instead of
    /// powering off.
    ///
    /// By default both end the VMM with exit code 0. With a reset exit code
    /// the caller can tell a reboot from a shutdown and start the VM again.
    /// A guest reset reaches the VMM through PSCI SYSTEM_RESET on aarch64 and
    /// the i8042 reset line on x86_64; an exit code set by the guest init
    /// takes precedence.
    pub fn reset_exit_code(mut self, code: u8) -> Self {
        self.reset_exit_code = Some(code);
        self
    }

    /// Expose the host's invariant TSC capability to x86_64 guests.
    ///
    /// Disabled by default so Linux guests can prefer a paravirtual clock.
    /// Enabling this preserves backend support for CPUID.80000007H:EDX[8];
    /// it does not add support when the host lacks it.
    pub fn invariant_tsc(mut self, enabled: bool) -> Result<Self, VmmError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(VmmError::InvalidParam());
        }
        self.invariant_tsc = enabled;
        Ok(self)
    }

    pub fn split_irqchip(mut self, enabled: bool) -> Result<Self, VmmError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(VmmError::InvalidParam());
        }
        self.split_irqchip = enabled;
        Ok(self)
    }

    /// Ask for transparent huge pages for guest memory.
    ///
    /// Advises `MADV_HUGEPAGE` on guest memory, so a host with THP set to
    /// `madvise` backs it with huge pages. Building the VM fails if the host
    /// kernel is built without transparent huge page support. Only supported
    /// on Linux.
    pub fn transparent_huge_pages(mut self, enabled: bool) -> Result<Self, VmmError> {
        if enabled && !cfg!(target_os = "linux") {
            return Err(VmmError::InvalidParam());
        }
        self.transparent_huge_pages = enabled;
        Ok(self)
    }

    /// Enable ACPI table generation for x86_64 guests.
    ///
    /// When disabled (the default), virtio-mmio devices are passed on the kernel
    /// command line and SMP uses the MP table. When enabled, devices and the PCI
    /// host bridge are described in ACPI and the RSDP is published in boot parameters.
    pub fn acpi(mut self, enabled: bool) -> Result<Self, VmmError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(VmmError::InvalidParam());
        }
        self.acpi = enabled;
        Ok(self)
    }

    pub fn add_smbios_oem_string(mut self, s: &str) -> Self {
        self.smbios_oem_strings.push(s.to_string());
        self
    }

    /// Enable the optional guest shutdown device.
    ///
    /// When enabled on aarch64 macOS, [`VmmHandle::shutdown`] signals the
    /// guest through the PL061 GPIO device. The device is not attached by
    /// default. On other platforms, shutdown remains unsupported.
    pub fn shutdown_support(mut self, enabled: bool) -> Self {
        self.shutdown_support = enabled;
        self
    }

    /// Restore a single-vCPU HVF guest from a snapshot directory at build time.
    /// The VM configuration and device order must match the captured guest.
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    pub fn restore_from(mut self, path: &str) -> Result<Self, VmmError> {
        #[cfg(target_os = "macos")]
        {
            self.restore_from = Some(path.into());
            Ok(self)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (self, path);
            Err(VmmError::FeatureDisabled())
        }
    }

    pub fn build(self) -> Result<Vmm<'a>, VmmError> {
        build_vm(self).inspect_err(|e| log::error!("{e}"))
    }
}

enum VmmInner {
    Vmm {
        #[allow(dead_code)]
        vmm: Arc<Mutex<InnerVmm>>,
        event_manager: EventManager,
        #[allow(dead_code)]
        _worker_sender: crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        shutdown_efd: Option<EventFd>,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        pause_supported: bool,
    },
    #[cfg(feature = "aws-nitro")]
    Nitro(aws_nitro::enclave::NitroEnclave),
}

pub struct Vmm<'a> {
    inner: VmmInner,
    _lifetime: PhantomData<&'a ()>,
}

/// Handle to the inner VMM, usable from another thread while the
/// event loop runs on the main thread via [`Vmm::run`].
///
/// Obtain via [`Vmm::handle`] before calling `run()`.
// FIXME: make Vmm::run() non-blocking (requires making EventManager Send)
// so that run() returns a RunningVmm with wait(). Then this handle
// can be obtained from RunningVmm instead of requiring a pre-run call.
pub struct VmmHandle {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    vm_ctl_tx: PollableChannelSender<VmCtl>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pause_supported: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    shutdown_efd: Option<EventFd>,
}

impl Clone for VmmHandle {
    fn clone(&self) -> Self {
        Self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            vm_ctl_tx: self.vm_ctl_tx.clone(),
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            pause_supported: self.pause_supported,
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            shutdown_efd: self
                .shutdown_efd
                .as_ref()
                .map(|efd| efd.try_clone().expect("dup shutdown_efd")),
        }
    }
}

#[cfg_attr(feature = "ffi", ffier::export(send))]
impl VmmHandle {
    /// Queue a snapshot to the given directory, then exit the VM process.
    /// Only macOS/HVF supports capture. Pass zero for flags. Resume after
    /// capture (flag 1) is currently unsupported.
    pub fn snapshot(&self, path: &str, flags: u32) -> Result<(), VmmError> {
        #[cfg(target_os = "macos")]
        {
            use crate::vmm::snapshot::SnapshotFlags;
            let flags = match SnapshotFlags::from_bits(flags) {
                Some(SnapshotFlags::Exit) => SnapshotFlags::Exit,
                Some(SnapshotFlags::Resume) => return Err(VmmError::FeatureDisabled()),
                None => return Err(VmmError::InvalidParam()),
            };
            self.vm_ctl_tx
                .send(VmCtl::Snapshot(path.into(), flags))
                .map_err(|e| VmmError::Internal(format!("snapshot: {e}")))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (path, flags);
            Err(VmmError::FeatureDisabled())
        }
    }

    /// Request a VM pause. Success means the request was queued.
    /// The VMM processes it asynchronously and logs any execution failures.
    ///
    /// Returns [`VmmError::FeatureDisabled`] on Windows, for SEV and TDX guests,
    /// and with a split irqchip.
    pub fn pause(&self) -> Result<(), VmmError> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            if !self.pause_supported {
                return Err(VmmError::FeatureDisabled());
            }
            self.vm_ctl_tx
                .send(VmCtl::Pause)
                .map_err(|e| VmmError::Internal(format!("pause: {e}")))
        }
        #[cfg(target_os = "windows")]
        Err(VmmError::FeatureDisabled())
    }

    /// Request that a paused VM resume. Success means the request was queued.
    /// The VMM processes it asynchronously and logs any execution failures.
    ///
    /// Returns [`VmmError::FeatureDisabled`] where [`VmmHandle::pause`] does.
    pub fn resume(&self) -> Result<(), VmmError> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            if !self.pause_supported {
                return Err(VmmError::FeatureDisabled());
            }
            self.vm_ctl_tx
                .send(VmCtl::Resume)
                .map_err(|e| VmmError::Internal(format!("resume: {e}")))
        }
        #[cfg(target_os = "windows")]
        Err(VmmError::FeatureDisabled())
    }

    /// Signal the guest to perform an orderly ACPI shutdown.
    ///
    /// This requires [`VmmBuilder::shutdown_support`] to have been enabled
    /// before building the VMM. On aarch64 macOS it writes to the GPIO
    /// device's eventfd, which triggers a restart-key press in the guest. On
    /// other platforms, or when support was not enabled, it returns
    /// [`VmmError::FeatureDisabled`].
    pub fn shutdown(&self) -> Result<(), VmmError> {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            let Some(shutdown_efd) = &self.shutdown_efd else {
                return Err(VmmError::FeatureDisabled());
            };
            shutdown_efd
                .write(1)
                .map_err(|e| VmmError::Internal(format!("shutdown: {e}")))
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        Err(VmmError::FeatureDisabled())
    }
}

#[cfg_attr(feature = "ffi", ffier::export(covariant('a)))]
impl<'a> Vmm<'a> {
    /// Obtain a thread-safe handle to the inner VMM.
    ///
    /// Must be called before [`run`](Self::run) which consumes `self`.
    /// The handle can be moved to another thread for pause/resume.
    pub fn handle(&self) -> Result<VmmHandle, VmmError> {
        match &self.inner {
            VmmInner::Vmm {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                vmm,
                #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
                shutdown_efd,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                pause_supported,
                ..
            } => Ok(VmmHandle {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                vm_ctl_tx: vmm.lock().unwrap().vm_ctl_sender(),
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                pause_supported: *pause_supported,
                #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
                shutdown_efd: shutdown_efd
                    .as_ref()
                    .map(|efd| efd.try_clone().expect("dup shutdown_efd")),
            }),
            #[cfg(feature = "aws-nitro")]
            VmmInner::Nitro(_) => Err(VmmError::FeatureDisabled()),
        }
    }

    pub fn run(self) {
        match self.inner {
            VmmInner::Vmm {
                mut event_manager, ..
            } => loop {
                if let Err(e) = event_manager.run() {
                    log::error!("fatal event loop error: {e:?}");
                    return;
                }
            },
            #[cfg(feature = "aws-nitro")]
            VmmInner::Nitro(enclave) => {
                let exit_code = enclave.run().unwrap_or_else(|e| {
                    log::error!("Error running nitro enclave: {e}");
                    -libc::EINVAL
                });
                unsafe { libc::_exit(exit_code) }
            }
        }
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
pub fn check_nested_virt() -> bool {
    #[cfg(target_os = "macos")]
    {
        hvf::check_nested_virt().unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    {
        use std::fs;
        let paths = [
            "/sys/module/kvm_intel/parameters/nested",
            "/sys/module/kvm_amd/parameters/nested",
        ];
        paths.iter().any(|path| {
            fs::read_to_string(path).is_ok_and(|contents| {
                let val = contents.trim();
                val == "1" || val.eq_ignore_ascii_case("Y")
            })
        })
    }
    #[cfg(target_os = "windows")]
    {
        false
    }
}

fn build_vm(builder_cfg: VmmBuilder<'_>) -> Result<Vmm<'_>, VmmError> {
    use super::payload::PayloadKind;

    let vcpus_count = builder_cfg
        .vcpus
        .ok_or_else(|| VmmError::MissingConfig("vcpus not set".into()))?;
    let ram_mib = builder_cfg
        .ram_mib
        .ok_or_else(|| VmmError::MissingConfig("ram_mib not set".into()))?;
    let payload = builder_cfg
        .payload
        .ok_or_else(|| VmmError::MissingConfig("payload not set".into()))?;

    #[cfg(feature = "aws-nitro")]
    if let PayloadKind::Nitro(nitro_config) = payload.kind {
        let enclave = nitro_config
            .into_enclave(vcpus_count, ram_mib as usize)
            .map_err(|e| VmmError::MissingConfig(e.to_string()))?;
        return Ok(Vmm {
            inner: VmmInner::Nitro(enclave),
            _lifetime: PhantomData,
        });
    }

    let pci_enabled = builder_cfg
        .device_manager
        .as_ref()
        .is_some_and(|manager| manager.uses_pci());
    if pci_enabled && !builder_cfg.acpi {
        return Err(VmmError::InvalidParam());
    }

    let device_manager = builder_cfg
        .device_manager
        .ok_or_else(|| VmmError::MissingConfig("no device manager set".into()))?;

    let mut vm_resources = VmResources::default();
    vm_resources
        .set_vm_config(&VmConfig {
            vcpu_count: Some(vcpus_count),
            mem_size_mib: Some(ram_mib as usize),
            ht_enabled: Some(false),
            cpu_template: None,
        })
        .map_err(|e| {
            log::error!("vm config: {e:?}");
            VmmError::InvalidParam()
        })?;

    match payload.kind {
        PayloadKind::Kernel { bundle } => {
            vm_resources.kernel_bundle = Some(bundle);
        }
        PayloadKind::External { kernel } => {
            vm_resources.external_kernel = Some(kernel);
        }
        PayloadKind::Firmware { path } => {
            vm_resources
                .set_firmware_config(crate::vmm::vmm_config::firmware::FirmwareConfig { path });
        }
        #[cfg(feature = "tee")]
        PayloadKind::Tee {
            bundle,
            qboot_bundle,
            initrd_bundle,
            tee_config_path,
            #[cfg(feature = "tdx")]
            firmware_path,
        } => {
            vm_resources.kernel_bundle = Some(bundle);
            if let Some(qboot_bundle) = qboot_bundle {
                vm_resources.set_qboot_bundle(qboot_bundle).map_err(|e| {
                    log::error!("qboot bundle: {e}");
                    VmmError::InvalidParam()
                })?;
            }
            #[cfg(feature = "tdx")]
            if let Some(path) = firmware_path {
                vm_resources.set_tee_firmware_config(
                    crate::vmm::vmm_config::firmware::TeeFirmwareConfig {
                        fw_type: crate::vmm::vmm_config::firmware::TeeFirmwareType::TdShim,
                        path,
                    },
                );
            }
            vm_resources.set_initrd_bundle(initrd_bundle);
            vm_resources.set_tee_config(tee_config_path).map_err(|e| {
                log::error!("tee config: {e:?}");
                VmmError::InvalidParam()
            })?;
        }
        #[cfg(feature = "aws-nitro")]
        PayloadKind::Nitro(_) => unreachable!("handled above"),
    }

    vm_resources.kernel_cmdline.prolog = Some(payload.cmdline);

    vm_resources.nested_enabled = builder_cfg.nested_virt;
    vm_resources.reset_exit_code = builder_cfg.reset_exit_code;
    vm_resources.invariant_tsc = builder_cfg.invariant_tsc;
    vm_resources.split_irqchip = builder_cfg.split_irqchip;
    #[cfg(target_os = "linux")]
    {
        vm_resources.transparent_huge_pages = builder_cfg.transparent_huge_pages;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = builder_cfg.transparent_huge_pages;
    vm_resources.acpi_enabled = builder_cfg.acpi;
    if !builder_cfg.smbios_oem_strings.is_empty() {
        vm_resources.smbios_oem_strings = Some(builder_cfg.smbios_oem_strings);
    }

    if let Some(console) = builder_cfg.kernel_console {
        vm_resources.kernel_console = Some(console);
    }

    vm_resources.serial_consoles = builder_cfg.serial_consoles;

    let mut event_manager =
        EventManager::new().map_err(|e| VmmError::Internal(format!("{e:?}")))?;

    let (sender, receiver) = unbounded();

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    let shutdown_efd = if builder_cfg.shutdown_support {
        Some(EventFd::new(utils::eventfd::EFD_NONBLOCK).map_err(|_| VmmError::ResourceAlloc())?)
    } else {
        None
    };
    #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
    let _ = builder_cfg.shutdown_support;

    let inner = crate::vmm::builder::build_microvm(
        &vm_resources,
        &mut event_manager,
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        shutdown_efd
            .as_ref()
            .map(|efd| EventFd::try_clone(efd).expect("dup shutdown_efd")),
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        None,
        sender.clone(),
        #[cfg(target_os = "macos")]
        builder_cfg.restore_from.as_deref(),
        device_manager,
    )
    .map_err(|e| VmmError::BootError(format!("{e:?}")))?;

    let needs_worker = {
        #[cfg(any(feature = "amd-sev", feature = "tdx"))]
        {
            true
        }
        #[cfg(not(any(feature = "amd-sev", feature = "tdx")))]
        {
            #[cfg(target_arch = "x86_64")]
            {
                builder_cfg.split_irqchip
            }
            // On macOS, devices change the guest's memory map through the worker.
            #[cfg(not(target_arch = "x86_64"))]
            {
                cfg!(target_os = "macos")
            }
        }
    };

    if needs_worker {
        crate::vmm::worker::start_worker_thread(inner.clone(), receiver.clone())
            .map_err(|e| VmmError::Internal(format!("worker thread: {e}")))?;
    } else {
        let _ = receiver;
    }

    Ok(Vmm {
        inner: VmmInner::Vmm {
            vmm: inner,
            event_manager,
            _worker_sender: sender,
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            shutdown_efd,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            pause_supported: !cfg!(any(feature = "amd-sev", feature = "tdx"))
                && !builder_cfg.split_irqchip,
        },
        _lifetime: PhantomData,
    })
}
