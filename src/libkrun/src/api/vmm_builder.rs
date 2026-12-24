use std::marker::PhantomData;
#[cfg(not(target_os = "windows"))]
use std::os::fd::{AsRawFd, BorrowedFd};
#[cfg(target_os = "windows")]
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::sync::{Arc, Mutex, MutexGuard};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::Duration;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::vmm::VmCtl;
use crate::vmm::resources::SerialConsoleConfig;
use crate::vmm::resources::VmResources;
use crate::vmm::vmm_config::machine_config::{VmConfig, VmConfigError};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::vmm::waited_ctl::{CtlWaiter, WaitError, WaitedCtl, waited_ctl};
use crate::vmm::{FC_EXIT_CODE_GENERIC_ERROR, Vmm as InnerVmm};
use crossbeam_channel::unbounded;
use polly::event_manager::EventManager;
#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
use utils::eventfd::EventFd;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use utils::pollable_channel::{PollableChannelReciever, PollableChannelSender};

use super::device_builders::DeviceManager;
use super::error::{ConfigurationError, StartError, VmControlError};
use super::payload::Payload;

// ffier recognizes `Never` as an uninhabited success type. Stable Rust only
// permits spelling `!` in a function return type.
mod never {
    pub trait ReturnType {
        type Output;
    }

    impl<T> ReturnType for fn() -> T {
        type Output = T;
    }

    pub type Never = <fn() -> ! as ReturnType>::Output;
}

use never::Never;

/// Builder for a VM.
///
/// `'vmm` is the VM's runtime lifetime. Every borrowed resource passed to the
/// builder, its device managers and its devices — file descriptors, virtual
/// overlay data, input and display backends — must stay valid for all of
/// `'vmm`. The built [`Vmm`] keeps the same parameter, so it cannot outlive
/// anything it borrowed.
#[derive(Default)]
pub struct VmmBuilder<'vmm> {
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    payload: Option<Payload>,
    device_manager: Option<Box<dyn DeviceManager<'vmm> + 'vmm>>,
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
}

#[cfg_attr(feature = "ffi", ffier::export(invariant('vmm)))]
impl<'vmm> VmmBuilder<'vmm> {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn vcpus(&mut self, count: u8) -> Result<&mut Self, ConfigurationError> {
        if count == 0 {
            return Err(ConfigurationError::invalid_arg(
                "count",
                "the vCPU count must be at least 1",
            ));
        }
        self.vcpus = Some(count);
        Ok(self)
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn ram_mib(&mut self, mib: u32) -> Result<&mut Self, ConfigurationError> {
        if mib == 0 {
            return Err(ConfigurationError::invalid_arg(
                "mib",
                "the RAM size must be at least 1 MiB",
            ));
        }
        self.ram_mib = Some(mib);
        Ok(self)
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn payload(&mut self, payload: Payload) -> &mut Self {
        self.payload = Some(payload);
        self
    }

    /// Add devices using their manager's transport.
    ///
    /// PCI devices require ACPI to be enabled with [`VmmBuilder::acpi`].
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn devices(&mut self, devices: impl DeviceManager<'vmm>) -> &mut Self {
        self.device_manager = Some(Box::new(devices));
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn kernel_console(&mut self, console: &str) -> &mut Self {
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
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_serial_console(
        &mut self,
        input_fd: Option<BorrowedFd<'vmm>>,
        output_fd: Option<BorrowedFd<'vmm>>,
    ) -> Result<&mut Self, ConfigurationError> {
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
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_serial_console(
        &mut self,
        input_handle: Option<BorrowedHandle<'vmm>>,
        output_handle: Option<BorrowedHandle<'vmm>>,
    ) -> Result<&mut Self, ConfigurationError> {
        self.serial_consoles.push(SerialConsoleConfig {
            input_handle: input_handle
                .map_or(INVALID_HANDLE_VALUE, |handle| handle.as_raw_handle()),
            output_handle: output_handle
                .map_or(INVALID_HANDLE_VALUE, |handle| handle.as_raw_handle()),
        });
        Ok(self)
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn nested_virt(&mut self, enabled: bool) -> &mut Self {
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
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn reset_exit_code(&mut self, code: u8) -> &mut Self {
        self.reset_exit_code = Some(code);
        self
    }

    /// Expose the host's invariant TSC capability to x86_64 guests.
    ///
    /// Disabled by default so Linux guests can prefer a paravirtual clock.
    /// Enabling this preserves backend support for CPUID.80000007H:EDX[8];
    /// it does not add support when the host lacks it.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn invariant_tsc(&mut self, enabled: bool) -> Result<&mut Self, ConfigurationError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(ConfigurationError::invalid_arg(
                "enabled",
                "invariant TSC is only available on x86_64",
            ));
        }
        self.invariant_tsc = enabled;
        Ok(self)
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn split_irqchip(&mut self, enabled: bool) -> Result<&mut Self, ConfigurationError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(ConfigurationError::invalid_arg(
                "enabled",
                "a split irqchip is only available on x86_64",
            ));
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
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn transparent_huge_pages(
        &mut self,
        enabled: bool,
    ) -> Result<&mut Self, ConfigurationError> {
        if enabled && !cfg!(target_os = "linux") {
            return Err(ConfigurationError::invalid_arg(
                "enabled",
                "transparent huge pages are only available on Linux",
            ));
        }
        self.transparent_huge_pages = enabled;
        Ok(self)
    }

    /// Enable ACPI table generation for x86_64 guests.
    ///
    /// When disabled (the default), virtio-mmio devices are passed on the kernel
    /// command line and SMP uses the MP table. When enabled, devices and the PCI
    /// host bridge are described in ACPI and the RSDP is published in boot parameters.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn acpi(&mut self, enabled: bool) -> Result<&mut Self, ConfigurationError> {
        if enabled && !cfg!(target_arch = "x86_64") {
            return Err(ConfigurationError::invalid_arg(
                "enabled",
                "ACPI is only available on x86_64",
            ));
        }
        self.acpi = enabled;
        Ok(self)
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn add_smbios_oem_string(&mut self, s: &str) -> &mut Self {
        self.smbios_oem_strings.push(s.to_string());
        self
    }

    /// Enable the optional guest shutdown device.
    ///
    /// When enabled on aarch64 macOS, [`VmmHandle::shutdown`] signals the
    /// guest through the PL061 GPIO device. The device is not attached by
    /// default. On other platforms, shutdown remains unsupported.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn shutdown_support(&mut self, enabled: bool) -> &mut Self {
        self.shutdown_support = enabled;
        self
    }

    pub fn build(self) -> Result<Vmm<'vmm>, ConfigurationError> {
        build_vm(self).inspect_err(|e| log::error!("{e}"))
    }
}

enum VmmInner {
    Vmm {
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

/// A built VM.
///
/// `'vmm` is the VM's runtime lifetime: everything the VM borrowed from the
/// host at build time stays borrowed for as long as the VM exists.
pub struct Vmm<'vmm> {
    // Drop the connection before the event loop and the devices it controls.
    connection: ControlConnection,
    inner: VmmInner,
    _lifetime: PhantomData<&'vmm ()>,
}

struct ControlConnection {
    connected: Arc<Mutex<bool>>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    vm_ctl_rx: Option<PollableChannelReciever<VmCtl>>,
}

impl ControlConnection {
    fn new(
        #[cfg(any(target_os = "macos", target_os = "linux"))] vm_ctl_rx: Option<
            PollableChannelReciever<VmCtl>,
        >,
    ) -> Self {
        Self {
            connected: Arc::new(Mutex::new(true)),
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            vm_ctl_rx,
        }
    }
}

impl Drop for ControlConnection {
    fn drop(&mut self) {
        // No request is queued once this is false.
        *self.connected.lock().unwrap() = false;
        // The handles keep the queue alive, so the callers waiting for the requests in it
        // only wake up if they are dropped here.
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(vm_ctl_rx) = &self.vm_ctl_rx {
            while let Ok(Some(_)) = vm_ctl_rx.try_recv() {}
        }
    }
}

/// Handle to the inner VMM, usable from another thread while the
/// event loop runs on the main thread via [`Vmm::run_and_exit`].
///
/// Obtain via [`Vmm::handle`] before calling `run_and_exit()`.
/// Requests return [`VmControlError::Disconnected`] after the VM stops
/// processing requests or is dropped.
// FIXME: add a non-blocking Vmm::run() (requires making EventManager Send)
// so that run() returns a RunningVmm with wait(). Then this handle
// can be obtained from RunningVmm instead of requiring a pre-run call.
pub struct VmmHandle {
    connected: Arc<Mutex<bool>>,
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
            connected: self.connected.clone(),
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
    /// Request a VM pause. Success means the request was queued.
    /// The VMM processes it asynchronously and logs any execution failures.
    ///
    /// Returns [`VmControlError::Unsupported`] on Windows, for SEV and TDX
    /// guests, and with a split irqchip.
    pub fn pause(&self) -> Result<(), VmControlError> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.queue("pause", VmCtl::Pause).map(drop)
        }
        #[cfg(target_os = "windows")]
        {
            let _connection = self.lock_connection()?;
            Err(VmControlError::unsupported(
                "pause",
                "pausing a VM is not supported on Windows",
            ))
        }
    }

    /// Request that a paused VM resume. Success means the request was queued.
    /// The VMM processes it asynchronously and logs any execution failures.
    ///
    /// Returns [`VmControlError::Unsupported`] where [`VmmHandle::pause`]
    /// does.
    pub fn resume(&self) -> Result<(), VmControlError> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.queue("resume", VmCtl::Resume).map(drop)
        }
        #[cfg(target_os = "windows")]
        {
            let _connection = self.lock_connection()?;
            Err(VmControlError::unsupported(
                "resume",
                "resuming a VM is not supported on Windows",
            ))
        }
    }

    /// Pause the VM and wait until every vCPU has stopped executing.
    ///
    /// This blocks the calling thread. To make other requests meanwhile, use
    /// another handle: a clone in Rust, or one from a second call to
    /// `krun_vmm_handle()` in C.
    ///
    /// Device worker threads keep running, so I/O the guest submitted before
    /// the pause can still complete afterwards.
    ///
    /// If the VM does not start pausing within `timeout_ms`, the request is
    /// withdrawn and this returns [`VmControlError::TimedOut`]: the VM will not
    /// pause later. A pause that has started cannot be withdrawn, so this waits
    /// for its outcome, even past `timeout_ms`. With a `timeout_ms` of 0, the
    /// request is withdrawn unless the VM starts it at once, so it usually
    /// times out.
    ///
    /// On Linux, this returns [`VmControlError::Internal`] if a vCPU does not
    /// stop within a second, and leaves the VM running. The vCPUs that had
    /// stopped may still be about to run again;
    /// [`VmmHandle::resume_wait`] waits until they do.
    ///
    /// Returns [`VmControlError::Unsupported`] where [`VmmHandle::pause`]
    /// does.
    pub fn pause_wait(&self, timeout_ms: u32) -> Result<(), VmControlError> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let request = self.queue("pause", VmCtl::Pause)?;
            wait_for("pause", request, timeout_ms)
        }
        #[cfg(target_os = "windows")]
        {
            let _ = timeout_ms;
            self.pause()
        }
    }

    /// Resume a paused VM and wait until every vCPU executes again.
    ///
    /// This blocks the calling thread like [`VmmHandle::pause_wait`].
    /// `timeout_ms`, including a value of 0, works as it does there, and so do
    /// [`VmControlError::TimedOut`] and [`VmControlError::Unsupported`]. After a
    /// [`VmControlError::Internal`] some vCPUs may not run yet, and the call can
    /// be repeated.
    pub fn resume_wait(&self, timeout_ms: u32) -> Result<(), VmControlError> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let request = self.queue("resume", VmCtl::Resume)?;
            wait_for("resume", request, timeout_ms)
        }
        #[cfg(target_os = "windows")]
        {
            let _ = timeout_ms;
            self.resume()
        }
    }

    /// Signal the guest to perform an orderly ACPI shutdown.
    ///
    /// This requires [`VmmBuilder::shutdown_support`] to have been enabled
    /// before building the VMM. On aarch64 macOS it writes to the GPIO
    /// device's eventfd, which triggers a restart-key press in the guest. On
    /// other platforms, or when support was not enabled, it returns
    /// [`VmControlError::Unsupported`].
    pub fn shutdown(&self) -> Result<(), VmControlError> {
        let _connection = self.lock_connection()?;
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            let Some(shutdown_efd) = &self.shutdown_efd else {
                return Err(VmControlError::unsupported(
                    "shutdown",
                    "shutdown support was not enabled with VmmBuilder::shutdown_support",
                ));
            };
            shutdown_efd.write(1).map_err(|e| {
                VmControlError::Internal(
                    format!("cannot signal the guest to shut down: {e}").into(),
                )
            })
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        Err(VmControlError::unsupported(
            "shutdown",
            "orderly shutdown is only supported on aarch64 macOS",
        ))
    }
}

impl VmmHandle {
    fn lock_connection(&self) -> Result<MutexGuard<'_, bool>, VmControlError> {
        let connected = self.connected.lock().unwrap();
        if !*connected {
            return Err(VmControlError::Disconnected);
        }
        Ok(connected)
    }

    /// Queue a request for the event loop and return the side that can wait for its outcome.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn queue(
        &self,
        operation: &str,
        ctl: impl FnOnce(WaitedCtl) -> VmCtl,
    ) -> Result<CtlWaiter, VmControlError> {
        let _connection = self.lock_connection()?;
        self.check_pause_supported()?;
        let (request, waiter) = waited_ctl();
        self.vm_ctl_tx.send(ctl(request)).map_err(|e| {
            VmControlError::Internal(format!("cannot queue the {operation} request: {e}").into())
        })?;
        Ok(waiter)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn check_pause_supported(&self) -> Result<(), VmControlError> {
        if self.pause_supported {
            Ok(())
        } else {
            Err(VmControlError::unsupported(
                "pause",
                "pausing is not supported for SEV or TDX guests or with a split irqchip",
            ))
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn wait_for(operation: &str, request: CtlWaiter, timeout_ms: u32) -> Result<(), VmControlError> {
    request
        .wait(Duration::from_millis(timeout_ms.into()))
        .map_err(|e| match e {
            WaitError::TimedOut => VmControlError::TimedOut,
            WaitError::Disconnected => VmControlError::Disconnected,
            WaitError::Failed(e) => VmControlError::Internal(format!("{operation}: {e}").into()),
        })
}

#[cfg_attr(feature = "ffi", ffier::export(covariant('vmm)))]
impl<'vmm> Vmm<'vmm> {
    /// Obtain a thread-safe handle to the inner VMM.
    ///
    /// Call before [`run_and_exit`](Self::run_and_exit), which consumes `self`.
    /// The handle can be moved to another thread for pause/resume.
    pub fn handle(&self) -> Result<VmmHandle, VmControlError> {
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
                connected: self.connection.connected.clone(),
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
            VmmInner::Nitro(_) => Err(VmControlError::unsupported(
                "vmm_handle",
                "a Nitro enclave has no VMM handle",
            )),
        }
    }

    /// Run the VM. This method returns a [`StartError`] only if the VM fails
    /// to start. A fatal event loop error runs the VM's exit observers and
    /// exits the host process with status 1.
    ///
    /// Guest termination exits the host process with the guest's exit status.
    /// The first applicable source determines that status.
    /// - The virtiofs exit-code ioctl (`0x7602` on `/`), when enabled on an
    ///   overlay via `FsOverlay::set_exit_code_ioctl(true)`
    ///   (enabled automatically by `krun-init`'s `Config::apply`).
    /// - [`VmmBuilder::reset_exit_code`], when the guest resets instead of
    ///   powering off.
    /// - The vCPU exit code (`0` for a normal shutdown, non-zero on error).
    pub fn run_and_exit(self) -> Result<Never, StartError> {
        match self.inner {
            VmmInner::Vmm {
                vmm,
                mut event_manager,
                ..
            } => loop {
                if let Err(e) = event_manager.run() {
                    log::error!("fatal event loop error: {e:?}");
                    drop(self.connection);
                    vmm.lock()
                        .unwrap()
                        .stop(i32::from(FC_EXIT_CODE_GENERIC_ERROR));
                }
            },
            #[cfg(feature = "aws-nitro")]
            VmmInner::Nitro(enclave) => {
                let exit_code = enclave.run().map_err(|e| {
                    StartError::Internal(format!("error running Nitro enclave: {e}").into())
                })?;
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

fn configuration_error(e: crate::vmm::builder::StartMicrovmError) -> ConfigurationError {
    use crate::vmm::builder::StartMicrovmError::*;
    let argument = match e {
        AttachDevice(error) => return error,
        #[cfg(all(
            target_arch = "x86_64",
            any(target_os = "linux", target_os = "windows")
        ))]
        PciRequiresAcpi => "acpi",
        #[cfg(all(
            target_arch = "x86_64",
            any(target_os = "linux", target_os = "windows")
        ))]
        PciSharedMemoryNotSupported => "devices",
        NetDeviceNotConfigured => "devices",
        InitrdLoad | KernelDoesNotFit(..) | MissingMemSizeConfig => "ram_mib",
        ImageBz2Decoder(_)
        | ImageBz2Invalid
        | ImageGzDecoder(_)
        | ImageGzInvalid
        | ImageZstdDecoder(_)
        | ImageZstdInvalid
        | InvalidTee
        | InvalidKernelBundle(_)
        | KernelCmdline(_)
        | KernelFormatUnsupported
        | LoadCommandline(_)
        | MissingKernelConfig
        | PeGzDecoder(_)
        | PeGzInvalid => "payload",
        _ => return ConfigurationError::Internal(e.to_string().into()),
    };
    ConfigurationError::invalid_arg(argument, e.to_string())
}

fn build_vm(builder_cfg: VmmBuilder<'_>) -> Result<Vmm<'_>, ConfigurationError> {
    use super::payload::PayloadKind;

    let vcpus_count = builder_cfg
        .vcpus
        .ok_or_else(|| ConfigurationError::invalid_arg("vcpus", "the vCPU count is not set"))?;
    let ram_mib = builder_cfg
        .ram_mib
        .ok_or_else(|| ConfigurationError::invalid_arg("ram_mib", "the RAM size is not set"))?;
    let payload = builder_cfg
        .payload
        .ok_or_else(|| ConfigurationError::invalid_arg("payload", "no payload is set"))?;

    #[cfg(feature = "aws-nitro")]
    if let PayloadKind::Nitro(nitro_config) = payload.kind {
        let enclave = nitro_config.into_enclave(vcpus_count, ram_mib as usize)?;
        return Ok(Vmm {
            connection: ControlConnection::new(None),
            inner: VmmInner::Nitro(enclave),
            _lifetime: PhantomData,
        });
    }

    let pci_enabled = builder_cfg
        .device_manager
        .as_ref()
        .is_some_and(|manager| manager.uses_pci());
    if pci_enabled && !builder_cfg.acpi {
        return Err(ConfigurationError::conflicting(
            "devices",
            "acpi",
            "PCI devices require ACPI, enable it with VmmBuilder::acpi",
        ));
    }

    let device_manager = builder_cfg
        .device_manager
        .ok_or_else(|| ConfigurationError::invalid_arg("devices", "no devices are set"))?;

    let mut vm_resources = VmResources::default();
    vm_resources
        .set_vm_config(&VmConfig {
            vcpu_count: Some(vcpus_count),
            mem_size_mib: Some(ram_mib as usize),
            ht_enabled: Some(false),
            cpu_template: None,
        })
        .map_err(|e| {
            let argument = match e {
                VmConfigError::InvalidVcpuCount => "vcpus",
                VmConfigError::InvalidMemorySize => "ram_mib",
            };
            ConfigurationError::invalid_arg(argument, e.to_string())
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
                    ConfigurationError::Internal(format!("libkrunfw qboot bundle: {e}").into())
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
                ConfigurationError::invalid_arg("payload", format!("TEE configuration: {e:?}"))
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

    let mut event_manager = EventManager::new().map_err(|e| {
        ConfigurationError::Internal(format!("cannot create the event manager: {e:?}").into())
    })?;

    let (sender, receiver) = unbounded();

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    let shutdown_efd = if builder_cfg.shutdown_support {
        Some(EventFd::new(utils::eventfd::EFD_NONBLOCK).map_err(|e| {
            ConfigurationError::Internal(format!("cannot create the shutdown eventfd: {e}").into())
        })?)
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
        device_manager,
    )
    .map_err(configuration_error)?;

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
        crate::vmm::worker::start_worker_thread(inner.clone(), receiver.clone()).map_err(|e| {
            ConfigurationError::Internal(format!("cannot start the worker thread: {e}").into())
        })?;
    } else {
        let _ = receiver;
    }

    let connection = ControlConnection::new(
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Some(inner.lock().unwrap().vm_ctl_rx.clone()),
    );

    Ok(Vmm {
        connection,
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(target_arch = "x86_64", target_os = "linux", not(feature = "tee")))]
    use std::path::Path;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use std::thread;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use std::time::Instant;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use utils::pollable_channel::pollable_channel;

    #[cfg(all(target_arch = "x86_64", target_os = "linux", not(feature = "tee")))]
    #[test]
    fn pci_without_acpi_reports_conflict() {
        use crate::api::PciDeviceManager;

        let mut builder = VmmBuilder::new();
        builder
            .vcpus(1)
            .unwrap()
            .ram_mib(1)
            .unwrap()
            .payload(Payload::load_firmware(Path::new("unused"), "").unwrap())
            .devices(PciDeviceManager::new());
        let result = builder.build();

        let Err(ConfigurationError::Conflicting(details)) = result else {
            panic!("expected a PCI/ACPI configuration conflict");
        };
        assert!(
            details
                .to_string()
                .starts_with("conflicting settings 'devices' and 'acpi': ")
        );
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", not(feature = "tee")))]
    #[test]
    fn retry_after_invalid_vcpus_preserves_payload_and_devices() {
        use crate::api::PciDeviceManager;

        let mut builder = VmmBuilder::new();
        builder
            .payload(Payload::load_firmware(Path::new("unused"), "").unwrap())
            .devices(PciDeviceManager::new())
            .ram_mib(1)
            .unwrap();

        assert!(matches!(
            builder.vcpus(0),
            Err(ConfigurationError::InvalidArg(_))
        ));

        builder.vcpus(1).unwrap();
        let result = builder.build();
        assert!(matches!(result, Err(ConfigurationError::Conflicting(_))));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", not(feature = "tee")))]
    #[test]
    fn replacing_devices_drops_previous_manager() {
        use crate::api::{MmioDeviceManager, PciDeviceManager};

        let mut builder = VmmBuilder::new();
        builder
            .vcpus(1)
            .unwrap()
            .ram_mib(1)
            .unwrap()
            .payload(Payload::load_firmware(Path::new("unused"), "").unwrap())
            .devices(PciDeviceManager::new())
            .devices(MmioDeviceManager::new());

        assert!(!builder.device_manager.as_ref().unwrap().uses_pci());
    }

    #[test]
    fn control_requests_fail_after_disconnect() {
        let connection = ControlConnection::new(
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            None,
        );
        let handle = VmmHandle {
            connected: connection.connected.clone(),
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            vm_ctl_tx: utils::pollable_channel::pollable_channel().unwrap().0,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            pause_supported: true,
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            shutdown_efd: None,
        };
        drop(connection);

        assert!(matches!(handle.pause(), Err(VmControlError::Disconnected)));
        assert!(matches!(handle.resume(), Err(VmControlError::Disconnected)));
        assert!(matches!(
            handle.pause_wait(u32::MAX),
            Err(VmControlError::Disconnected)
        ));
        assert!(matches!(
            handle.resume_wait(u32::MAX),
            Err(VmControlError::Disconnected)
        ));
        assert!(matches!(
            handle.shutdown(),
            Err(VmControlError::Disconnected)
        ));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn waiting_handle(
        pause_supported: bool,
    ) -> (ControlConnection, VmmHandle, PollableChannelReciever<VmCtl>) {
        let (vm_ctl_tx, vm_ctl_rx) = pollable_channel().unwrap();
        let connection = ControlConnection::new(Some(vm_ctl_rx.clone()));
        let handle = VmmHandle {
            connected: connection.connected.clone(),
            vm_ctl_tx,
            pause_supported,
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            shutdown_efd: None,
        };
        (connection, handle, vm_ctl_rx)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn waited_requests_time_out_when_the_event_loop_does_not_run() {
        let (_connection, handle, vm_ctl_rx) = waiting_handle(true);

        assert!(matches!(
            handle.pause_wait(0),
            Err(VmControlError::TimedOut)
        ));
        assert!(matches!(
            handle.resume_wait(0),
            Err(VmControlError::TimedOut)
        ));
        assert!(matches!(
            vm_ctl_rx.try_recv().unwrap(),
            Some(VmCtl::Pause(_))
        ));
        assert!(matches!(
            vm_ctl_rx.try_recv().unwrap(),
            Some(VmCtl::Resume(_))
        ));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn failed_waited_requests_name_the_operation() {
        let (_connection, handle, vm_ctl_rx) = waiting_handle(true);
        let event_loop = thread::spawn(move || {
            for _ in 0..2 {
                while vm_ctl_rx.is_empty() {
                    thread::yield_now();
                }
                let (VmCtl::Pause(request) | VmCtl::Resume(request)) =
                    vm_ctl_rx.try_recv().unwrap().unwrap();
                let _ = request.run(|| Err("no answer".to_string()));
            }
        });

        let error = handle.pause_wait(60_000).unwrap_err();
        assert!(matches!(error, VmControlError::Internal(_)));
        assert!(error.to_string().ends_with("pause: no answer"), "{error}");
        let error = handle.resume_wait(60_000).unwrap_err();
        assert!(matches!(error, VmControlError::Internal(_)));
        assert!(error.to_string().ends_with("resume: no answer"), "{error}");
        event_loop.join().unwrap();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn unsupported_waited_requests_are_not_queued() {
        let (_connection, handle, vm_ctl_rx) = waiting_handle(false);

        assert!(matches!(
            handle.pause_wait(u32::MAX),
            Err(VmControlError::Unsupported(_))
        ));
        assert!(matches!(
            handle.resume_wait(u32::MAX),
            Err(VmControlError::Unsupported(_))
        ));
        assert!(vm_ctl_rx.is_empty());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn vm_can_be_dropped_while_a_request_is_waited_for() {
        let (connection, handle, vm_ctl_rx) = waiting_handle(true);
        let callers = [
            VmmHandle::pause_wait as fn(&VmmHandle, u32) -> Result<(), VmControlError>,
            VmmHandle::resume_wait,
        ]
        .map(|request| {
            let handle = handle.clone();
            thread::spawn(move || request(&handle, 60_000))
        });
        while vm_ctl_rx.len() < callers.len() {
            thread::yield_now();
        }

        let start = Instant::now();
        drop(connection);
        for caller in callers {
            assert!(matches!(
                caller.join().unwrap(),
                Err(VmControlError::Disconnected)
            ));
        }
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[cfg(all(feature = "gpu", not(any(feature = "tee", feature = "aws-nitro"))))]
    #[test]
    fn duplicate_gpu_shm_is_rejected() {
        use std::path::Path;

        use crate::api::{GpuCapset, GpuDevice, MmioDeviceManager};

        let mut devices = MmioDeviceManager::new();
        for _ in 0..2 {
            let gpu = GpuDevice::new(GpuCapset::empty()).unwrap();
            devices.add(gpu);
        }

        let mut builder = VmmBuilder::new();
        builder
            .vcpus(1)
            .unwrap()
            .ram_mib(1)
            .unwrap()
            .payload(Payload::load_firmware(Path::new("unused"), "").unwrap())
            .devices(devices);

        let Err(ConfigurationError::Internal(err)) = builder.build() else {
            panic!("expected DuplicatedGpuRegion error");
        };
        assert!(
            err.to_string().contains("DuplicatedGpuRegion"),
            "unexpected error: {err}"
        );
    }
}
