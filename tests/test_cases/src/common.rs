//! Common utilities used by multiple tests.

#[cfg(any(unix, all(windows, feature = "static-linking")))]
use std::fs::{self, create_dir};
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use std::io::{self, BufRead, BufReader, PipeReader, PipeWriter, Write, pipe};
#[cfg(all(windows, feature = "static-linking"))]
use std::mem;
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(all(windows, feature = "static-linking"))]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::io::AsHandle;
#[cfg(all(windows, feature = "static-linking"))]
use std::os::windows::io::AsRawHandle;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use std::thread;

use anyhow::Context;
use krun::DeviceManager;
#[cfg(all(windows, feature = "static-linking"))]
use windows_sys::Wdk::Storage::FileSystem::{NtSetEaFile, RtlNtStatusToDosErrorNoTeb};
#[cfg(all(windows, feature = "static-linking"))]
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_EA;
#[cfg(all(windows, feature = "static-linking"))]
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
use crate::TestSetup;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub struct ConsoleTestPort {
    input: PipeReader,
    output: PipeWriter,
}

#[cfg(any(unix, all(windows, feature = "static-linking")))]
impl ConsoleTestPort {
    pub fn new() -> io::Result<Self> {
        let (input, mut writer) = pipe()?;
        let (reader, output) = pipe()?;
        thread::spawn(move || {
            let mut reader = BufReader::new(reader);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok() && !line.is_empty() {
                let response = line.replace("PING", "PONG");
                writer.write_all(response.as_bytes()).unwrap();
                writer.flush().unwrap();
                line.clear();
            }
        });
        Ok(Self { input, output })
    }

    pub fn add_to<'a>(
        &'a self,
        builder: &mut krun::ConsoleBuilder<'a>,
        name: &str,
        term_size: Option<&krun::TermSize>,
    ) -> anyhow::Result<()> {
        #[cfg(unix)]
        let (input, output) = (self.input.as_fd(), self.output.as_fd());
        #[cfg(windows)]
        let (input, output) = (self.input.as_handle(), self.output.as_handle());
        builder
            .add_inout_port(name, Some(input), Some(output), term_size)
            .map_err(|err| anyhow::anyhow!("add_inout_port {name}: {err}"))?;
        Ok(())
    }
}

pub fn guest_agent_path() -> anyhow::Result<PathBuf> {
    std::env::var_os("KRUN_TEST_GUEST_AGENT_PATH")
        .map(PathBuf::from)
        .context("KRUN_TEST_GUEST_AGENT_PATH env variable not set")
}

#[cfg(any(unix, all(windows, feature = "static-linking")))]
fn copy_guest_agent(dir: &Path) -> anyhow::Result<()> {
    let output_path = dir.join("guest-agent");
    fs::copy(guest_agent_path()?, &output_path).context("Failed to copy executable into vm")?;
    #[cfg(windows)]
    {
        // The Windows passthrough reports regular files without stored metadata as
        // mode 0644, which the guest cannot execute. Store the agent's owner and mode
        // in the WSL metadata extended attributes the passthrough reads.
        set_wsl_metadata(&output_path, 0, 0, 0o100755)
            .context("Failed to set the guest-agent WSL metadata")?;
    }
    Ok(())
}

/// Set the `$LXUID`, `$LXGID` and `$LXMOD` extended attributes of the entry at `path`.
#[cfg(all(windows, feature = "static-linking"))]
fn set_wsl_metadata(path: &Path, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    let file = fs::OpenOptions::new()
        .access_mode(FILE_WRITE_EA)
        .open(path)?;
    let attributes = [(b"$LXUID", uid), (b"$LXGID", gid), (b"$LXMOD", mode)];

    // A FILE_FULL_EA_INFORMATION list: each entry is NextEntryOffset, Flags, EaNameLength,
    // EaValueLength, the NUL-terminated name and the value, padded to 4 bytes but the last.
    let mut buf = Vec::new();
    for (i, (name, value)) in attributes.iter().enumerate() {
        let start = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.push(0);
        buf.push(name.len() as u8);
        buf.extend_from_slice(&(size_of::<u32>() as u16).to_le_bytes());
        buf.extend_from_slice(*name);
        buf.push(0);
        buf.extend_from_slice(&value.to_le_bytes());
        if i + 1 < attributes.len() {
            buf.resize(buf.len().next_multiple_of(4), 0);
            let next = (buf.len() - start) as u32;
            buf[start..start + 4].copy_from_slice(&next.to_le_bytes());
        }
    }

    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    let status = unsafe {
        NtSetEaFile(
            file.as_raw_handle(),
            &mut iosb,
            buf.as_ptr().cast(),
            buf.len() as u32,
        )
    };
    if status < 0 {
        let code = unsafe { RtlNtStatusToDosErrorNoTeb(status) };
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

/// Creates the root filesystem directory and copies the guest agent into it.
#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub fn setup_rootfs(test_setup: &TestSetup) -> anyhow::Result<PathBuf> {
    let root_dir = test_setup.tmp_dir.join("rootfs");
    if !root_dir.exists() {
        create_dir(&root_dir).context("Failed to create rootfs directory")?;
    }
    copy_guest_agent(&root_dir)?;
    Ok(root_dir)
}

/// Build an init config for running the guest-agent with the given test case.
pub fn build_init_config(test_case: &str, guest_env: &[&str]) -> krun_init::Config {
    let mut builder = krun_init::Config::builder();
    builder
        .args(&["/guest-agent", test_case])
        .workdir("/")
        .env_vars(guest_env);
    builder.build()
}

/// Sets up the root filesystem, builds a VM, and enters it.
#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub fn setup_and_run(num_cpus: u8, ram_mib: u32, test_setup: TestSetup) -> anyhow::Result<()> {
    setup_and_run_with_env(num_cpus, ram_mib, test_setup, &[])
}

/// Initialize libkrun logging.
pub fn init_krun() -> anyhow::Result<()> {
    #[cfg(feature = "dynamic-linking")]
    krun::init_log(
        None,
        krun::LogLevel::Trace,
        krun::LogStyle::Auto,
        krun::LogOptions::empty(),
    )
    .map_err(|e| anyhow::anyhow!("init_log: {e}"))?;

    #[cfg(feature = "static-linking")]
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("trace"))
        .try_init()
        .map_err(|e| anyhow::anyhow!("init_log: {e}"))?;
    Ok(())
}

#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub fn setup_and_run_with_env(
    num_cpus: u8,
    ram_mib: u32,
    test_setup: TestSetup,
    guest_env: &[&str],
) -> anyhow::Result<()> {
    let init_config = init_config_builder(&test_setup, guest_env).build();
    setup_and_run_with_config(num_cpus, ram_mib, test_setup, init_config)
}

#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub fn setup_and_run_with_config(
    num_cpus: u8,
    ram_mib: u32,
    test_setup: TestSetup,
    init_config: krun_init::Config,
) -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let (devices, payload) =
        setup_standard_devices(&test_setup, &init_config, &stdin, &stdout, &stderr)?;

    let mut builder = krun::VmmBuilder::new();
    builder
        .vcpus(num_cpus)
        .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
        .ram_mib(ram_mib)
        .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
        .payload(payload)
        .devices(devices);
    let vmm = builder
        .build()
        .map_err(|e| anyhow::anyhow!("VmmBuilder::build: {e}"))?;

    let error = vmm.run_and_exit().unwrap_err();
    Err(anyhow::anyhow!("Vmm::run_and_exit: {error}"))
}

/// Set up the standard test VM: rootfs + init config + console + balloon + rng.
/// Returns a device manager and payload ready for the test to add extra devices
/// (vsock, block, net, etc.) before passing to `build_and_run()`.
/// Create a base init config builder for the given test case.
#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub fn init_config_builder(test_setup: &TestSetup, guest_env: &[&str]) -> krun_init::Builder {
    let mut builder = krun_init::Config::builder();
    builder
        .args(&["/guest-agent", &test_setup.test_case])
        .workdir("/")
        .env_vars(guest_env);
    builder
}

#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub fn setup_standard_devices<'a>(
    test_setup: &'a TestSetup,
    init_config: &'a krun_init::Config,
    stdin: &'a std::io::Stdin,
    stdout: &'a std::io::Stdout,
    stderr: &'a std::io::Stderr,
) -> anyhow::Result<(krun::MmioDeviceManager<'a>, krun::Payload)> {
    setup_standard_devices_from(test_setup, init_config, stdin, stdout, stderr)
}

/// Build standard devices from a pre-configured init config builder.
/// Caller can customize the builder (e.g. `.dhcp(true)`) before passing it.
#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub fn setup_standard_devices_from<'a>(
    test_setup: &'a TestSetup,
    init_config: &'a krun_init::Config,
    stdin: &'a std::io::Stdin,
    stdout: &'a std::io::Stdout,
    stderr: &'a std::io::Stderr,
) -> anyhow::Result<(krun::MmioDeviceManager<'a>, krun::Payload)> {
    setup_standard_devices_inner(test_setup, init_config, stdin, stdout, stderr, None)
}

/// Like `setup_standard_devices`, for an init config with a control socket:
/// the config is applied together with `vsock`, which gets the port mapping.
/// The caller still adds `vsock` to the returned device manager.
#[cfg(unix)]
pub fn setup_standard_devices_with_vsock<'a>(
    test_setup: &'a TestSetup,
    init_config: &'a krun_init::Config,
    stdin: &'a std::io::Stdin,
    stdout: &'a std::io::Stdout,
    stderr: &'a std::io::Stderr,
    vsock: &mut krun::VsockDevice,
) -> anyhow::Result<(krun::MmioDeviceManager<'a>, krun::Payload)> {
    setup_standard_devices_inner(test_setup, init_config, stdin, stdout, stderr, Some(vsock))
}

#[cfg(any(unix, all(windows, feature = "static-linking")))]
fn setup_standard_devices_inner<'a>(
    test_setup: &'a TestSetup,
    init_config: &'a krun_init::Config,
    stdin: &'a std::io::Stdin,
    stdout: &'a std::io::Stdout,
    stderr: &'a std::io::Stderr,
    vsock: Option<&mut krun::VsockDevice>,
) -> anyhow::Result<(krun::MmioDeviceManager<'a>, krun::Payload)> {
    let root_dir = setup_rootfs(test_setup)?;

    let mut rootfs = krun::FsDevice::new("/dev/root", root_dir.to_str().unwrap())
        .map_err(|e| anyhow::anyhow!("FsDevice::new: {e}"))?;
    let mut payload =
        krun::Payload::load_krunfw().map_err(|e| anyhow::anyhow!("load_krunfw: {e}"))?;
    let mut overlay = krun::FsOverlay::new();
    #[cfg(unix)]
    match vsock {
        Some(vsock) => init_config
            .apply_with_vsock(&mut overlay, &mut payload, vsock)
            .map_err(|e| anyhow::anyhow!("Config::apply_with_vsock: {e}"))?,
        None => init_config
            .apply(&mut overlay, &mut payload)
            .map_err(|e| anyhow::anyhow!("Config::apply: {e}"))?,
    }
    #[cfg(not(unix))]
    {
        // apply_with_vsock is unix-only; no Windows caller passes a control socket.
        let _ = vsock;
        init_config
            .apply(&mut overlay, &mut payload)
            .map_err(|e| anyhow::anyhow!("Config::apply: {e}"))?;
    }
    rootfs.set_overlay(overlay);

    let mut console_builder = krun::ConsoleDevice::builder();
    #[cfg(unix)]
    console_builder
        .add_default_console(
            Some(stdin.as_fd()),
            Some(stdout.as_fd()),
            Some(stderr.as_fd()),
        )
        .map_err(|e| anyhow::anyhow!("add_default_console: {e}"))?;
    #[cfg(windows)]
    console_builder
        .add_default_console(
            Some(stdin.as_handle()),
            Some(stdout.as_handle()),
            Some(stderr.as_handle()),
        )
        .map_err(|e| anyhow::anyhow!("add_default_console: {e}"))?;
    let console = console_builder
        .build()
        .map_err(|e| anyhow::anyhow!("ConsoleDevice::build: {e}"))?;

    let mut devices = krun::MmioDeviceManager::new();
    devices.add(rootfs);
    devices.add(console);
    devices.add(krun::BalloonDevice::new().map_err(|e| anyhow::anyhow!("BalloonDevice: {e}"))?);
    devices.add(krun::RngDevice::new().map_err(|e| anyhow::anyhow!("RngDevice: {e}"))?);

    Ok((devices, payload))
}

/// Build a VM with the given rootfs device and payload, add a default console,
/// and run it. Does not return.
#[cfg(any(unix, all(windows, feature = "static-linking")))]
pub fn build_and_run<'a>(
    num_cpus: u8,
    ram_mib: u32,
    rootfs: krun::FsDevice<'a>,
    payload: krun::Payload,
) -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut console_builder = krun::ConsoleDevice::builder();
    #[cfg(unix)]
    console_builder
        .add_default_console(
            Some(stdin.as_fd()),
            Some(stdout.as_fd()),
            Some(stderr.as_fd()),
        )
        .map_err(|e| anyhow::anyhow!("add_default_console: {e}"))?;
    #[cfg(windows)]
    console_builder
        .add_default_console(
            Some(stdin.as_handle()),
            Some(stdout.as_handle()),
            Some(stderr.as_handle()),
        )
        .map_err(|e| anyhow::anyhow!("add_default_console: {e}"))?;
    let console = console_builder
        .build()
        .map_err(|e| anyhow::anyhow!("ConsoleDevice::build: {e}"))?;

    let mut devices = krun::MmioDeviceManager::new();
    devices.add(rootfs);
    devices.add(console);
    devices.add(krun::BalloonDevice::new().map_err(|e| anyhow::anyhow!("BalloonDevice: {e}"))?);
    devices.add(krun::RngDevice::new().map_err(|e| anyhow::anyhow!("RngDevice: {e}"))?);

    let mut builder = krun::VmmBuilder::new();
    builder
        .vcpus(num_cpus)
        .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
        .ram_mib(ram_mib)
        .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
        .payload(payload)
        .devices(devices);
    let vmm = builder
        .build()
        .map_err(|e| anyhow::anyhow!("VmmBuilder::build: {e}"))?;

    let error = vmm.run_and_exit().unwrap_err();
    Err(anyhow::anyhow!("Vmm::run_and_exit: {error}"))
}
