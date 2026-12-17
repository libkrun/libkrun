use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use nix::sys::signal::{SigSet, Signal};
#[cfg(target_os = "linux")]
use nix::sys::wait::{self, WaitPidFlag, WaitStatus};
use nix::unistd;
#[cfg(target_os = "linux")]
use nix::unistd::ForkResult;

mod config;
#[cfg(target_os = "linux")]
mod dhcp;
mod env;
mod exec;
#[cfg(target_os = "freebsd")]
mod freebsd;
#[cfg(target_os = "linux")]
mod fs;
mod rlimit;
#[cfg(target_os = "linux")]
mod server;
#[cfg(feature = "timesync")]
mod timesync;

/// Ensure init has open stdin/stdout/stderr.
///
/// The kernel hands init closed fds 0/1/2 when the console (hvc0) is not yet
/// registered as it execs init, and Rust std's sanitize_standard_fds() aborts on
/// that before main() runs. Open them first (the console, else /dev/null);
/// setup_redirects() rewires them to the krun ports later.
#[cfg(target_os = "linux")]
extern "C" fn ensure_stdio() {
    use nix::fcntl::{self, OFlag};
    use nix::mount::{self, MsFlags};
    use nix::sys::stat::Mode;
    use std::os::fd::AsRawFd;

    if unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETFD) } >= 0 {
        return;
    }
    let _ = std::fs::create_dir_all("/dev");
    let _ = mount::mount(
        Some("devtmpfs"),
        "/dev",
        Some("devtmpfs"),
        MsFlags::empty(),
        None::<&str>,
    );

    let Ok(fd) = fcntl::open(c"/dev/console", OFlag::O_RDWR, Mode::empty())
        .or_else(|_| fcntl::open(c"/dev/null", OFlag::O_RDWR, Mode::empty()))
    else {
        return;
    };
    let _ = unistd::dup2_stdin(&fd);
    let _ = unistd::dup2_stdout(&fd);
    let _ = unistd::dup2_stderr(&fd);
    if fd.as_raw_fd() <= libc::STDERR_FILENO {
        // fd is a stdio slot that dup2 just wrote to — don't close it.
        std::mem::forget(fd);
    }
}
#[cfg(target_os = "linux")]
#[used]
#[unsafe(link_section = ".init_array")]
static ENSURE_STDIO_CTOR: extern "C" fn() = ensure_stdio;

fn main() {
    if let Err(e) = start() {
        eprintln!("{e:#}");
        exec::shutdown(125);
    }
}

fn start() -> Result<()> {
    #[cfg(target_os = "freebsd")]
    freebsd::open_console();

    #[cfg(any(feature = "amd-sev", feature = "tdx"))]
    fs::mount_tee_block_device()?;

    #[cfg(target_os = "linux")]
    {
        fs::mount_filesystems()?;
    }

    #[cfg(target_os = "freebsd")]
    let cfg = {
        let mounted = freebsd::mount_config_disk()?;
        let config = config::load(mounted.then_some(freebsd::CONFIG_DISK_PATH));
        if mounted {
            freebsd::unmount_config_disk();
        }
        config?
    };
    #[cfg(not(target_os = "freebsd"))]
    let cfg = config::load(None)?;

    // The virtio-fs exit-code ioctl is unavailable after a block root pivot.
    if cfg.process.args.first().is_none_or(String::is_empty) {
        eprintln!("no workload command in the init configuration");
        exec::shutdown(127);
    }
    let rlimits = env::resolve_rlimits(&cfg.rlimits)?;

    #[cfg(target_os = "linux")]
    let tmpfs = config::tmpfs_destination(&cfg.mounts, fs::is_mount_point);

    #[cfg(target_os = "linux")]
    {
        fs::mount_block_root_device(cfg.root_disk.as_ref())?;
        fs::mount_shared_root()?;
    }

    let _ = unistd::setsid();
    unsafe { libc::ioctl(0, libc::TIOCSCTTY as _, 1i32) };

    #[cfg(target_os = "freebsd")]
    unsafe {
        libc::setlogin(c"root".as_ptr())
    };

    env::setup_network(
        #[cfg(target_os = "linux")]
        "eth0",
        #[cfg(target_os = "linux")]
        cfg.dhcp,
        #[cfg(target_os = "linux")]
        cfg.dhcp_renew,
    );

    #[cfg(target_os = "linux")]
    if env::tsi_enabled() {
        env::enable_dummy_interface();
    }

    #[cfg(target_os = "linux")]
    if let Some(path) = tmpfs {
        fs::mount_tmpfs(path)?;
    }

    env::apply_hostname(cfg.hostname.as_deref());
    if let Some(workdir) = cfg.process.cwd {
        unistd::chdir(workdir.as_slice()).with_context(|| format!("chdir to {workdir:?}"))?;
    }

    #[cfg(feature = "timesync")]
    timesync::run();

    #[cfg(target_os = "linux")]
    let control_server = cfg.control_server.and_then(|control| {
        let server = server::Server::bind(control.vsock_port)
            .inspect_err(|e| eprintln!("control server: {e}"))
            .ok()?;
        if !cfg.workload_as_pid1 {
            return Some(server);
        }
        match unsafe { unistd::fork() } {
            Ok(ForkResult::Child) => {
                // Detach from init's session: the helper inherits the
                // controlling console, and a workload taking it over would
                // SIGHUP the session's foreground process group.
                let _ = unistd::setsid();
                let mut sigchld = SigSet::empty();
                sigchld.add(Signal::SIGCHLD);
                let _ = sigchld.thread_block();
                if let Err(e) = server.start(1, rlimits.clone()) {
                    eprintln!("control server: {e}");
                    unsafe { libc::_exit(1) };
                }
                loop {
                    let _ = sigchld.wait();
                    while let Ok(status) = wait::waitpid(None, Some(WaitPidFlag::WNOHANG))
                        && status != WaitStatus::StillAlive
                    {}
                }
            }
            Ok(ForkResult::Parent { .. }) => {}
            Err(e) => eprintln!("control server: fork: {e}"),
        }
        None
    });

    exec::run_workload(
        &cfg.process.args,
        &config::workload_env(&cfg.process.env),
        &rlimits,
        cfg.process.user.as_ref(),
        cfg.workload_as_pid1,
        #[cfg(target_os = "linux")]
        control_server,
    );
}
