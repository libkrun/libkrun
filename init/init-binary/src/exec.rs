use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::mem;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

use crate::rlimit::ResourceLimit;
use krun_init_common::init_schema::User;
use nix::errno::Errno;
#[cfg(target_os = "linux")]
use nix::fcntl::{self, OFlag};
#[cfg(target_os = "linux")]
use nix::sys::reboot::{self, RebootMode};
#[cfg(target_os = "linux")]
use nix::sys::stat::Mode;
#[cfg(target_os = "linux")]
use nix::sys::statfs::{self, FsType};
use nix::sys::wait::{self, WaitStatus};
use nix::unistd::{self, ForkResult};

#[cfg(target_os = "linux")]
const KRUN_EXIT_CODE_IOCTL: libc::c_ulong = 0x7602;
#[cfg(target_os = "linux")]
// 0x6573_5546 fits in i32, so the cast to FsType's inner c_long is safe on
// both 32-bit (c_long = i32) and 64-bit (c_long = i64) targets.
const VIRTIOFS_MAGIC: libc::c_long = 0x6573_5546;

#[cfg(target_os = "linux")]
fn setup_redirects() -> io::Result<()> {
    let ports_dir = fs::read_dir("/sys/class/virtio-ports")?;
    for entry in ports_dir.flatten() {
        let name_path = entry.path().join("name");
        let Ok(port_name) = fs::read_to_string(&name_path) else {
            continue;
        };
        let (fd, oflag) = match port_name.trim_end_matches('\n') {
            "krun-stdin" => (libc::STDIN_FILENO, OFlag::O_RDONLY),
            "krun-stdout" => (libc::STDOUT_FILENO, OFlag::O_WRONLY),
            "krun-stderr" => (libc::STDERR_FILENO, OFlag::O_WRONLY),
            _ => continue,
        };
        let dev_path = format!("/dev/{}", entry.file_name().to_string_lossy());
        let Ok(new_fd) = fcntl::open(Path::new(&dev_path), oflag, Mode::empty()) else {
            continue;
        };
        if new_fd.as_raw_fd() == fd {
            // Device opened directly onto the target fd (happens when
            // the target was already closed); prevent OwnedFd from closing it.
            mem::forget(new_fd);
            continue;
        }
        let _ = match fd {
            libc::STDIN_FILENO => unistd::dup2_stdin(&new_fd),
            libc::STDOUT_FILENO => unistd::dup2_stdout(&new_fd),
            _ => unistd::dup2_stderr(&new_fd),
        };
    }
    Ok(())
}

#[cfg(target_os = "linux")]
static EXIT_CODE_FD: OnceLock<Option<OwnedFd>> = OnceLock::new();

#[cfg(target_os = "linux")]
fn exit_code_fd() -> Option<&'static OwnedFd> {
    EXIT_CODE_FD
        .get_or_init(|| {
            let fs = statfs::statfs(Path::new("/")).ok()?;
            if fs.filesystem_type() != FsType(VIRTIOFS_MAGIC as _) {
                return None;
            }
            // Keep the original mount root across a block-root switch. The
            // workload must not inherit a handle outside its new root.
            fcntl::open(
                Path::new("/"),
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .ok()
        })
        .as_ref()
}

#[cfg(target_os = "linux")]
pub fn preserve_exit_code_channel() {
    let _ = exit_code_fd();
}

#[cfg(target_os = "linux")]
fn set_exit_code(code: i32) {
    if let Some(fd) = exit_code_fd() {
        unsafe { libc::ioctl(fd.as_raw_fd(), KRUN_EXIT_CODE_IOCTL as _, code) };
    }
}

#[cfg(not(target_os = "linux"))]
fn set_exit_code(_code: i32) {}

pub fn shutdown(code: i32) -> ! {
    set_exit_code(code);
    unistd::sync();
    #[cfg(target_os = "linux")]
    let _ = reboot::reboot(RebootMode::RB_AUTOBOOT);
    process::exit(code)
}

pub fn run_workload(
    argv: &[String],
    env: &[String],
    rlimits: &[ResourceLimit],
    user: Option<&User>,
    as_pid1: bool,
    #[cfg(target_os = "linux")] control_server: Option<crate::server::Server>,
) -> ! {
    if as_pid1 {
        shutdown(exec_workload(argv, env, rlimits, user));
    }

    match unsafe { unistd::fork() } {
        Err(e) => {
            eprintln!("fork: {e}");
            shutdown(125);
        }
        Ok(ForkResult::Child) => process::exit(exec_workload(argv, env, rlimits, user)),
        Ok(ForkResult::Parent { child }) => {
            #[cfg(target_os = "linux")]
            if let Some(server) = control_server
                && let Err(e) = server.start(child.as_raw(), rlimits.to_vec())
            {
                eprintln!("control server: {e}");
            }
            let code = loop {
                match wait::waitpid(None, None) {
                    Ok(WaitStatus::Exited(pid, c)) if pid == child => break c,
                    Ok(WaitStatus::Signaled(pid, sig, _)) if pid == child => {
                        break sig as i32 + 128;
                    }
                    Err(nix::errno::Errno::ECHILD) => break 125,
                    _ => continue,
                }
            };
            shutdown(code)
        }
    }
}

/// `execvp(3)` on the workload's own `PATH`, not init's. Returns the errno
/// to report when no candidate could be executed.
fn exec_program(program: &str, argv: &[CString], env: &[String], c_env: &[CString]) -> Errno {
    if program.contains('/') {
        return execve_path(Path::new(program), argv, c_env);
    }
    let path = env
        .iter()
        .find_map(|e| e.strip_prefix("PATH="))
        .unwrap_or_default();
    let mut result = Errno::ENOENT;
    for dir in path.split(':') {
        let dir = if dir.is_empty() { "." } else { dir };
        match execve_path(&Path::new(dir).join(program), argv, c_env) {
            Errno::ENOENT | Errno::ENOTDIR => {}
            Errno::EACCES => result = Errno::EACCES,
            errno => return errno,
        }
    }
    result
}

fn execve_path(path: &Path, argv: &[CString], c_env: &[CString]) -> Errno {
    let path = CString::new(path.as_os_str().as_bytes()).expect("program contains null byte");
    let Err(errno) = unistd::execve(&path, argv, c_env);
    errno
}

fn exec_workload(
    argv: &[String],
    env: &[String],
    rlimits: &[ResourceLimit],
    user: Option<&User>,
) -> i32 {
    #[cfg(target_os = "linux")]
    if let Err(e) = setup_redirects() {
        eprintln!("read virtio-ports directory: {e}");
        return 125;
    }
    #[cfg(target_os = "freebsd")]
    crate::freebsd::open_console();

    for limit in rlimits {
        if let Err(e) = limit.apply() {
            eprintln!("setrlimit {:?}: {e}", limit.name());
            return 125;
        }
    }

    if let Some(u) = user {
        let ok = unsafe {
            if let Some(m) = u.umask {
                libc::umask(m as _);
            }
            libc::setgroups(u.additional_gids.len() as _, u.additional_gids.as_ptr()) == 0
                && libc::setgid(u.gid) == 0
                && libc::setuid(u.uid) == 0
        };
        if !ok {
            eprintln!("Could not switch to user: {}", io::Error::last_os_error());
            return 126;
        }
    }

    let c_argv: Vec<CString> = argv
        .iter()
        .map(|s| CString::new(s.as_str()).expect("argv contains null byte"))
        .collect();

    let c_env: Vec<CString> = env
        .iter()
        .map(|s| CString::new(s.as_str()).expect("environment contains null byte"))
        .collect();

    let e = exec_program(&argv[0], &c_argv, env, &c_env);
    let code = if e == Errno::ENOENT { 127 } else { 126 };
    eprintln!("Couldn't execute '{}': {e}", argv[0]);
    code
}
