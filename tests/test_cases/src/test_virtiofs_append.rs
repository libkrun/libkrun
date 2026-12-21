#![cfg(any(feature = "host", target_os = "linux"))]

//! A shared mapping of an `O_APPEND` file must be written back at its offset,
//! and appends must not overwrite data the host appended in the meantime.

use macros::{guest, host};

pub struct TestVirtiofsAppend;

const CONTROL_PORT: u32 = 1234;
const TAG: &str = "shared";

const MAPPED_LEN: usize = 65536;
const MAPPED_DATA: &[u8] = b"mapped";

#[host]
mod host {
    use super::*;

    use krun_sys::*;
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::thread;

    use crate::common::setup_fs_and_enter;
    use crate::{krun_call, krun_call_u32};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};

    const HOST_DATA: &[u8] = b"host";

    fn append_between_guest_writes(listener: UnixListener, dir: &Path) {
        let (mut control, _) = listener.accept().unwrap();
        control.read_exact(&mut [0]).unwrap();
        OpenOptions::new()
            .append(true)
            .open(dir.join("log"))
            .unwrap()
            .write_all(HOST_DATA)
            .unwrap();
        control.write_all(&[1]).unwrap();
        let _ = control.read(&mut [0]);
    }

    impl Test for TestVirtiofsAppend {
        fn should_run(&self) -> ShouldRun {
            ShouldRun::Yes
        }

        fn timeout_secs(&self) -> u64 {
            30
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let shared = test_setup.tmp_dir.join("shared");
            fs::create_dir(&shared)?;

            let control_sock = test_setup.tmp_dir.join("control.sock");
            let listener = UnixListener::bind(&control_sock)?;
            let shared_clone = shared.clone();
            thread::spawn(move || append_between_guest_writes(listener, &shared_clone));

            let tag = CString::new(TAG)?;
            let path = CString::new(shared.as_os_str().as_bytes())?;
            let socket = CString::new(control_sock.as_os_str().as_bytes())?;
            unsafe {
                let ctx = krun_call_u32!(krun_create_ctx())?;
                krun_call!(krun_set_vm_config(ctx, 1, 512))?;
                krun_call!(krun_add_virtio_console_default(
                    ctx,
                    io::stdin().as_raw_fd(),
                    io::stdout().as_raw_fd(),
                    io::stderr().as_raw_fd(),
                ))?;
                krun_call!(krun_add_virtiofs(ctx, tag.as_ptr(), path.as_ptr()))?;
                krun_call!(krun_add_vsock_port(ctx, CONTROL_PORT, socket.as_ptr()))?;
                setup_fs_and_enter(ctx, test_setup)
            }
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            if stdout != b"OK\n" {
                return TestOutcome::Fail(format!(
                    "guest output: {:?}",
                    String::from_utf8_lossy(&stdout)
                ));
            }
            let shared = test_setup.tmp_dir.join("shared");

            let mapped = fs::read(shared.join("mapped")).unwrap();
            if mapped.len() != MAPPED_LEN || !mapped.starts_with(MAPPED_DATA) {
                return TestOutcome::Fail(format!(
                    "mapped write not at its offset: file is {} bytes",
                    mapped.len()
                ));
            }

            let log = fs::read(shared.join("log")).unwrap();
            let expected = [b"A", HOST_DATA, b"B"].concat();
            if log != expected {
                return TestOutcome::Fail(format!(
                    "expected {:?}, got {:?}",
                    String::from_utf8_lossy(&expected),
                    String::from_utf8_lossy(&log)
                ));
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use nix::libc::{self, VMADDR_CID_HOST};
    use nix::sys::socket::{connect, socket, AddressFamily, SockFlag, SockType, VsockAddr};
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::ptr;

    fn mount_share() {
        fs::create_dir_all("/mnt/shared").unwrap();
        let source = CString::new(TAG).unwrap();
        let target = CString::new("/mnt/shared").unwrap();
        let fstype = CString::new("virtiofs").unwrap();
        let ret = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                0,
                ptr::null(),
            )
        };
        assert_eq!(ret, 0, "mount: {}", io::Error::last_os_error());
    }

    fn connect_control() -> UnixStream {
        let sock = socket(
            AddressFamily::Vsock,
            SockType::Stream,
            SockFlag::empty(),
            None,
        )
        .unwrap();
        connect(
            sock.as_raw_fd(),
            &VsockAddr::new(VMADDR_CID_HOST, CONTROL_PORT),
        )
        .unwrap();
        UnixStream::from(sock)
    }

    fn write_through_shared_mapping() {
        let f = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open("/mnt/shared/mapped")
            .unwrap();
        f.set_len(MAPPED_LEN as u64).unwrap();
        unsafe {
            let addr = libc::mmap(
                ptr::null_mut(),
                MAPPED_LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                f.as_raw_fd(),
                0,
            );
            assert_ne!(addr, libc::MAP_FAILED);
            ptr::copy_nonoverlapping(MAPPED_DATA.as_ptr(), addr.cast(), MAPPED_DATA.len());
            assert_eq!(libc::msync(addr, MAPPED_LEN, libc::MS_SYNC), 0);
            libc::munmap(addr, MAPPED_LEN);
        }
    }

    fn append_around_host_append() {
        let mut control = connect_control();
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .open("/mnt/shared/log")
            .unwrap();
        let mut append_after_open = OpenOptions::new()
            .write(true)
            .open("/mnt/shared/log")
            .unwrap();
        f.write_all(b"A").unwrap();
        control.write_all(&[1]).unwrap();
        control.read_exact(&mut [0]).unwrap();

        let fd = append_after_open.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(flags >= 0, "F_GETFL: {}", io::Error::last_os_error());
        let ret = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_APPEND) };
        assert_eq!(ret, 0, "F_SETFL: {}", io::Error::last_os_error());
        append_after_open.write_all(b"B").unwrap();
        control.write_all(&[1]).unwrap();
    }

    impl Test for TestVirtiofsAppend {
        fn in_guest(self: Box<Self>) {
            mount_share();
            write_through_shared_mapping();
            append_around_host_append();
            println!("OK");
        }
    }
}
