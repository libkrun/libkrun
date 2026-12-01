#![cfg(target_os = "linux")]

use macros::{guest, host};

pub struct TestVirtiofsReaddirplusRefs;

/// Written by the guest once it has listed, then by the host with how many fds the VMM holds.
const LISTED: &str = "listed";
const FDS: &str = "fds";

#[host]
mod host {
    use super::*;

    use std::os::fd::AsRawFd;
    use std::{fs, io, thread, time::Duration};

    use crate::common::setup_fs_and_enter;
    use crate::{krun_call, krun_call_u32};
    use crate::{Test, TestSetup};
    use krun_sys::*;

    impl Test for TestVirtiofsReaddirplusRefs {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = test_setup.tmp_dir.join("rootfs");
            thread::spawn(move || {
                while !root.join(LISTED).exists() {
                    thread::sleep(Duration::from_millis(100));
                }
                let fds = fs::read_dir("/proc/self/fd").unwrap().count();
                fs::write(root.join(FDS), fds.to_string()).unwrap();
            });
            unsafe {
                let ctx = krun_call_u32!(krun_create_ctx())?;
                krun_call!(krun_set_vm_config(ctx, 1, 1024))?;
                krun_call!(krun_add_virtio_console_default(
                    ctx,
                    io::stdin().as_raw_fd(),
                    io::stdout().as_raw_fd(),
                    io::stderr().as_raw_fd(),
                ))?;
                setup_fs_and_enter(ctx, test_setup)
            }
        }

        fn timeout_secs(&self) -> u64 {
            60
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use nix::libc;
    use std::ffi::{CStr, CString};
    use std::{fs, thread, time::Duration};

    use crate::Test;

    fn assert_dot_entries(path: &str) {
        // std::fs::read_dir filters the entries this checks.
        let path = CString::new(path).unwrap();
        let dir = unsafe { libc::opendir(path.as_ptr()) };
        assert!(!dir.is_null());

        let mut names = Vec::new();
        loop {
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            names.push(name.to_bytes().to_vec());
        }
        assert_eq!(unsafe { libc::closedir(dir) }, 0);
        names.sort_unstable();
        assert_eq!(names, [b".".to_vec(), b"..".to_vec()]);
    }

    impl Test for TestVirtiofsReaddirplusRefs {
        fn in_guest(self: Box<Self>) {
            let dir = "/readdirplus";
            let file_count = 20_000;
            let dir_count = 1_000;
            fs::create_dir(dir).unwrap();
            assert_dot_entries(dir);
            for i in 0..file_count {
                fs::write(format!("{dir}/{i}"), b"").unwrap();
            }
            for i in 0..dir_count {
                fs::create_dir(format!("{dir}/d{i}")).unwrap();
            }
            // Each pass starts with no dentries cached, so the guest forgets every inode it
            // was given, and only references it was never given keep the VMM's fds open:
            // those of the entries that did not fit, and of each directory's "." and "..".
            for _ in 0..3 {
                fs::write("/proc/sys/vm/drop_caches", "2").unwrap();
                let mut files = 0;
                let mut dirs = 0;
                for entry in fs::read_dir(dir).unwrap() {
                    let entry = entry.unwrap();
                    if entry.metadata().unwrap().is_dir() {
                        dirs += 1;
                        let mut entries = fs::read_dir(entry.path()).unwrap();
                        assert!(entries.next().transpose().unwrap().is_none());
                    } else {
                        files += 1;
                    }
                }
                assert_eq!(files, file_count);
                assert_eq!(dirs, dir_count);
            }
            fs::write("/proc/sys/vm/drop_caches", "2").unwrap();
            fs::write(format!("/{LISTED}"), b"").unwrap();
            let fds = loop {
                match fs::read_to_string(format!("/{FDS}")) {
                    Ok(fds) if !fds.is_empty() => break fds.parse::<usize>().unwrap(),
                    _ => thread::sleep(Duration::from_millis(100)),
                }
            };
            assert!(fds < 400, "the VMM holds {fds} fds after the listings");
            println!("OK");
        }
    }
}
