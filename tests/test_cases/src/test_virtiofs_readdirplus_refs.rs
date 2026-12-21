#![cfg(target_os = "linux")]

use macros::{guest, host};

pub struct TestVirtiofsReaddirplusRefs;

/// Written by the guest once it has listed, then by the host with how many fds the VMM holds.
const LISTED: &str = "listed";
const FDS: &str = "fds";
const MAX_FDS: usize = 400;

#[host]
mod host {
    use super::*;

    use std::{
        fs, thread,
        time::{Duration, Instant},
    };

    use crate::common::setup_and_run;
    use crate::{Test, TestSetup};

    impl Test for TestVirtiofsReaddirplusRefs {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = test_setup.tmp_dir.join("rootfs");
            thread::spawn(move || {
                while !root.join(LISTED).exists() {
                    thread::sleep(Duration::from_millis(100));
                }
                // The FORGETs for the listed entries are answered asynchronously, long after
                // LISTED is written.
                let deadline = Instant::now() + Duration::from_secs(60);
                let fds = loop {
                    let fds = fs::read_dir("/proc/self/fd").unwrap().count();
                    if fds < MAX_FDS || Instant::now() > deadline {
                        break fds;
                    }
                    thread::sleep(Duration::from_millis(200));
                };
                fs::write(root.join(FDS), fds.to_string()).unwrap();
            });
            setup_and_run(1, 1024, test_setup)
        }

        fn timeout_secs(&self) -> u64 {
            120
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
            // was given. A leaked reference keeps its O_PATH descriptor open in the VMM:
            // one for an entry that was looked up but never sent, or a "." or ".." the
            // kernel never takes a reference for.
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
            assert!(fds < MAX_FDS, "the VMM holds {fds} fds after the listings");
            println!("OK");
        }
    }
}
