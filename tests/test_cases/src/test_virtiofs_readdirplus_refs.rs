#![cfg(target_os = "linux")]

use macros::{guest, host};

pub struct TestVirtiofsReaddirplusRefs;

/// Written by the guest once it has listed, then by the host with how many fds the VMM holds.
const LISTED: &str = "listed";
const FDS: &str = "fds";

#[host]
mod host {
    use super::*;

    use std::{fs, thread, time::Duration};

    use crate::common::setup_and_run;
    use crate::{Test, TestSetup};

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
            setup_and_run(1, 1024, test_setup)
        }

        fn timeout_secs(&self) -> u64 {
            60
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use std::{fs, thread, time::Duration};

    impl Test for TestVirtiofsReaddirplusRefs {
        fn in_guest(self: Box<Self>) {
            let dir = "/readdirplus";
            fs::create_dir(dir).unwrap();
            for i in 0..20000 {
                fs::write(format!("{dir}/{i}"), b"").unwrap();
            }
            for i in 0..1000 {
                fs::create_dir(format!("{dir}/d{i}")).unwrap();
            }
            // Each pass starts with no dentries cached, so the guest forgets every inode it
            // was given, and only references it was never given keep the VMM's fds open:
            // those of the entries that did not fit, and of each directory's "." and "..".
            for _ in 0..3 {
                fs::write("/proc/sys/vm/drop_caches", "2").unwrap();
                for entry in fs::read_dir(dir).unwrap() {
                    let entry = entry.unwrap();
                    if entry.metadata().unwrap().is_dir() {
                        fs::read_dir(entry.path()).unwrap().for_each(drop);
                    }
                }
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
