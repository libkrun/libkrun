#![cfg(any(feature = "host", target_os = "linux"))]

//! Files on a virtiofs share mounted with `dax=always` must be readable, both
//! with read() and through a shared mapping. Every access needs the device to
//! map the file into its DAX window.

use macros::{guest, host};

pub struct TestVirtiofsDax;

const TAG: &str = "shared";
const FILE: &str = "data.bin";
/// Larger than one 2 MiB DAX range, and not a multiple of the page size.
const FILE_SIZE: usize = (5 << 20) + 123;

fn contents() -> Vec<u8> {
    (0..FILE_SIZE).map(|i| (i % 251) as u8).collect()
}

#[host]
mod host {
    use super::*;
    use krun::DeviceManager;
    #[cfg(feature = "dynamic-linking")]
    use krun::ffier::Symbol;

    use std::fs;

    use crate::common::{build_init_config, setup_standard_devices};
    use crate::{ShouldRun, Test, TestSetup};

    const DAX_WINDOW_SIZE: u64 = 64 << 20;

    impl Test for TestVirtiofsDax {
        fn should_run(&self) -> ShouldRun {
            #[cfg(feature = "dynamic-linking")]
            if !Symbol::KrunFsDeviceSetDaxWindowSize.is_available() {
                return ShouldRun::No("feature not enabled in this libkrun build");
            }
            ShouldRun::Yes
        }

        fn timeout_secs(&self) -> u64 {
            30
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let shared = test_setup.tmp_dir.join("shared");
            fs::create_dir(&shared)?;
            fs::write(shared.join(FILE), contents())?;

            let init_config = build_init_config(&test_setup.test_case, &[]);
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let (mut devices, payload) =
                setup_standard_devices(&test_setup, &init_config, &stdin, &stdout, &stderr)?;

            let mut fs_dev = krun::FsDevice::new(TAG, &shared)
                .map_err(|e| anyhow::anyhow!("FsDevice::new: {e}"))?;
            fs_dev.set_dax_window_size(DAX_WINDOW_SIZE);
            devices.add(fs_dev);

            let mut builder = krun::VmmBuilder::new();
            builder
                .vcpus(1)
                .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
                .ram_mib(512)
                .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
                .payload(payload)
                .devices(devices);
            let vmm = builder.build().map_err(|e| anyhow::anyhow!("build: {e}"))?;

            let error = vmm.run_and_exit().unwrap_err();
            Err(anyhow::anyhow!("Vmm::run_and_exit: {error}"))
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use nix::libc;
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::os::fd::AsRawFd;

    fn mount_share() {
        fs::create_dir_all("/mnt/shared").unwrap();
        let source = CString::new(TAG).unwrap();
        let target = CString::new("/mnt/shared").unwrap();
        let fstype = CString::new("virtiofs").unwrap();
        let options = CString::new("dax=always").unwrap();
        let ret = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                0,
                options.as_ptr().cast(),
            )
        };
        assert_eq!(ret, 0, "mount: {}", std::io::Error::last_os_error());
    }

    impl Test for TestVirtiofsDax {
        fn in_guest(self: Box<Self>) {
            mount_share();
            let path = format!("/mnt/shared/{FILE}");
            let expected = contents();

            // Map first, so that the page faults set up the DAX ranges.
            let file = File::open(&path).unwrap();
            let addr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    FILE_SIZE,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(
                addr,
                libc::MAP_FAILED,
                "mmap: {}",
                std::io::Error::last_os_error()
            );
            let mapped = unsafe { std::slice::from_raw_parts(addr.cast::<u8>(), FILE_SIZE) };
            assert!(mapped == expected, "wrong contents through mmap");

            let read = fs::read(&path).expect("read a DAX file");
            assert!(read == expected, "wrong contents through read");
            println!("OK");
        }
    }
}
