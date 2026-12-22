#![cfg(any(feature = "host", target_os = "linux"))]

//! Host replacement of a cached node must revalidate its pathname.

use macros::{guest, host};

pub struct TestVirtiofsHostReplaceCached;

/// The guest connects out on this port to synchronize with the host.
const CONTROL_PORT: u32 = 1234;
const TAG: &str = "shared";

const OLD: &str = "old";
const NEW: &str = "a longer replacement from the host";

#[host]
mod host {
    use super::*;
    use krun::DeviceManager;
    #[cfg(feature = "dynamic-linking")]
    use krun::ffier::Symbol;

    use std::fs;
    use std::io::{Read, Write};
    use std::path::Path;
    use std::thread;

    use crate::common::{build_init_config, setup_standard_devices};
    use crate::unix_net::UnixListener;
    use crate::{ShouldRun, Test, TestSetup};

    fn run(listener: UnixListener, dir: &Path) {
        let (mut control, _) = listener.accept().unwrap();
        control.read_exact(&mut [0]).unwrap();
        for name in ["closed", "held"] {
            fs::write(dir.join("replacement"), NEW).unwrap();
            fs::rename(dir.join("replacement"), dir.join(name)).unwrap();
        }
        control.write_all(&[1]).unwrap();
        control.read_exact(&mut [0]).unwrap();
        for name in ["closed", "held", "deleted"] {
            fs::remove_file(dir.join(name)).unwrap();
        }
        control.write_all(&[2]).unwrap();
        control.read_exact(&mut [0]).unwrap();
    }

    impl Test for TestVirtiofsHostReplaceCached {
        fn should_run(&self) -> ShouldRun {
            #[cfg(feature = "dynamic-linking")]
            if !Symbol::KrunFsDeviceSetCacheTimeouts.is_available() {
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
            for name in ["closed", "held", "deleted"] {
                fs::write(shared.join(name), OLD)?;
            }

            let control_sock = test_setup.tmp_dir.join("c.sock");
            let listener = UnixListener::bind(&control_sock)?;
            let shared_clone = shared.clone();
            thread::spawn(move || run(listener, &shared_clone));

            let init_config = build_init_config(&test_setup.test_case, &[]);
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let (mut devices, payload) =
                setup_standard_devices(&test_setup, &init_config, &stdin, &stdout, &stderr)?;

            let mut fs_dev = krun::FsDevice::new(TAG, &shared)
                .map_err(|e| anyhow::anyhow!("FsDevice::new: {e}"))?;
            fs_dev
                .set_permission_semantics(krun::PermissionSemantics::LinuxSimplified)
                .unwrap();
            // Keep the cached entry valid for the entire test, without a timing assertion.
            fs_dev
                .set_cache_timeouts(60_000, 0)
                .map_err(|e| anyhow::anyhow!("set_cache_timeouts: {e}"))?;
            devices.add(fs_dev);

            let mut vsock = krun::VsockDevice::new(3, krun::TsiFlags::empty())
                .map_err(|e| anyhow::anyhow!("VsockDevice: {e}"))?;
            vsock.add_unix_port(CONTROL_PORT, &control_sock, false);
            devices.add(vsock);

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
    use nix::libc::{self, VMADDR_CID_HOST};
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, VsockAddr, connect, socket};
    use std::ffi::CString;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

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
                std::ptr::null(),
            )
        };
        assert_eq!(ret, 0, "mount: {}", std::io::Error::last_os_error());
    }

    fn read(name: &str) -> String {
        fs::read_to_string(format!("/mnt/shared/{name}")).unwrap()
    }

    impl Test for TestVirtiofsHostReplaceCached {
        fn in_guest(self: Box<Self>) {
            mount_share();

            use std::io::{Seek, SeekFrom};
            use std::os::unix::fs::MetadataExt;
            let old = fs::metadata("/mnt/shared/closed").unwrap();
            assert_eq!(old.len(), OLD.len() as u64);
            let old_inode = old.ino();
            let mut held = fs::File::open("/mnt/shared/held").unwrap();
            assert_eq!(read("deleted"), OLD);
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
            let mut control = UnixStream::from(sock);
            control.write_all(&[1]).unwrap();
            control.read_exact(&mut [0]).unwrap();

            // No open descriptor keeps the replaced closed inode alive: stat must relookup.
            let current = fs::metadata("/mnt/shared/closed").unwrap();
            assert_ne!(current.ino(), old_inode);
            assert_eq!(current.len(), NEW.len() as u64);
            assert_eq!(read("closed"), NEW);

            // An unqualified GETATTR may still describe the held inode; opening must relookup.
            fs::metadata("/mnt/shared/held").unwrap();
            assert_eq!(held.metadata().unwrap().len(), OLD.len() as u64);
            assert_eq!(read("held"), NEW);
            let mut contents = String::new();
            held.read_to_string(&mut contents).unwrap();
            assert_eq!(contents, OLD);
            control.write_all(&[2]).unwrap();
            control.read_exact(&mut [0]).unwrap();
            for name in ["closed", "held", "deleted", "never-existed"] {
                assert_eq!(
                    fs::read(format!("/mnt/shared/{name}")).unwrap_err().kind(),
                    std::io::ErrorKind::NotFound
                );
            }
            held.seek(SeekFrom::Start(0)).unwrap();
            contents.clear();
            held.read_to_string(&mut contents).unwrap();
            assert_eq!(contents, OLD);
            control.write_all(&[3]).unwrap();
            println!("OK");
        }
    }
}
