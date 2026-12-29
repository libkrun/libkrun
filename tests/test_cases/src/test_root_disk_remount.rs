// Verify supervised workload exit codes with block and virtiofs roots.
//
// Creates a tiny ext4 disk image containing only the guest-agent binary,
// boots from it via krun_set_root_disk_remount (which uses NullFs for the
// initial virtiofs root with init.krun overlaid), and verifies the guest
// successfully pivoted to the block device root.

use macros::{guest, host};

pub struct TestRootDiskRemount {
    pub block: bool,
    pub code: i32,
    #[cfg(feature = "host")]
    pub reset_exit_code: Option<u8>,
}

#[host]
mod host {
    use super::*;
    use krun::DeviceManager;
    #[cfg(feature = "dynamic-linking")]
    use krun::ffier::Symbol;

    use std::os::fd::AsFd;
    use std::process::Command;

    use crate::{ShouldRun, Test, TestSetup};

    fn create_disk_image(guest_agent_path: &str, output_path: &str) {
        // Populate from a staging directory using mke2fs -d (no root needed).
        let staging = format!("{output_path}.staging");
        std::fs::create_dir_all(&staging).expect("mkdir staging");

        std::fs::copy(guest_agent_path, format!("{staging}/guest-agent"))
            .expect("copy guest-agent");

        // Marker file to verify the guest booted from the block device.
        std::fs::write(
            format!("{staging}/block-marker"),
            "booted-from-block-device",
        )
        .expect("write marker");

        let status = Command::new("mke2fs")
            .args(["-q", "-t", "ext4", "-d", &staging, output_path, "32M"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("mke2fs failed");
        assert!(status.success(), "mke2fs failed");

        std::fs::remove_dir_all(&staging).expect("cleanup staging");
    }

    impl Test for TestRootDiskRemount {
        fn expected_exit_code(&self) -> i32 {
            self.code
        }

        fn should_run(&self) -> ShouldRun {
            #[cfg(feature = "dynamic-linking")]
            if self.block && !Symbol::KrunBlockDeviceNew.is_available() {
                return ShouldRun::No("feature not enabled in this libkrun build");
            }
            ShouldRun::Yes
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let guest_agent_path = std::env::var("KRUN_TEST_GUEST_AGENT_PATH")
                .expect("KRUN_TEST_GUEST_AGENT_PATH not set");

            let disk_path = format!("{}/rootfs.ext4", test_setup.tmp_dir.display());
            if self.block {
                create_disk_image(&guest_agent_path, &disk_path);
            } else {
                std::fs::copy(
                    &guest_agent_path,
                    test_setup.tmp_dir.join("rootfs/guest-agent"),
                )?;
            }

            let mut init_builder = krun_init::Config::builder();
            init_builder
                .args(&["/guest-agent", &test_setup.test_case])
                .workdir(b"/");
            if self.block {
                init_builder.root_disk_remount(b"/dev/vda", Some("ext4"), None);
            }
            let init_config = init_builder.build();

            let mut rootfs = if self.block {
                krun::FsDevice::new_null("/dev/root")
            } else {
                krun::FsDevice::new("/dev/root", &test_setup.tmp_dir.join("rootfs"))
            }
            .map_err(|e| anyhow::anyhow!("FsDevice: {e}"))?;
            let mut payload =
                krun::Payload::load_krunfw().map_err(|e| anyhow::anyhow!("load_krunfw: {e}"))?;
            let mut overlay = krun::FsOverlay::new();
            for dir in ["dev", "proc", "sys", "newroot"] {
                overlay
                    .add_dir(dir.as_bytes(), 0o040_755)
                    .map_err(|e| anyhow::anyhow!("overlay.add_dir: {e}"))?;
            }
            init_config
                .apply(&mut overlay, &mut payload)
                .map_err(|e| anyhow::anyhow!("Config::apply: {e}"))?;
            rootfs.set_overlay(overlay);

            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut console_builder = krun::ConsoleDevice::builder();
            console_builder
                .add_default_console(
                    Some(stdin.as_fd()),
                    Some(stdout.as_fd()),
                    Some(stderr.as_fd()),
                )
                .map_err(|e| anyhow::anyhow!("add_default_console: {e}"))?;
            let console = console_builder
                .build()
                .map_err(|e| anyhow::anyhow!("ConsoleDevice::build: {e}"))?;

            let mut devices = krun::MmioDeviceManager::new();
            devices.add(rootfs);
            devices.add(console);
            devices.add(
                krun::BalloonDevice::new().map_err(|e| anyhow::anyhow!("BalloonDevice: {e}"))?,
            );
            devices.add(krun::RngDevice::new().map_err(|e| anyhow::anyhow!("RngDevice: {e}"))?);
            if self.block {
                devices.add(
                    krun::BlockDevice::new("vda", disk_path.as_ref(), krun::DiskFormat::Raw)
                        .map_err(|e| anyhow::anyhow!("BlockDevice: {e}"))?,
                );
            }

            let mut builder = krun::VmmBuilder::new();
            builder
                .vcpus(1)
                .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
                .ram_mib(512)
                .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
                .payload(payload)
                .devices(devices);
            if let Some(code) = self.reset_exit_code {
                builder.reset_exit_code(code);
            }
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
    use std::fs;
    use std::path::Path;

    impl Test for TestRootDiskRemount {
        fn in_guest(self: Box<Self>) {
            if self.block {
                // Verify we're running from the block device root.
                let marker = fs::read_to_string("/block-marker")
                    .expect("Failed to read /block-marker — not on block device root?");
                assert_eq!(marker, "booted-from-block-device");

                // The init.krun virtual file should be gone (one-shot, and we
                // pivoted away from the NullFs root anyway).
                assert!(!Path::new("/init.krun").exists());

                // /proc and /dev should be mounted (init re-mounts after pivot).
                assert!(Path::new("/proc/self").exists(), "/proc/self missing");
                assert!(Path::new("/dev/null").exists(), "/dev/null missing");
            }
            #[cfg(target_os = "linux")]
            {
                let fs = nix::sys::statfs::statfs("/").expect("statfs root");
                assert_eq!(
                    fs.filesystem_type().0,
                    if self.block { 0xef53 } else { 0x65735546 }
                );
                assert_ne!(std::process::id(), 1, "requires supervised workload");
                for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
                    let entry = entry.unwrap();
                    let metadata = fs::metadata(entry.path()).expect("stat workload descriptor");
                    if metadata.is_dir() {
                        let fs = nix::sys::statfs::statfs(&entry.path()).unwrap();
                        assert_ne!(
                            fs.filesystem_type().0,
                            0x65735546,
                            "virtiofs directory descriptor leaked"
                        );
                    }
                }
            }
            eprintln!(
                "ROOT_EXIT_MARKER block={} code={} pid={} fd_check=passed",
                self.block,
                self.code,
                std::process::id()
            );
            println!("OK");
            std::process::exit(self.code);
        }
    }
}
