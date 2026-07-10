//! Boot a microVM, trigger an out-of-band snapshot, and verify the on-disk
//! artifacts. macOS/HVF only (the snapshot backend is HVF for now).

use macros::{guest, host};

// Only the host side configures the VM, so the guest build never reads this.
#[cfg_attr(not(feature = "host"), allow(dead_code))]
pub struct TestSnapshot {
    pub(crate) ram_mib: u32,
}

#[host]
mod host {
    use super::*;

    #[cfg(feature = "dynamic-linking")]
    use krun::DeviceManager;

    use std::os::fd::AsFd;
    use std::time::Duration;

    use crate::common::{build_init_config, setup_rootfs};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};

    impl Test for TestSnapshot {
        fn should_run(&self) -> ShouldRun {
            if cfg!(target_os = "macos") {
                ShouldRun::Yes
            } else {
                ShouldRun::No("snapshot is macOS/HVF only")
            }
        }

        fn timeout_secs(&self) -> u64 {
            30
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root_dir = setup_rootfs(&test_setup)?;
            let init_config = build_init_config(&test_setup.test_case, &[]);

            let mut rootfs = krun::FsDevice::new("/dev/root", root_dir.to_str().unwrap())
                .map_err(|e| anyhow::anyhow!("FsDevice::new: {e:?}"))?;
            let mut payload =
                krun::Payload::load_krunfw().map_err(|e| anyhow::anyhow!("load_krunfw: {e:?}"))?;
            let mut overlay = krun::FsOverlay::new();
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
                .map_err(|e| anyhow::anyhow!("add_default_console: {e:?}"))?;
            let console = console_builder
                .build()
                .map_err(|e| anyhow::anyhow!("ConsoleDevice::build: {e:?}"))?;

            let mut devices = krun::MmioDeviceManager::new();
            devices.add(rootfs);
            devices.add(console);

            let vmm = krun::VmmBuilder::new()
                .vcpus(1)
                .map_err(|e| anyhow::anyhow!("vcpus: {e:?}"))?
                .ram_mib(self.ram_mib)
                .map_err(|e| anyhow::anyhow!("ram_mib: {e:?}"))?
                .payload(payload)
                .devices(devices)
                .build()
                .map_err(|e| anyhow::anyhow!("VmmBuilder::build: {e:?}"))?;

            let handle = vmm
                .handle()
                .map_err(|e| anyhow::anyhow!("vmm.handle: {e:?}"))?;

            let snapshot_dir = test_setup.tmp_dir.join("snapshot");
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                handle
                    .snapshot(snapshot_dir.to_str().unwrap(), 0)
                    .expect("snapshot");
            });
            vmm.run();
            anyhow::bail!("vmm.run returned unexpectedly")
        }

        fn check(self: Box<Self>, _stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            let dir = test_setup.tmp_dir.join("snapshot");
            for name in ["manifest.json", "vmstate", "memory.img"] {
                if !dir.join(name).exists() {
                    return TestOutcome::Fail(format!("missing snapshot file: {name}"));
                }
            }
            let mem_len = std::fs::metadata(dir.join("memory.img")).unwrap().len();
            if mem_len == 0 {
                return TestOutcome::Fail("memory.img is empty".into());
            }
            let manifest = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
            if !manifest.contains("\"backend\": \"hvf\"")
                || !manifest.contains("\"arch\": \"aarch64\"")
            {
                return TestOutcome::Fail(format!("unexpected manifest: {manifest}"));
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;

    impl Test for TestSnapshot {
        fn in_guest(self: Box<Self>) {
            // Stay alive long enough to be captured; the host snapshots and
            // exits the process well before this returns.
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }
}
