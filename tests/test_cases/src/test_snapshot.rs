//! Snapshot/restore tests. macOS/HVF only (the snapshot backend is HVF for now).
//!
//! - `snapshot-create` boots a microVM, triggers an out-of-band snapshot, and
//!   verifies the on-disk artifacts.
//! - `snapshot-resume` creates a snapshot in a child process, then restores it
//!   onto a fresh, identically-shaped VM and checks the resumed guest keeps
//!   running: it resumes mid heartbeat-loop, so its stdout carries the tail of
//!   the loop but never restarts at `HEARTBEAT 0` the way a fresh boot would.

use macros::{guest, host};

// Only the host side configures the VM, so the guest build never reads this.
#[cfg_attr(not(feature = "host"), allow(dead_code))]
pub struct TestSnapshot {
    pub(crate) ram_mib: u32,
}

#[cfg_attr(not(feature = "host"), allow(dead_code))]
pub struct TestSnapshotResume {
    pub(crate) ram_mib: u32,
}

/// Snapshots while the guest hammers virtio-fs, so the fs worker is genuinely
/// busy when it is quiesced. Capture only — restoring a guest that did fs I/O
/// needs virtio-fs fid state that is not captured yet.
#[cfg_attr(not(feature = "host"), allow(dead_code))]
pub struct TestSnapshotFsCapture {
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

    use std::path::Path;
    use std::process::{Command, Stdio};

    fn run_vm(
        test_setup: &TestSetup,
        ram_mib: u32,
        root_dir: &Path,
        snapshot_dir: &Path,
        restore: bool,
    ) -> anyhow::Result<()> {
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

        let builder = krun::VmmBuilder::new()
            .vcpus(1)
            .map_err(|e| anyhow::anyhow!("vcpus: {e:?}"))?
            .ram_mib(ram_mib)
            .map_err(|e| anyhow::anyhow!("ram_mib: {e:?}"))?
            .payload(payload)
            .devices(devices);
        let builder = if restore {
            builder
                .restore_from(snapshot_dir.to_str().unwrap())
                .map_err(|e| anyhow::anyhow!("restore_from: {e:?}"))?
        } else {
            builder
        };
        let vmm = builder
            .build()
            .map_err(|e| anyhow::anyhow!("VmmBuilder::build: {e:?}"))?;

        if !restore {
            let snapshot_dir = snapshot_dir.to_owned();
            let handle = vmm
                .handle()
                .map_err(|e| anyhow::anyhow!("vmm.handle: {e:?}"))?;

            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(5));
                handle
                    .snapshot(snapshot_dir.to_str().unwrap(), 0)
                    .expect("snapshot");
            });
        }
        vmm.run();
        anyhow::bail!("vmm.run returned unexpectedly")
    }

    fn check_snapshot_dir(dir: &Path) -> TestOutcome {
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
        if !manifest.contains("\"backend\": \"hvf\"") || !manifest.contains("\"arch\": \"aarch64\"")
        {
            return TestOutcome::Fail(format!("unexpected manifest: {manifest}"));
        }
        TestOutcome::Pass
    }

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
            let snapshot_dir = test_setup.tmp_dir.join("snapshot");
            run_vm(&test_setup, self.ram_mib, &root_dir, &snapshot_dir, false)
        }

        fn check(self: Box<Self>, _stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            check_snapshot_dir(&test_setup.tmp_dir.join("snapshot"))
        }
    }

    impl Test for TestSnapshotFsCapture {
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
            let snapshot_dir = test_setup.tmp_dir.join("snapshot");
            run_vm(&test_setup, self.ram_mib, &root_dir, &snapshot_dir, false)
        }

        fn check(self: Box<Self>, _stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            check_snapshot_dir(&test_setup.tmp_dir.join("snapshot"))
        }
    }

    impl Test for TestSnapshotResume {
        fn should_run(&self) -> ShouldRun {
            if cfg!(target_os = "macos") {
                ShouldRun::Yes
            } else {
                ShouldRun::No("snapshot is macOS/HVF only")
            }
        }

        fn timeout_secs(&self) -> u64 {
            90
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root_dir = setup_rootfs(&test_setup)?;
            let snapshot_dir = test_setup.tmp_dir.join("snapshot");

            // A child process (re-exec of this binary with the same test case)
            // captures the snapshot first; HVF allows one VM per process, so the
            // child fully exits before we build the restore VM here. Its guest
            // console goes to a separate file so the stdout the runner captures
            // is exactly the restored guest's output.
            if std::env::var_os("KRUN_TEST_SNAPSHOT_CREATE").is_some() {
                return run_vm(&test_setup, self.ram_mib, &root_dir, &snapshot_dir, false);
            }

            let child_stdout = std::fs::File::create(test_setup.tmp_dir.join("create_stdout.txt"))?;
            let status = Command::new(std::env::current_exe()?)
                .arg("start-vm")
                .arg("--test-case")
                .arg(&test_setup.test_case)
                .arg("--tmp-dir")
                .arg(&test_setup.tmp_dir)
                .env("KRUN_TEST_SNAPSHOT_CREATE", "1")
                .stdin(Stdio::null())
                .stdout(child_stdout)
                .stderr(Stdio::inherit())
                .status()?;
            if !snapshot_dir.join("vmstate").exists() {
                anyhow::bail!("child did not create a snapshot (exit {status:?})");
            }

            run_vm(&test_setup, self.ram_mib, &root_dir, &snapshot_dir, true)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let out = String::from_utf8_lossy(&stdout);
            if !out.contains("HEARTBEAT") {
                return TestOutcome::Fail(format!(
                    "restored guest produced no heartbeat; stdout: {out:?}"
                ));
            }
            // A real resume picks up mid-loop; a regression that reboots the guest
            // fresh would re-run the loop from the start and print "HEARTBEAT 0".
            if out.lines().any(|l| l.trim() == "HEARTBEAT 0") {
                return TestOutcome::Fail(format!(
                    "restored guest restarted the loop (HEARTBEAT 0 present) instead of resuming; stdout: {out:?}"
                ));
            }
            // ...and it must run the loop to completion, then power off.
            if !out.contains("HEARTBEAT 79") {
                return TestOutcome::Fail(format!(
                    "restored guest did not finish the heartbeat loop; stdout: {out:?}"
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

    impl Test for TestSnapshot {
        fn in_guest(self: Box<Self>) {
            // Stay alive long enough to be captured; the host snapshots and
            // exits the process well before this returns.
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }

    impl Test for TestSnapshotResume {
        fn in_guest(self: Box<Self>) {
            use std::io::Write;
            // Emit heartbeats over a bounded window wide enough that the capture
            // (taken ~5s in, once the guest is at steady state) lands mid-loop.
            // The capture child exits partway through;
            // the restored guest resumes mid-loop, prints the rest, then returns
            // and powers off so the restored VM exits.
            for i in 0..80 {
                println!("HEARTBEAT {i}");
                let _ = std::io::stdout().flush();
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
        }
    }
    impl Test for TestSnapshotFsCapture {
        fn in_guest(self: Box<Self>) {
            // Keep the virtio-fs worker busy so the snapshot quiesces it mid-I/O:
            // a tight write / fsync / read / verify loop with no pause, for longer
            // than the host waits before capturing. The host snapshots and exits
            // the process well before this returns.
            let path = "/snapshot_io_probe";
            for i in 0..1_000_000u64 {
                let payload = format!("iter {i}\n");
                std::fs::write(path, &payload).expect("virtio-fs write failed");
                let f = std::fs::File::open(path).expect("virtio-fs open failed");
                f.sync_all().expect("virtio-fs fsync failed");
                drop(f);
                let got = std::fs::read_to_string(path).expect("virtio-fs read failed");
                assert_eq!(got, payload, "virtio-fs read-back mismatch at {i}");
            }
        }
    }
}
