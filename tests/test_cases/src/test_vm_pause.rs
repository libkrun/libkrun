//! Live pause/resume test, on macOS/HVF and Linux/KVM.
//!
//! Boots a 2-vCPU microVM running a fixed monotonic-clock workload. After the
//! first heartbeat, another thread pauses and resumes the guest across several
//! cycles while asserting:
//!   - `DONE` present  -> every resume woke the guest (otherwise it hangs paused
//!     forever and the runner times out).
//!   - exactly `WORKLOAD_ITERS` heartbeats -> the guest ran to completion, no
//!     work lost or duplicated across the pauses.
//!   - guest's own elapsed ms stays near the workload length -> the virtual timer
//!     was frozen across each pause (no en-masse catch-up on wake), and the
//!     per-vCPU offsets stayed in lockstep.
//!   - a `resumed` marker file written after the final resume request ->
//!     the pauses held the guest well past its natural completion time. A no-op
//!     pause lets the guest power off (which `libc::exit`s the whole process,
//!     killing the pause thread) before the marker is ever written.
//!
//! The schedule also exercises repeated pause and resume requests, a pause
//! immediately followed by a resume, and requests that wait for their outcome.
//!
//! The process exits on guest poweroff, so host timing can't be measured around
//! a successful `vmm.run_and_exit()` call. The test uses a marker instead.

use macros::{guest, host};

pub struct TestVmPause;

const WORKLOAD_ITERS: u32 = 50;
const WORKLOAD_INTERVAL_MS: u64 = 100;
const FIRST_HEARTBEAT_FILE: &str = "vm-pause-first-heartbeat";

#[host]
mod host {
    use super::*;
    use krun::DeviceManager;

    const NUM_CPUS: u8 = 2;
    const WORKLOAD_MS: u64 = WORKLOAD_ITERS as u64 * WORKLOAD_INTERVAL_MS;
    const CYCLES: u32 = 2;
    const PAUSE_MS: u64 = 5_000;
    const GAP_MS: u64 = 1_500;
    const IDEM_GAP_MS: u64 = 200;
    const WAIT_TIMEOUT_MS: u32 = 10_000;

    use std::os::fd::AsFd;
    use std::time::Duration;

    use crate::common::{build_init_config, setup_rootfs};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};

    fn sleep_ms(ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    impl Test for TestVmPause {
        fn should_run(&self) -> ShouldRun {
            if !cfg!(any(target_os = "macos", target_os = "linux")) {
                return ShouldRun::No("pause/resume is macOS/HVF and Linux/KVM only");
            }
            ShouldRun::Yes
        }

        fn timeout_secs(&self) -> u64 {
            60
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root_dir = setup_rootfs(&test_setup)?;
            let init_config = build_init_config(&test_setup.test_case, &[]);

            let mut rootfs = krun::FsDevice::new("/dev/root", &root_dir)
                .map_err(|e| anyhow::anyhow!("FsDevice::new: {e}"))?;
            let mut payload =
                krun::Payload::load_krunfw().map_err(|e| anyhow::anyhow!("load_krunfw: {e}"))?;
            let mut overlay = krun::FsOverlay::new();
            init_config
                .apply(&mut overlay, &mut payload)
                .map_err(|e| anyhow::anyhow!("Config::apply: {e}"))?;
            rootfs.set_overlay(overlay);
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            payload.append_cmdline("clocksource=kvm-clock");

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

            let mut builder = krun::VmmBuilder::new();
            builder
                .vcpus(NUM_CPUS)
                .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
                .ram_mib(512)
                .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
                .payload(payload)
                .devices(devices);
            let vmm = builder
                .build()
                .map_err(|e| anyhow::anyhow!("VmmBuilder::build: {e}"))?;

            let handle = vmm
                .handle()
                .map_err(|e| anyhow::anyhow!("vmm.handle: {e}"))?;

            let first_heartbeat = root_dir.join(FIRST_HEARTBEAT_FILE);
            let marker = test_setup.tmp_dir.join("resumed");
            std::thread::spawn(move || {
                while !first_heartbeat.exists() {
                    sleep_ms(10);
                }
                handle.pause().expect("tight pause");
                handle.resume().expect("tight resume");

                for cycle in 0..CYCLES {
                    let waited = cycle == 0;
                    if waited {
                        handle.pause_wait(WAIT_TIMEOUT_MS).expect("waited pause");
                    } else {
                        handle.pause().expect("pause");
                    }
                    sleep_ms(IDEM_GAP_MS);
                    handle.pause().expect("redundant pause");

                    sleep_ms(PAUSE_MS);

                    if waited {
                        handle.resume_wait(WAIT_TIMEOUT_MS).expect("waited resume");
                    } else {
                        handle.resume().expect("resume");
                    }
                    sleep_ms(IDEM_GAP_MS);
                    handle.resume().expect("redundant resume");

                    if cycle + 1 < CYCLES {
                        sleep_ms(GAP_MS);
                    }
                }
                let _ = std::fs::write(&marker, "1");
            });

            let error = vmm.run_and_exit().unwrap_err();
            Err(anyhow::anyhow!("Vmm::run_and_exit: {error}"))
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            let out = String::from_utf8_lossy(&stdout);

            let done = out.lines().find_map(|l| {
                l.strip_prefix("DONE ")
                    .and_then(|ms| ms.trim().parse::<u64>().ok())
            });
            let Some(guest_done_ms) = done else {
                return TestOutcome::Fail(format!(
                    "restored guest never finished; stdout: {out:?}"
                ));
            };

            let beats = out.lines().filter(|l| l.contains("HEARTBEAT")).count();
            if beats != WORKLOAD_ITERS as usize {
                return TestOutcome::Fail(format!(
                    "expected {WORKLOAD_ITERS} heartbeats, got {beats}"
                ));
            }

            if guest_done_ms > WORKLOAD_MS + PAUSE_MS / 2 {
                return TestOutcome::Fail(format!(
                    "guest clock jumped across pause: {guest_done_ms}ms (workload ~{WORKLOAD_MS}ms)"
                ));
            }

            if !test_setup.tmp_dir.join("resumed").exists() {
                return TestOutcome::Fail(
                    "no resume marker; pause did not hold the guest past its workload".into(),
                );
            }

            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;

    impl Test for TestVmPause {
        fn in_guest(self: Box<Self>) {
            use std::io::Write;
            use std::time::Instant;

            let start = Instant::now();
            for i in 0..WORKLOAD_ITERS {
                println!("HEARTBEAT {i}");
                let _ = std::io::stdout().flush();
                if i == 0 {
                    std::fs::write(FIRST_HEARTBEAT_FILE, b"").expect("signal first heartbeat");
                }
                std::thread::sleep(std::time::Duration::from_millis(WORKLOAD_INTERVAL_MS));
            }
            println!("DONE {}", start.elapsed().as_millis());
            let _ = std::io::stdout().flush();
        }
    }
}
