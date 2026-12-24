//! `VmmHandle::shutdown()` presses the guest's ACPI power button on x86_64 Linux.
//!
//! The guest reads the button's input device itself, so the test needs neither `acpid` nor
//! `systemd-logind`. It tells the host when it is listening, as a press before that is lost.

use macros::{guest, host};

pub struct TestAcpiPowerButton;

const LISTENING_FILE: &str = "acpi-power-button-listening";

#[host]
mod host {
    use super::*;
    use crate::common::{build_init_config, setup_standard_devices};
    use crate::{Test, TestSetup};

    use std::thread;
    use std::time::Duration;

    impl Test for TestAcpiPowerButton {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let init_config = build_init_config(&test_setup.test_case, &[]);
            let (devices, payload) =
                setup_standard_devices(&test_setup, &init_config, &stdin, &stdout, &stderr)?;

            let mut builder = krun::VmmBuilder::new();
            builder
                .vcpus(1)
                .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
                .ram_mib(256)
                .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
                .acpi(true)
                .map_err(|e| anyhow::anyhow!("acpi: {e}"))?
                .shutdown_support(true)
                .payload(payload)
                .devices(devices);
            let vmm = builder
                .build()
                .map_err(|e| anyhow::anyhow!("VmmBuilder::build: {e}"))?;
            let handle = vmm
                .handle()
                .map_err(|e| anyhow::anyhow!("Vmm::handle: {e}"))?;

            let listening = test_setup.tmp_dir.join("rootfs").join(LISTENING_FILE);
            thread::spawn(move || {
                while !listening.exists() {
                    thread::sleep(Duration::from_millis(10));
                }
                handle.shutdown().expect("press the power button");
            });

            let error = vmm.run_and_exit().unwrap_err();
            Err(anyhow::anyhow!("Vmm::run_and_exit: {error}"))
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;

    use std::fs::{self, File};
    use std::io::Read;
    use std::path::Path;

    const EV_KEY: u16 = 1;
    const KEY_POWER: u16 = 116;

    fn open_power_button() -> File {
        for entry in fs::read_dir("/sys/class/input").expect("list the input devices") {
            let entry = entry.unwrap();
            // Only the event nodes have the name of their input device here.
            if fs::read_to_string(entry.path().join("device/name"))
                .is_ok_and(|name| name.trim() == "Power Button")
            {
                return File::open(Path::new("/dev/input").join(entry.file_name()))
                    .expect("open the power button's event node");
            }
        }
        panic!("the guest has no ACPI power button");
    }

    impl Test for TestAcpiPowerButton {
        fn in_guest(self: Box<Self>) {
            let mut button = open_power_button();
            fs::write(LISTENING_FILE, b"").expect("tell the host that the guest listens");

            loop {
                // struct input_event: a timeval (16 bytes), then the type, code and value.
                let mut event = [0; 24];
                button.read_exact(&mut event).expect("read an input event");
                let type_ = u16::from_ne_bytes([event[16], event[17]]);
                let code = u16::from_ne_bytes([event[18], event[19]]);
                let value = i32::from_ne_bytes(event[20..].try_into().unwrap());
                if (type_, code, value) == (EV_KEY, KEY_POWER, 1) {
                    break;
                }
            }
            println!("OK");
        }
    }
}
