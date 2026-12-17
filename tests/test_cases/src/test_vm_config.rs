use macros::{guest, host};

#[cfg(all(unix, feature = "host"))]
pub enum TestInitFailure {
    MissingCommand,
    EmptyCommand,
    UnknownCommand,
    UnsupportedResource,
}

pub struct TestVmConfig {
    pub(crate) num_cpus: u8,
    pub(crate) ram_mib: u32,
}

#[host]
mod host {
    use super::*;

    use crate::common::setup_and_run;
    use crate::{Test, TestSetup};
    #[cfg(unix)]
    use crate::{TestOutcome, common::setup_and_run_with_config};

    #[cfg(unix)]
    impl Test for TestInitFailure {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let mut builder = krun_init::Config::builder();
            match *self {
                Self::MissingCommand => {}
                Self::EmptyCommand => {
                    builder.arg("");
                }
                Self::UnknownCommand => {
                    builder.arg("no-such-program");
                }
                Self::UnsupportedResource => {
                    builder
                        .arg("/guest-agent")
                        .rlimit(krun_init::Resource::Kqueues, 1, 2);
                }
            }
            let config = builder.build();
            println!("Starting VM");
            setup_and_run_with_config(1, 256, test_setup, config)
        }

        fn expected_exit_code(&self) -> i32 {
            match self {
                Self::MissingCommand | Self::EmptyCommand | Self::UnknownCommand => 127,
                Self::UnsupportedResource => 125,
            }
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            if stdout.starts_with(b"Starting VM") {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail("VM launcher did not start".into())
            }
        }
    }

    impl Test for TestVmConfig {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            setup_and_run(self.num_cpus, self.ram_mib, test_setup)
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use std::fs;
    use std::fs::File;
    use std::io::{BufRead, BufReader};
    use std::str::FromStr;

    fn detect_num_cpus() -> u32 {
        let cpus = fs::read_to_string("/sys/devices/system/cpu/online").unwrap();
        let mut parts = cpus.split("-");
        let low = u32::from_str(parts.next().unwrap().trim()).unwrap();
        if let Some(high) = parts.next() {
            let high = u32::from_str(high.trim()).unwrap();
            high - low + 1
        } else {
            low + 1
        }
    }

    fn detect_ram_size_mib() -> u32 {
        let file = BufReader::new(File::open("/proc/meminfo").unwrap());

        for line in file.lines() {
            let line = line.expect("Could not read line");
            if line.starts_with("MemTotal:") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let size_kb: u32 = parts[1].trim().parse().unwrap();
                    let size_mib = size_kb / 1024;
                    return size_mib;
                }
            }
        }
        panic!("MemTotal field not found");
    }

    impl Test for TestVmConfig {
        fn in_guest(self: Box<Self>) {
            assert_eq!(detect_num_cpus(), self.num_cpus as u32);

            let ram_available = detect_ram_size_mib();
            // Check if ram is within 15% of specified
            assert!(self.ram_mib >= (ram_available as f64 * 0.85) as u32);
            assert!(self.ram_mib <= (ram_available as f64 * 1.15) as u32);
            println!("OK");
        }
    }
}
