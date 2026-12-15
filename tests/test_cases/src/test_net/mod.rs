//! Unified virtio-net integration tests
//!
//! Connectivity tests start a backend and TCP server on the host. The guest
//! connects to that server after init configures eth0 via DHCP.

use crate::tcp_tester::TcpTester;
use macros::{guest, host};

#[host]
use crate::{ShouldRun, TestSetup};

// TODO: export this via ffier from libkrun and use the generated constant instead
#[cfg(feature = "host")]
pub(crate) const COMPAT_NET_FEATURES: u32 = (1 << 0)  // CSUM
    | (1 << 1)  // GUEST_CSUM
    | (1 << 7)  // GUEST_TSO4
    | (1 << 10) // GUEST_UFO
    | (1 << 11) // HOST_TSO4
    | (1 << 14); // HOST_UFO

#[cfg(feature = "host")]
pub(crate) mod gvproxy;
#[cfg(feature = "host")]
pub(crate) mod passt;
#[cfg(feature = "host")]
pub(crate) mod tap;
#[cfg(feature = "host")]
pub(crate) mod vmnet_helper;

/// Virtio-net test with configurable backend
pub struct TestNet {
    tcp_tester: TcpTester,
    #[cfg(feature = "host")]
    should_run: fn() -> ShouldRun,
    #[cfg(feature = "host")]
    setup_backend: fn(&TestSetup) -> anyhow::Result<krun::NetDevice>,
    #[cfg(feature = "host")]
    cleanup: Option<fn()>,
}

impl TestNet {
    pub fn new_passt() -> Self {
        Self {
            tcp_tester: TcpTester::new([169, 254, 2, 2].into(), 9000),
            #[cfg(feature = "host")]
            should_run: passt::should_run,
            #[cfg(feature = "host")]
            setup_backend: passt::setup_backend,
            #[cfg(feature = "host")]
            cleanup: None,
        }
    }

    pub fn new_tap() -> Self {
        Self {
            tcp_tester: TcpTester::new([10, 0, 0, 1].into(), 9001),
            #[cfg(feature = "host")]
            should_run: tap::should_run,
            #[cfg(feature = "host")]
            setup_backend: tap::setup_backend,
            #[cfg(feature = "host")]
            cleanup: Some(tap::cleanup),
        }
    }

    pub fn new_gvproxy() -> Self {
        Self {
            tcp_tester: TcpTester::new([192, 168, 127, 254].into(), 9002),
            #[cfg(feature = "host")]
            should_run: gvproxy::should_run,
            #[cfg(feature = "host")]
            setup_backend: gvproxy::setup_backend,
            #[cfg(feature = "host")]
            cleanup: None,
        }
    }

    pub fn new_vmnet_helper() -> Self {
        Self {
            tcp_tester: TcpTester::new([192, 168, 105, 1].into(), 9003),
            #[cfg(feature = "host")]
            should_run: vmnet_helper::should_run,
            #[cfg(feature = "host")]
            setup_backend: vmnet_helper::setup_backend,
            #[cfg(feature = "host")]
            cleanup: None,
        }
    }

    /// Gvproxy backend variant with a socket path ≥ 96 bytes, triggering the
    /// ENAMETOOLONG bug when the local socket was derived from the peer path.
    pub fn new_gvproxy_long_path() -> Self {
        Self {
            tcp_tester: TcpTester::new([192, 168, 127, 254].into(), 9004),
            #[cfg(feature = "host")]
            should_run: gvproxy::should_run,
            #[cfg(feature = "host")]
            setup_backend: gvproxy::setup_backend_long_path,
            #[cfg(feature = "host")]
            cleanup: None,
        }
    }
}

/// Boots a VM on a TAP with a short DHCP lease and checks that the guest renews
/// its lease before the test ends (Linux only; see `tap.rs`).
pub struct TestTapRenew;

pub struct TestTapClassless;

#[host]
mod host {
    use super::*;
    use crate::common::{init_config_builder, setup_standard_devices_from};
    use crate::{Test, TestOutcome, TestSetup};
    use krun::DeviceManager;
    #[cfg(feature = "dynamic-linking")]
    use krun::ffier::Symbol;

    use std::{env, io, thread};

    fn check_guest_output(stdout: Vec<u8>) -> TestOutcome {
        if stdout == b"OK\n" {
            TestOutcome::Pass
        } else {
            TestOutcome::Fail(format!(
                "expected exactly {:?}, got {:?}",
                "OK\n",
                String::from_utf8_lossy(&stdout)
            ))
        }
    }

    fn start_network_vm(
        test_setup: TestSetup,
        setup_backend: fn(&TestSetup) -> anyhow::Result<krun::NetDevice>,
        renew: bool,
    ) -> anyhow::Result<()> {
        let mut init_builder = init_config_builder(&test_setup, &[]);
        init_builder.dhcp(true).dhcp_renew(renew);
        let init_config = init_builder.build();
        let stdin = io::stdin();
        let stdout = io::stdout();
        let stderr = io::stderr();
        let (mut devices, payload) =
            setup_standard_devices_from(&test_setup, &init_config, &stdin, &stdout, &stderr)?;

        devices.add(setup_backend(&test_setup)?);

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

    fn tap_should_run() -> ShouldRun {
        #[cfg(feature = "dynamic-linking")]
        if !Symbol::KrunNetDeviceNewTap.is_available() {
            return ShouldRun::No("feature not enabled in this libkrun build");
        }
        tap::should_run()
    }

    impl Test for TestNet {
        fn should_run(&self) -> ShouldRun {
            #[cfg(feature = "dynamic-linking")]
            if !Symbol::KrunNetDeviceNewUnixstreamPath.is_available() {
                return ShouldRun::No("feature not enabled in this libkrun build");
            }
            (self.should_run)()
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            if let Some(cleanup) = self.cleanup {
                cleanup();
            }
            check_guest_output(stdout)
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let tcp_tester = self.tcp_tester;
            let listener = tcp_tester.create_server_socket();
            thread::spawn(move || tcp_tester.run_server(listener));

            start_network_vm(test_setup, self.setup_backend, false)
        }
    }

    impl Test for TestTapRenew {
        fn should_run(&self) -> ShouldRun {
            tap_should_run()
        }

        fn timeout_secs(&self) -> u64 {
            100
        }

        fn check(self: Box<Self>, _stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            tap::cleanup();
            let log =
                std::fs::read_to_string(test_setup.tmp_dir.join("dnsmasq.log")).unwrap_or_default();
            // The initial lease is granted via Rapid Commit (one DHCPACK); a
            // renewal adds another, so two ACKs prove the lease was extended.
            let acks = log.matches("DHCPACK").count();
            if acks >= 2 {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail(format!(
                    "expected a lease renewal (>=2 DHCPACK), saw {acks}:\n{log}"
                ))
            }
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            start_network_vm(test_setup, tap::setup_renew_backend, true)
        }
    }

    impl Test for TestTapClassless {
        fn should_run(&self) -> ShouldRun {
            if env::var_os("LIBKRUN_TAP_NAME").is_some() {
                return ShouldRun::No("requires a TAP with test-managed DHCP");
            }
            tap_should_run()
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            tap::cleanup();
            check_guest_output(stdout)
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            start_network_vm(test_setup, tap::setup_classless_backend, true)
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use std::collections::HashSet;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::thread;
    use std::time::{Duration, Instant};

    #[derive(Debug, PartialEq, Eq, Hash)]
    struct Ipv4Route {
        destination: Ipv4Addr,
        gateway: Ipv4Addr,
        netmask: Ipv4Addr,
    }

    fn eth0_ipv4_routes() -> HashSet<Ipv4Route> {
        let parse_addr =
            |field: &str| Ipv4Addr::from(u32::from_str_radix(field, 16).unwrap().to_ne_bytes());
        fs::read_to_string("/proc/net/route")
            .unwrap()
            .lines()
            .skip(1)
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                if fields.next() != Some("eth0") {
                    return None;
                }
                Some(Ipv4Route {
                    destination: parse_addr(fields.next().unwrap()),
                    gateway: parse_addr(fields.next().unwrap()),
                    netmask: parse_addr(fields.nth(4).unwrap()),
                })
            })
            .collect()
    }

    impl Test for TestNet {
        fn in_guest(self: Box<Self>) {
            self.tcp_tester.run_client();

            println!("OK");
        }
    }

    impl Test for TestTapRenew {
        fn in_guest(self: Box<Self>) {
            // Outlast T1 (half of the 120s lease) so at least one renewal occurs.
            std::thread::sleep(std::time::Duration::from_secs(70));
            println!("OK");
        }
    }

    impl Test for TestTapClassless {
        fn in_guest(self: Box<Self>) {
            let gateway = Ipv4Addr::new(10, 0, 0, 1);
            let expected_routes = |destination| {
                HashSet::from([
                    Ipv4Route {
                        destination: gateway,
                        gateway: Ipv4Addr::UNSPECIFIED,
                        netmask: Ipv4Addr::BROADCAST,
                    },
                    Ipv4Route {
                        destination: Ipv4Addr::UNSPECIFIED,
                        gateway,
                        netmask: Ipv4Addr::UNSPECIFIED,
                    },
                    Ipv4Route {
                        destination,
                        gateway,
                        netmask: Ipv4Addr::new(255, 255, 255, 0),
                    },
                ])
            };

            assert_eq!(
                eth0_ipv4_routes(),
                expected_routes(Ipv4Addr::new(192, 0, 2, 0)),
                "routes from initial DHCP ACK"
            );

            let expected = expected_routes(Ipv4Addr::new(198, 51, 100, 0));
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut actual = eth0_ipv4_routes();
            while actual != expected && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
                actual = eth0_ipv4_routes();
            }
            assert_eq!(actual, expected, "routes after DHCP renewal");
            println!("OK");
        }
    }
}
