#[cfg(all(feature = "static-linking", feature = "dynamic-linking"))]
compile_error!("Cannot enable both static-linking and dynamic-linking");

#[cfg(feature = "dynamic-linking")]
extern crate krun_cdylib as krun;
#[cfg(feature = "static-linking")]
extern crate krun_init_blob as krun_init;
#[cfg(feature = "dynamic-linking")]
extern crate krun_init_cdylib as krun_init;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod test_vm_config;
#[cfg(all(unix, feature = "host"))]
use test_vm_config::TestInitFailure;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use test_vm_config::TestVmConfig;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod test_invariant_tsc;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use test_invariant_tsc::TestInvariantTsc;

#[cfg(all(unix, any(feature = "guest", target_os = "macos", target_os = "linux")))]
mod test_vm_pause;
#[cfg(all(unix, any(feature = "guest", target_os = "macos", target_os = "linux")))]
use test_vm_pause::TestVmPause;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod test_acpi_smp;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use test_acpi_smp::TestAcpiSmp;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod test_virtio_blk_irq;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use test_virtio_blk_irq::TestVirtioBlkIrq;

#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
mod test_vsock_guest_connect;
#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
use test_vsock_guest_connect::TestVsockGuestConnect;

#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
mod test_vsock_guest_reconnect;
#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
use test_vsock_guest_reconnect::TestVsockGuestReconnect;

#[cfg(target_os = "linux")]
mod test_vsock_host_close;
#[cfg(target_os = "linux")]
use test_vsock_host_close::TestVsockHostClose;

#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
mod test_vsock_host_connect_refused;
#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
use test_vsock_host_connect_refused::TestVsockHostConnectRefused;

#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
mod test_vsock_guest_connect_refused;
#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
use test_vsock_guest_connect_refused::TestVsockGuestConnectRefused;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_vsock_guest_connect_emfile;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_vsock_guest_connect_emfile::TestVsockGuestConnectEmfile;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_init_control;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_init_control::TestInitControl;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_init_oci_user;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_init_oci_user::TestInitOciUser;

#[cfg(all(
    any(unix, all(windows, feature = "static-linking")),
    any(feature = "host", target_os = "linux")
))]
mod test_virtiofs_host_changes;
#[cfg(all(
    any(unix, all(windows, feature = "static-linking")),
    any(feature = "host", target_os = "linux")
))]
use test_virtiofs_host_changes::TestVirtiofsHostChanges;

#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
mod test_vsock_unix_half_close;
#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
use test_vsock_unix_half_close::TestVsockUnixHalfClose;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_vsock_unix_slow_reader;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_vsock_unix_slow_reader::TestVsockUnixSlowReader;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod test_tsi_tcp_guest_connect;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use test_tsi_tcp_guest_connect::TestTsiTcpGuestConnect;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod test_tsi_tcp_guest_listen;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use test_tsi_tcp_guest_listen::TestTsiTcpGuestListen;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod test_tsi_tcp_half_close;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use test_tsi_tcp_half_close::TestTsiTcpHalfClose;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_tsi_socket_contract;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_tsi_socket_contract::TestTsiSocketContract;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_tsi_control_protocol;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_tsi_control_protocol::TestTsiControlProtocol;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_tsi_applications;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_tsi_applications::{AddressFamily, Application, TestTsiApplication};

#[cfg(target_os = "linux")]
mod test_tsi_unix_host_close;
#[cfg(target_os = "linux")]
use test_tsi_unix_host_close::TestTsiUnixHostClose;

#[cfg(unix)]
pub(crate) mod test_net;
#[cfg(unix)]
use test_net::{TestNet, TestTapClassless, TestTapRenew};

#[cfg(unix)]
mod test_net_perf;
#[cfg(unix)]
use test_net_perf::TestNetPerf;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod test_multiport_console;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use test_multiport_console::TestMultiportConsole;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod test_console_term_size;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use test_console_term_size::TestConsoleTermSize;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_virtio_input;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_virtio_input::TestVirtioInput;

#[cfg(all(
    any(unix, all(windows, feature = "static-linking")),
    any(feature = "host", target_os = "linux")
))]
mod test_virtiofs_root_ro;
#[cfg(all(
    any(unix, all(windows, feature = "static-linking")),
    any(feature = "host", target_os = "linux")
))]
use test_virtiofs_root_ro::TestVirtiofsRootRo;

#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod test_augmentfs;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
use test_augmentfs::TestAugmentFs;

#[cfg(unix)]
mod test_root_disk_remount;
#[cfg(unix)]
use test_root_disk_remount::TestRootDiskRemount;

#[cfg(unix)]
mod test_pjdfstest;
#[cfg(unix)]
use test_pjdfstest::TestPjdfstest;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_virtiofs_misc;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_virtiofs_misc::TestVirtioFsMisc;

#[cfg(target_os = "linux")]
mod test_virtiofs_readdirplus_refs;
#[cfg(target_os = "linux")]
use test_virtiofs_readdirplus_refs::TestVirtiofsReaddirplusRefs;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_virtiofs_fixed_owner;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_virtiofs_fixed_owner::TestVirtiofsFixedOwner;

#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
mod test_virtiofs_append;
#[cfg(all(unix, any(feature = "host", target_os = "linux")))]
use test_virtiofs_append::TestVirtiofsAppend;

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod test_virtio_pci;
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
use test_virtio_pci::TestVirtioPci;

#[cfg(target_os = "linux")]
mod test_virtio_rtc;
#[cfg(target_os = "linux")]
use test_virtio_rtc::TestVirtioRtc;

pub enum TestOutcome {
    Pass,
    Fail(String),
    Timeout,
    Skip(&'static str),
    Report(Box<dyn ReportImpl>),
}

#[cfg(unix)]
mod test_freebsd_boot;
#[cfg(unix)]
use test_freebsd_boot::TestFreeBsdBoot;

#[cfg(unix)]
mod test_freebsd_gvproxy_tcp_guest_connect;
#[cfg(unix)]
use test_freebsd_gvproxy_tcp_guest_connect::TestFreeBsdGvproxyTcpGuestConnect;

#[cfg(unix)]
mod test_freebsd_gvproxy_tcp_guest_listen;
#[cfg(unix)]
use test_freebsd_gvproxy_tcp_guest_listen::TestFreeBsdGvproxyTcpGuestListen;

#[cfg(unix)]
pub mod freebsd_guest;

pub enum ShouldRun {
    Yes,
    No(&'static str),
}

#[cfg(all(
    target_arch = "x86_64",
    any(
        all(windows, feature = "static-linking"),
        all(target_os = "linux", feature = "guest")
    )
))]
mod test_tsi_windows;

pub fn test_cases() -> Vec<TestCase> {
    let mut cases = Vec::new();
    #[cfg(any(unix, all(windows, feature = "static-linking")))]
    cases.extend(portable_test_cases());
    #[cfg(unix)]
    cases.extend(unix_test_cases());
    #[cfg(all(
        target_arch = "x86_64",
        any(
            all(windows, feature = "static-linking"),
            all(target_os = "linux", feature = "guest")
        )
    ))]
    cases.extend(test_tsi_windows::cases());
    cases
}

#[cfg(any(unix, all(windows, feature = "static-linking")))]
fn portable_test_cases() -> Vec<TestCase> {
    vec![
        TestCase::new(
            "configure-vm-1cpu-256MiB",
            Box::new(TestVmConfig {
                num_cpus: 1,
                ram_mib: 256,
            }),
        ),
        TestCase::new(
            "configure-vm-2cpu-1GiB",
            Box::new(TestVmConfig {
                num_cpus: 2,
                ram_mib: 1024,
            }),
        ),
        TestCase::new("acpi-smp-4cpu", Box::new(TestAcpiSmp { num_cpus: 4 })),
        TestCase::new(
            "tsi-tcp-guest-connect",
            Box::new(TestTsiTcpGuestConnect::new()),
        ),
        TestCase::new(
            "tsi-tcp-guest-listen",
            Box::new(TestTsiTcpGuestListen::new()),
        ),
        TestCase::new("tsi-tcp-half-close", Box::new(TestTsiTcpHalfClose)),
        TestCase::new("augmentfs", Box::new(TestAugmentFs)),
        TestCase::new("multiport-console", Box::new(TestMultiportConsole)),
        TestCase::new("console-term-size", Box::new(TestConsoleTermSize)),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("virtiofs-host-changes", Box::new(TestVirtiofsHostChanges)),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("virtiofs-root-ro", Box::new(TestVirtiofsRootRo)),
        #[cfg(any(feature = "host", target_os = "linux", windows))]
        TestCase::new("vsock-guest-connect", Box::new(TestVsockGuestConnect)),
        #[cfg(any(feature = "host", target_os = "linux", windows))]
        TestCase::new(
            "vsock-guest-reconnect",
            Box::new(TestVsockGuestReconnect::GuestClose),
        ),
        #[cfg(any(feature = "host", target_os = "linux", windows))]
        TestCase::new(
            "vsock-guest-reconnect-host-close",
            Box::new(TestVsockGuestReconnect::HostClose),
        ),
        #[cfg(any(feature = "host", target_os = "linux", windows))]
        TestCase::new(
            "vsock-host-connect-refused",
            Box::new(TestVsockHostConnectRefused),
        ),
        #[cfg(any(feature = "host", target_os = "linux", windows))]
        TestCase::new(
            "vsock-guest-connect-refused",
            Box::new(TestVsockGuestConnectRefused),
        ),
        #[cfg(any(feature = "host", target_os = "linux", windows))]
        TestCase::new("vsock-unix-half-close", Box::new(TestVsockUnixHalfClose)),
    ]
}

#[cfg(unix)]
fn unix_test_cases() -> Vec<TestCase> {
    #[cfg(feature = "dynamic-linking")]
    {
        use libloading::os::unix::{Library, RTLD_GLOBAL, RTLD_NOW};
        use std::sync::OnceLock;

        static LIBKRUN: OnceLock<Library> = OnceLock::new();
        LIBKRUN.get_or_init(|| {
            let name = if cfg!(target_os = "macos") {
                "libkrun.dylib"
            } else {
                "libkrun.so"
            };
            unsafe { Library::open(Some(name), RTLD_NOW | RTLD_GLOBAL) }
                .expect("failed to dlopen libkrun")
        });
    }

    vec![
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        TestCase::new(
            "cpu-invariant-tsc-default",
            Box::new(TestInvariantTsc { enabled: None }),
        ),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        TestCase::new(
            "cpu-invariant-tsc-disabled",
            Box::new(TestInvariantTsc {
                enabled: Some(false),
            }),
        ),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        TestCase::new(
            "cpu-invariant-tsc-enabled",
            Box::new(TestInvariantTsc {
                enabled: Some(true),
            }),
        ),
        #[cfg(any(feature = "guest", target_os = "macos", target_os = "linux"))]
        TestCase::new("vm-pause", Box::new(TestVmPause)),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        TestCase::new(
            "virtio-blk-irq-acpi",
            Box::new(TestVirtioBlkIrq { acpi: true }),
        ),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        TestCase::new(
            "virtio-blk-irq-no-acpi",
            Box::new(TestVirtioBlkIrq { acpi: false }),
        ),
        #[cfg(target_os = "linux")]
        TestCase::new("vsock-host-close", Box::new(TestVsockHostClose)),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "vsock-guest-connect-emfile",
            Box::new(TestVsockGuestConnectEmfile),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("init-control", Box::new(TestInitControl { pid1: false })),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("vsock-unix-slow-reader", Box::new(TestVsockUnixSlowReader)),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "init-control-pid1",
            Box::new(TestInitControl { pid1: true }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "init-oci-user",
            Box::new(TestInitOciUser {
                optional_fields: true,
            }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "init-oci-user-defaults",
            Box::new(TestInitOciUser {
                optional_fields: false,
            }),
        ),
        #[cfg(feature = "host")]
        TestCase::new(
            "init-missing-command",
            Box::new(TestInitFailure::MissingCommand),
        ),
        #[cfg(feature = "host")]
        TestCase::new(
            "init-empty-command",
            Box::new(TestInitFailure::EmptyCommand),
        ),
        #[cfg(feature = "host")]
        TestCase::new(
            "init-unknown-command",
            Box::new(TestInitFailure::UnknownCommand),
        ),
        #[cfg(feature = "host")]
        TestCase::new(
            "init-unsupported-resource",
            Box::new(TestInitFailure::UnsupportedResource),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-control-wire",
            Box::new(TestTsiControlProtocol { faults: false }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-control-faults",
            Box::new(TestTsiControlProtocol { faults: true }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-socket-contract",
            Box::new(TestTsiSocketContract {
                ipv6: false,
                hijack: true,
            }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-socket-contract-ipv6",
            Box::new(TestTsiSocketContract {
                ipv6: true,
                hijack: true,
            }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-socket-contract-explicit",
            Box::new(TestTsiSocketContract {
                ipv6: false,
                hijack: false,
            }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-socket-contract-explicit-ipv6",
            Box::new(TestTsiSocketContract {
                ipv6: true,
                hijack: false,
            }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-curl-http",
            Box::new(TestTsiApplication::new(
                Application::CurlHttp,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-curl-https",
            Box::new(TestTsiApplication::new(
                Application::CurlHttps,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-curl-parallel-delayed",
            Box::new(TestTsiApplication::new(
                Application::CurlParallelDelayed,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-curl-parallel-timeout",
            Box::new(TestTsiApplication::new(
                Application::CurlParallelTimeout,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-wget-http",
            Box::new(TestTsiApplication::new(
                Application::WgetHttp,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dig-udp",
            Box::new(TestTsiApplication::new(
                Application::DigUdp,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dig-tcp",
            Box::new(TestTsiApplication::new(
                Application::DigTcp,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-openssl-dtls",
            Box::new(TestTsiApplication::new(
                Application::OpenSslDtls,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-python-http",
            Box::new(TestTsiApplication::new(
                Application::PythonHttp,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-curl-http-ipv6",
            Box::new(TestTsiApplication::new(
                Application::CurlHttp,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-curl-https-ipv6",
            Box::new(TestTsiApplication::new(
                Application::CurlHttps,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-curl-parallel-delayed-ipv6",
            Box::new(TestTsiApplication::new(
                Application::CurlParallelDelayed,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-curl-parallel-timeout-ipv6",
            Box::new(TestTsiApplication::new(
                Application::CurlParallelTimeout,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-wget-http-ipv6",
            Box::new(TestTsiApplication::new(
                Application::WgetHttp,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dig-udp-ipv6",
            Box::new(TestTsiApplication::new(
                Application::DigUdp,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dig-tcp-ipv6",
            Box::new(TestTsiApplication::new(
                Application::DigTcp,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-openssl-dtls-ipv6",
            Box::new(TestTsiApplication::new(
                Application::OpenSslDtls,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-python-http-ipv6",
            Box::new(TestTsiApplication::new(
                Application::PythonHttp,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dig-udp-large",
            Box::new(TestTsiApplication::new(
                Application::DigUdpLarge,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dig-udp-fallback",
            Box::new(TestTsiApplication::new(
                Application::DigUdpFallback,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dnsmasq",
            Box::new(TestTsiApplication::new(
                Application::Dnsmasq,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dig-udp-large-ipv6",
            Box::new(TestTsiApplication::new(
                Application::DigUdpLarge,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dig-udp-fallback-ipv6",
            Box::new(TestTsiApplication::new(
                Application::DigUdpFallback,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dnsmasq-ipv6",
            Box::new(TestTsiApplication::new(
                Application::Dnsmasq,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dnsmasq-wildcard",
            Box::new(TestTsiApplication::new(
                Application::DnsmasqWildcard,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-dnsmasq-wildcard-ipv6",
            Box::new(TestTsiApplication::new(
                Application::DnsmasqWildcard,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-ping",
            Box::new(TestTsiApplication::new(
                Application::Ping,
                AddressFamily::Ipv4,
            )),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new(
            "tsi-app-ping-ipv6",
            Box::new(TestTsiApplication::new(
                Application::Ping,
                AddressFamily::Ipv6,
            )),
        ),
        #[cfg(target_os = "linux")]
        TestCase::new("tsi-unix-host-close", Box::new(TestTsiUnixHostClose)),
        TestCase::new("net-passt", Box::new(TestNet::new_passt())),
        TestCase::new("net-tap", Box::new(TestNet::new_tap())),
        TestCase::new("net-tap-classless", Box::new(TestTapClassless)),
        TestCase::new("net-tap-renew", Box::new(TestTapRenew)),
        TestCase::new("net-gvproxy", Box::new(TestNet::new_gvproxy())),
        TestCase::new(
            "net-gvproxy-long-path",
            Box::new(TestNet::new_gvproxy_long_path()),
        ),
        TestCase::new("net-vmnet-helper", Box::new(TestNet::new_vmnet_helper())),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("virtio-input", Box::new(TestVirtioInput)),
        TestCase::new(
            "root-disk-remount",
            Box::new(TestRootDiskRemount {
                block: true,
                code: 0,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        TestCase::new(
            "root-exit-ext4-reset-priority",
            Box::new(TestRootDiskRemount {
                block: true,
                code: 7,
                #[cfg(feature = "host")]
                reset_exit_code: Some(32),
            }),
        ),
        TestCase::new(
            "root-exit-ext4-0",
            Box::new(TestRootDiskRemount {
                block: true,
                code: 0,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        TestCase::new(
            "root-exit-ext4-7",
            Box::new(TestRootDiskRemount {
                block: true,
                code: 7,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        TestCase::new(
            "root-exit-ext4-42",
            Box::new(TestRootDiskRemount {
                block: true,
                code: 42,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        TestCase::new(
            "root-exit-ext4-255",
            Box::new(TestRootDiskRemount {
                block: true,
                code: 255,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        TestCase::new(
            "root-exit-virtiofs-0",
            Box::new(TestRootDiskRemount {
                block: false,
                code: 0,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        TestCase::new(
            "root-exit-virtiofs-7",
            Box::new(TestRootDiskRemount {
                block: false,
                code: 7,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        TestCase::new(
            "root-exit-virtiofs-42",
            Box::new(TestRootDiskRemount {
                block: false,
                code: 42,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        TestCase::new(
            "root-exit-virtiofs-255",
            Box::new(TestRootDiskRemount {
                block: false,
                code: 255,
                #[cfg(feature = "host")]
                reset_exit_code: None,
            }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("virtiofs-misc", Box::new(TestVirtioFsMisc)),
        #[cfg(target_os = "linux")]
        TestCase::new(
            "virtiofs-readdirplus-refs",
            Box::new(TestVirtiofsReaddirplusRefs),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("virtiofs-fixed-owner", Box::new(TestVirtiofsFixedOwner)),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("virtiofs-append", Box::new(TestVirtiofsAppend)),
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        TestCase::new("virtio-pci", Box::new(TestVirtioPci)),
        #[cfg(target_os = "linux")]
        TestCase::new("rtc-default", Box::new(TestVirtioRtc { enabled: false })),
        #[cfg(target_os = "linux")]
        TestCase::new("virtio-rtc", Box::new(TestVirtioRtc { enabled: true })),
        TestCase::new("pjdfstest", Box::new(TestPjdfstest)),
        TestCase::new("perf-net-passt-tx", Box::new(TestNetPerf::new_passt_tx())),
        TestCase::new("perf-net-passt-rx", Box::new(TestNetPerf::new_passt_rx())),
        TestCase::new("perf-net-tap-tx", Box::new(TestNetPerf::new_tap_tx())),
        TestCase::new("perf-net-tap-rx", Box::new(TestNetPerf::new_tap_rx())),
        TestCase::new(
            "perf-net-gvproxy-tx",
            Box::new(TestNetPerf::new_gvproxy_tx()),
        ),
        TestCase::new(
            "perf-net-gvproxy-rx",
            Box::new(TestNetPerf::new_gvproxy_rx()),
        ),
        TestCase::new(
            "perf-net-vmnet-helper-tx",
            Box::new(TestNetPerf::new_vmnet_helper_tx()),
        ),
        TestCase::new(
            "perf-net-vmnet-helper-rx",
            Box::new(TestNetPerf::new_vmnet_helper_rx()),
        ),
        TestCase::new("freebsd-boot", Box::new(TestFreeBsdBoot)),
        TestCase::new(
            "freebsd-gvproxy-tcp-guest-connect",
            Box::new(TestFreeBsdGvproxyTcpGuestConnect::new()),
        ),
        TestCase::new(
            "freebsd-gvproxy-tcp-guest-listen",
            Box::new(TestFreeBsdGvproxyTcpGuestListen::new()),
        ),
    ]
}

////////////////////
// Implementation details:
//////////////////

pub trait ReportImpl {
    fn fmt_text(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result;
    fn fmt_gh_markdown(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result;
}

pub trait Report: ReportImpl {
    fn text(&self) -> ReportText<'_, Self> {
        ReportText(self)
    }

    fn gh_markdown(&self) -> ReportGhMarkdown<'_, Self> {
        ReportGhMarkdown(self)
    }
}

impl<T: ReportImpl + ?Sized> Report for T {}

pub struct ReportText<'a, T: ReportImpl + ?Sized>(pub &'a T);

impl<T: ReportImpl + ?Sized> std::fmt::Display for ReportText<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt_text(f)
    }
}

pub struct ReportGhMarkdown<'a, T: ReportImpl + ?Sized>(pub &'a T);

impl<T: ReportImpl + ?Sized> std::fmt::Display for ReportGhMarkdown<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt_gh_markdown(f)
    }
}

use macros::{guest, host};
#[host]
use std::path::PathBuf;

#[cfg(all(feature = "guest", feature = "host"))]
compile_error!("Cannot enable both guest and host in the same binary!");

#[cfg(feature = "host")]
mod common;

#[cfg(feature = "host")]
pub use common::init_krun;

#[cfg(all(unix, feature = "host"))]
pub mod common_freebsd;

#[cfg(feature = "host")]
pub mod rootfs;
#[cfg(any(unix, all(windows, feature = "static-linking")))]
mod tcp_tester;
#[cfg(any(
    all(unix, any(feature = "host", target_os = "linux")),
    all(windows, feature = "static-linking")
))]
mod unix_net;

#[cfg(feature = "guest")]
pub mod freebsd_network;

#[host]
#[derive(Clone, Debug)]
pub struct TestSetup {
    pub test_case: String,
    // A tmp directory for misc. artifacts used be the test (e.g. sockets)
    pub tmp_dir: PathBuf,
}

#[host]
#[cfg(unix)]
impl TestSetup {
    /// Register a PID to be killed after the test finishes.
    ///
    /// The runner will SIGKILL these PIDs after check() returns, even if the
    /// test crashed. Use this for background processes (e.g. gvproxy) that
    /// outlive the VM.
    pub fn register_cleanup_pid(&self, pid: u32) {
        use std::io::Write;
        let path = self.tmp_dir.join("cleanup.pids");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("Failed to open cleanup.pids");
        writeln!(file, "{}", pid).expect("Failed to write cleanup PID");
    }
}

#[host]
pub trait Test {
    /// Start the VM
    fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()>;

    fn expected_exit_code(&self) -> i32 {
        0
    }

    /// Checks the output of the (host) process which started the VM
    fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
        let output = String::from_utf8(stdout).unwrap();
        if output == "OK\n" {
            TestOutcome::Pass
        } else {
            TestOutcome::Fail(format!("expected exactly {:?}, got {:?}", "OK\n", output))
        }
    }

    /// Check if this test should run on this platform.
    fn should_run(&self) -> ShouldRun {
        ShouldRun::Yes
    }

    /// Return Containerfile content if this test needs a custom rootfs image.
    /// The runner will build the image via podman and extract it before launching the VM.
    /// If podman is unavailable, the test is skipped.
    fn rootfs_image(&self) -> Option<&'static str> {
        None
    }

    /// Per-test timeout in seconds. The runner kills the test if it exceeds this.
    fn timeout_secs(&self) -> u64 {
        15
    }
}

#[guest]
pub trait Test {
    /// This will be executed in the guest, you can panic! if the test failed!
    fn in_guest(self: Box<Self>) {}
}

pub struct TestCase {
    pub name: &'static str,
    pub test: Box<dyn Test>,
}

impl TestCase {
    // Your test can be parametrized, so you can add the same test multiple times constructed with
    // different parameters with and specify a different name here.
    pub fn new(name: &'static str, test: Box<dyn Test>) -> Self {
        Self { name, test }
    }

    /// Check if this test should run on this platform.
    #[host]
    pub fn should_run(&self) -> ShouldRun {
        self.test.should_run()
    }

    #[host]
    pub fn rootfs_image(&self) -> Option<&'static str> {
        self.test.rootfs_image()
    }

    #[host]
    pub fn timeout_secs(&self) -> u64 {
        self.test.timeout_secs()
    }

    #[allow(dead_code)]
    pub fn name(&self) -> &'static str {
        self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_testcases_have_unique_names() {
        let test_cases = test_cases();
        let mut names: HashSet<&str> = HashSet::new();

        for test_case in test_cases {
            let name = test_case.name();
            let was_inserted = names.insert(name);
            if !was_inserted {
                panic!("test_cases() contains multiple items named `{name}`")
            }

            for c in ['*', '?', '[', ']', ',', '!'] {
                if name.contains(c) {
                    panic!(
                        "test name `{name}` contains `{c}`, which is reserved for the test selection syntax"
                    )
                }
            }
        }
    }
}
