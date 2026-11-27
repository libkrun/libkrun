use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::{AsHandle, AsRawSocket, FromRawSocket, OwnedSocket};
use std::ptr::{from_ref, null_mut};
use std::thread;
use std::time::Duration;

use anyhow::{Context, bail};

use super::{GUEST_OK, TestTsiWindows, VSOCK_PORT};
use crate::common::{build_init_config, guest_agent_path};
use crate::{Test, TestOutcome, TestSetup};
use krun::{
    ConsoleDevice, FsDevice, FsOverlay, MmioDeviceManager, Payload, TermSize, TsiFlags, VmmBuilder,
    VsockDevice,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNIX, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, INVALID_SOCKET,
    SOCK_STREAM, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_UN, SOCKET, SOCKET_ERROR, WSADATA,
    WSAGetLastError, WSAStartup, accept, bind, listen, socket,
};

const TIMEOUT: Duration = Duration::from_secs(8);
const PUBLISHED_TCP_PORT: u16 = 45003;
const PUBLISHED_UDP_PORT: u16 = 45004;
const FIRMWARE_PATH: &str = "KRUN_TEST_LIBKRUNFW_PATH";

fn winsock_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn owned(socket: SOCKET) -> io::Result<OwnedSocket> {
    if socket == INVALID_SOCKET {
        return Err(winsock_error());
    }
    Ok(unsafe { OwnedSocket::from_raw_socket(socket as _) })
}

fn bind_stream<T>(family: u16, address: &T) -> io::Result<OwnedSocket> {
    let socket = owned(unsafe { socket(family.into(), SOCK_STREAM, 0) })?;
    let result = unsafe {
        bind(
            socket.as_raw_socket() as SOCKET,
            from_ref(address).cast(),
            size_of::<T>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(winsock_error());
    }
    Ok(socket)
}

fn refused_socket(ip: IpAddr) -> TcpListener {
    // Hold a bound TCP socket without listening so nothing can claim the refusal port.
    let socket = match ip {
        IpAddr::V4(ip) => bind_stream(
            AF_INET,
            &SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        ),
        IpAddr::V6(ip) => bind_stream(
            AF_INET6,
            &SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        ),
    }
    .expect("reserve TCP refusal port");
    TcpListener::from(socket)
}

fn read_token<const N: usize>(stream: &mut impl Read, token: &[u8; N]) {
    let mut received = [0; N];
    stream.read_exact(&mut received).unwrap();
    assert_eq!(&received, token);
}

fn tcp_timeouts(stream: &TcpStream) {
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
}

fn assert_bind_conflict(result: io::Result<impl std::fmt::Debug>) {
    let error = result.expect_err("duplicate Windows bind unexpectedly succeeded");
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
        ),
        "duplicate bind returned {error}"
    );
}

fn host_tcp(listener: TcpListener, published: Option<(SocketAddr, SocketAddr)>) {
    let (mut control, _) = listener.accept().unwrap();
    tcp_timeouts(&control);
    read_token(&mut control, b"ping");
    control.write_all(b"pong").unwrap();

    if let Some((tcp_address, udp_address)) = published {
        read_token(&mut control, b"ready");
        assert_bind_conflict(TcpListener::bind(tcp_address));
        assert_bind_conflict(UdpSocket::bind(udp_address));

        let mut stream = TcpStream::connect_timeout(&tcp_address, TIMEOUT).unwrap();
        tcp_timeouts(&stream);
        stream.write_all(b"T").unwrap();
        read_token(&mut stream, b"A");

        let udp = UdpSocket::bind((udp_address.ip(), 0)).unwrap();
        udp.set_read_timeout(Some(TIMEOUT)).unwrap();
        udp.connect(udp_address).unwrap();
        udp.send(b"U").unwrap();
        let mut response = [0; 8];
        let count = udp.recv(&mut response).unwrap();
        assert_eq!(&response[..count], b"A");
        control.write_all(b"A").unwrap();
    }
}

fn run_inet(setup: &TestSetup, ip: IpAddr, mapped: bool) -> anyhow::Result<()> {
    let echo_tcp = TcpListener::bind((ip, 0)).unwrap();
    let refused = refused_socket(ip);
    let echo_udp = UdpSocket::bind((ip, 0)).unwrap();
    let unused_udp = UdpSocket::bind((ip, 0)).unwrap();
    let udp_refused = unused_udp.local_addr().unwrap().port();
    let mut vsock = VsockDevice::new(
        3,
        TsiFlags::HIJACK_INET | TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR,
    )
    .unwrap();
    let published = if mapped {
        None
    } else {
        let tcp = TcpListener::bind((ip, 0)).unwrap();
        let udp = UdpSocket::bind((ip, 0)).unwrap();
        let tcp = tcp.local_addr().unwrap();
        let udp = udp.local_addr().unwrap();
        for (guest, host) in [
            (PUBLISHED_TCP_PORT, tcp.port()),
            (PUBLISHED_UDP_PORT, udp.port()),
        ] {
            vsock.add_port_forward(&format!("{guest}:{host}")).unwrap();
        }
        Some((tcp, udp))
    };
    let environment = [
        format!("whp_tcp_echo={}", echo_tcp.local_addr()?.port()),
        format!("whp_tcp_refused={}", refused.local_addr()?.port()),
        format!("whp_udp_echo={}", echo_udp.local_addr()?.port()),
        format!("whp_udp_refused={udp_refused}"),
        format!("whp_publish_tcp={PUBLISHED_TCP_PORT}"),
        format!("whp_publish_udp={PUBLISHED_UDP_PORT}"),
    ];
    drop(unused_udp);
    thread::spawn(move || host_tcp(echo_tcp, published));
    thread::spawn(move || {
        echo_udp.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut data = [0; 32];
        for _ in 0..if mapped { 1 } else { 2 } {
            let (len, sender) = echo_udp.recv_from(&mut data).unwrap();
            echo_udp.send_to(&data[..len], sender).unwrap();
        }
    });
    run_vm(setup, &environment.each_ref().map(String::as_str), vsock)
}

fn run_vsock(setup: &TestSetup) -> anyhow::Result<()> {
    let path = env::current_dir()?.join(&setup.tmp_dir).join("peer.sock");
    let path = path
        .to_str()
        .context("Windows AF_UNIX test path must be UTF-8")?;
    let mut address = SOCKADDR_UN {
        sun_family: AF_UNIX,
        ..Default::default()
    };
    assert!(
        path.len() < address.sun_path.len(),
        "AF_UNIX test path is too long: {path}"
    );
    for (slot, byte) in address.sun_path.iter_mut().zip(path.bytes()) {
        *slot = byte as i8;
    }
    let listener = bind_stream(AF_UNIX, &address).expect("bind Windows AF_UNIX listener");
    assert_ne!(
        unsafe { listen(listener.as_raw_socket() as SOCKET, 1) },
        SOCKET_ERROR
    );
    thread::spawn(move || {
        let accepted =
            unsafe { accept(listener.as_raw_socket() as SOCKET, null_mut(), null_mut()) };
        let mut stream = TcpStream::from(owned(accepted).expect("accept Windows AF_UNIX stream"));
        tcp_timeouts(&stream);
        read_token(&mut stream, b"ping");
        stream.write_all(b"pong").unwrap();
        read_token(&mut stream, b"done");
    });
    let mut vsock = VsockDevice::new(3, TsiFlags::empty()).unwrap();
    vsock.add_unix_port(VSOCK_PORT, path, false);
    run_vm(setup, &[], vsock)
}

fn run_vm(setup: &TestSetup, environment: &[&str], vsock: VsockDevice) -> anyhow::Result<()> {
    let guest = fs::read(guest_agent_path()?).context("read guest-agent ELF")?;
    let firmware = env::var_os(FIRMWARE_PATH)
        .context("set KRUN_TEST_LIBKRUNFW_PATH to the path to libkrunfw.dll")?;
    let firmware = fs::canonicalize(firmware).context("resolve libkrunfw.dll")?;
    // Preload the caller-selected DLL so libkrun's basename lookup uses it.
    let _firmware =
        unsafe { libloading::Library::new(firmware) }.context("preload libkrunfw.dll")?;
    let mut payload = Payload::load_krunfw().context("load libkrunfw.dll (ABI 6)")?;
    let config = build_init_config(&setup.test_case, environment);
    let mut overlay = FsOverlay::new();
    for dir in ["dev", "proc", "sys"] {
        overlay.add_dir(dir, 0o040755)?;
    }
    config.apply(&mut overlay, &mut payload)?;
    overlay.add_file("guest-agent", &guest, 0o100755, true)?;
    let mut root = FsDevice::new_null("/dev/root")?;
    root.set_overlay(overlay);
    let mut console = ConsoleDevice::builder();
    let stdout = io::stdout();
    let term_size = TermSize { cols: 0, rows: 0 };
    console
        .add_inout_port("", None, Some(stdout.as_handle()), Some(&term_size))
        .context("capture guest console")?;
    let mut devices = MmioDeviceManager::new();
    devices.add(root).add(console.build()?).add(vsock);
    let vm = VmmBuilder::new()
        .vcpus(1)?
        .ram_mib(512)?
        .payload(payload)
        .devices(devices)
        .build()
        .context("build WHP VM")?;
    vm.run();
    bail!("WHP VM returned")
}

impl Test for TestTsiWindows {
    fn start_vm(self: Box<Self>, setup: TestSetup) -> anyhow::Result<()> {
        let mut data = WSADATA::default();
        let result = unsafe { WSAStartup(0x0202, &mut data) };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result)).context("initialize Winsock");
        }
        match *self {
            Self::Ipv4 => run_inet(&setup, Ipv4Addr::LOCALHOST.into(), false),
            Self::Ipv6 => run_inet(&setup, Ipv6Addr::LOCALHOST.into(), false),
            Self::Ipv4Mapped => run_inet(&setup, Ipv4Addr::LOCALHOST.into(), true),
            Self::MappedVsock => run_vsock(&setup),
        }
    }

    fn check(self: Box<Self>, stdout: Vec<u8>, _setup: TestSetup) -> TestOutcome {
        let output = String::from_utf8_lossy(&stdout);
        if output.lines().any(|line| line.trim() == GUEST_OK) {
            TestOutcome::Pass
        } else {
            TestOutcome::Fail(format!("WHP guest did not complete:\n{output}"))
        }
    }

    fn timeout_secs(&self) -> u64 {
        35
    }
}
