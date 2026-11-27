use nix::libc;

use super::{GUEST_OK, TestTsiWindows, VSOCK_PORT};
use crate::Test;

use std::env;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::ptr::{from_mut, from_ref};
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(6);
const UNCONNECTED: &[u8] = b"unconnected";
const DISCONNECTED: &[u8] = b"disconnected";

fn check(result: i32) -> io::Result<()> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn socket(family: i32, kind: i32) -> OwnedFd {
    let fd = unsafe { libc::socket(family, kind, 0) };
    check(fd).expect("socket");
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn set_option(socket: &(impl AsRawFd + ?Sized), level: i32, option: i32, value: i32) {
    check(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            from_ref(&value).cast(),
            size_of_val(&value) as _,
        )
    })
    .expect("setsockopt");
}

fn reuse_addr(socket: &impl AsRawFd) -> i32 {
    let mut value = 0;
    let mut length = size_of::<i32>() as libc::socklen_t;
    check(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            from_mut(&mut value).cast(),
            &mut length,
        )
    })
    .expect("getsockopt SO_REUSEADDR");
    value
}

type SocketOp = unsafe extern "C" fn(i32, *const libc::sockaddr, libc::socklen_t) -> i32;

fn inet_op(fd: &OwnedFd, address: SocketAddr, op: SocketOp) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    let result = match address {
        SocketAddr::V4(address) => {
            let native = libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe { op(fd, from_ref(&native).cast(), size_of_val(&native) as _) }
        }
        SocketAddr::V6(address) => {
            let native = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as _,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            };
            unsafe { op(fd, from_ref(&native).cast(), size_of_val(&native) as _) }
        }
    };
    check(result)
}

fn inet_socket(ip: IpAddr, kind: i32) -> OwnedFd {
    match ip {
        IpAddr::V4(_) => socket(libc::AF_INET, kind),
        IpAddr::V6(ip) => {
            let fd = socket(libc::AF_INET6, kind);
            if ip.to_ipv4_mapped().is_some() {
                set_option(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0);
            }
            fd
        }
    }
}

fn nonblocking_connect(address: SocketAddr) -> TcpStream {
    let socket = inet_socket(address.ip(), libc::SOCK_STREAM | libc::SOCK_NONBLOCK);
    if let Err(error) = inet_op(&socket, address, libc::connect) {
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EINPROGRESS),
            "connect to {address}"
        );
    }
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    assert_eq!(
        unsafe { libc::poll(&mut poll, 1, TIMEOUT.as_millis() as _) },
        1,
        "connect did not complete on {address}"
    );
    let stream = TcpStream::from(socket);
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    stream
}

fn tcp_contract(ip: IpAddr) -> TcpStream {
    let refused = SocketAddr::new(ip, number("whp_tcp_refused"));
    let accepted = SocketAddr::new(ip, number("whp_tcp_echo"));
    let stream = nonblocking_connect(refused);
    let error = stream
        .take_error()
        .unwrap()
        .expect("refused connect SO_ERROR");
    assert_eq!(error.raw_os_error(), Some(libc::ECONNREFUSED));
    assert!(
        stream.take_error().unwrap().is_none(),
        "TCP SO_ERROR did not clear"
    );

    let mut stream = nonblocking_connect(accepted);
    assert!(stream.take_error().unwrap().is_none());
    assert_eq!(stream.peer_addr().unwrap(), accepted);
    stream.write_all(b"ping").unwrap();
    read_token(&mut stream, b"pong");
    println!("TCP connect and refusal passed");
    stream
}

fn assert_udp_echo(socket: &UdpSocket, peer: SocketAddr, message: &[u8]) {
    assert_eq!(socket.send_to(message, peer).unwrap(), message.len());
    let mut response = [0; 32];
    let (count, sender) = socket.recv_from(&mut response).unwrap();
    assert_eq!(sender, peer);
    assert_eq!(&response[..count], message);
    assert!(socket.take_error().unwrap().is_none());
}

fn assert_udp_unconnected(socket: &UdpSocket, dead: SocketAddr, echo: SocketAddr, message: &[u8]) {
    socket.send_to(b"closed", dead).unwrap();
    let until = Instant::now() + Duration::from_millis(250);
    while Instant::now() < until {
        let error = socket.take_error().unwrap();
        assert!(error.is_none(), "unconnected UDP reported {error:?}");
        thread::sleep(Duration::from_millis(10));
    }
    assert_udp_echo(socket, echo, message);
}

fn assert_udp_refused(socket: &UdpSocket, dead: SocketAddr) {
    socket.connect(dead).unwrap();
    assert_eq!(socket.peer_addr().unwrap(), dead);
    socket.send(b"closed").unwrap();
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(error) = socket.take_error().unwrap() {
            assert_eq!(error.raw_os_error(), Some(libc::ECONNREFUSED));
            assert!(
                socket.take_error().unwrap().is_none(),
                "UDP SO_ERROR did not clear"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connected UDP did not report port unreachable"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn udp_contract(ip: IpAddr, mapped: bool) {
    let fd = inet_socket(ip, libc::SOCK_DGRAM);
    let bind_ip = if mapped {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        ip
    };
    inet_op(&fd, SocketAddr::new(bind_ip, 0), libc::bind).expect("bind UDP echo client");
    let socket = UdpSocket::from(fd);
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    let echo = SocketAddr::new(ip, number("whp_udp_echo"));
    if mapped {
        assert_udp_echo(&socket, echo, UNCONNECTED);
        println!("UDP IPv4-mapped echo passed");
        return;
    }

    let dead = SocketAddr::new(ip, number("whp_udp_refused"));
    assert_udp_unconnected(&socket, dead, echo, UNCONNECTED);
    assert_udp_refused(&socket, dead);
    let unspecified = libc::sockaddr {
        sa_family: libc::AF_UNSPEC as _,
        sa_data: [0; 14],
    };
    check(unsafe {
        libc::connect(
            socket.as_raw_fd(),
            &unspecified,
            size_of_val(&unspecified) as _,
        )
    })
    .expect("disconnect UDP");
    assert_eq!(
        socket.peer_addr().unwrap_err().raw_os_error(),
        Some(libc::ENOTCONN)
    );
    assert_udp_unconnected(&socket, dead, echo, DISCONNECTED);
    assert_udp_refused(&socket, dead);
    println!("UDP port unreachable and disconnect passed");
}

fn read_token<const N: usize>(stream: &mut impl Read, token: &[u8; N]) {
    let mut received = [0; N];
    stream
        .read_exact(&mut received)
        .unwrap_or_else(|error| panic!("read {}: {error}", String::from_utf8_lossy(token)));
    assert_eq!(&received, token);
}

fn publish(ip: IpAddr, control: &mut TcpStream) {
    let tcp = inet_socket(ip, libc::SOCK_STREAM);
    let udp = inet_socket(ip, libc::SOCK_DGRAM);
    for (socket, port) in [(&tcp, "whp_publish_tcp"), (&udp, "whp_publish_udp")] {
        assert_eq!(reuse_addr(socket), 0);
        set_option(socket, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
        inet_op(socket, SocketAddr::new(ip, number(port)), libc::bind).expect("bind publication");
    }
    check(unsafe { libc::listen(tcp.as_raw_fd(), 1) }).expect("listen");
    assert_eq!(reuse_addr(&tcp), 1);
    assert_eq!(reuse_addr(&udp), 1);
    let tcp = TcpListener::from(tcp);
    let udp = UdpSocket::from(udp);
    udp.set_read_timeout(Some(TIMEOUT)).unwrap();

    control.write_all(b"ready").unwrap();
    let (mut stream, _) = tcp.accept().unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    read_token(&mut stream, b"T");
    stream.write_all(b"A").unwrap();
    let mut data = [0; 8];
    let (count, peer) = udp.recv_from(&mut data).unwrap();
    assert_eq!(&data[..count], b"U");
    udp.send_to(b"A", peer).unwrap();
    read_token(control, b"A");

    for socket in [&tcp as &dyn AsRawFd, &udp] {
        set_option(socket, libc::SOL_SOCKET, libc::SO_REUSEADDR, 0);
    }
    assert_eq!(reuse_addr(&tcp), 0);
    assert_eq!(reuse_addr(&udp), 0);
    println!("TCP and UDP SO_REUSEADDR publication passed");
}

fn vsock_contract() {
    let fd = socket(libc::AF_VSOCK, libc::SOCK_STREAM);
    let mut address: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    address.svm_family = libc::AF_VSOCK as _;
    address.svm_cid = libc::VMADDR_CID_HOST;
    address.svm_port = VSOCK_PORT;
    check(unsafe {
        libc::connect(
            fd.as_raw_fd(),
            from_ref(&address).cast(),
            size_of_val(&address) as _,
        )
    })
    .expect("connect to mapped VSOCK port");
    let mut stream = UnixStream::from(fd);
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    stream.write_all(b"ping").unwrap();
    read_token(&mut stream, b"pong");
    stream.write_all(b"done").unwrap();
    println!("Mapped VSOCK stream passed");
}

fn number<T: std::str::FromStr>(key: &str) -> T {
    env::var(key).unwrap().parse().ok().expect(key)
}

impl Test for TestTsiWindows {
    fn in_guest(self: Box<Self>) {
        if matches!(*self, Self::MappedVsock) {
            vsock_contract();
        } else {
            let ip = match *self {
                Self::Ipv4 => Ipv4Addr::LOCALHOST.into(),
                Self::Ipv6 => Ipv6Addr::LOCALHOST.into(),
                Self::Ipv4Mapped => Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
                Self::MappedVsock => unreachable!(),
            };
            let mut control = tcp_contract(ip);
            let mapped = matches!(*self, Self::Ipv4Mapped);
            udp_contract(ip, mapped);
            if !mapped {
                publish(ip, &mut control);
            }
        }
        println!("{GUEST_OK}");
    }
}
