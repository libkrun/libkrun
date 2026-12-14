use macros::{guest, host};
use std::net::{Ipv4Addr, SocketAddrV4};

const PORT: u16 = 8004;
const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);

/// A guest UDP socket that is connected before it sends, as glibc's DNS resolver does,
/// receives the host's reply.
pub struct TestTsiUdpGuestConnect;

#[host]
mod host {
    use super::*;

    use crate::common::setup_fs_and_enter;
    use crate::{krun_call, krun_call_u32};
    use crate::{Test, TestSetup};
    use krun_sys::*;
    use std::net::UdpSocket;
    use std::thread;

    fn server(socket: UdpSocket) {
        let mut buf = [0u8; 16];
        let (len, addr) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"ping!");
        socket.send_to(b"pong!", addr).unwrap();
    }

    impl Test for TestTsiUdpGuestConnect {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let socket = UdpSocket::bind(SERVER)?;
            thread::spawn(move || server(socket));
            unsafe {
                krun_call!(krun_set_log_level(KRUN_LOG_LEVEL_TRACE))?;
                let ctx = krun_call_u32!(krun_create_ctx())?;
                krun_call!(krun_set_vm_config(ctx, 1, 512))?;
                setup_fs_and_enter(ctx, test_setup)?;
            }
            Ok(())
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use nix::libc;
    use std::io::ErrorKind;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::thread;
    use std::time::{Duration, Instant};

    /// TSI only proxies a datagram socket whose connect() fails in the guest, which
    /// for UDP means an unroutable destination: remove loopback's address so that
    /// 127.0.0.1 is one, and reaches the host.
    fn remove_loopback_address() {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        unsafe {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            for (dst, src) in ifr.ifr_name.iter_mut().zip(b"lo\0") {
                *dst = *src as libc::c_char;
            }
            let addr = &mut ifr.ifr_ifru.ifru_addr as *mut _ as *mut libc::sockaddr_in;
            (*addr).sin_family = libc::AF_INET as libc::sa_family_t;
            assert_eq!(
                libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFADDR as _, &ifr),
                0,
                "{}",
                std::io::Error::last_os_error()
            );
        }
    }

    impl Test for TestTsiUdpGuestConnect {
        fn in_guest(self: Box<Self>) {
            remove_loopback_address();
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            socket.connect(SERVER).unwrap();
            socket.send(b"ping!").unwrap();

            // Poll rather than block: TSI sockets don't honor SO_RCVTIMEO, and the
            // runner doesn't count a test that times out as failed.
            socket.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut buf = [0u8; 16];
            let len = loop {
                match socket.recv(&mut buf) {
                    Ok(len) => break len,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "no reply to a connected socket");
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("recv: {e}"),
                }
            };
            assert_eq!(&buf[..len], b"pong!");
            println!("OK");
        }
    }
}
