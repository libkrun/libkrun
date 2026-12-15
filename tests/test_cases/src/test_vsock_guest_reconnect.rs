#![cfg(any(feature = "host", target_os = "linux"))]

use crate::unix_net::UnixStream;
use macros::{guest, host};
use std::io::{Read, Write};
use std::time::Duration;

pub enum TestVsockGuestReconnect {
    GuestClose,
    HostClose,
}

const HOST_PORT: u32 = 1234;

fn stream_set_timeouts(stream: &mut UnixStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
}

#[host]
mod host {
    use super::*;
    #[cfg(feature = "dynamic-linking")]
    use krun::DeviceManager;

    use crate::unix_net::UnixListener;
    use std::thread;

    use crate::common::{build_init_config, setup_standard_devices};
    use crate::{Test, TestSetup};

    fn accept_and_ping(listener: &UnixListener) -> UnixStream {
        let (mut stream, _) = listener.accept().unwrap();
        stream_set_timeouts(&mut stream);
        stream.write_all(b"ping!").unwrap();
        stream
    }

    fn expect_pong(stream: &mut UnixStream) {
        let mut reply = [0u8; 5];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong!");
    }

    fn server(listener: UnixListener, test: TestVsockGuestReconnect) {
        let mut first = accept_and_ping(&listener);
        if matches!(test, TestVsockGuestReconnect::GuestClose) {
            expect_pong(&mut first);
            assert_eq!(first.read(&mut [0]).unwrap(), 0);
        }
        drop(first);

        let mut second = accept_and_ping(&listener);
        expect_pong(&mut second);
        if matches!(test, TestVsockGuestReconnect::HostClose) {
            // A reaper entry for the first connection would expire after five seconds.
            thread::sleep(Duration::from_secs(6));
            second.write_all(b"done!").unwrap();
        }
        assert_eq!(second.read(&mut [0]).unwrap(), 0);
    }

    impl Test for TestVsockGuestReconnect {
        fn timeout_secs(&self) -> u64 {
            30
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let sock_path = test_setup.tmp_dir.join("test.sock");
            let listener = UnixListener::bind(&sock_path).unwrap();
            thread::spawn(move || server(listener, *self));

            let init_config = build_init_config(&test_setup.test_case, &[]);
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let (mut devices, payload) =
                setup_standard_devices(&test_setup, &init_config, &stdin, &stdout, &stderr)?;
            let mut vsock = krun::VsockDevice::new(3, krun::TsiFlags::empty())
                .map_err(|e| anyhow::anyhow!("VsockDevice: {e}"))?;
            vsock.add_unix_port(HOST_PORT, sock_path.to_str().unwrap(), false);
            devices.add(vsock);

            let vmm = krun::VmmBuilder::new()
                .vcpus(1)
                .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
                .ram_mib(1024)
                .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
                .payload(payload)
                .devices(devices)
                .build()
                .map_err(|e| anyhow::anyhow!("build: {e}"))?;

            let error = vmm.run_and_exit().unwrap_err();
            Err(anyhow::anyhow!("Vmm::run_and_exit: {error}"))
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;

    use nix::libc::{VMADDR_CID_ANY, VMADDR_CID_HOST};
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, VsockAddr, bind, connect, socket};
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;
    use std::thread;
    use std::time::Instant;

    const GUEST_PORT: u32 = 2345;
    const RECONNECT_DELAY: Duration = Duration::from_millis(250);

    fn connect_and_read_ping() -> UnixStream {
        let sock = socket(
            AddressFamily::Vsock,
            SockType::Stream,
            SockFlag::empty(),
            None,
        )
        .unwrap();
        bind(
            sock.as_raw_fd(),
            &VsockAddr::new(VMADDR_CID_ANY, GUEST_PORT),
        )
        .unwrap();
        connect(
            sock.as_raw_fd(),
            &VsockAddr::new(VMADDR_CID_HOST, HOST_PORT),
        )
        .unwrap();

        let mut stream = UnixStream::from(sock);
        stream_set_timeouts(&mut stream);

        let mut request = [0u8; 5];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping!");
        stream
    }

    fn wait_for_reset(stream: &mut UnixStream) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match stream.write_all(b"late!") {
                Err(error) if error.kind() == ErrorKind::BrokenPipe => return,
                Ok(()) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                result => panic!("expected a reset after the host closed, got {result:?}"),
            }
        }
    }

    impl Test for TestVsockGuestReconnect {
        fn in_guest(self: Box<Self>) {
            let mut first = connect_and_read_ping();
            match *self {
                Self::GuestClose => first.write_all(b"pong!").unwrap(),
                Self::HostClose => {
                    assert_eq!(first.read(&mut [0]).unwrap(), 0);
                    // The proxy forwards host EOF as a half-close. A write to the
                    // closed host socket is what triggers the fatal-send path.
                    first.write_all(b"late!").unwrap();
                    wait_for_reset(&mut first);
                }
            }
            drop(first);
            thread::sleep(RECONNECT_DELAY);

            let mut second = connect_and_read_ping();
            second.write_all(b"pong!").unwrap();
            if matches!(*self, Self::HostClose) {
                second
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut reply = [0u8; 5];
                second
                    .read_exact(&mut reply)
                    .expect("read after the old reaper deadline");
                assert_eq!(&reply, b"done!");
            }
            println!("OK");
        }
    }
}
