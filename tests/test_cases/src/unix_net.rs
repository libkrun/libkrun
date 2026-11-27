//! AF_UNIX stream sockets with std's API on every host: std's own types on
//! unix, Winsock-backed ones on Windows where std has no AF_UNIX support.

#[cfg(all(unix, feature = "host"))]
pub use std::os::unix::net::UnixListener;
#[cfg(unix)]
pub use std::os::unix::net::UnixStream;

#[cfg(windows)]
mod imp {
    use std::io::{self, Read, Write};
    use std::net::{Shutdown, TcpStream};
    use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket};
    use std::path::Path;
    use std::ptr::from_ref;
    use std::sync::OnceLock;
    use std::time::Duration;

    use windows_sys::Win32::Networking::WinSock::{
        AF_UNIX, FIONBIO, INVALID_SOCKET, SOCK_STREAM, SOCKADDR_UN, SOCKET, SOCKET_ERROR, WSADATA,
        WSAGetLastError, WSAStartup, accept, bind, connect, ioctlsocket, listen, socket,
    };

    fn winsock_error() -> io::Error {
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    fn check(result: i32) -> io::Result<()> {
        if result == SOCKET_ERROR {
            Err(winsock_error())
        } else {
            Ok(())
        }
    }

    fn owned(socket: SOCKET) -> io::Result<OwnedSocket> {
        if socket == INVALID_SOCKET {
            return Err(winsock_error());
        }
        Ok(unsafe { OwnedSocket::from_raw_socket(socket as _) })
    }

    /// The tests that use winsock directly initialize it themselves; the
    /// vsock tests reach it only through this module.
    fn init_winsock() -> io::Result<()> {
        static INIT: OnceLock<()> = OnceLock::new();
        if INIT.get().is_some() {
            return Ok(());
        }
        let mut data = WSADATA::default();
        let result = unsafe { WSAStartup(0x0202, &mut data) };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result));
        }
        let _ = INIT.set(());
        Ok(())
    }

    fn sockaddr_un(path: &Path) -> io::Result<SOCKADDR_UN> {
        let path = path
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path must be UTF-8"))?;
        let mut address = SOCKADDR_UN {
            sun_family: AF_UNIX,
            ..Default::default()
        };
        if path.len() >= address.sun_path.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "AF_UNIX socket path {path:?} is {} bytes (maximum {}). Rerun with --base-dir pointing to a shorter path",
                    path.len(),
                    address.sun_path.len() - 1
                ),
            ));
        }
        for (slot, byte) in address.sun_path.iter_mut().zip(path.bytes()) {
            *slot = byte as i8;
        }
        Ok(address)
    }

    /// AF_UNIX peers are identified by their path; nothing inspects the address.
    pub struct SocketAddr;

    pub struct UnixListener {
        socket: OwnedSocket,
    }

    impl UnixListener {
        pub fn bind(path: &Path) -> io::Result<UnixListener> {
            init_winsock()?;
            let socket = owned(unsafe { socket(AF_UNIX.into(), SOCK_STREAM, 0) })?;
            let address = sockaddr_un(path)?;
            check(unsafe {
                bind(
                    socket.as_raw_socket() as SOCKET,
                    from_ref(&address).cast(),
                    size_of_val(&address) as i32,
                )
            })?;
            check(unsafe { listen(socket.as_raw_socket() as SOCKET, 16) })?;
            Ok(UnixListener { socket })
        }

        pub fn accept(&self) -> io::Result<(UnixStream, SocketAddr)> {
            let stream = owned(unsafe {
                accept(
                    self.socket.as_raw_socket() as SOCKET,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            })?;
            Ok((
                UnixStream {
                    inner: TcpStream::from(stream),
                },
                SocketAddr,
            ))
        }
    }

    pub struct UnixStream {
        inner: TcpStream,
    }

    impl UnixStream {
        pub fn connect(path: &Path) -> io::Result<UnixStream> {
            init_winsock()?;
            let socket = owned(unsafe { socket(AF_UNIX.into(), SOCK_STREAM, 0) })?;
            let address = sockaddr_un(path)?;
            check(unsafe {
                connect(
                    socket.as_raw_socket() as SOCKET,
                    from_ref(&address).cast(),
                    size_of_val(&address) as i32,
                )
            })?;
            Ok(UnixStream {
                inner: TcpStream::from(socket),
            })
        }

        pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.inner.set_read_timeout(timeout)
        }

        pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.inner.set_write_timeout(timeout)
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
            let mut mode = u32::from(nonblocking);
            check(unsafe { ioctlsocket(self.inner.as_raw_socket() as SOCKET, FIONBIO, &mut mode) })
        }

        pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.inner.shutdown(how)
        }
    }

    impl Read for UnixStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Write for UnixStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }
}

#[cfg(windows)]
pub use imp::{UnixListener, UnixStream};
