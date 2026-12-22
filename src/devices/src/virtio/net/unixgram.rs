use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockType, UnixAddr, bind, connect, getsockopt, recv, send,
    setsockopt, socket, sockopt,
};
#[cfg(target_os = "macos")]
use nix::sys::socket::{GetSockOpt, SetSockOpt};
use nix::unistd::unlink;
#[cfg(target_os = "macos")]
use std::fmt::Debug;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(target_os = "macos")]
use super::MAX_BUFFER_SIZE;
use super::backend::{ConnectError, NetBackend, ReadError, WriteError};
use super::{VNET_HDR_LEN, write_virtio_net_hdr};

const VFKIT_MAGIC: [u8; 4] = *b"VFKT";

/// Per-process counter to generate unique local unixgram socket filenames.
///
/// The local socket is placed in the same directory as the peer using a short
/// PID+counter name. The peer filename always contains the machine name, so it
/// is longer than our fixed-format name for any reasonably-named machine, keeping
/// the local path within macOS's 104-byte unix socket limit.
static NET_SOCK_COUNTER: AtomicU32 = AtomicU32::new(0);

#[cfg(target_os = "macos")]
const SOCKET_SNDBUF: usize = MAX_BUFFER_SIZE;

#[cfg(not(target_os = "macos"))]
const SOCKET_SNDBUF: usize = 7 * 1024 * 1024;

const SOCKET_RCVBUF: usize = 7 * 1024 * 1024;

#[cfg(target_os = "macos")]
fn grow_buffer<O>(fd: &OwnedFd, opt: O, size: usize)
where
    O: GetSockOpt<Val = usize> + SetSockOpt<Val = usize> + Debug,
{
    if getsockopt(fd, opt).is_ok_and(|current| current >= size) {
        return;
    }
    if let Err(e) = setsockopt(fd, opt, &size) {
        warn!("Failed to grow {opt:?} to {size} bytes: {e}");
    }
}

pub struct Unixgram {
    fd: OwnedFd,
    retries: u64,
    /// Frames on the socket start with the virtio-net header, so the peer can
    /// use and produce segmentation and checksum offload.
    vnet_hdr: bool,
}

impl Unixgram {
    /// Create the backend with a pre-established connection to the userspace network proxy.
    pub fn new(fd: OwnedFd) -> Self {
        // Ensure the socket is in non-blocking mode.
        match fcntl(&fd, FcntlArg::F_GETFL) {
            Ok(flags) => match OFlag::from_bits(flags) {
                Some(flags) => {
                    if let Err(e) = fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)) {
                        warn!("error switching to non-blocking: id={fd:?}, err={e}");
                    }
                }
                None => error!("invalid fd flags id={fd:?}"),
            },
            Err(e) => error!("couldn't obtain fd flags id={fd:?}, err={e}"),
        };

        // On macOS, with UNIX datagram sockets the send buffer is not used for
        // queuing; it determines the maximum frame size.
        // https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/uipc_usrreq.c#L953
        #[cfg(target_os = "macos")]
        {
            grow_buffer(&fd, sockopt::SndBuf, SOCKET_SNDBUF);
            grow_buffer(&fd, sockopt::RcvBuf, SOCKET_RCVBUF);

            // nix doesn't provide an abstraction for SO_NOSIGPIPE, fall back to libc.
            let option_value: libc::c_int = 1;
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    &option_value as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&option_value) as libc::socklen_t,
                )
            };
        }

        debug!(
            "network proxy socket (fd {fd:?}) buffer sizes: SndBuf={:?} RcvBuf={:?}",
            getsockopt(&fd, sockopt::SndBuf),
            getsockopt(&fd, sockopt::RcvBuf)
        );

        Self {
            fd,
            retries: 0,
            vnet_hdr: false,
        }
    }

    /// Keep the virtio-net header on the socket instead of stripping it on
    /// transmit and zero-filling it on receive.
    pub fn with_vnet_hdr(mut self, vnet_hdr: bool) -> Self {
        self.vnet_hdr = vnet_hdr;
        self
    }

    /// Create the backend opening a connection to the userspace network proxy.
    pub fn open(
        path: PathBuf,
        send_vfkit_magic: bool,
        vnet_hdr: bool,
    ) -> Result<Self, ConnectError> {
        // We cannot create a non-blocking socket on macOS here. This is done later in new().
        let fd = socket(
            AddressFamily::Unix,
            SockType::Datagram,
            SockFlag::empty(),
            None,
        )
        .map_err(ConnectError::CreateSocket)?;
        let peer_addr = UnixAddr::new(&path).map_err(ConnectError::InvalidAddress)?;
        let socket_name = format!(
            "krun-net-{}-{}.sock",
            process::id(),
            NET_SOCK_COUNTER.fetch_add(1, Ordering::Relaxed),
        );
        let local_path = std::env::temp_dir().join(&socket_name);
        let local_addr = UnixAddr::new(&local_path).map_err(ConnectError::InvalidAddress)?;
        if let Some(path) = local_addr.path() {
            _ = unlink(path);
        }
        bind(fd.as_raw_fd(), &local_addr).map_err(ConnectError::Binding)?;

        // Connect so we don't need to use the peer address again. This also
        // allows the server to remove the socket after the connection.
        connect(fd.as_raw_fd(), &peer_addr).map_err(ConnectError::Binding)?;

        if send_vfkit_magic {
            send(fd.as_raw_fd(), &VFKIT_MAGIC, MsgFlags::empty())
                .map_err(ConnectError::SendingMagic)?;
        }

        // On macOS, new() sizes the buffers.
        #[cfg(not(target_os = "macos"))]
        {
            if let Err(e) = setsockopt(&fd, sockopt::SndBuf, &SOCKET_SNDBUF) {
                log::warn!("Failed to set SO_SNDBUF: {e}");
            }
            if let Err(e) = setsockopt(&fd, sockopt::RcvBuf, &SOCKET_RCVBUF) {
                log::warn!("Failed to set SO_RCVBUF: {e}");
            }
        }

        Ok(Self::new(fd).with_vnet_hdr(vnet_hdr))
    }
}

impl NetBackend for Unixgram {
    /// Try to read a frame the proxy. If no bytes are available reports ReadError::NothingRead
    fn read_frame(&mut self, buf: &mut [u8]) -> Result<usize, ReadError> {
        // With vnet_hdr the peer writes the header itself.
        let hdr_len = if self.vnet_hdr {
            0
        } else {
            write_virtio_net_hdr(buf)
        };
        loop {
            let frame_length =
                match recv(self.fd.as_raw_fd(), &mut buf[hdr_len..], MsgFlags::empty()) {
                    Ok(f) => f,
                    #[allow(unreachable_patterns)]
                    Err(nix::Error::EAGAIN | nix::Error::EWOULDBLOCK) => {
                        return Err(ReadError::NothingRead);
                    }
                    Err(e) => {
                        return Err(ReadError::Internal(e));
                    }
                };
            // The guest would take part of the frame as the header: drop it.
            if self.vnet_hdr && frame_length < VNET_HDR_LEN {
                warn!("Dropping a {frame_length}-byte frame shorter than the virtio-net header");
                continue;
            }
            debug!("Read eth frame from proxy: {frame_length} bytes");
            return Ok(hdr_len + frame_length);
        }
    }

    /// Try to write a frame to the proxy.
    fn write_frame(&mut self, hdr_len: usize, buf: &mut [u8]) -> Result<(), WriteError> {
        let start = if self.vnet_hdr { 0 } else { hdr_len };
        let ret = match send(self.fd.as_raw_fd(), &buf[start..], MsgFlags::empty()) {
            Ok(ret) => ret,
            // macOS returns ENOBUFS; Linux returns EAGAIN when the socket buffer is full.
            #[allow(unreachable_patterns)]
            Err(nix::Error::EAGAIN | nix::Error::EWOULDBLOCK | nix::Error::ENOBUFS) => {
                if self.retries == 0 {
                    info!("write_frame: socket buffer full");
                }
                self.retries += 1;
                return Err(WriteError::NothingWritten);
            }
            Err(e) => return Err(WriteError::Internal(e)),
        };
        if self.retries > 0 {
            info!(
                "write_frame: socket buffer available after {} retries",
                self.retries
            );
            self.retries = 0;
        }
        debug!("Written eth frame to proxy: {ret} bytes");
        Ok(())
    }

    fn has_unfinished_write(&self) -> bool {
        false
    }

    fn try_finish_write(&mut self, _hdr_len: usize, _buf: &[u8]) -> Result<(), WriteError> {
        // The unixgram backend doesn't do partial writes.
        Ok(())
    }

    fn raw_socket_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[cfg(target_os = "macos")]
    fn write_retry_delay_us(&self) -> u64 {
        50
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::socketpair;

    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::Unix,
            SockType::Datagram,
            None,
            SockFlag::empty(),
        )
        .unwrap()
    }

    #[test]
    fn strips_and_zero_fills_the_header_by_default() {
        let (ours, peer) = pair();
        let mut backend = Unixgram::new(ours);
        let mut frame = [0xaau8; VNET_HDR_LEN + 4];
        frame[VNET_HDR_LEN..].copy_from_slice(b"eth!");
        backend.write_frame(VNET_HDR_LEN, &mut frame).unwrap();
        let mut got = [0u8; 64];
        let n = recv(peer.as_raw_fd(), &mut got, MsgFlags::empty()).unwrap();
        assert_eq!(&got[..n], b"eth!");

        send(peer.as_raw_fd(), b"back", MsgFlags::empty()).unwrap();
        let mut buf = [0xffu8; 64];
        let n = backend.read_frame(&mut buf).unwrap();
        assert_eq!(n, VNET_HDR_LEN + 4);
        assert!(buf[..VNET_HDR_LEN].iter().all(|b| *b == 0));
        assert_eq!(&buf[VNET_HDR_LEN..n], b"back");
    }

    #[test]
    fn keeps_the_header_with_vnet_hdr() {
        let (ours, peer) = pair();
        let mut backend = Unixgram::new(ours).with_vnet_hdr(true);
        let mut frame = [0u8; VNET_HDR_LEN + 4];
        frame[0] = 1; // VIRTIO_NET_HDR_F_NEEDS_CSUM
        frame[1] = 1; // VIRTIO_NET_HDR_GSO_TCPV4
        frame[VNET_HDR_LEN..].copy_from_slice(b"eth!");
        backend.write_frame(VNET_HDR_LEN, &mut frame).unwrap();
        let mut got = [0u8; 64];
        let n = recv(peer.as_raw_fd(), &mut got, MsgFlags::empty()).unwrap();
        assert_eq!(&got[..n], &frame[..]);

        let mut reply = [0u8; VNET_HDR_LEN + 4];
        reply[1] = 4; // VIRTIO_NET_HDR_GSO_TCPV6
        reply[VNET_HDR_LEN..].copy_from_slice(b"back");
        send(peer.as_raw_fd(), &reply, MsgFlags::empty()).unwrap();
        let mut buf = [0xffu8; 64];
        let n = backend.read_frame(&mut buf).unwrap();
        assert_eq!(&buf[..n], &reply[..]);
    }

    #[test]
    fn carries_a_full_size_frame_with_vnet_hdr() {
        use super::super::MAX_BUFFER_SIZE;
        let (ours, peer) = pair();
        // On macOS the socket buffers cap the datagram size; size the peer's end
        // the way a caller of new_unixgram_fd has to.
        setsockopt(&peer, sockopt::SndBuf, &MAX_BUFFER_SIZE).unwrap();
        setsockopt(&peer, sockopt::RcvBuf, &(4 * MAX_BUFFER_SIZE)).unwrap();
        let mut backend = Unixgram::new(ours).with_vnet_hdr(true);
        let mut frame: Vec<u8> = (0..MAX_BUFFER_SIZE).map(|i| i as u8).collect();
        frame[1] = 1; // VIRTIO_NET_HDR_GSO_TCPV4
        backend.write_frame(VNET_HDR_LEN, &mut frame).unwrap();
        let mut got = vec![0u8; MAX_BUFFER_SIZE + 1];
        let n = recv(peer.as_raw_fd(), &mut got, MsgFlags::empty()).unwrap();
        assert_eq!(n, MAX_BUFFER_SIZE);
        assert_eq!(&got[..n], &frame[..]);

        send(peer.as_raw_fd(), &frame, MsgFlags::empty()).unwrap();
        let mut buf = vec![0u8; MAX_BUFFER_SIZE];
        let n = backend.read_frame(&mut buf).unwrap();
        assert_eq!(n, MAX_BUFFER_SIZE);
        assert_eq!(buf, frame);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keeps_larger_buffers_set_by_the_caller() {
        let (ours, _peer) = pair();
        setsockopt(&ours, sockopt::SndBuf, &(2 * SOCKET_SNDBUF)).unwrap();
        let backend = Unixgram::new(ours);
        assert_eq!(
            getsockopt(&backend.fd, sockopt::SndBuf),
            Ok(2 * SOCKET_SNDBUF)
        );
    }

    #[test]
    fn drops_frames_shorter_than_the_header_with_vnet_hdr() {
        let (ours, peer) = pair();
        let mut backend = Unixgram::new(ours).with_vnet_hdr(true);
        let mut reply = [0u8; VNET_HDR_LEN + 4];
        reply[VNET_HDR_LEN..].copy_from_slice(b"back");
        send(
            peer.as_raw_fd(),
            &reply[..VNET_HDR_LEN - 1],
            MsgFlags::empty(),
        )
        .unwrap();
        send(peer.as_raw_fd(), &reply, MsgFlags::empty()).unwrap();
        send(peer.as_raw_fd(), b"x", MsgFlags::empty()).unwrap();
        let mut buf = [0xffu8; 64];
        let n = backend.read_frame(&mut buf).unwrap();
        assert_eq!(&buf[..n], &reply[..]);
        assert!(matches!(
            backend.read_frame(&mut buf),
            Err(ReadError::NothingRead)
        ));
    }
}
