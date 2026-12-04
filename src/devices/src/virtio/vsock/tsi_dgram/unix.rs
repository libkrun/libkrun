use std::collections::HashMap;
use std::io::{Error as IoError, IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};
use std::num::Wrapping;
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
#[cfg(target_os = "macos")]
use nix::sys::socket::getsockopt;
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockProtocol, SockType,
    SockaddrLike, SockaddrStorage, bind, connect, getpeername, getsockname, recvmsg,
    sendmsg as send_message, setsockopt, socket, sockopt,
};
#[cfg(target_os = "linux")]
use nix::sys::socket::{UnixAddr, sendto};

#[cfg(target_os = "macos")]
use super::super::super::linux_errno::linux_errno_raw;
use super::super::defs;
use super::super::defs::uapi;
use super::super::muxer::{MuxerRx, push_packet};
use super::super::packet::{
    TsiBindReq, TsiConnectReq, TsiDatagram, TsiGetnameRsp, TsiProxyCreate, VsockPacket,
};
use super::super::proxy::{ProxyError, ProxyRemoval, ProxyStatus, ProxyUpdate, RecvPkt};
use super::super::tsi_wire::{DGRAM_HEADER_LEN, DGRAM_MAX_SIZE, DatagramInfo, encode_header};
#[cfg(target_os = "macos")]
use super::icmp_macos::IcmpSocket;
use utils::epoll::EventSet;
use vm_memory::GuestMemoryMmap;

pub(crate) fn create(
    id: u64,
    cid: u64,
    req: TsiProxyCreate,
    mem: GuestMemoryMmap,
    queue: Arc<Mutex<super::super::super::Queue>>,
    rxq: Arc<Mutex<super::super::muxer_rxq::MuxerRxQ>>,
) -> Result<super::TsiDgramProxy, ProxyError> {
    let family = match req.family {
        defs::LINUX_AF_INET => AddressFamily::Inet,
        defs::LINUX_AF_INET6 => AddressFamily::Inet6,
        #[cfg(target_os = "linux")]
        defs::LINUX_AF_UNIX => AddressFamily::Unix,
        _ => return Err(ProxyError::InvalidFamily),
    };

    let protocol = match req.protocol {
        1 => Some(SockProtocol::Icmp),
        58 => Some(SockProtocol::IcmpV6),
        _ => None,
    };
    let fd = socket(family, SockType::Datagram, SockFlag::empty(), protocol)
        .map_err(|e| ProxyError::CreatingSocket(IoError::from_raw_os_error(e as i32)))?;

    let metadata = match family {
        AddressFamily::Inet => {
            #[cfg(target_os = "macos")]
            if req.protocol == 1 {
                setsockopt(&fd, sockopt::Ipv4RecvDstAddr, &true)
                    .and_then(|()| setsockopt(&fd, sockopt::Ipv4RecvIf, &true))
            } else {
                setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)
            }
            #[cfg(target_os = "linux")]
            setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)
        }
        AddressFamily::Inet6 => setsockopt(&fd, sockopt::Ipv6RecvPacketInfo, &true),
        _ => Ok(()),
    };
    metadata
        .map_err(|error| ProxyError::CreatingSocket(IoError::from_raw_os_error(error as i32)))?;

    #[cfg(target_os = "macos")]
    let icmp = if matches!(req.protocol, 1 | 58) {
        Some(IcmpSocket::new(&fd, req.protocol == 58).map_err(ProxyError::CreatingSocket)?)
    } else {
        // macOS uses SO_SNDBUF as a per-datagram limit.
        let result = getsockopt(&fd, sockopt::SndBuf).and_then(|size| {
            if size < DGRAM_MAX_SIZE {
                setsockopt(&fd, sockopt::SndBuf, &DGRAM_MAX_SIZE)
            } else {
                Ok(())
            }
        });
        if let Err(error) = result {
            warn!("couldn't raise the UDP send buffer: id={id}, err={error}");
        }
        None
    };

    #[cfg(target_os = "linux")]
    match family {
        AddressFamily::Inet => setsockopt(&fd, sockopt::Ipv4RecvTtl, &true),
        AddressFamily::Inet6 => setsockopt(&fd, sockopt::Ipv6RecvHopLimit, &true),
        _ => Ok(()),
    }
    .map_err(|error| ProxyError::CreatingSocket(IoError::from_raw_os_error(error as i32)))?;

    // macOS forces us to do this here instead of just using SockFlag::SOCK_NONBLOCK above.
    match fcntl(&fd, FcntlArg::F_GETFL) {
        Ok(flags) => match OFlag::from_bits(flags) {
            Some(flags) => {
                if let Err(e) = fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)) {
                    warn!("error switching to non-blocking: id={id}, err={e}");
                }
            }
            None => error!("invalid fd flags id={id}"),
        },
        Err(e) => error!("couldn't obtain fd flags id={id}, err={e}"),
    };

    #[cfg(target_os = "macos")]
    {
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

    Ok(super::TsiDgramProxy {
        id,
        cid,
        local_port: 0,
        peer_port: req.peer_port,
        fd,
        status: ProxyStatus::Idle,
        pending_error: std::sync::atomic::AtomicI32::new(0),
        listening: false,
        family,
        protocol: req.protocol,
        rx_starved: false,
        dgram_scratch: Vec::new(),
        pending_dgram: None,
        #[cfg(target_os = "macos")]
        icmp,
        mem,
        queue,
        rxq,
        rx_cnt: Wrapping(0),
        tx_cnt: Wrapping(0),
        peer_buf_alloc: 0,
        peer_fwd_cnt: Wrapping(0),
    })
}

pub(crate) fn init_pkt(proxy: &super::TsiDgramProxy, pkt: &mut VsockPacket) {
    debug!(
        "init_pkt: id={}, src_port={}, dst_port={}",
        proxy.id, proxy.local_port, proxy.peer_port
    );
    pkt.set_op(uapi::VSOCK_OP_RW)
        .set_src_cid(uapi::VSOCK_HOST_CID)
        .set_dst_cid(proxy.cid)
        .set_dst_port(proxy.peer_port)
        .set_src_port(defs::TSI_DATAGRAM)
        .set_type(uapi::VSOCK_TYPE_DGRAM)
        .set_buf_alloc(defs::CONN_TX_BUF_SIZE as u32)
        .set_fwd_cnt(proxy.tx_cnt.0);
}

fn record_socket_error_at(pending_error: &std::sync::atomic::AtomicI32, error: Errno) {
    #[cfg(target_os = "linux")]
    let code = error as i32;
    #[cfg(target_os = "macos")]
    let code = linux_errno_raw(error as i32);
    super::TsiDgramProxy::record_error_on(pending_error, code);
}

fn record_socket_error(proxy: &super::TsiDgramProxy, error: Errno) {
    record_socket_error_at(&proxy.pending_error, error);
}

/// Receive one datagram from the host socket into the proxy scratch buffer,
/// prefixed with its TSI datagram header. Returns the frame length on
/// success; `RecvPkt::Error` when the socket holds nothing readable.
pub(crate) fn recv_datagram(proxy: &mut super::TsiDgramProxy) -> RecvPkt {
    let scratch = &mut proxy.dgram_scratch;
    if scratch.len() != DGRAM_MAX_SIZE {
        scratch.resize(DGRAM_MAX_SIZE, 0);
    }
    let buf = &mut scratch[..];
    #[cfg(target_os = "linux")]
    if proxy.family == AddressFamily::Unix {
        return recv_unix(proxy.fd.as_raw_fd(), &proxy.pending_error, buf);
    }
    #[cfg(target_os = "macos")]
    if let Some(icmp) = proxy.icmp.as_ref() {
        return match icmp.receive(proxy.fd.as_raw_fd(), &mut buf[DGRAM_HEADER_LEN..]) {
            Ok((count, truncated, address, info)) => {
                finish_receive(buf, count, truncated, Some(address), Some(info))
            }
            Err(error) => {
                if !matches!(error, Errno::EAGAIN | Errno::EINTR) {
                    record_socket_error_at(&proxy.pending_error, error);
                }
                RecvPkt::Error
            }
        };
    }
    let (count, truncated, address, info) = {
        let mut iov = [IoSliceMut::new(&mut buf[DGRAM_HEADER_LEN..])];
        let mut control = nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo, libc::c_int);
        #[cfg(target_os = "linux")]
        let receive_flags = MsgFlags::MSG_TRUNC;
        // Darwin echoes an input MSG_TRUNC even when the packet fits.
        #[cfg(target_os = "macos")]
        let receive_flags = MsgFlags::empty();
        match recvmsg::<SockaddrStorage>(
            proxy.fd.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            receive_flags,
        ) {
            Ok(msg) => {
                let Ok(messages) = msg.cmsgs() else {
                    return RecvPkt::Error;
                };
                let mut info = None;
                #[allow(unused_mut)]
                let mut hop_limit = None;
                for message in messages {
                    match message {
                        ControlMessageOwned::Ipv4PacketInfo(native) => {
                            let mut address = [0; 16];
                            address[..4].copy_from_slice(&native.ipi_addr.s_addr.to_ne_bytes());
                            info = Some(DatagramInfo {
                                address,
                                #[cfg(target_os = "linux")]
                                ifindex: native.ipi_ifindex as u32,
                                #[cfg(target_os = "macos")]
                                ifindex: native.ipi_ifindex,
                                hop_limit: None,
                            });
                        }
                        ControlMessageOwned::Ipv6PacketInfo(native) => {
                            info = Some(DatagramInfo {
                                address: native.ipi6_addr.s6_addr,
                                ifindex: native.ipi6_ifindex,
                                hop_limit: None,
                            });
                        }
                        #[cfg(target_os = "linux")]
                        ControlMessageOwned::Ipv4Ttl(value)
                        | ControlMessageOwned::Ipv6HopLimit(value) => {
                            hop_limit = u8::try_from(value).ok();
                        }
                        _ => (),
                    }
                }
                if let Some(info) = info.as_mut() {
                    info.hop_limit = hop_limit;
                }
                (
                    msg.bytes,
                    msg.flags.contains(MsgFlags::MSG_TRUNC),
                    msg.address,
                    info,
                )
            }
            Err(error) => {
                if !matches!(error, Errno::EAGAIN | Errno::EINTR) {
                    record_socket_error_at(&proxy.pending_error, error);
                }
                return RecvPkt::Error;
            }
        }
    };
    finish_receive(buf, count, truncated, address, info)
}

fn finish_receive(
    buf: &mut [u8],
    count: usize,
    truncated: bool,
    address: Option<SockaddrStorage>,
    info: Option<DatagramInfo>,
) -> RecvPkt {
    let Some(address) = address else {
        return RecvPkt::Error;
    };
    let mut addr = [0u8; 28];
    let addr_len = if let Some(inet) = address.as_sockaddr_in() {
        addr[..2].copy_from_slice(&defs::LINUX_AF_INET.to_le_bytes());
        addr[2..4].copy_from_slice(&inet.port().to_be_bytes());
        addr[4..8].copy_from_slice(&inet.ip().octets());
        16
    } else if let Some(inet) = address.as_sockaddr_in6() {
        addr[..2].copy_from_slice(&defs::LINUX_AF_INET6.to_le_bytes());
        addr[2..4].copy_from_slice(&inet.port().to_be_bytes());
        addr[4..8].copy_from_slice(&inet.flowinfo().to_ne_bytes());
        addr[8..24].copy_from_slice(&inet.ip().octets());
        addr[24..28].copy_from_slice(&inet.scope_id().to_le_bytes());
        28
    } else {
        return RecvPkt::Error;
    };
    let capacity = buf.len() - DGRAM_HEADER_LEN;
    encode_header(buf, &addr[..addr_len], count, truncated, info);
    RecvPkt::Read(DGRAM_HEADER_LEN + count.min(capacity))
}

#[cfg(target_os = "linux")]
fn recv_unix(fd: RawFd, pending_error: &std::sync::atomic::AtomicI32, buf: &mut [u8]) -> RecvPkt {
    let mut addr = [0u8; size_of::<libc::sockaddr_storage>()];
    let mut len = addr.len() as libc::socklen_t;
    let data = &mut buf[DGRAM_HEADER_LEN..];
    let capacity = data.len();
    let count = unsafe {
        libc::recvfrom(
            fd,
            data.as_mut_ptr().cast(),
            data.len(),
            libc::MSG_TRUNC,
            addr.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if count < 0 {
        record_socket_error_at(pending_error, Errno::last());
        return RecvPkt::Error;
    }
    let count = count as usize;
    // An unnamed sender yields no address. Linux can append a terminator
    // past sun_path for a maximum length pathname.
    let len = (len as usize).clamp(2, size_of::<libc::sockaddr_un>());
    addr[..2].copy_from_slice(&defs::LINUX_AF_UNIX.to_le_bytes());
    encode_header(buf, &addr[..len], count, count > capacity, None);
    RecvPkt::Read(DGRAM_HEADER_LEN + count.min(capacity))
}

pub(crate) fn bind_datagram(
    proxy: &mut super::TsiDgramProxy,
    req: TsiBindReq,
    host_port_map: &Option<HashMap<u16, u16>>,
) -> Result<ProxyUpdate, i32> {
    let addr: SockaddrStorage = if let Some(inet) = req.addr.as_sockaddr_in() {
        if proxy.family != AddressFamily::Inet {
            return Err(-super::super::tsi_wire::EAFNOSUPPORT);
        }
        let port = host_port_map
            .as_ref()
            .filter(|_| matches!(proxy.protocol, 0 | 17))
            .and_then(|map| map.get(&inet.port()))
            .copied()
            .unwrap_or(inet.port());
        SocketAddrV4::new(inet.ip(), port).into()
    } else if let Some(inet) = req.addr.as_sockaddr_in6() {
        if proxy.family != AddressFamily::Inet6 {
            return Err(-super::super::tsi_wire::EAFNOSUPPORT);
        }
        let port = host_port_map
            .as_ref()
            .filter(|_| matches!(proxy.protocol, 0 | 17))
            .and_then(|map| map.get(&inet.port()))
            .copied()
            .unwrap_or(inet.port());
        SocketAddrV6::new(inet.ip(), port, inet.flowinfo(), inet.scope_id()).into()
    } else {
        return Err(-super::super::tsi_wire::EOPNOTSUPP);
    };
    bind(proxy.fd.as_raw_fd(), &addr).map_err(|error| {
        #[cfg(target_os = "macos")]
        {
            -linux_errno_raw(error as i32)
        }
        #[cfg(target_os = "linux")]
        {
            -(error as i32)
        }
    })?;
    proxy.listening = true;
    Ok(ProxyUpdate {
        polling: Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN)),
        ..Default::default()
    })
}

pub(crate) fn do_connect(
    proxy: &mut super::TsiDgramProxy,
    pkt: &VsockPacket,
    req: TsiConnectReq,
) -> ProxyUpdate {
    debug!("connect: addr={}", req.addr);
    let res = match connect(proxy.fd.as_raw_fd(), &req.addr) {
        Ok(()) => {
            debug!("connect: Connected");
            proxy.status = ProxyStatus::Connected;
            0
        }
        Err(e) => {
            debug!("Error connecting: {e}");
            #[cfg(target_os = "macos")]
            let errno = -linux_errno_raw(e as i32);
            #[cfg(target_os = "linux")]
            let errno = -(e as i32);
            errno
        }
    };

    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

    // This response goes to the connection.
    let rx = MuxerRx::ConnResponse {
        request_id: pkt.control_request_id(),
        operation: pkt.control_operation(),
        peer_port: pkt.src_port(),
        result: res,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);

    let mut update = ProxyUpdate::default();
    if res == 0 && !proxy.listening {
        update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN));
    }
    update
}

pub(crate) fn do_disconnect(proxy: &mut super::TsiDgramProxy, pkt: &VsockPacket) -> ProxyUpdate {
    let result = if proxy.family == AddressFamily::Unix {
        -super::super::tsi_wire::EOPNOTSUPP
    } else {
        #[allow(unused_mut)] // Darwin sockaddr includes its length in byte zero.
        let mut addr = [0u8; 28];
        let len = if proxy.family == AddressFamily::Inet {
            16
        } else {
            28
        };
        #[cfg(target_os = "macos")]
        {
            addr[0] = len as u8;
        }
        let result = unsafe { libc::connect(proxy.fd.as_raw_fd(), addr.as_ptr().cast(), len) };
        if result == 0 {
            0
        } else {
            let error = Errno::last();
            #[cfg(target_os = "macos")]
            {
                // Darwin may report EAFNOSUPPORT after dissolving the peer.
                if error == Errno::EAFNOSUPPORT
                    && matches!(
                        getpeername::<SockaddrStorage>(proxy.fd.as_raw_fd()),
                        Err(Errno::ENOTCONN)
                    )
                {
                    0
                } else {
                    -linux_errno_raw(error as i32)
                }
            }
            #[cfg(target_os = "linux")]
            {
                -(error as i32)
            }
        }
    };
    if result == 0 {
        proxy.status = ProxyStatus::Idle;
    }
    let rx = MuxerRx::ConnResponse {
        request_id: pkt.control_request_id(),
        operation: pkt.control_operation(),
        peer_port: pkt.src_port(),
        result,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);
    ProxyUpdate::default()
}

pub(crate) fn do_getname(proxy: &mut super::TsiDgramProxy, pkt: &VsockPacket, peer: bool) {
    debug!("process_getpeername");

    let (result, addr): (i32, SockaddrStorage) = match if peer {
        getpeername(proxy.fd.as_raw_fd())
    } else {
        getsockname(proxy.fd.as_raw_fd())
    } {
        Ok(name) => (0, name),
        Err(e) => {
            #[cfg(target_os = "macos")]
            let errno = -linux_errno_raw(e as i32);
            #[cfg(target_os = "linux")]
            let errno = -(e as i32);
            (
                errno,
                SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 0).into(),
            )
        }
    };

    let addr_len = if let Some(inet) = addr.as_sockaddr_in() {
        inet.len()
    } else if let Some(inet6) = addr.as_sockaddr_in6() {
        inet6.len()
    } else if let Some(unix) = addr.as_unix_addr() {
        unix.len()
    } else {
        0
    };
    let data = TsiGetnameRsp {
        result,
        addr_len,
        addr,
    };

    // This response goes to the connection.
    let rx = MuxerRx::GetnameResponse {
        request_id: pkt.control_request_id(),
        operation: pkt.control_operation(),
        peer_port: pkt.src_port(),
        data,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);
}

pub(crate) fn send_datagram(
    proxy: &mut super::TsiDgramProxy,
    datagram: TsiDatagram<'_>,
) -> ProxyUpdate {
    let wire_len = datagram.wire_len();
    let TsiDatagram {
        address: addr,
        info,
        payload: data,
    } = datagram;
    #[cfg(target_os = "linux")]
    if proxy.family == AddressFamily::Unix && !proxy.listening {
        // Bind a reply address before sending, including on connected sockets.
        let fd = proxy.fd.as_raw_fd();
        let result = getsockname::<UnixAddr>(fd).and_then(|addr| {
            if addr.is_unnamed() {
                bind(fd, &UnixAddr::new_unnamed())
            } else {
                Ok(())
            }
        });
        if let Err(error) = result {
            record_socket_error(proxy, error);
            return ProxyUpdate::default();
        }
    }
    #[cfg(target_os = "macos")]
    let flags = MsgFlags::empty();
    #[cfg(target_os = "linux")]
    let flags = MsgFlags::MSG_NOSIGNAL;
    #[cfg(target_os = "macos")]
    let rewritten;
    #[cfg(target_os = "macos")]
    let data = if let Some(icmp) = proxy.icmp.as_mut() {
        rewritten = match icmp.rewrite_request(data, &addr) {
            Ok(packet) => packet,
            Err(error) => {
                record_socket_error(proxy, error);
                return ProxyUpdate::default();
            }
        };
        rewritten.as_slice()
    } else {
        data
    };
    #[cfg(target_os = "macos")]
    let destination = if proxy.status == ProxyStatus::Connected
        && getpeername::<SockaddrStorage>(proxy.fd.as_raw_fd()).is_ok_and(|peer| peer == addr)
    {
        None
    } else {
        Some(&addr)
    };
    #[cfg(target_os = "linux")]
    let destination = Some(&addr);
    let result = if let Some(info) = info {
        let iov = [IoSlice::new(data)];
        if proxy.family == AddressFamily::Inet {
            let control = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(info.address[..4].try_into().unwrap()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            send_message(
                proxy.fd.as_raw_fd(),
                &iov,
                &[ControlMessage::Ipv4PacketInfo(&control)],
                flags,
                destination,
            )
        } else {
            let control = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: info.address,
                },
                ipi6_ifindex: 0,
            };
            send_message(
                proxy.fd.as_raw_fd(),
                &iov,
                &[ControlMessage::Ipv6PacketInfo(&control)],
                flags,
                destination,
            )
        }
    } else {
        #[cfg(target_os = "linux")]
        {
            sendto(proxy.fd.as_raw_fd(), data, &addr, flags)
        }
        #[cfg(target_os = "macos")]
        send_message(
            proxy.fd.as_raw_fd(),
            &[IoSlice::new(data)],
            &[],
            flags,
            destination,
        )
    };
    match result {
        Ok(_) => {
            proxy.tx_cnt += Wrapping(wire_len);
            proxy.listening = true;
            ProxyUpdate {
                polling: Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN)),
                ..Default::default()
            }
        }
        Err(e) => {
            record_socket_error(proxy, e);
            debug!("datagram send failed: id={} error={e}", proxy.id);
            ProxyUpdate::default()
        }
    }
}

pub(crate) fn update_peer_credit(
    proxy: &mut super::TsiDgramProxy,
    pkt: &VsockPacket,
) -> ProxyUpdate {
    debug!(
        "update_credit: buf_alloc={} rx_cnt={} fwd_cnt={}",
        pkt.buf_alloc(),
        proxy.rx_cnt,
        pkt.fwd_cnt()
    );
    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());
    proxy.status = ProxyStatus::Connected;

    ProxyUpdate {
        polling: Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN)),
        ..Default::default()
    }
}

pub(crate) fn release(_proxy: &mut super::TsiDgramProxy) -> ProxyUpdate {
    debug!("release");
    ProxyUpdate {
        remove_proxy: ProxyRemoval::Immediate,
        ..Default::default()
    }
}

pub(crate) fn process_event(proxy: &mut super::TsiDgramProxy, evset: EventSet) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    #[cfg(target_os = "linux")]
    if evset.contains(EventSet::ERROR) {
        // Reading SO_ERROR clears error readiness; keep it for the guest.
        if let Ok(error) = super::super::tsi_sockopt::socket_option(
            proxy.fd.as_raw_fd(),
            proxy.family,
            defs::SOCK_DGRAM,
            1,
            4,
            None,
        ) {
            proxy.record_error(error);
        }
    }

    if evset.contains(EventSet::HANG_UP) {
        update.remove_proxy = if proxy.status == ProxyStatus::Listening {
            ProxyRemoval::Immediate
        } else {
            ProxyRemoval::Deferred
        };
        return update;
    }

    if evset.contains(EventSet::IN) {
        let (signal_queue, wait_credit) = proxy.recv_pkt();
        update.signal_queue = signal_queue || wait_credit;

        if wait_credit && proxy.status != ProxyStatus::WaitingCreditUpdate {
            proxy.status = ProxyStatus::WaitingCreditUpdate;
            let rx = MuxerRx::CreditRequest {
                local_port: proxy.local_port,
                peer_port: proxy.peer_port,
                fwd_cnt: proxy.tx_cnt.0,
            };
            update.push_credit_req = Some(rx);
        }

        if proxy.status == ProxyStatus::WaitingCreditUpdate {
            debug!("process_event: WaitingCreditUpdate");
            update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
        }

        // With no buffers left the level-triggered IN interest would spin
        // over a readable socket; stop polling until the guest refills.
        update.rx_starved = proxy.rx_starved;
        if proxy.rx_starved {
            update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
        }
    }

    if evset.contains(EventSet::OUT) {
        error!("EventSet::OUT unexpected");
    }

    update
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    use super::super::PendingDgram;
    use super::super::TsiDgramProxy;
    use super::*;
    use crate::virtio::Queue;
    use crate::virtio::descriptor_utils::{DescriptorType, create_descriptor_chain};
    use crate::virtio::queue::{Descriptor, VIRTQ_DESC_F_WRITE};
    use crate::virtio::vsock::muxer_rxq::MuxerRxQ;
    use crate::virtio::vsock::packet::VSOCK_PKT_HDR_SIZE;
    use crate::virtio::vsock::proxy::Proxy;

    fn test_mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap()
    }

    fn rx_queue() -> Arc<Mutex<Queue>> {
        let mut queue = Queue::new(8);
        queue.size = 8;
        queue.ready = true;
        queue.desc_table = GuestAddress(0x1000);
        queue.avail_ring = GuestAddress(0x2000);
        queue.used_ring = GuestAddress(0x3000);
        Arc::new(Mutex::new(queue))
    }

    fn post_buffer(mem: &GuestMemoryMmap, slot: u16, index: u16, addr: u64, len: u32) {
        mem.write_obj(
            Descriptor {
                addr,
                len,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
            GuestAddress(0x1000 + 16 * u64::from(index)),
        )
        .unwrap();
        mem.write_obj::<u16>(index, GuestAddress(0x2004 + 2 * u64::from(slot)))
            .unwrap();
        mem.write_obj::<u16>(slot + 1, GuestAddress(0x2002))
            .unwrap();
    }

    fn used_ring(mem: &GuestMemoryMmap, slot: usize) -> (u32, u32) {
        let base = 0x3004 + 8 * slot as u64;
        (
            mem.read_obj::<u32>(GuestAddress(base)).unwrap(),
            mem.read_obj::<u32>(GuestAddress(base + 4)).unwrap(),
        )
    }

    fn used_idx(mem: &GuestMemoryMmap) -> u16 {
        mem.read_obj::<u16>(GuestAddress(0x3002)).unwrap()
    }

    fn dgram_proxy(mem: &GuestMemoryMmap, queue: Arc<Mutex<Queue>>) -> TsiDgramProxy {
        TsiDgramProxy::new(
            (5000u64 << 32) | 620,
            3,
            TsiProxyCreate {
                peer_port: 5000,
                family: defs::LINUX_AF_UNIX,
                _type: defs::SOCK_DGRAM,
                protocol: 0,
            },
            mem.clone(),
            queue,
            Arc::new(Mutex::new(MuxerRxQ::new())),
        )
        .unwrap()
    }

    fn credit_packet(mem: &GuestMemoryMmap) -> VsockPacket {
        let mut header = [0u8; VSOCK_PKT_HDR_SIZE];
        header[36..40].copy_from_slice(&65536u32.to_le_bytes());
        let addr = GuestAddress(0x5000);
        mem.write_slice(&header, addr).unwrap();
        let chain = create_descriptor_chain(
            mem,
            GuestAddress(0x6000),
            addr,
            vec![(DescriptorType::Readable, VSOCK_PKT_HDR_SIZE as u32)],
            0,
        )
        .unwrap();
        VsockPacket::from_tx_virtq_head(&chain).unwrap()
    }

    fn flags_at(mem: &GuestMemoryMmap, addr: u64) -> u32 {
        // VSOCK packet header flags field offset.
        mem.read_obj::<u32>(GuestAddress(addr + 32)).unwrap()
    }

    #[test]
    fn unusable_rx_buffer_is_consumed_and_disarms_polling() {
        let mem = test_mem();
        let queue = rx_queue();
        let mut proxy = dgram_proxy(&mem, queue);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("krun-dgram-rx-{}-{nonce}.sock", std::process::id()));
        let addr = UnixAddr::new(path.to_str().unwrap()).unwrap();
        bind(proxy.fd.as_raw_fd(), &addr).unwrap();
        let peer = socket(
            AddressFamily::Unix,
            SockType::Datagram,
            SockFlag::empty(),
            None,
        )
        .unwrap();
        sendto(peer.as_raw_fd(), b"datagram", &addr, MsgFlags::empty()).unwrap();

        // The buffer has no data region, so it cannot hold a fragment and is
        // returned to the guest empty while the datagram stays pending.
        post_buffer(&mem, 0, 0, 0x4000, VSOCK_PKT_HDR_SIZE as u32);

        let update = process_event(&mut proxy, EventSet::IN);
        assert_eq!(used_ring(&mem, 0), (0, 0));
        assert_eq!(used_idx(&mem), 1);
        assert!(update.signal_queue);
        assert_eq!(
            update.polling,
            Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()))
        );
        assert!(matches!(
            update.push_credit_req,
            Some(MuxerRx::CreditRequest { .. })
        ));

        // The guest recycles its buffers and announces credit: polling
        // resumes and the pending datagram is delivered whole.
        let update = update_peer_credit(&mut proxy, &credit_packet(&mem));
        assert_eq!(proxy.status, ProxyStatus::Connected);
        assert_eq!(
            update.polling,
            Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN))
        );

        post_buffer(&mem, 1, 1, 0x4200, VSOCK_PKT_HDR_SIZE as u32 + 512);
        let update = process_event(&mut proxy, EventSet::IN);
        assert!(update.signal_queue);
        assert_eq!(
            used_ring(&mem, 1),
            (
                1,
                (VSOCK_PKT_HDR_SIZE + DGRAM_HEADER_LEN + b"datagram".len()) as u32
            )
        );
        assert_eq!(
            flags_at(&mem, 0x4200),
            uapi::VSOCK_DGRAM_START | uapi::VSOCK_DGRAM_EOM
        );
        let mut payload = [0u8; 8];
        mem.read_slice(
            &mut payload,
            GuestAddress(0x4200 + (VSOCK_PKT_HDR_SIZE + DGRAM_HEADER_LEN) as u64),
        )
        .unwrap();
        assert_eq!(&payload, b"datagram");
        assert!(proxy.pending_dgram.is_none());

        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn large_datagram_fragments_across_rx_buffers() {
        let mem = test_mem();
        let queue = rx_queue();
        let mut proxy = dgram_proxy(&mem, queue);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "krun-dgram-frag-{}-{nonce}.sock",
            std::process::id()
        ));
        let addr = UnixAddr::new(path.to_str().unwrap()).unwrap();
        bind(proxy.fd.as_raw_fd(), &addr).unwrap();
        let peer = socket(
            AddressFamily::Unix,
            SockType::Datagram,
            SockFlag::empty(),
            None,
        )
        .unwrap();
        let payload: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        sendto(peer.as_raw_fd(), &payload, &addr, MsgFlags::empty()).unwrap();

        // Neither buffer alone holds the frame, so the datagram is delivered
        // as a START fragment followed by an EOM fragment.
        post_buffer(&mem, 0, 0, 0x4000, VSOCK_PKT_HDR_SIZE as u32 + 400);
        post_buffer(&mem, 1, 1, 0x4400, VSOCK_PKT_HDR_SIZE as u32 + 800);
        let update = process_event(&mut proxy, EventSet::IN);
        assert!(update.signal_queue);
        assert!(!update.rx_starved);
        assert!(update.polling.is_none());

        let frame = DGRAM_HEADER_LEN + payload.len();
        assert_eq!(used_ring(&mem, 0), (0, (VSOCK_PKT_HDR_SIZE + 400) as u32));
        assert_eq!(
            used_ring(&mem, 1),
            (1, (VSOCK_PKT_HDR_SIZE + (frame - 400)) as u32)
        );
        assert_eq!(used_idx(&mem), 2);
        assert_eq!(flags_at(&mem, 0x4000), uapi::VSOCK_DGRAM_START);
        assert_eq!(flags_at(&mem, 0x4400), uapi::VSOCK_DGRAM_EOM);

        // The fragments reassemble into the original frame, whose TSI
        // header reports the whole datagram length.
        let mut assembled = vec![0u8; frame];
        mem.read_slice(
            &mut assembled[..400],
            GuestAddress(0x4000 + VSOCK_PKT_HDR_SIZE as u64),
        )
        .unwrap();
        mem.read_slice(
            &mut assembled[400..],
            GuestAddress(0x4400 + VSOCK_PKT_HDR_SIZE as u64),
        )
        .unwrap();
        assert_eq!(&assembled[DGRAM_HEADER_LEN..], &payload[..]);
        let reported = mem.read_obj::<u32>(GuestAddress(0x4000 + VSOCK_PKT_HDR_SIZE as u64 + 8));
        assert_eq!(reported.unwrap(), payload.len() as u32);
        assert!(proxy.pending_dgram.is_none());

        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn fragmented_datagram_resumes_when_buffers_return() {
        let mem = test_mem();
        let queue = rx_queue();
        let mut proxy = dgram_proxy(&mem, queue);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "krun-dgram-resume-{}-{nonce}.sock",
            std::process::id()
        ));
        let addr = UnixAddr::new(path.to_str().unwrap()).unwrap();
        bind(proxy.fd.as_raw_fd(), &addr).unwrap();
        let peer = socket(
            AddressFamily::Unix,
            SockType::Datagram,
            SockFlag::empty(),
            None,
        )
        .unwrap();
        let payload: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        sendto(peer.as_raw_fd(), &payload, &addr, MsgFlags::empty()).unwrap();

        // The single buffer only carries the first fragment; the datagram
        // stays pending with polling disarmed until buffers return.
        post_buffer(&mem, 0, 0, 0x4000, VSOCK_PKT_HDR_SIZE as u32 + 400);
        let update = process_event(&mut proxy, EventSet::IN);
        assert!(update.signal_queue);
        assert_eq!(used_ring(&mem, 0), (0, (VSOCK_PKT_HDR_SIZE + 400) as u32));
        assert_eq!(flags_at(&mem, 0x4000), uapi::VSOCK_DGRAM_START);
        assert!(proxy.rx_starved);
        assert_eq!(
            update.polling,
            Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()))
        );
        let frame = DGRAM_HEADER_LEN + payload.len();
        assert_eq!(
            proxy.pending_dgram,
            Some(PendingDgram {
                len: frame,
                offset: 400
            })
        );

        let resumed = proxy.resume_rx().unwrap();
        assert_eq!(resumed, (proxy.id, proxy.fd.as_raw_fd(), EventSet::IN));
        post_buffer(&mem, 1, 1, 0x4400, VSOCK_PKT_HDR_SIZE as u32 + 800);
        let update = process_event(&mut proxy, EventSet::IN);
        assert!(update.signal_queue);
        assert_eq!(
            used_ring(&mem, 1),
            (1, (VSOCK_PKT_HDR_SIZE + (frame - 400)) as u32)
        );
        // The continuation carries no START marker.
        assert_eq!(flags_at(&mem, 0x4400), uapi::VSOCK_DGRAM_EOM);

        let mut assembled = vec![0u8; frame];
        mem.read_slice(
            &mut assembled[..400],
            GuestAddress(0x4000 + VSOCK_PKT_HDR_SIZE as u64),
        )
        .unwrap();
        mem.read_slice(
            &mut assembled[400..],
            GuestAddress(0x4400 + VSOCK_PKT_HDR_SIZE as u64),
        )
        .unwrap();
        assert_eq!(&assembled[DGRAM_HEADER_LEN..], &payload[..]);
        assert!(proxy.pending_dgram.is_none());

        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn rx_starvation_disarms_polling_until_buffers_return() {
        let mem = test_mem();
        let queue = rx_queue();
        let mut proxy = dgram_proxy(&mem, queue);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "krun-dgram-starve-{}-{nonce}.sock",
            std::process::id()
        ));
        let addr = UnixAddr::new(path.to_str().unwrap()).unwrap();
        bind(proxy.fd.as_raw_fd(), &addr).unwrap();
        let peer = socket(
            AddressFamily::Unix,
            SockType::Datagram,
            SockFlag::empty(),
            None,
        )
        .unwrap();
        sendto(peer.as_raw_fd(), b"first", &addr, MsgFlags::empty()).unwrap();
        sendto(peer.as_raw_fd(), b"second", &addr, MsgFlags::empty()).unwrap();

        // One buffer delivers the first datagram; the second leaves the
        // socket readable with no buffers left.
        post_buffer(&mem, 0, 0, 0x4000, VSOCK_PKT_HDR_SIZE as u32 + 512);
        let update = process_event(&mut proxy, EventSet::IN);
        assert!(update.signal_queue);
        assert_eq!(
            used_ring(&mem, 0),
            (
                0,
                (VSOCK_PKT_HDR_SIZE + DGRAM_HEADER_LEN + b"first".len()) as u32
            )
        );
        assert!(proxy.rx_starved);
        assert!(update.rx_starved);
        assert_eq!(
            update.polling,
            Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()))
        );

        // The guest posts new buffers and kicks: polling resumes and the
        // pending datagram is delivered.
        let resumed = proxy.resume_rx().unwrap();
        assert_eq!(resumed, (proxy.id, proxy.fd.as_raw_fd(), EventSet::IN));
        assert!(!proxy.rx_starved);
        post_buffer(&mem, 1, 1, 0x4200, VSOCK_PKT_HDR_SIZE as u32 + 512);
        let update = process_event(&mut proxy, EventSet::IN);
        assert!(update.signal_queue);
        assert_eq!(
            used_ring(&mem, 1),
            (
                1,
                (VSOCK_PKT_HDR_SIZE + DGRAM_HEADER_LEN + b"second".len()) as u32
            )
        );

        // A buffer parked over a drained socket keeps polling armed.
        post_buffer(&mem, 2, 2, 0x4400, VSOCK_PKT_HDR_SIZE as u32 + 512);
        let update = process_event(&mut proxy, EventSet::IN);
        assert!(!update.rx_starved);
        assert!(!update.signal_queue);
        assert!(update.polling.is_none());
        assert_eq!(used_idx(&mem), 2);

        assert!(proxy.resume_rx().is_none());
        std::fs::remove_file(&path).unwrap();
    }
}
