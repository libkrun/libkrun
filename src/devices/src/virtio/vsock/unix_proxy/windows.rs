use std::io;
use std::num::Wrapping;
use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket, RawSocket};
use std::path::Path;
use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, FIONBIO, INVALID_SOCKET, SD_BOTH, SD_RECEIVE, SD_SEND, SOCK_STREAM, SOCKADDR,
    SOCKADDR_UN, SOCKET, SOCKET_ERROR, WSAEINTR, WSAESHUTDOWN, WSAEWOULDBLOCK, WSAGetLastError,
    accept, bind, connect, ioctlsocket, listen, recv, shutdown, socket,
};

use super::super::defs::{self, uapi};
use super::super::muxer::{MuxerRx, push_packet};
use super::super::packet::VsockPacket;
use super::super::proxy::{
    NewProxyType, OwnedFd, ProxyError, ProxyRemoval, ProxyStatus, ProxyUpdate, RawFd, RecvPkt,
};
use super::super::windows::{is_retryable_write_error, try_write};
use super::{SHUTDOWN_MASK, UnixProxy};
use utils::epoll::EventSet;

// WinSock 2's SOMAXCONN (windows-sys exports WinSock 1's value of 5).
const SOMAXCONN: i32 = 0x7fff_ffff;

pub(super) const READ_EVENTS: EventSet = EventSet::IN.union(EventSet::READ_HANG_UP);

pub(crate) fn create_socket(_id: u64) -> Result<OwnedFd, ProxyError> {
    let sock = unsafe { socket(AF_UNIX as i32, SOCK_STREAM, 0) };
    if sock == INVALID_SOCKET {
        return Err(ProxyError::CreatingSocket(
            std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }),
        ));
    }
    let owned_sock = unsafe { OwnedSocket::from_raw_socket(sock as RawSocket) };

    let mut mode: u32 = 1;
    if unsafe { ioctlsocket(sock, FIONBIO, &mut mode) } == SOCKET_ERROR {
        let e = unsafe { WSAGetLastError() };
        warn!("error switching to non-blocking: err={e}");
    }
    Ok(owned_sock)
}

fn unix_sockaddr(path: &str) -> (SOCKADDR_UN, i32) {
    let mut sa: SOCKADDR_UN = unsafe { std::mem::zeroed() };
    sa.sun_family = AF_UNIX;
    let pb = path.as_bytes();
    // Reserve the very last byte for the null terminator '\0'
    let max_len = sa.sun_path.len() - 1;

    if pb.len() > max_len {
        warn!("AF_UNIX path too long, truncating: {}", path);
    }

    for (slot, &byte) in sa.sun_path.iter_mut().take(max_len).zip(pb) {
        *slot = byte as i8;
    }
    (sa, std::mem::size_of::<SOCKADDR_UN>() as i32)
}

pub(crate) fn switch_to_connected(proxy: &mut super::UnixProxy) {
    proxy.status = ProxyStatus::Connected;
    // Windows lacks `MSG_DONTWAIT`, so the socket must remain non-blocking
    // to prevent freezing the event loop thread during `recv_pkt` iterations.
}

pub(crate) fn recv_to_pkt(
    proxy: &super::UnixProxy,
    pkt: &mut VsockPacket,
) -> std::io::Result<RecvPkt> {
    if let Some(buf) = pkt.buf_mut() {
        let peer_credit = proxy.peer_avail_credit();
        let max_len = std::cmp::min(buf.len(), peer_credit);
        if max_len == 0 {
            return Ok(RecvPkt::WaitForCredit);
        }

        let res = unsafe {
            recv(
                proxy.fd.as_raw_socket() as SOCKET,
                buf.as_mut_ptr() as _,
                max_len as i32,
                0,
            )
        };

        if res > 0 {
            Ok(RecvPkt::Read(res as usize))
        } else if res == 0 {
            Ok(RecvPkt::Close)
        } else {
            let e = unsafe { WSAGetLastError() };
            if e == WSAEWOULDBLOCK || e == WSAEINTR {
                // Map WSAEWOULDBLOCK to an expected exit for the mod.rs loop without tearing down the proxy.
                Ok(RecvPkt::Error)
            } else if e == WSAESHUTDOWN
                && proxy.peer_shutdown & super::uapi::VSOCK_FLAGS_SHUTDOWN_RCV != 0
            {
                Ok(RecvPkt::Close)
            } else {
                Err(std::io::Error::from_raw_os_error(e))
            }
        }
    } else {
        Ok(RecvPkt::BadBuffer)
    }
}

pub(crate) fn do_connect(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    let path_str = match proxy.path.to_str() {
        Some(s) => s,
        None => {
            warn!("unix proxy: invalid path");
            return update;
        }
    };

    let (sa, sa_len) = unix_sockaddr(path_str);
    let res = unsafe {
        connect(
            proxy.fd.as_raw_socket() as SOCKET,
            &sa as *const _ as *const SOCKADDR,
            sa_len,
        )
    };

    if res == 0 {
        switch_to_connected(proxy);
        update.polling = Some((proxy.id, proxy.fd.as_raw_socket() as RawFd, READ_EVENTS));
        proxy.push_op_response();
    } else {
        let e = unsafe { WSAGetLastError() };
        if e == WSAEWOULDBLOCK {
            proxy.status = ProxyStatus::Connecting;
            // Watch both IN and OUT events on Windows for async connection tracking
            update.polling = Some((
                proxy.id,
                proxy.fd.as_raw_socket() as RawFd,
                EventSet::IN | EventSet::OUT | EventSet::CONNECT | EventSet::EDGE_TRIGGERED,
            ));
        } else {
            warn!("unix proxy connect error: id={} err={e}", proxy.id);
        }
    }

    update
}

pub(crate) fn confirm_connect(
    proxy: &mut super::UnixProxy,
    pkt: &VsockPacket,
) -> Option<ProxyUpdate> {
    if proxy.peer_shutdown == SHUTDOWN_MASK {
        return None;
    }
    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());
    proxy.local_port = pkt.dst_port();
    proxy.peer_port = pkt.src_port();

    let rx = MuxerRx::OpResponse {
        local_port: pkt.dst_port(),
        peer_port: pkt.src_port(),
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);

    Some(ProxyUpdate {
        polling: (!proxy.has_pending_tx()).then(|| {
            (
                proxy.id,
                proxy.fd.as_raw_socket() as RawFd,
                proxy.event_interest(),
            )
        }),
        ..Default::default()
    })
}

pub(crate) fn sendmsg(proxy: &mut UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    let Some(data) = pkt.buf() else {
        return ProxyUpdate::default();
    };

    if !matches!(
        proxy.status,
        ProxyStatus::Connected | ProxyStatus::WaitingCreditUpdate
    ) || proxy.peer_shutdown & uapi::VSOCK_FLAGS_SHUTDOWN_SEND != 0
    {
        return proxy.close();
    }

    let previous = proxy.event_interest();
    let mut written = 0;
    if proxy.send_queue.is_empty() {
        written = match write_host(proxy, data) {
            Ok(count) => count,
            Err(error) => return fail_write(proxy, error),
        };
    }
    if written < data.len()
        && let Err(error) = proxy.send_queue.push(&data[written..])
    {
        warn!(
            "unix proxy send queue refused data: id={}, err={error:?}",
            proxy.id
        );
        return proxy.close();
    }
    record_write(proxy, written);
    ProxyUpdate {
        polling: proxy.polling_change(previous),
        ..Default::default()
    }
}

fn write_host(proxy: &UnixProxy, data: &[u8]) -> io::Result<usize> {
    match try_write(&proxy.fd, data) {
        Err(error) if is_retryable_write_error(&error) => Ok(0),
        result => result,
    }
}

fn fail_write(proxy: &mut UnixProxy, error: io::Error) -> ProxyUpdate {
    warn!("unix proxy send error: id={}, err={error}", proxy.id);
    proxy.close()
}

fn record_write(proxy: &mut UnixProxy, written: usize) {
    if written > 0 {
        proxy.tx_cnt += Wrapping(written as u32);
        proxy
            .rxq
            .lock()
            .unwrap()
            .stage_stream_credit(proxy.id, proxy.tx_cnt.0, false);
    }
}

fn flush_pending(proxy: &mut UnixProxy) -> io::Result<()> {
    let mut written = 0;
    while !proxy.send_queue.is_empty() {
        let chunk = proxy.send_queue.front(defs::CONN_TX_BUF_SIZE);
        let count = write_host(proxy, chunk)?;
        if count == 0 {
            break;
        }
        proxy.send_queue.consume(count);
        written += count;
    }
    record_write(proxy, written);
    Ok(())
}

pub(crate) fn push_op_request(proxy: &super::UnixProxy) -> bool {
    let rx = MuxerRx::OpRequest {
        local_port: proxy.local_port,
        peer_port: proxy.peer_port,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem)
}

pub(crate) fn process_op_response(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    if proxy.peer_shutdown == SHUTDOWN_MASK {
        return ProxyUpdate::default();
    }
    let previous = proxy.event_interest();
    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());
    proxy.status = ProxyStatus::Connected;

    ProxyUpdate {
        polling: proxy.polling_change(previous),
        ..Default::default()
    }
}

pub(crate) fn do_shutdown(proxy: &mut super::UnixProxy, pkt: &VsockPacket) {
    let recv_off = pkt.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_RCV != 0;
    let send_off =
        pkt.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_SEND != 0 && proxy.send_queue.is_empty();

    let how = match (recv_off, send_off) {
        (true, true) => SD_BOTH,
        (true, false) => SD_RECEIVE,
        (false, true) => SD_SEND,
        (false, false) => return,
    };

    let _ret = unsafe { shutdown(proxy.fd.as_raw_socket() as SOCKET, how) };
}

pub(crate) fn release(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    debug!("release: id={}, tx_cnt={}", proxy.id, proxy.tx_cnt);
    proxy.send_queue.clear();
    proxy.rxq.lock().unwrap().clear_stream_credit(proxy.id);

    ProxyUpdate {
        polling: Some((
            proxy.id,
            proxy.fd.as_raw_socket() as RawFd,
            EventSet::empty(),
        )),
        remove_proxy: ProxyRemoval::Immediate,
        ..Default::default()
    }
}

pub(crate) fn process_event(proxy: &mut super::UnixProxy, evset: EventSet) -> ProxyUpdate {
    let previous = proxy.event_interest();
    let mut update = ProxyUpdate::default();

    if evset.contains(EventSet::HANG_UP)
        && !matches!(
            proxy.status,
            ProxyStatus::Connected | ProxyStatus::WaitingCreditUpdate
        )
    {
        return proxy.close();
    }

    if evset.intersects(READ_EVENTS | EventSet::HANG_UP) {
        if previous.contains(EventSet::IN) {
            let (signal_queue, wait_credit) = proxy.recv_pkt();
            if proxy.status == ProxyStatus::Closed {
                return proxy.close();
            }
            update.signal_queue = signal_queue;
            update.rx_starved = proxy.rx_starved;

            if wait_credit && proxy.status != ProxyStatus::WaitingCreditUpdate {
                proxy.status = ProxyStatus::WaitingCreditUpdate;
                let rx = MuxerRx::CreditRequest {
                    local_port: proxy.local_port,
                    peer_port: proxy.peer_port,
                    fwd_cnt: proxy.tx_cnt.0,
                };
                update.push_credit_req = Some(rx);
            }
        } else if proxy.status == ProxyStatus::Listening
            || proxy.status == ProxyStatus::WaitingOnAccept
        {
            let new_sock = unsafe {
                accept(
                    proxy.fd.as_raw_socket() as SOCKET,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if new_sock != INVALID_SOCKET {
                let mut mode: u32 = 1;
                unsafe {
                    ioctlsocket(new_sock, FIONBIO, &mut mode);
                }
                let new_fd = unsafe { OwnedSocket::from_raw_socket(new_sock as RawSocket) };
                update.new_proxy = Some((proxy.peer_port, new_fd, AF_UNIX, NewProxyType::Unix));
            } else {
                let e = unsafe { WSAGetLastError() };
                warn!("unix accept error: id={} err={e}", proxy.id);
            }
            update.signal_queue = true;
            return update;
        }
    }

    if evset.intersects(EventSet::OUT | EventSet::CONNECT)
        && proxy.status == ProxyStatus::Connecting
    {
        switch_to_connected(proxy);
        proxy.push_op_response();
        update.signal_queue = true;
    } else if !proxy.send_queue.is_empty() && evset.intersects(EventSet::OUT | EventSet::HANG_UP) {
        if let Err(error) = flush_pending(proxy) {
            return fail_write(proxy, error);
        }
        if proxy.send_queue.is_empty() && proxy.peer_shutdown & uapi::VSOCK_FLAGS_SHUTDOWN_SEND != 0
        {
            let _ret = unsafe { shutdown(proxy.fd.as_raw_socket() as SOCKET, SD_SEND) };
            if proxy.peer_shutdown == SHUTDOWN_MASK {
                return proxy.close();
            }
        }
    }

    update.polling = proxy.polling_change(previous);
    update
}

pub(crate) fn as_raw_fd(proxy: &super::UnixProxy) -> RawFd {
    proxy.fd.as_raw_socket() as RawFd
}

pub(crate) fn new_acceptor_proxy(
    id: u64,
    path: &Path,
    peer_port: u32,
) -> Result<super::UnixAcceptorProxy, ProxyError> {
    let sock = unsafe { socket(AF_UNIX as i32, SOCK_STREAM, 0) };
    if sock == INVALID_SOCKET {
        return Err(ProxyError::CreatingSocket(
            std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }),
        ));
    }

    let owned_sock = unsafe { OwnedSocket::from_raw_socket(sock as RawSocket) };
    let raw_sock = owned_sock.as_raw_socket() as SOCKET;

    let path_str = match path.to_str() {
        Some(s) => s,
        None => {
            warn!("unix acceptor proxy: invalid path");
            return Err(ProxyError::CreatingSocket(
                std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }),
            ));
        }
    };

    let (sa, sa_len) = unix_sockaddr(path_str);

    if unsafe { bind(raw_sock, &sa as *const _ as *const SOCKADDR, sa_len) } == SOCKET_ERROR {
        return Err(ProxyError::CreatingSocket(
            std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }),
        ));
    }

    if unsafe { listen(raw_sock, SOMAXCONN) } == SOCKET_ERROR {
        return Err(ProxyError::CreatingSocket(
            std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }),
        ));
    }

    Ok(super::UnixAcceptorProxy {
        id,
        fd: owned_sock,
        peer_port,
    })
}

pub(crate) fn process_acceptor_event(
    proxy: &mut super::UnixAcceptorProxy,
    evset: EventSet,
) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();
    if evset.contains(EventSet::HANG_UP) {
        update.polling = Some((
            proxy.id,
            proxy.fd.as_raw_socket() as RawFd,
            EventSet::empty(),
        ));
        update.signal_queue = true;
        update.remove_proxy = ProxyRemoval::Deferred;
        return update;
    }
    if evset.contains(EventSet::IN) {
        let new_sock = unsafe {
            accept(
                proxy.fd.as_raw_socket() as SOCKET,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if new_sock != INVALID_SOCKET {
            let mut mode: u32 = 1;
            if unsafe { ioctlsocket(new_sock, FIONBIO, &mut mode) } == SOCKET_ERROR {
                let e = unsafe { WSAGetLastError() };
                warn!("acceptor error switching to non-blocking: err={e}");
            }
            let new_sock = unsafe { OwnedSocket::from_raw_socket(new_sock as RawSocket) };
            update.new_proxy = Some((proxy.peer_port, new_sock, AF_UNIX, NewProxyType::Unix));
        }
        update.signal_queue = true;
    }
    update
}

pub(crate) fn as_raw_acceptor_fd(proxy: &super::UnixAcceptorProxy) -> RawFd {
    proxy.fd.as_raw_socket() as RawFd
}
