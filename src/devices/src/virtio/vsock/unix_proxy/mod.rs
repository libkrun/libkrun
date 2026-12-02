use std::collections::{HashMap, VecDeque};
use std::num::Wrapping;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::super::Queue as VirtQueue;
use super::defs;
use super::defs::uapi;
use super::muxer::{MuxerRx, push_packet};
use super::muxer_rxq::MuxerRxQ;
use super::packet::{TsiAcceptReq, TsiConnectReq, TsiListenReq, VsockPacket};

use super::proxy::{AsRawFd, OwnedFd, Proxy, ProxyError, ProxyStatus, ProxyUpdate, RawFd, RecvPkt};

#[cfg(windows)]
use utils::epoll::Epoll;
use utils::epoll::EventSet;
use vm_memory::GuestMemoryMmap;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as sys;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

// Fields are marked pub(crate) so the OS submodules can access them
pub struct UnixProxy {
    pub(crate) id: u64,
    pub(crate) cid: u64,
    pub(crate) fd: OwnedFd,
    pub status: ProxyStatus,
    pub(crate) mem: GuestMemoryMmap,
    pub(crate) queue: Arc<Mutex<VirtQueue>>,
    pub(crate) rxq: Arc<Mutex<MuxerRxQ>>,
    pub(crate) path: PathBuf,
    pub(crate) peer_port: u32,
    pub(crate) local_port: u32,
    pub(crate) peer_shutdown: u32,
    pub(crate) host_read_closed: bool,
    /// Guest data the host socket did not take yet. The guest can't send more than
    /// the credit we return as we write, so this stays below `CONN_TX_BUF_SIZE`;
    /// the connection is reset if a guest ignoring its credit overflows it.
    pub(crate) pending_tx: VecDeque<u8>,
    /// The guest shut down its send side while `pending_tx` still had data.
    /// Only the unix side buffers writes for the host.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub(crate) shutdown_write_pending: bool,
    /// The guest shut down both sides while `pending_tx` still had data: the
    /// connection closes once that data is written.
    pub(crate) close_after_flush: bool,
    pub(crate) peer_fwd_cnt: Wrapping<u32>,
    pub(crate) peer_buf_alloc: u32,
    pub(crate) tx_cnt: Wrapping<u32>,
    pub(crate) last_tx_cnt_sent: Wrapping<u32>,
    pub(crate) push_cnt: Wrapping<u32>,
    pub(crate) rx_cnt: Wrapping<u32>,
    rx_starved: bool,
}

impl UnixProxy {
    fn event_interest(&self) -> EventSet {
        let mut events = EventSet::empty();
        if self.status == ProxyStatus::Connected && !self.host_read_closed && !self.rx_starved {
            events |= EventSet::IN;
        }
        if !self.pending_tx.is_empty() {
            events |= EventSet::OUT;
        }
        events
    }

    /// Resets the guest side and lets the muxer remove this connection.
    pub(crate) fn close(&mut self) -> ProxyUpdate {
        self.push_reset();
        let mut update = self.release();
        update.polling = Some((self.id, self.as_raw_fd(), EventSet::empty()));
        update.signal_queue = true;
        update
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u64,
        cid: u64,
        local_port: u32,
        mem: GuestMemoryMmap,
        queue: Arc<Mutex<VirtQueue>>,
        rxq: Arc<Mutex<MuxerRxQ>>,
        path: PathBuf,
    ) -> Result<Self, ProxyError> {
        let fd = sys::create_socket(id)?;
        Ok(UnixProxy {
            id,
            cid,
            fd,
            status: ProxyStatus::Idle,
            mem,
            queue,
            rxq,
            path,
            peer_port: 0,
            local_port,
            peer_shutdown: 0,
            host_read_closed: false,
            pending_tx: VecDeque::new(),
            shutdown_write_pending: false,
            close_after_flush: false,
            peer_fwd_cnt: Wrapping(0),
            peer_buf_alloc: 0,
            tx_cnt: Wrapping(0),
            last_tx_cnt_sent: Wrapping(0),
            push_cnt: Wrapping(0),
            rx_cnt: Wrapping(0),
            rx_starved: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_reverse(
        id: u64,
        cid: u64,
        local_port: u32,
        peer_port: u32,
        fd: OwnedFd,
        mem: GuestMemoryMmap,
        queue: Arc<Mutex<VirtQueue>>,
        rxq: Arc<Mutex<MuxerRxQ>>,
    ) -> Self {
        debug!("new_reverse: id={id} local_port={local_port} peer_port={peer_port}");
        UnixProxy {
            id,
            cid,
            local_port,
            peer_port,
            peer_shutdown: 0,
            host_read_closed: false,
            pending_tx: VecDeque::new(),
            shutdown_write_pending: false,
            close_after_flush: false,
            fd,
            status: ProxyStatus::ReverseInit,
            mem,
            queue,
            rxq,
            rx_cnt: Wrapping(0),
            rx_starved: false,
            tx_cnt: Wrapping(0),
            last_tx_cnt_sent: Wrapping(0),
            peer_buf_alloc: 0,
            peer_fwd_cnt: Wrapping(0),
            push_cnt: Wrapping(0),
            path: Default::default(),
        }
    }

    pub(crate) fn push_reset(&self) {
        debug!(
            "push_reset: id: {}, peer_port: {}, local_port: {}",
            self.id, self.peer_port, self.local_port
        );

        let rx = MuxerRx::Reset {
            local_port: self.local_port,
            peer_port: self.peer_port,
        };

        push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);
    }

    pub(crate) fn push_op_response(&self) {
        let rx = MuxerRx::OpResponse {
            local_port: self.local_port,
            peer_port: self.peer_port,
        };
        push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);
    }

    pub(crate) fn connect_mapped(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        self.peer_buf_alloc = pkt.buf_alloc();
        self.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());
        self.local_port = pkt.dst_port();
        self.peer_port = pkt.src_port();
        sys::do_connect(self)
    }

    pub(crate) fn peer_avail_credit(&self) -> usize {
        (Wrapping(self.peer_buf_alloc) - (self.rx_cnt - self.peer_fwd_cnt)).0 as usize
    }

    pub fn recv_pkt(&mut self) -> (bool, bool) {
        let mut have_used = false;
        let mut wait_credit = false;
        let mut queue = self.queue.lock().unwrap();

        while !self.host_read_closed {
            let Some(head) = queue.pop(&self.mem) else {
                self.rx_starved = true;
                break;
            };
            // A head that cannot hold a packet is returned to the guest empty
            // instead of being parked at the queue head, where a readable host
            // socket would trip the event loop forever.
            let mut bad_buffer = false;
            let len = match VsockPacket::from_rx_virtq_head(&head) {
                Ok(mut pkt) => match sys::recv_to_pkt(self, &mut pkt) {
                    Ok(RecvPkt::WaitForCredit) => {
                        wait_credit = true;
                        0
                    }
                    Ok(RecvPkt::Read(cnt)) => {
                        self.rx_cnt += Wrapping(cnt as u32);
                        self.init_data_pkt(&mut pkt);
                        pkt.set_len(cnt as u32);
                        pkt.finish_rx().unwrap_or(0) as usize
                    }
                    // The host side stopped writing, but it may still read the
                    // guest's reply: send a send-only shutdown, ordered after
                    // the data already pushed, instead of a reset.
                    Ok(RecvPkt::Close) => {
                        self.host_read_closed = true;
                        self.init_data_pkt(&mut pkt);
                        pkt.set_op(uapi::VSOCK_OP_SHUTDOWN)
                            .set_flags(uapi::VSOCK_FLAGS_SHUTDOWN_SEND)
                            .set_len(0);
                        pkt.finish_rx().unwrap_or(0) as usize
                    }
                    Ok(RecvPkt::Error) => 0,
                    Err(e) => {
                        debug!("recv_pkt: socket error: {e}");
                        self.status = ProxyStatus::Closed;
                        0
                    }
                    Ok(RecvPkt::BadBuffer) => {
                        bad_buffer = true;
                        0
                    }
                },
                Err(e) => {
                    debug!("recv_pkt: RX queue error: {e:?}");
                    bad_buffer = true;
                    0
                }
            };

            if bad_buffer {
                wait_credit = true;
                have_used = true;
                if let Err(e) = queue.add_used(&self.mem, head.index, 0) {
                    error!("failed to add used elements to the queue: {e:?}");
                }
                continue;
            }

            if len == 0 {
                queue.undo_pop();
                break;
            } else {
                have_used = true;
                self.push_cnt += Wrapping(len as u32);
                debug!(
                    "recv_pkt: pushing packet with {} bytes, push_cnt={}",
                    len, self.push_cnt
                );
                if let Err(e) = queue.add_used(&self.mem, head.index, len as u32) {
                    error!("failed to add used elements to the queue: {e:?}");
                }
            }
        }

        debug!("recv_pkt: have_used={have_used}");
        (have_used, wait_credit)
    }

    pub(crate) fn init_data_pkt(&self, pkt: &mut VsockPacket) {
        debug!(
            "init_data_pkt: id={}, local_port={}, peer_port={}",
            self.id, self.local_port, self.peer_port
        );

        pkt.set_op(uapi::VSOCK_OP_RW)
            .set_src_cid(uapi::VSOCK_HOST_CID)
            .set_dst_cid(self.cid)
            .set_src_port(self.local_port)
            .set_dst_port(self.peer_port)
            .set_type(uapi::VSOCK_TYPE_STREAM)
            .set_buf_alloc(defs::CONN_TX_BUF_SIZE as u32)
            .set_fwd_cnt(self.tx_cnt.0);
    }
}

impl Proxy for UnixProxy {
    fn id(&self) -> u64 {
        self.id
    }

    fn status(&self) -> ProxyStatus {
        self.status
    }

    fn connect(
        &mut self,
        pkt: &VsockPacket,
        _req: TsiConnectReq,
        #[cfg(windows)] _epoll: &Epoll,
    ) -> ProxyUpdate {
        self.connect_mapped(pkt)
    }

    fn confirm_connect(&mut self, pkt: &VsockPacket) -> Option<ProxyUpdate> {
        sys::confirm_connect(self, pkt)
    }

    fn getname(&mut self, _pkt: &VsockPacket, _peer: bool) {
        todo!();
    }

    fn sendmsg(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        sys::sendmsg(self, pkt)
    }

    fn listen(
        &mut self,
        _pkt: &VsockPacket,
        _req: TsiListenReq,
        _host_port_map: &Option<HashMap<u16, u16>>,
    ) -> ProxyUpdate {
        todo!();
    }

    fn accept(&mut self, _req: TsiAcceptReq) -> ProxyUpdate {
        todo!();
    }

    fn update_peer_credit(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        self.peer_buf_alloc = pkt.buf_alloc();
        self.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

        if self.host_read_closed
            || self.status != ProxyStatus::WaitingCreditUpdate
            || self.peer_avail_credit() == 0
        {
            return ProxyUpdate::default();
        }

        self.status = ProxyStatus::Connected;
        ProxyUpdate {
            polling: Some((self.id, self.as_raw_fd(), self.event_interest())),
            ..Default::default()
        }
    }

    fn push_op_request(&self) -> bool {
        sys::push_op_request(self)
    }

    fn process_op_response(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        sys::process_op_response(self, pkt)
    }

    fn enqueue_accept(&mut self) {
        todo!();
    }

    fn shutdown(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        const SHUTDOWN_MASK: u32 = uapi::VSOCK_FLAGS_SHUTDOWN_RCV | uapi::VSOCK_FLAGS_SHUTDOWN_SEND;

        let shutdown = pkt.flags() & SHUTDOWN_MASK;
        if shutdown == 0 || self.peer_shutdown == SHUTDOWN_MASK {
            return ProxyUpdate::default();
        }

        self.peer_shutdown |= shutdown;
        sys::do_shutdown(self, pkt);

        if self.peer_shutdown != SHUTDOWN_MASK {
            return ProxyUpdate::default();
        }

        self.status = ProxyStatus::Closed;
        if !self.pending_tx.is_empty() {
            // Data the guest already sent still has to reach the host.
            self.close_after_flush = true;
            return ProxyUpdate {
                polling: Some((self.id, self.as_raw_fd(), EventSet::OUT)),
                ..Default::default()
            };
        }
        self.close()
    }

    fn release(&mut self) -> ProxyUpdate {
        sys::release(self)
    }

    fn process_event(&mut self, evset: EventSet) -> ProxyUpdate {
        sys::process_event(self, evset)
    }

    fn resume_rx(&mut self) -> Option<(u64, RawFd, EventSet)> {
        let was_starved = self.rx_starved;
        self.rx_starved = false;
        (was_starved && self.status == ProxyStatus::Connected)
            .then(|| (self.id, self.as_raw_fd(), self.event_interest()))
    }
}

impl AsRawFd for UnixProxy {
    fn as_raw_fd(&self) -> RawFd {
        sys::as_raw_fd(self)
    }
}

pub struct UnixAcceptorProxy {
    id: u64,
    fd: OwnedFd,
    peer_port: u32,
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
}

impl UnixAcceptorProxy {
    pub fn new(id: u64, path: &Path, peer_port: u32) -> Result<Self, ProxyError> {
        sys::new_acceptor_proxy(id, path, peer_port)
    }
}

impl Proxy for UnixAcceptorProxy {
    fn id(&self) -> u64 {
        self.id
    }
    fn status(&self) -> ProxyStatus {
        ProxyStatus::WaitingOnAccept
    }
    fn connect(
        &mut self,
        _: &VsockPacket,
        _: TsiConnectReq,
        #[cfg(windows)] _: &Epoll,
    ) -> ProxyUpdate {
        unreachable!()
    }
    fn getname(&mut self, _: &VsockPacket, _: bool) {
        unreachable!()
    }
    fn sendmsg(&mut self, _: &VsockPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn listen(
        &mut self,
        _: &VsockPacket,
        _: TsiListenReq,
        _: &Option<HashMap<u16, u16>>,
    ) -> ProxyUpdate {
        unreachable!()
    }
    fn accept(&mut self, _: TsiAcceptReq) -> ProxyUpdate {
        unreachable!()
    }
    fn update_peer_credit(&mut self, _: &VsockPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn process_op_response(&mut self, _: &VsockPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn release(&mut self) -> ProxyUpdate {
        unreachable!()
    }
    fn process_event(&mut self, evset: EventSet) -> ProxyUpdate {
        sys::process_acceptor_event(self, evset)
    }
}

impl AsRawFd for UnixAcceptorProxy {
    fn as_raw_fd(&self) -> RawFd {
        sys::as_raw_acceptor_fd(self)
    }
}
