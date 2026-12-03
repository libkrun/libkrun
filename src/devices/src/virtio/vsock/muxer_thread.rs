use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
#[cfg(windows)]
use utils::windows::{AsRawFd, RawFd};

use super::super::Queue as VirtQueue;
use super::muxer::{MuxerRx, push_packet};
use super::muxer_rxq::{MuxerRxQ, rx_to_pkt};
use super::packet::VsockPacket;
use super::proxy::{NewProxyType, Proxy, ProxyRemoval, ProxyUpdate};
use super::proxy_map::{ProxyKey, ProxyMap, RX_AVAILABLE_TOKEN};
use super::tsi_stream::TsiStreamProxy;

use crate::virtio::InterruptTransport;
use crate::virtio::vsock::defs;
use crate::virtio::vsock::unix_proxy::{UnixAcceptorProxy, UnixProxy};
use crossbeam_channel::Sender;
use rand::{RngExt, rng, rngs::ThreadRng};
use utils::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use utils::eventfd::EventFd;
use vm_memory::GuestMemoryMmap;

pub struct MuxerThread {
    cid: u64,
    pub epoll: Epoll,
    rxq: Arc<Mutex<MuxerRxQ>>,
    proxy_map: ProxyMap,
    mem: GuestMemoryMmap,
    queue: Arc<Mutex<VirtQueue>>,
    interrupt: InterruptTransport,
    reaper_sender: Sender<ProxyKey>,
    unix_ipc_port_map: HashMap<u32, (PathBuf, bool)>,
    rx_available_evt: EventFd,
    starved: Mutex<HashSet<u64>>,
}

/// Draws a local port for a reverse proxy until its id is free: inserting
/// over an existing entry would drop the live proxy along with its
/// connection. Filling the id space would need billions of live proxies,
/// so the loop is effectively single-pass. The fixed TSI ports live below
/// 1024 and cannot be drawn.
fn draw_reverse_port(rng: &mut ThreadRng, occupied: impl Fn(u32) -> bool) -> u32 {
    loop {
        let candidate: u32 = rng.random_range(1024..u32::MAX);
        if !occupied(candidate) {
            return candidate;
        }
    }
}

impl MuxerThread {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        cid: u64,
        epoll: Epoll,
        rxq: Arc<Mutex<MuxerRxQ>>,
        proxy_map: ProxyMap,
        mem: GuestMemoryMmap,
        queue: Arc<Mutex<VirtQueue>>,
        interrupt: InterruptTransport,
        reaper_sender: Sender<ProxyKey>,
        unix_ipc_port_map: HashMap<u32, (PathBuf, bool)>,
        rx_available_evt: EventFd,
    ) -> Self {
        MuxerThread {
            cid,
            epoll,
            rxq,
            proxy_map,
            mem,
            queue,
            interrupt,
            reaper_sender,
            unix_ipc_port_map,
            rx_available_evt,
            starved: Mutex::new(HashSet::new()),
        }
    }

    pub fn run(self) {
        thread::Builder::new()
            .name("vsock muxer".into())
            .spawn(|| self.work())
            .unwrap();
    }

    fn drain_rxq(&self) -> bool {
        let mut queue = self.queue.lock().unwrap();
        let mut rxq = self.rxq.lock().unwrap();
        let mut drained = false;

        while !rxq.is_empty() {
            let Some(head) = queue.pop(&self.mem) else {
                break;
            };
            let used_len = if let Ok(mut pkt) = VsockPacket::from_rx_virtq_head(&head) {
                rx_to_pkt(self.cid, rxq.pop().unwrap(), &mut pkt);
                pkt.finish_rx().unwrap_or(0)
            } else {
                0
            };
            match queue.add_used(&self.mem, head.index, used_len) {
                Ok(()) => drained = true,
                Err(e) => error!("failed to add used elements to the queue: {e:?}"),
            }
        }

        drained
    }

    fn send_credit_request(&self, credit_rx: MuxerRx) {
        debug!("send_credit_request");
        push_packet(self.cid, credit_rx, &self.rxq, &self.queue, &self.mem);
    }

    fn update_polling(&self, key: ProxyKey, fd: RawFd, evset: EventSet) {
        debug!("update_polling key={key:?} fd={fd:?} evset={evset:?}");
        #[cfg(unix)]
        {
            let _ = self
                .epoll
                .ctl(ControlOperation::Delete, fd, &EpollEvent::default());
            if !evset.is_empty() {
                let _ = self.epoll.ctl(
                    ControlOperation::Add,
                    fd,
                    &EpollEvent::new(evset, key.token),
                );
            }
        }
        #[cfg(windows)]
        {
            let sock = fd as windows_sys::Win32::Networking::WinSock::SOCKET;
            let _ = self
                .epoll
                .ctl_socket(ControlOperation::Delete, sock, &EpollEvent::default());
            if !evset.is_empty() {
                let _ = self.epoll.ctl_socket(
                    ControlOperation::Add,
                    sock,
                    &EpollEvent::new(evset, key.token),
                );
            }
        }
    }

    fn process_proxy_update(&self, key: ProxyKey, update: ProxyUpdate, thread_rng: &mut ThreadRng) {
        if update.rx_starved {
            self.starved.lock().unwrap().insert(key.token);
        }

        match update.remove_proxy {
            ProxyRemoval::Keep => {}
            ProxyRemoval::Immediate => {
                warn!("immediately removing proxy: {key:?}");
                self.proxy_map.write().unwrap().remove(key);
                self.starved.lock().unwrap().remove(&key.token);
            }
            ProxyRemoval::Deferred => {
                warn!("deferring proxy removal: {key:?}");
                if self.reaper_sender.send(key).is_err() {
                    self.proxy_map.write().unwrap().remove(key);
                    self.starved.lock().unwrap().remove(&key.token);
                }
            }
        }

        let mut should_signal = update.signal_queue;

        if let Some((peer_port, accept_fd, family, proxy_type)) = update.new_proxy {
            let mut proxies = self.proxy_map.write().unwrap();
            if proxies.get_by_token(key.token).is_none() {
                return;
            }
            let local_port = draw_reverse_port(thread_rng, |candidate| {
                proxies.contains_key(&(((peer_port as u64) << 32) | u64::from(candidate)))
            });
            let new_id = ((peer_port as u64) << 32) | u64::from(local_port);
            let new_proxy: Box<dyn Proxy> = match proxy_type {
                NewProxyType::Tcp => Box::new(TsiStreamProxy::new_reverse(
                    new_id,
                    self.cid,
                    key,
                    family,
                    local_port,
                    peer_port,
                    accept_fd,
                    self.mem.clone(),
                    self.queue.clone(),
                    self.rxq.clone(),
                )),
                NewProxyType::Unix => Box::new(UnixProxy::new_reverse(
                    new_id,
                    self.cid,
                    local_port,
                    peer_port,
                    accept_fd,
                    self.mem.clone(),
                    self.queue.clone(),
                    self.rxq.clone(),
                )),
            };
            let new_key = proxies.insert(new_id, new_proxy);
            let announced = proxies
                .get(&new_id)
                .is_some_and(|proxy| proxy.lock().unwrap().push_op_request());
            if !announced {
                // Without the request the guest can never learn of the
                // connection, so nothing would release the proxy or its
                // descriptor; close the accepted socket instead of holding
                // it until teardown.
                proxies.remove(new_key);
                warn!("dropping accepted connection {new_id}: guest RX queue is full");
            } else {
                should_signal = true;
            }
        }

        if should_signal {
            debug!("signal IRQ");
            self.interrupt.signal_used_queue();
        }
    }

    fn create_listening_ipc_sockets(&self) {
        for (port, (path, do_listen)) in &self.unix_ipc_port_map {
            if !do_listen {
                continue;
            }
            let id = ((*port as u64) << 32) | (defs::TSI_PROXY_PORT as u64);
            let proxy = match UnixAcceptorProxy::new(id, path, *port) {
                Ok(proxy) => proxy,
                Err(e) => {
                    warn!("Failed to create listening proxy at {path:?}: {e:?}");
                    continue;
                }
            };
            let fd = proxy.as_raw_fd();
            let mut proxies = self.proxy_map.write().unwrap();
            let key = proxies.insert(id, Box::new(proxy));
            self.update_polling(key, fd, EventSet::IN);
        }
    }

    pub(super) fn resume_starved_proxies(&self) {
        let starved: Vec<u64> = self.starved.lock().unwrap().drain().collect();
        let proxies = self.proxy_map.read().unwrap();
        for token in starved {
            let Some(entry) = proxies.get_by_token(token) else {
                continue;
            };
            let mut proxy = entry.lock().unwrap();
            if let Some((_, fd, events)) = proxy.resume_rx() {
                self.update_polling(entry.key, fd, events);
            }
        }
    }

    pub(super) fn process_socket_event(&self, event: &EpollEvent, thread_rng: &mut ThreadRng) {
        let (key, update) = {
            let proxies = self.proxy_map.read().unwrap();
            let Some(entry) = proxies.get_by_token(event.data()) else {
                return;
            };
            let mut proxy = entry.lock().unwrap();
            #[cfg(unix)]
            let mut update = proxy.process_event(event.event_set());
            #[cfg(windows)]
            let mut update = proxy.process_windows_event(event);
            if let Some(credit_rx) = update.push_credit_req.take() {
                self.send_credit_request(credit_rx);
            }
            // Apply the polling decision before a credit update can rearm the socket.
            if let Some((_, fd, events)) = update.polling.take() {
                self.update_polling(entry.key, fd, events);
            }
            (entry.key, update)
        };
        self.process_proxy_update(key, update, thread_rng);
    }

    fn work(mut self) {
        let mut thread_rng = rng();
        self.create_listening_ipc_sockets();
        if let Err(e) = self.epoll.ctl(
            ControlOperation::Add,
            self.rx_available_evt.as_raw_fd(),
            &EpollEvent::new(EventSet::IN, RX_AVAILABLE_TOKEN),
        ) {
            error!("failed to register the rx-available event: {e:?}");
        }
        let mut epoll_events = vec![EpollEvent::new(EventSet::empty(), 0); 32];
        loop {
            if self.drain_rxq() {
                self.interrupt.signal_used_queue();
            }

            match self
                .epoll
                .wait(epoll_events.len(), -1, epoll_events.as_mut_slice())
            {
                Ok(ev_cnt) => {
                    for ev in &epoll_events[0..ev_cnt] {
                        debug!("Event: ev.data={} ev.fd={:?}", ev.data(), ev.fd());
                        if ev.data() == RX_AVAILABLE_TOKEN {
                            let _ = self.rx_available_evt.read();
                            self.resume_starved_proxies();
                        } else {
                            self.process_socket_event(ev, &mut thread_rng);
                        }
                    }
                }
                Err(e) => {
                    debug!("failed to consume muxer epoll event: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_port_draw_retries_past_occupied_ids() {
        let mut rng = rng();
        let port = draw_reverse_port(&mut rng, |candidate| candidate < 3_000_000_000);
        assert!(port >= 3_000_000_000);

        let port = draw_reverse_port(&mut rng, |_| false);
        assert!((1024..u32::MAX).contains(&port));
    }

    #[cfg(unix)]
    mod reverse_proxy_announcement {
        use std::io::Read;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::sync::RwLock;

        use crossbeam_channel::unbounded;
        use nix::sys::socket::AddressFamily;
        use vm_memory::GuestAddress;

        use super::super::*;
        use crate::Error;
        use crate::virtio::device::{InterruptHandler, InterruptType};
        use crate::virtio::vsock::proxy_map::ProxyTable;

        struct NoopInterrupt;

        impl InterruptHandler for NoopInterrupt {
            fn try_signal(&self, _interrupt: InterruptType) -> Result<(), Error> {
                Ok(())
            }
        }

        fn muxer_thread(rxq: Arc<Mutex<MuxerRxQ>>, proxies: ProxyMap) -> MuxerThread {
            let (reaper_sender, _) = unbounded();
            MuxerThread::new(
                3,
                Epoll::new().unwrap(),
                rxq,
                proxies,
                GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x3000)]).unwrap(),
                Arc::new(Mutex::new(VirtQueue::new(256))),
                InterruptTransport::from_handler(Arc::new(NoopInterrupt)),
                reaper_sender,
                HashMap::new(),
                EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
            )
        }

        fn accept_update(fd: OwnedFd) -> ProxyUpdate {
            ProxyUpdate {
                new_proxy: Some((5000, fd, AddressFamily::Unix, NewProxyType::Unix)),
                ..Default::default()
            }
        }

        fn insert_proxy(thread: &MuxerThread, id: u64) -> (ProxyKey, UnixStream) {
            let (socket, peer) = UnixStream::pair().unwrap();
            let proxy = UnixProxy::new_reverse(
                id,
                thread.cid,
                id as u32,
                (id >> 32) as u32,
                socket.into(),
                thread.mem.clone(),
                thread.queue.clone(),
                thread.rxq.clone(),
            );
            let key = thread
                .proxy_map
                .write()
                .unwrap()
                .insert(id, Box::new(proxy));
            (key, peer)
        }

        #[test]
        fn undeliverable_op_request_tears_down_the_reverse_proxy() {
            // No guest RX buffers and a full rxq leave no way to deliver or
            // queue the announcement.
            let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
            for _ in 0..defs::MUXER_RXQ_SIZE {
                assert!(rxq.lock().unwrap().push(MuxerRx::Reset {
                    local_port: 1,
                    peer_port: 2
                }));
            }
            let proxies = Arc::new(RwLock::new(ProxyTable::default()));
            let thread = muxer_thread(rxq.clone(), proxies.clone());
            let (parent, _parent_peer) = insert_proxy(&thread, 1);
            let (accepted, mut peer) = UnixStream::pair().unwrap();
            thread.process_proxy_update(parent, accept_update(accepted.into()), &mut rng());

            assert_eq!(proxies.read().unwrap().len(), 1);
            // Dropping the proxy closed the accepted socket.
            peer.set_nonblocking(true).unwrap();
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);

            // With room to queue, the connection is announced and kept.
            let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
            let proxies = Arc::new(RwLock::new(ProxyTable::default()));
            let thread = muxer_thread(rxq.clone(), proxies.clone());
            let (parent, _parent_peer) = insert_proxy(&thread, 1);
            let (accepted, mut peer) = UnixStream::pair().unwrap();
            thread.process_proxy_update(parent, accept_update(accepted.into()), &mut rng());

            assert_eq!(proxies.read().unwrap().len(), 2);
            assert!(matches!(
                rxq.lock().unwrap().pop(),
                Some(MuxerRx::OpRequest { .. })
            ));
            peer.set_nonblocking(true).unwrap();
            assert_eq!(
                peer.read(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }

        #[test]
        fn stale_removal_and_socket_event_skip_the_replacement() {
            let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
            let proxies = Arc::new(RwLock::new(ProxyTable::default()));
            let thread = muxer_thread(rxq.clone(), proxies.clone());
            let (old, _old_peer) = insert_proxy(&thread, 1);
            proxies.write().unwrap().remove(old);
            let (new, _new_peer) = insert_proxy(&thread, old.id);

            let event = EpollEvent::new(EventSet::HANG_UP, old.token);
            thread.process_socket_event(&event, &mut rng());
            thread.process_proxy_update(
                old,
                ProxyUpdate {
                    remove_proxy: ProxyRemoval::Immediate,
                    ..Default::default()
                },
                &mut rng(),
            );
            assert_eq!(proxies.read().unwrap().get(&new.id).unwrap().key, new);
            assert!(rxq.lock().unwrap().is_empty());

            let event = EpollEvent::new(EventSet::HANG_UP, new.token);
            thread.process_socket_event(&event, &mut rng());
            assert!(proxies.read().unwrap().is_empty());
            assert!(matches!(
                rxq.lock().unwrap().pop(),
                Some(MuxerRx::Reset { .. })
            ));
        }
    }
}
