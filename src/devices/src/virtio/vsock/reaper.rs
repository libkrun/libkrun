use std::collections::HashMap;
use std::thread;
use std::time::{Duration, Instant};

use super::proxy_map::{ProxyKey, ProxyMap};
use crossbeam_channel::Receiver;

const TIMEOUT: Duration = Duration::new(5, 0);

pub struct ReaperThread {
    receiver: Receiver<ProxyKey>,
    proxy_map: ProxyMap,
    released_map: HashMap<ProxyKey, Instant>,
}

impl ReaperThread {
    pub(super) fn new(receiver: Receiver<ProxyKey>, proxy_map: ProxyMap) -> Self {
        Self {
            receiver,
            proxy_map,
            released_map: HashMap::new(),
        }
    }

    fn check_expiration(&mut self) -> Duration {
        let mut highest_elapsed = Duration::ZERO;
        let mut expired = Vec::new();
        let now = Instant::now();

        for (key, exptime) in self.released_map.iter() {
            let elapsed = now.duration_since(*exptime);
            if elapsed >= TIMEOUT {
                expired.push(*key);
            } else if elapsed > highest_elapsed {
                highest_elapsed = elapsed;
            }
        }

        if !expired.is_empty() {
            let mut pmap = self.proxy_map.write().unwrap();
            for key in expired {
                debug!("reaping proxy: {key:?}");
                pmap.remove(key);
                self.released_map.remove(&key);
            }
            debug!("remainig proxies: {}", pmap.len());
        }

        let mut timeout = Duration::MAX;
        if highest_elapsed > Duration::ZERO {
            timeout = TIMEOUT - highest_elapsed;
            assert!(timeout > Duration::ZERO);
        }
        timeout
    }

    fn work(&mut self) {
        loop {
            let timeout = self.check_expiration();
            if let Ok(key) = self.receiver.recv_timeout(timeout) {
                self.released_map.insert(key, Instant::now());
            }
        }
    }

    pub fn run(mut self) {
        thread::Builder::new()
            .name("vsock reaper".into())
            .spawn(move || self.work())
            .unwrap();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex, RwLock};

    use crossbeam_channel::unbounded;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    use super::*;
    use crate::virtio::Queue;
    use crate::virtio::vsock::muxer_rxq::MuxerRxQ;
    use crate::virtio::vsock::proxy_map::ProxyTable;
    use crate::virtio::vsock::unix_proxy::UnixProxy;

    #[test]
    fn expired_release_skips_the_replacement() {
        let proxies = Arc::new(RwLock::new(ProxyTable::default()));
        let (_sender, receiver) = unbounded();
        let mut reaper = ReaperThread::new(receiver, proxies.clone());
        let id = (2345u64 << 32) | 1234;
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x3000)]).unwrap();
        let queue = Arc::new(Mutex::new(Queue::new(256)));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
        let insert = || {
            let (socket, peer) = UnixStream::pair().unwrap();
            let proxy = UnixProxy::new_reverse(
                id,
                3,
                1234,
                2345,
                socket.into(),
                mem.clone(),
                queue.clone(),
                rxq.clone(),
            );
            let key = proxies.write().unwrap().insert(id, Box::new(proxy));
            (key, peer)
        };
        let (old, _old_peer) = insert();
        reaper.released_map.insert(old, Instant::now() - TIMEOUT);
        proxies.write().unwrap().remove(old);
        let (new, _new_peer) = insert();

        reaper.check_expiration();
        assert_eq!(proxies.read().unwrap().get(&id).unwrap().key, new);
        assert!(reaper.released_map.is_empty());

        reaper.released_map.insert(new, Instant::now() - TIMEOUT);
        reaper.check_expiration();
        assert!(proxies.read().unwrap().is_empty());
    }
}
