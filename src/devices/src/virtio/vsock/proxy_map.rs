use std::collections::HashMap;
use std::sync::{Arc, LockResult, Mutex, MutexGuard, RwLock};

use super::proxy::Proxy;

pub(super) const RX_AVAILABLE_TOKEN: u64 = u64::MAX;

pub(super) type ProxyMap = Arc<RwLock<ProxyTable>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) struct ProxyKey {
    pub id: u64,
    pub token: u64,
}

pub(super) struct ProxyEntry {
    pub key: ProxyKey,
    proxy: Mutex<Box<dyn Proxy>>,
}

impl ProxyEntry {
    pub fn lock(&self) -> LockResult<MutexGuard<'_, Box<dyn Proxy>>> {
        self.proxy.lock()
    }
}

#[derive(Default)]
pub(super) struct ProxyTable {
    by_id: HashMap<u64, ProxyEntry>,
    by_token: HashMap<u64, u64>,
    next_token: u64,
}

impl ProxyTable {
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    #[cfg(all(test, unix))]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn get(&self, id: &u64) -> Option<&ProxyEntry> {
        self.by_id.get(id)
    }

    pub fn get_by_token(&self, token: u64) -> Option<&ProxyEntry> {
        self.get(self.by_token.get(&token)?)
    }

    pub fn get_instance(&self, key: ProxyKey) -> Option<&ProxyEntry> {
        self.get(&key.id).filter(|entry| entry.key == key)
    }

    pub fn contains_key(&self, id: &u64) -> bool {
        self.by_id.contains_key(id)
    }

    pub fn insert(&mut self, id: u64, proxy: Box<dyn Proxy>) -> ProxyKey {
        let token = self.next_token;
        // Never reuse a token: an event may still be queued after deregistration.
        // The last value is reserved for RX queue notifications.
        self.next_token = token.checked_add(1).expect("proxy tokens exhausted");
        let key = ProxyKey { id, token };
        let entry = ProxyEntry {
            key,
            proxy: Mutex::new(proxy),
        };
        if let Some(old) = self.by_id.insert(id, entry) {
            self.by_token.remove(&old.key.token);
        }
        self.by_token.insert(token, id);
        key
    }

    pub fn remove(&mut self, key: ProxyKey) {
        if self.get_instance(key).is_some() {
            self.by_token.remove(&key.token);
            self.by_id.remove(&key.id);
        }
    }
}
