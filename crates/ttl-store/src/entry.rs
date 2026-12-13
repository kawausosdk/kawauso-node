//! Internal entry types, TTL constants, and lock-free capacity accounting for `TtlStore`.

use std::{
    borrow::Borrow,
    hash::Hash,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use dashmap::DashMap;

/// Default TTL for single-use authentication challenge nonces (60 seconds).
pub const NONCE_TTL: Duration = Duration::from_secs(60);
/// Default TTL for cached swap quotes (5 minutes).
pub const QUOTE_TTL: Duration = Duration::from_secs(5 * 60);
/// Default TTL for authenticated webhook relay retry buffers (30 minutes).
pub const RELAY_BUFFER_TTL: Duration = Duration::from_secs(30 * 60);
/// Default hard cap on concurrent entries in RAM to prevent unbounded OOM growth.
pub const DEFAULT_MAX_ENTRIES: usize = 50_000;

#[derive(Debug, Clone)]
pub(crate) struct Entry<V> {
    pub(crate) value: V,
    pub(crate) expires_at: Instant,
}

impl<V> Entry<V> {
    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

#[derive(Debug)]
pub(crate) struct Inner<K, V>
where
    K: Eq + Hash,
{
    pub(crate) map: DashMap<K, Entry<V>>,
    pub(crate) len: AtomicUsize,
    pub(crate) max_entries: usize,
}

impl<K: Eq + Hash, V> Inner<K, V> {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            map: DashMap::new(),
            len: AtomicUsize::new(0),
            max_entries,
        }
    }

    pub(crate) fn get_if_valid<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
        V: Clone,
    {
        let now = Instant::now();
        let mut expired = false;
        let val = self.map.get(key).and_then(|e| {
            if e.is_expired(now) {
                expired = true;
                None
            } else {
                Some(e.value.clone())
            }
        });
        if expired && self.map.remove_if(key, |_, e| e.is_expired(now)).is_some() {
            self.len.fetch_sub(1, Ordering::AcqRel);
        }
        val
    }

    pub(crate) fn take_if_valid<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let now = Instant::now();
        let (_, entry) = self.map.remove(key)?;
        self.len.fetch_sub(1, Ordering::AcqRel);
        (!entry.is_expired(now)).then_some(entry.value)
    }

    pub(crate) fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut purged = 0_usize;
        self.map.retain(|_, entry| {
            let keep = !entry.is_expired(now);
            if !keep {
                purged += 1;
            }
            keep
        });
        if purged > 0 {
            self.len.fetch_sub(purged, Ordering::AcqRel);
        }
        purged
    }

    pub(crate) fn reserve_slot_or_purge(&self) -> bool {
        if self.max_entries == 0 {
            return false;
        }
        if self.try_reserve_slot() {
            return true;
        }
        let _ = self.purge_expired();
        self.try_reserve_slot()
    }

    fn try_reserve_slot(&self) -> bool {
        let mut cur = self.len.load(Ordering::Acquire);
        while cur < self.max_entries {
            match self
                .len
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }
}
