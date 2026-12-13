//! Internal entry types, TTL constants, and lock-free capacity accounting for `TtlStore`.

use std::{
    borrow::Borrow,
    hash::Hash,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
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
    pub(crate) purge_in_progress: AtomicBool,
}

impl<K: Eq + Hash, V> Inner<K, V> {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            map: DashMap::new(),
            len: AtomicUsize::new(0),
            max_entries,
            purge_in_progress: AtomicBool::new(false),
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

    pub(crate) fn contains_valid<Q>(&self, key: &Q) -> bool
    where K: Borrow<Q>, Q: Hash + Eq + ?Sized {
        let now = Instant::now();
        let mut expired = false;
        let present = self.map.get(key).is_some_and(|e| {
            if e.is_expired(now) { expired = true; false } else { true }
        });
        if expired && self.map.remove_if(key, |_, e| e.is_expired(now)).is_some() {
            self.len.fetch_sub(1, Ordering::AcqRel);
        }
        present
    }

    pub(crate) fn count_valid_matching(&self, pred: impl Fn(&V) -> bool) -> usize {
        let now = Instant::now();
        self.map.iter().filter(|e| !e.value().is_expired(now) && pred(&e.value().value)).count()
    }

    pub(crate) fn take_if_valid<Q>(&self, key: &Q) -> Option<V>
    where K: Borrow<Q>, Q: Hash + Eq + ?Sized {
        let now = Instant::now();
        let (_, entry) = self.map.remove(key)?;
        self.len.fetch_sub(1, Ordering::AcqRel);
        (!entry.is_expired(now)).then_some(entry.value)
    }

    pub(crate) fn purge_expired(&self) -> usize {
        if self.len.load(Ordering::Acquire) == 0 { return 0; }
        let now = Instant::now();
        let mut purged = 0_usize;
        self.map.retain(|_, entry| {
            let keep = !entry.is_expired(now);
            if !keep { purged += 1; }
            keep
        });
        if purged > 0 {
            let prev = self.len.fetch_sub(purged, Ordering::AcqRel);
            let rem = prev.saturating_sub(purged);
            if self.map.capacity() > rem.saturating_mul(4).max(1024) {
                self.map.shrink_to_fit();
            }
        }
        purged
    }

    pub(crate) fn valid_values(&self) -> Vec<V> where V: Clone {
        let now = Instant::now();
        self.map.iter().filter(|e| !e.value().is_expired(now)).map(|e| e.value().value.clone()).collect()
    }

    pub(crate) fn reserve_slot_or_purge(&self) -> bool {
        if self.max_entries == 0 { return false; }
        if self.try_reserve_slot() { return true; }
        if self.purge_in_progress.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            let _ = self.purge_expired();
            self.purge_in_progress.store(false, Ordering::Release);
        }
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
