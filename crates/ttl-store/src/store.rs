//! RAM-only bounded concurrent TTL store backed by `dashmap::DashMap`.

use std::borrow::Borrow;
use std::hash::Hash;
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant};

use dashmap::mapref::entry::Entry as MapEntry;

pub use crate::entry::{DEFAULT_MAX_ENTRIES, NONCE_TTL, QUOTE_TTL, RELAY_BUFFER_TTL};
use crate::entry::{Entry, Inner};

/// Outcome of an atomic insert-if-absent operation on [`TtlStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertIfAbsentOutcome {
    /// Entry was inserted (either previously absent or expired).
    Inserted,
    /// An unexpired entry already exists for this key.
    AlreadyPresent,
    /// Store is at hard capacity even after purging expired entries.
    CapacityFull,
}

/// Strictly in-memory bounded concurrent key-value store with per-entry TTL expiration.
#[derive(Debug)]
pub struct TtlStore<K, V>
where
    K: Eq + Hash,
{
    pub(crate) inner: Arc<Inner<K, V>>,
}

impl<K: Eq + Hash, V> Clone for TtlStore<K, V> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K: Eq + Hash, V> Default for TtlStore<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + Hash, V> TtlStore<K, V> {
    /// Create an empty RAM-only `TtlStore` bounded to [`DEFAULT_MAX_ENTRIES`].
    pub fn new() -> Self {
        Self::with_max_entries(DEFAULT_MAX_ENTRIES)
    }

    /// Create an empty RAM-only `TtlStore` with an explicit hard `max_entries` cap.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            inner: Arc::new(Inner::new(max_entries)),
        }
    }

    /// Insert or overwrite `key` with `value` expiring after `ttl` (drops if full after purge).
    pub fn insert_with_ttl(&self, key: K, value: V, ttl: Duration) {
        let _ = self.try_insert_with_ttl(key, value, ttl);
    }

    /// Insert or overwrite `key`, returning `false` if full even after purging expired entries.
    pub fn try_insert_with_ttl(&self, key: K, value: V, ttl: Duration) -> bool {
        let now = Instant::now();
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        if !self.inner.reserve_slot_or_purge() {
            if let Some(mut existing) = self.inner.map.get_mut(&key) {
                existing.value = value;
                existing.expires_at = expires_at;
                return true;
            }
            return false;
        }
        match self.inner.map.entry(key) {
            MapEntry::Occupied(mut occ) => {
                occ.insert(Entry { value, expires_at });
                self.inner.len.fetch_sub(1, Ordering::AcqRel);
            }
            MapEntry::Vacant(vac) => {
                vac.insert(Entry { value, expires_at });
            }
        }
        true
    }

    /// Atomically insert `key` only if absent or expired, returning a tri-state outcome.
    pub fn try_insert_if_absent_with_ttl(&self, key: K, value: V, ttl: Duration) -> InsertIfAbsentOutcome {
        let now = Instant::now();
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        if !self.inner.reserve_slot_or_purge() {
            if let Some(existing) = self.inner.map.get(&key) && !existing.is_expired(now) {
                return InsertIfAbsentOutcome::AlreadyPresent;
            }
            return InsertIfAbsentOutcome::CapacityFull;
        }
        match self.inner.map.entry(key) {
            MapEntry::Occupied(mut occ) => {
                let expired = occ.get().is_expired(now);
                if expired { occ.insert(Entry { value, expires_at }); }
                self.inner.len.fetch_sub(1, Ordering::AcqRel);
                if expired { InsertIfAbsentOutcome::Inserted } else { InsertIfAbsentOutcome::AlreadyPresent }
            }
            MapEntry::Vacant(vac) => {
                vac.insert(Entry { value, expires_at });
                InsertIfAbsentOutcome::Inserted
            }
        }
    }

    /// Atomically insert `key` only if absent or expired, preventing TOCTOU double-redemptions.
    /// Returns `false` if an unexpired entry exists or if capacity is full after purging.
    pub fn insert_if_absent_with_ttl(&self, key: K, value: V, ttl: Duration) -> bool {
        self.try_insert_if_absent_with_ttl(key, value, ttl) == InsertIfAbsentOutcome::Inserted
    }

    /// Return a cloned value if `key` exists and has not expired; never holds locks across awaits.
    pub fn get_if_valid(&self, key: &K) -> Option<V> where V: Clone { self.inner.get_if_valid(key) }
    /// Borrowed-key lookup variant of [`Self::get_if_valid`] avoiding key allocation.
    pub fn get_if_valid_ref<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<V>
    where K: Borrow<Q>, V: Clone { self.inner.get_if_valid(key) }
    /// Return `true` if `key` exists and is unexpired without cloning `V`.
    pub fn contains_valid_ref<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
    where K: Borrow<Q> { self.inner.contains_valid(key) }
    /// Count unexpired entries matching `pred` without cloning any values.
    pub fn count_valid_matching(&self, pred: impl Fn(&V) -> bool) -> usize { self.inner.count_valid_matching(pred) }
    /// Atomically remove and return `key` only if it exists and has not expired.
    pub fn take_if_valid(&self, key: &K) -> Option<V> { self.inner.take_if_valid(key) }
    /// Borrowed-key removal variant of [`Self::take_if_valid`] avoiding key allocation.
    pub fn take_if_valid_ref<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<V>
    where K: Borrow<Q> { self.inner.take_if_valid(key) }

    /// Synchronously purge all expired entries and return the count removed.
    pub fn purge_expired(&self) -> usize { self.inner.purge_expired() }
    /// Snapshot all currently unexpired values without holding shard locks across awaits.
    pub fn valid_values(&self) -> Vec<V> where V: Clone { self.inner.valid_values() }
    pub fn len(&self) -> usize { self.inner.len.load(Ordering::Acquire) }
    pub fn max_entries(&self) -> usize { self.inner.max_entries }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
}
