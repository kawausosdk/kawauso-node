//! Atomic, bounded RAM-only nullifier cache eliminating TOCTOU double-spend races.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::{DashMap, mapref::entry::Entry};

/// Default maximum in-memory nullifier entries before failing closed.
pub const DEFAULT_MAX_NULLIFIERS: usize = 65_536;

/// Concurrent RAM-only nullifier set with atomic check-and-insert and hard capacity bounds.
#[derive(Debug, Clone)]
pub struct NullifierCache {
    map: Arc<DashMap<String, Instant>>,
    max_entries: usize,
}

impl Default for NullifierCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NullifierCache {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_NULLIFIERS)
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            map: Arc::new(DashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// Atomically insert `key` with `ttl` only if absent or expired.
    /// Returns `true` if newly claimed, `false` if already active or cache is at hard capacity.
    pub fn try_insert_unique(&self, key: String, ttl: Duration) -> bool {
        let now = Instant::now();
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        if self.map.len() >= self.max_entries && !self.map.contains_key(&key) {
            self.purge_expired();
            if self.map.len() >= self.max_entries {
                return false;
            }
        }
        match self.map.entry(key) {
            Entry::Occupied(mut occ) => {
                if now < *occ.get() {
                    return false;
                }
                occ.insert(expires_at);
                true
            }
            Entry::Vacant(vac) => {
                vac.insert(expires_at);
                true
            }
        }
    }

    /// Synchronously purge all expired nullifiers from RAM and return the count removed.
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut purged = 0_usize;
        self.map.retain(|_, exp| {
            let keep = now < *exp;
            if !keep {
                purged += 1;
            }
            keep
        });
        purged
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}
