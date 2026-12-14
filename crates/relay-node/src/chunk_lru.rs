//! Internal TTL + LRU cache backend for [`crate::AspChunkStore`].

use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct ChunkEntry {
    data: Vec<u8>,
    expires_at: Instant,
    last_access_seq: u64,
}

/// Content-addressed LRU key: `(norm_root, chunk_index, norm_expected_hash)`.
pub(crate) type ChunkKey = (String, u32, String);

#[derive(Debug)]
pub(crate) struct LruChunkMap {
    entries: HashMap<ChunkKey, ChunkEntry>,
    seq: u64,
    max_chunks: usize,
}

impl LruChunkMap {
    pub(crate) fn new(max_chunks: usize) -> Self {
        Self {
            entries: HashMap::new(),
            seq: 0,
            max_chunks: max_chunks.max(1),
        }
    }

    pub(crate) fn put(&mut self, key: ChunkKey, data: Vec<u8>, ttl: Duration) {
        let now = Instant::now();
        self.entries.retain(|_, e| now < e.expires_at);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_chunks {
            let lru_key = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_access_seq)
                .map(|(k, _)| k.clone());
            if let Some(evict) = lru_key {
                self.entries.remove(&evict);
            }
        }
        self.seq = self.seq.saturating_add(1);
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        self.entries.insert(
            key,
            ChunkEntry {
                data,
                expires_at,
                last_access_seq: self.seq,
            },
        );
    }

    pub(crate) fn get(&mut self, key: &ChunkKey) -> Option<Vec<u8>> {
        let now = Instant::now();
        if self.entries.get(key).is_some_and(|e| now >= e.expires_at) {
            self.entries.remove(key);
            return None;
        }
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let entry = self.entries.get_mut(key)?;
        entry.last_access_seq = seq;
        Some(entry.data.clone())
    }

    pub(crate) fn purge_expired(&mut self) -> usize {
        let before = self.entries.len();
        let now = Instant::now();
        self.entries.retain(|_, e| now < e.expires_at);
        before.saturating_sub(self.entries.len())
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}
