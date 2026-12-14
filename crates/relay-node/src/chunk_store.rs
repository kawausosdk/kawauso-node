//! `BitTorrent`/IPFS-style RAM-only content-addressed ASP Merkle state chunk store with LRU eviction.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::RelayNodeError;
use crate::chunk_lru::LruChunkMap;

/// Default RAM retention TTL for verified ASP Merkle state chunks (`1 hour`).
pub const ASP_CHUNK_TTL: Duration = Duration::from_secs(3_600);
/// Maximum size per content-addressed ASP state chunk (`256 KiB`).
pub const MAX_ASP_CHUNK_BYTES: usize = 256 * 1024;
/// Hard cap on total ASP state chunks retained in RAM (`256 * 256 KiB = 64 MiB` max).
pub const MAX_ASP_CHUNKS: usize = 256;

/// Content-addressed ASP Merkle state chunk exchanged anonymously across uniform nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AspStateChunk {
    pub tree_root: String,
    pub chunk_index: u32,
    pub expected_hash: String,
    pub data_hex: String,
}

/// RAM-only verifiable ASP Merkle state chunk store with TTL + LRU eviction (zero disk persistence).
#[derive(Debug, Clone)]
pub struct AspChunkStore {
    inner: Arc<Mutex<LruChunkMap>>,
}

impl Default for AspChunkStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AspChunkStore {
    pub fn new() -> Self {
        Self::with_capacity(MAX_ASP_CHUNKS)
    }

    pub fn with_capacity(max_chunks: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LruChunkMap::new(max_chunks))),
        }
    }

    /// Compute the canonical domain-separated `BLAKE3` hex digest of an ASP chunk.
    pub fn hash_chunk(tree_root: &str, chunk_index: u32, data: &[u8]) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"kawauso.asp_chunk.v1\0");
        h.update(tree_root.trim().to_ascii_lowercase().as_bytes());
        h.update(&chunk_index.to_le_bytes());
        h.update(data);
        hex::encode(h.finalize().as_bytes())
    }

    /// Verify `BLAKE3` hash and store chunk in RAM for [`ASP_CHUNK_TTL`] with LRU eviction.
    ///
    /// # Errors
    /// Returns [`RelayNodeError`] on empty root, oversized chunk, hash mismatch, or lock poison.
    pub fn put_verified(
        &self,
        tree_root: &str,
        chunk_index: u32,
        expected_hash: &str,
        data: Vec<u8>,
    ) -> Result<(), RelayNodeError> {
        let norm_root = tree_root.trim().to_ascii_lowercase();
        if norm_root.is_empty() || data.is_empty() || data.len() > MAX_ASP_CHUNK_BYTES {
            return Err(RelayNodeError::InvalidTaskPayload(
                "invalid ASP chunk root or size",
            ));
        }
        let norm_hash = expected_hash.trim().to_ascii_lowercase();
        let actual = Self::hash_chunk(&norm_root, chunk_index, &data);
        if actual != norm_hash {
            return Err(RelayNodeError::ChunkHashMismatch);
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| RelayNodeError::ChunkStoreFull)?;
        guard.put((norm_root, chunk_index, norm_hash), data, ASP_CHUNK_TTL);
        Ok(())
    }

    /// Retrieve, bump LRU recency, and re-verify a chunk from RAM.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::ChunkNotFound`] or [`RelayNodeError::ChunkHashMismatch`].
    pub fn get_verified(
        &self,
        tree_root: &str,
        chunk_index: u32,
        expected_hash: &str,
    ) -> Result<Vec<u8>, RelayNodeError> {
        let norm_root = tree_root.trim().to_ascii_lowercase();
        let norm_hash = expected_hash.trim().to_ascii_lowercase();
        let data = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| RelayNodeError::ChunkNotFound)?;
            guard
                .get(&(norm_root.clone(), chunk_index, norm_hash.clone()))
                .ok_or(RelayNodeError::ChunkNotFound)?
        };
        let actual = Self::hash_chunk(&norm_root, chunk_index, &data);
        if actual != norm_hash {
            return Err(RelayNodeError::ChunkHashMismatch);
        }
        Ok(data)
    }

    pub fn purge_expired(&self) -> usize {
        self.inner.lock().map_or(0, |mut g| g.purge_expired())
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
