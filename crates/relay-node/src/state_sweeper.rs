//! Periodic RAM TTL sweeper and bounded verified `drand` beacon cache for [`RelayNodeState`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use node_rewards::is_canonical_operator_id;
use pqc_kem::DecapsulationKey;
use ttl_store::DEFAULT_SWEEP_INTERVAL;

use crate::RelayNodeState;
use crate::rate_limit::RelayRateLimiter;
use crate::watch_store::RelayWatchStore;

const DRAND_CACHE_TTL: Duration = Duration::from_secs(3_600);
const MAX_DRAND_ROUNDS: usize = 2_048;

impl RelayNodeState {
    #[must_use]
    pub fn with_min_ticket_expected_units(mut self, min_units: u64) -> Self {
        self.min_ticket_expected_units = min_units.max(1);
        self
    }

    #[must_use]
    pub fn with_operator_id(mut self, operator_id: impl Into<String>) -> Self {
        let id = operator_id.into();
        if is_canonical_operator_id(&id) {
            self.local_operator_id = Some(id);
        }
        self
    }

    #[must_use]
    pub fn with_allowed_chunk_roots(self, roots: impl IntoIterator<Item = String>) -> Self {
        for r in roots {
            let norm = r.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                self.allowed_chunk_roots.insert(norm, ());
            }
        }
        self
    }

    pub fn is_chunk_root_allowlisted(&self, tree_root: &str) -> bool {
        let norm = tree_root.trim().to_ascii_lowercase();
        !norm.is_empty() && self.allowed_chunk_roots.contains_key(&norm)
    }
    /// Record server-verified `drand` beacon randomness for `round` in bounded RAM cache.
    pub fn register_verified_drand_round(&self, round: u64, randomness: [u8; 32]) {
        let now = Instant::now();
        if self.drand_beacons.len() >= MAX_DRAND_ROUNDS && !self.drand_beacons.contains_key(&round)
        {
            self.drand_beacons.retain(|_, (_, exp)| now < *exp);
            if self.drand_beacons.len() >= MAX_DRAND_ROUNDS {
                return;
            }
        }
        let exp = now.checked_add(DRAND_CACHE_TTL).unwrap_or(now);
        self.drand_beacons.insert(round, (randomness, exp));
    }

    #[must_use]
    pub fn with_verified_drand_round(self, round: u64, randomness: [u8; 32]) -> Self {
        self.register_verified_drand_round(round, randomness);
        self
    }

    #[must_use]
    pub fn with_watch_decapsulation_key(mut self, dk: DecapsulationKey) -> Self {
        self.watch_dk = Some(Arc::new(dk));
        self
    }

    #[must_use]
    pub const fn with_watch_coordinator_pubkey(mut self, pubkey: [u8; 32]) -> Self {
        self.watch_coordinator_pk = Some(pubkey);
        self
    }

    #[must_use]
    pub fn with_watch_store(mut self, store: RelayWatchStore) -> Self {
        self.watch_store = store;
        self
    }

    #[must_use]
    pub fn with_rate_limiter(mut self, limiter: RelayRateLimiter) -> Self {
        self.rate_limiter = limiter;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub const fn with_allow_bare_tasks_for_test(mut self, allow: bool) -> Self {
        self.allow_unauthenticated_bare_tasks = allow;
        self
    }

    /// Purge expired entries across all RAM-only caches.
    pub fn purge_expired(&self) {
        let now = Instant::now();
        let _ = self.chunk_store.purge_expired();
        let _ = self.peer_directory.purge_expired();
        let _ = self.spent_vouchers.purge_expired();
        let _ = self.spent_tickets.purge_expired();
        let _ = self.sphinx_replay_tags.purge_expired();
        let _ = self.watch_auth_replay.purge_expired();
        let _ = self.watch_store.purge_expired();
        self.drand_beacons.retain(|_, (_, exp)| now < *exp);
    }

    /// Spawn a background Tokio task sweeping expired RAM caches every 15 seconds.
    pub fn spawn_sweepers(&self) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(DEFAULT_SWEEP_INTERVAL);
            loop {
                ticker.tick().await;
                state.purge_expired();
            }
        })
    }
}
