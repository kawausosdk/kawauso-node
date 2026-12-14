//! Shared RAM-only state for a uniform all-role Kawauso community swarm node.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Instant;

use dashmap::DashMap;
use node_rewards::{NullifierCache, VoucherKeysetRegistry};
use p2p_discovery::{PeerDirectory, SignedPeerDescriptor};
use pqc_kem::DecapsulationKey;

use crate::rate_limit::RelayRateLimiter;
pub use crate::state_credit::{
    RedeemedCreditSummary, WorkCredit, bind_voucher_secret_to_transcript, credit_transcript_digest,
};
use crate::telemetry::NodeTelemetry;
use crate::watch_store::RelayWatchStore;
use crate::{AspChunkStore, NodeAttestationIdentity, RelayNodeError, TorWorker};

/// Hard ceiling on distinct `(keyset_id, amount_units)` voucher mint pubkeys kept in RAM.
pub const MAX_VOUCHER_KEYSET_KEYS: usize = 64;

pub(crate) type DrandBeaconMap = Arc<DashMap<u64, ([u8; 32], Instant)>>;

/// Complete RAM-only runtime state for a uniform community swarm node (zero disk persistence).
#[derive(Clone)]
pub struct RelayNodeState {
    pub worker: TorWorker,
    pub chunk_store: AspChunkStore,
    pub peer_directory: PeerDirectory,
    pub spent_vouchers: NullifierCache,
    pub spent_tickets: NullifierCache,
    pub sphinx_replay_tags: NullifierCache,
    pub watch_auth_replay: NullifierCache,
    pub voucher_keysets: Arc<RwLock<VoucherKeysetRegistry>>,
    pub(crate) voucher_key_count: Arc<AtomicUsize>,
    pub ticket_issuer_pubkey: Option<[u8; 32]>,
    pub min_ticket_expected_units: u64,
    pub(crate) drand_beacons: DrandBeaconMap,
    pub sphinx_dk: Option<Arc<DecapsulationKey>>,
    pub watch_dk: Option<Arc<DecapsulationKey>>,
    pub watch_coordinator_pk: Option<[u8; 32]>,
    pub watch_store: RelayWatchStore,
    pub local_descriptor: Option<SignedPeerDescriptor>,
    pub local_operator_id: Option<String>,
    pub allowed_chunk_roots: Arc<DashMap<String, ()>>,
    pub attestation: Arc<NodeAttestationIdentity>,
    pub rate_limiter: RelayRateLimiter,
    pub telemetry: NodeTelemetry,
    pub allow_unauthenticated_bare_tasks: bool,
}

impl std::fmt::Debug for RelayNodeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayNodeState")
            .field("proxy", &self.worker.proxy_url())
            .field("cached_chunks", &self.chunk_store.len())
            .field("has_sphinx_key", &self.sphinx_dk.is_some())
            .finish_non_exhaustive()
    }
}

impl RelayNodeState {
    /// Construct RAM-only node state with a fresh fail-closed ephemeral attestation identity.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::AttestationFailed`] on CSPRNG or executable read failure.
    pub fn new(worker: TorWorker) -> Result<Self, RelayNodeError> {
        let attestation = NodeAttestationIdentity::new_ephemeral()?;
        Ok(Self::with_identity(worker, attestation))
    }

    /// Construct RAM-only node state using a pre-built [`NodeAttestationIdentity`].
    pub fn with_identity(worker: TorWorker, attestation: NodeAttestationIdentity) -> Self {
        Self {
            worker, chunk_store: AspChunkStore::new(), peer_directory: PeerDirectory::new(Vec::new()),
            spent_vouchers: NullifierCache::new(), spent_tickets: NullifierCache::new(),
            sphinx_replay_tags: NullifierCache::new(), watch_auth_replay: NullifierCache::new(),
            voucher_keysets: Arc::new(RwLock::new(VoucherKeysetRegistry::new())),
            voucher_key_count: Arc::new(AtomicUsize::new(0)),
            ticket_issuer_pubkey: None, min_ticket_expected_units: 1,
            drand_beacons: Arc::new(DashMap::new()), sphinx_dk: None, watch_dk: None,
            watch_coordinator_pk: None, watch_store: RelayWatchStore::new(),
            local_descriptor: None, local_operator_id: None,
            allowed_chunk_roots: Arc::new(DashMap::new()), attestation: Arc::new(attestation),
            rate_limiter: RelayRateLimiter::new(), telemetry: NodeTelemetry::new(),
            allow_unauthenticated_bare_tasks: false,
        }
    }

    #[must_use]
    pub fn with_seed_peers(mut self, seeds: Vec<SignedPeerDescriptor>) -> Self {
        self.peer_directory = PeerDirectory::new(seeds);
        self
    }

    #[must_use]
    pub fn with_voucher_keysets(mut self, keysets: VoucherKeysetRegistry) -> Self {
        self.voucher_keysets = Arc::new(RwLock::new(keysets));
        self.voucher_key_count = Arc::new(AtomicUsize::new(0));
        self
    }

    /// Register or refresh one NUT-12 voucher mint key in RAM (bounded to [`MAX_VOUCHER_KEYSET_KEYS`]).
    pub fn register_voucher_mint_key(
        &self, keyset_id: impl Into<String>, amount_units: u64, pubkey: [u8; 32],
    ) -> bool {
        let ks_id = keyset_id.into();
        if ks_id.trim().is_empty() || ks_id.len() > 64 || amount_units == 0 { return false; }
        let mut reg = self.voucher_keysets.write().unwrap_or_else(PoisonError::into_inner);
        if reg.lookup(&ks_id, amount_units).is_some() {
            reg.register(ks_id, amount_units, pubkey);
            return true;
        }
        if self.voucher_key_count.load(Ordering::Relaxed) >= MAX_VOUCHER_KEYSET_KEYS { return false; }
        reg.register(ks_id, amount_units, pubkey);
        self.voucher_key_count.fetch_add(1, Ordering::Relaxed);
        true
    }

    #[must_use]
    pub fn with_voucher_mint_key(
        self, keyset_id: impl Into<String>, amount_units: u64, pubkey: [u8; 32],
    ) -> Self {
        let _ = self.register_voucher_mint_key(keyset_id, amount_units, pubkey);
        self
    }

    #[must_use]
    pub const fn with_ticket_issuer_pubkey(mut self, pubkey: [u8; 32]) -> Self {
        self.ticket_issuer_pubkey = Some(pubkey);
        self
    }

    #[must_use]
    pub fn with_sphinx_decapsulation_key(mut self, dk: DecapsulationKey) -> Self {
        self.sphinx_dk = Some(Arc::new(dk));
        self
    }

    #[must_use]
    pub fn with_local_descriptor(mut self, desc: SignedPeerDescriptor) -> Self {
        let _ = self.peer_directory.ingest(&desc);
        self.local_descriptor = Some(desc);
        self
    }
}
