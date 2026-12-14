//! RAM-only peer directory with monotonic epoch anti-rollback, bounded maps, and operator isolation.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use ttl_store::TtlStore;

use crate::directory_state::PEER_TTL;
use crate::integrity::{ApprovedBinaryAllowlist, verify_attestation, verify_sandbox_and_tee};
use crate::{
    DiscoveryError, KAWAUSO_NETWORK_REALM, SignedPeerDescriptor, verify_descriptor_for_realm,
};

const MAX_FUTURE_EPOCH_SKEW_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct PeerDirectory {
    pub(crate) peers: TtlStore<String, SignedPeerDescriptor>,
    pub(crate) last_epochs: DashMap<String, (u64, Instant)>,
    pub(crate) used_xmr_subaddrs: DashMap<String, Instant>,
    pub(crate) fallback_seeds: Vec<SignedPeerDescriptor>,
    pub(crate) approved_hashes: Option<ApprovedBinaryAllowlist>,
    network_realm: String,
}

impl PeerDirectory {
    pub fn new(fallback_seeds: Vec<SignedPeerDescriptor>) -> Self {
        let dir = Self {
            peers: TtlStore::new(),
            last_epochs: DashMap::new(),
            used_xmr_subaddrs: DashMap::new(),
            fallback_seeds: Vec::new(),
            approved_hashes: None,
            network_realm: KAWAUSO_NETWORK_REALM.to_owned(),
        };
        let mut valid_seeds = Vec::new();
        for seed in fallback_seeds {
            if dir.ingest(&seed).is_ok() {
                valid_seeds.push(seed);
            }
        }
        Self {
            fallback_seeds: valid_seeds,
            ..dir
        }
    }

    #[must_use]
    pub fn with_approved_hashes(mut self, allowlist: ApprovedBinaryAllowlist) -> Self {
        self.approved_hashes = Some(allowlist);
        self
    }

    /// Return `true` if `onion_address` currently has an unexpired peer descriptor in RAM.
    pub fn contains_peer(&self, onion_address: &str) -> bool {
        self.peers.contains_valid_ref(onion_address)
    }

    /// Verify and insert a signed peer descriptor using the current Unix clock.
    ///
    /// # Errors
    /// Returns [`DiscoveryError`] on invalid signature, integrity failure, stale epoch, or reuse.
    pub fn ingest(&self, desc: &SignedPeerDescriptor) -> Result<(), DiscoveryError> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.ingest_at(desc, now_unix)
    }

    /// Verify and insert a signed peer descriptor at explicit wall-clock `now_unix`.
    ///
    /// # Errors
    /// Returns [`DiscoveryError`] on invalid signature, integrity failure, rollback, or reuse.
    pub fn ingest_at(
        &self,
        desc: &SignedPeerDescriptor,
        now_unix: u64,
    ) -> Result<(), DiscoveryError> {
        verify_descriptor_for_realm(desc, &self.network_realm)?;
        if let Some(allowlist) = &self.approved_hashes {
            verify_attestation(desc, allowlist)?;
        } else if let Some(att) = &desc.integrity {
            verify_sandbox_and_tee(desc, att)?;
        }
        if desc.epoch_unix == 0
            || desc.epoch_unix < now_unix.saturating_sub(PEER_TTL.as_secs())
            || desc.epoch_unix > now_unix.saturating_add(MAX_FUTURE_EPOCH_SKEW_SECS)
        {
            return Err(DiscoveryError::StaleEpoch);
        }
        let now = Instant::now();
        let key = desc.onion_address.clone();
        self.ensure_capacity(&key, desc.xmr_subaddress.as_deref(), now)?;
        let prev_epoch_entry = self.claim_epoch(&key, desc.epoch_unix, now)?;
        if let Some(xmr) = &desc.xmr_subaddress
            && let Err(err) = self.claim_subaddr(xmr, now)
        {
            match prev_epoch_entry {
                Some(old) => {
                    self.last_epochs.insert(key, old);
                }
                None => {
                    self.last_epochs.remove(&key);
                }
            }
            return Err(err);
        }
        self.peers.insert_with_ttl(key, desc.clone(), PEER_TTL);
        Ok(())
    }
}
