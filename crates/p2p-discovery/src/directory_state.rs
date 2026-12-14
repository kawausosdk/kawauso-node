//! Internal capacity checks, atomic epoch/subaddress claims, and expiry pruning for [`PeerDirectory`].

use std::time::{Duration, Instant};

use dashmap::mapref::entry::Entry;

use crate::DiscoveryError;
use crate::directory::PeerDirectory;

pub(crate) const PEER_TTL: Duration = Duration::from_secs(3_600);
pub(crate) const EPOCH_TTL: Duration = PEER_TTL;
pub(crate) const SUBADDR_TTL: Duration = Duration::from_secs(86_400);
const MAX_TRACKED_PEERS: usize = 4_096;
const MAX_TRACKED_SUBADDRS: usize = 8_192;

impl PeerDirectory {
    fn is_fallback_seed(&self, onion_address: &str) -> bool {
        self.fallback_seeds
            .iter()
            .any(|s| s.onion_address == onion_address)
    }

    fn evict_oldest_non_seed_peer(&self) -> bool {
        let victim = self
            .last_epochs
            .iter()
            .filter(|e| !self.is_fallback_seed(e.key()))
            .min_by_key(|e| (e.value().1, e.value().0))
            .map(|e| e.key().clone());
        let Some(key) = victim else { return false };
        self.last_epochs.remove(&key);
        let _ = self.peers.take_if_valid(&key);
        true
    }

    fn evict_oldest_subaddr(&self) -> bool {
        let victim = self
            .used_xmr_subaddrs
            .iter()
            .min_by_key(|e| *e.value())
            .map(|e| e.key().clone());
        let Some(addr) = victim else { return false };
        self.used_xmr_subaddrs.remove(&addr);
        true
    }

    pub(crate) fn ensure_capacity(
        &self,
        key: &str,
        xmr: Option<&str>,
        now: Instant,
    ) -> Result<(), DiscoveryError> {
        if self.last_epochs.len() >= MAX_TRACKED_PEERS && !self.last_epochs.contains_key(key) {
            self.purge_expired();
            if self.last_epochs.len() >= MAX_TRACKED_PEERS && !self.evict_oldest_non_seed_peer() {
                return Err(DiscoveryError::InvalidDescriptor(
                    "peer directory capacity reached",
                ));
            }
        }
        if let Some(addr) = xmr {
            if let Some(exp) = self.used_xmr_subaddrs.get(addr)
                && now < *exp.value()
            {
                return Err(DiscoveryError::SubaddressReused(addr.to_owned()));
            }
            if self.used_xmr_subaddrs.len() >= MAX_TRACKED_SUBADDRS
                && !self.used_xmr_subaddrs.contains_key(addr)
            {
                self.used_xmr_subaddrs.retain(|_, exp| now < *exp);
                if self.used_xmr_subaddrs.len() >= MAX_TRACKED_SUBADDRS
                    && !self.evict_oldest_subaddr()
                {
                    return Err(DiscoveryError::InvalidDescriptor(
                        "subaddress cache capacity reached",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn claim_epoch(
        &self,
        key: &str,
        epoch_unix: u64,
        now: Instant,
    ) -> Result<Option<(u64, Instant)>, DiscoveryError> {
        let epoch_exp = now.checked_add(EPOCH_TTL).unwrap_or(now);
        match self.last_epochs.entry(key.to_owned()) {
            Entry::Occupied(mut occ) => {
                let (prev, exp) = *occ.get();
                if now < exp && epoch_unix <= prev {
                    return Err(DiscoveryError::StaleEpoch);
                }
                occ.insert((epoch_unix, epoch_exp));
                Ok(Some((prev, exp)))
            }
            Entry::Vacant(vac) => {
                vac.insert((epoch_unix, epoch_exp));
                Ok(None)
            }
        }
    }

    pub(crate) fn claim_subaddr(&self, xmr: &str, now: Instant) -> Result<(), DiscoveryError> {
        let exp = now.checked_add(SUBADDR_TTL).unwrap_or(now);
        match self.used_xmr_subaddrs.entry(xmr.to_owned()) {
            Entry::Occupied(occ) if now < *occ.get() => {
                Err(DiscoveryError::SubaddressReused(xmr.to_owned()))
            }
            Entry::Occupied(mut occ) => {
                occ.insert(exp);
                Ok(())
            }
            Entry::Vacant(vac) => {
                vac.insert(exp);
                Ok(())
            }
        }
    }

    /// Synchronously purge expired peer, epoch, and subaddress entries from RAM.
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut removed = self.peers.purge_expired();
        self.last_epochs.retain(|k, (_, exp)| {
            let keep = now < *exp && self.peers.get_if_valid(k).is_some();
            if !keep {
                removed += 1;
            }
            keep
        });
        self.used_xmr_subaddrs.retain(|_, exp| now < *exp);
        removed
    }
}
