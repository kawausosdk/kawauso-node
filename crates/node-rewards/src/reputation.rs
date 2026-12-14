//! Sticky, cryptographically realm-bound & quorum-signable node reputation records.

use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use p2p_discovery::{KAWAUSO_NETWORK_REALM, verify_network_realm};
use serde::{Deserialize, Serialize};

use crate::operator_cap::is_canonical_operator_id;
pub use crate::reputation_digest::{compute_keyed_reputation_mac, compute_reputation_digest};
pub use crate::reputation_weights::{
    DROPPED_TRANCHE_PENALTY, LANDLOCK_BONUS, MAX_REPUTATION_MULTIPLIER, TEE_BONUS,
    UNATTESTED_REPUTATION_MULTIPLIER, reputation_multiplier, reputation_multiplier_verified,
    reputation_weighted_traffic_bps, reputation_weighted_traffic_bps_verified,
};

/// Maximum permitted validity window (`expires_at_unix - epoch_unix`) for a reputation record (`7d`).
pub const MAX_REPUTATION_TTL_SECS: u64 = 7 * 86_400;
const DEFAULT_REPUTATION_TTL_SECS: u64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationMetrics {
    pub settled_jobs: u64,
    pub uptime_streak_hours: u32,
    pub landlock_attested: bool,
    pub tee_attested: bool,
    pub dropped_tranches: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmReputationRecord {
    pub network_realm: String,
    pub operator_id: String,
    pub metrics: ReputationMetrics,
    pub epoch_unix: u64,
    pub expires_at_unix: u64,
    pub realm_binding_digest: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum_sig_ed25519_hex: Option<String>,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl RealmReputationRecord {
    pub fn new_mainnet(operator_id: impl Into<String>, metrics: ReputationMetrics) -> Self {
        Self::new_for_realm(KAWAUSO_NETWORK_REALM, operator_id, metrics)
    }

    pub fn new_for_realm(
        network_realm: impl Into<String>,
        operator_id: impl Into<String>,
        metrics: ReputationMetrics,
    ) -> Self {
        let epoch_unix = current_unix_secs().max(1);
        let expires_at_unix = epoch_unix.saturating_add(DEFAULT_REPUTATION_TTL_SECS);
        Self::new_for_realm_at(
            network_realm,
            operator_id,
            metrics,
            epoch_unix,
            expires_at_unix,
        )
    }

    pub fn new_for_realm_at(
        network_realm: impl Into<String>,
        operator_id: impl Into<String>,
        metrics: ReputationMetrics,
        epoch_unix: u64,
        expires_at_unix: u64,
    ) -> Self {
        let realm = network_realm.into();
        let op = operator_id.into();
        let digest = compute_reputation_digest(&realm, &op, metrics, epoch_unix, expires_at_unix);
        Self {
            network_realm: realm,
            operator_id: op,
            metrics,
            epoch_unix,
            expires_at_unix,
            realm_binding_digest: digest,
            quorum_sig_ed25519_hex: None,
        }
    }

    /// Sign this reputation record's realm-bound digest with a quorum verifier Ed25519 key.
    #[must_use]
    pub fn signed_by_quorum(mut self, quorum_secret: &[u8; 32]) -> Self {
        let sig = SigningKey::from_bytes(quorum_secret).sign(&self.realm_binding_digest);
        self.quorum_sig_ed25519_hex = Some(hex::encode(sig.to_bytes()));
        self
    }

    #[must_use]
    pub fn verify_realm_binding(&self, expected_realm: &str) -> bool {
        is_canonical_operator_id(&self.operator_id)
            && verify_network_realm(&self.network_realm, expected_realm).is_ok()
            && self.realm_binding_digest
                == compute_reputation_digest(
                    &self.network_realm,
                    &self.operator_id,
                    self.metrics,
                    self.epoch_unix,
                    self.expires_at_unix,
                )
    }

    /// Verify realm binding, epoch/expiry bounds at `now_unix`, and strict Ed25519 quorum signature.
    #[must_use]
    pub fn verify_quorum_signature_at(
        &self,
        quorum_pubkey: &[u8; 32],
        expected_realm: &str,
        now_unix: u64,
    ) -> bool {
        if self.epoch_unix == 0
            || self.expires_at_unix <= self.epoch_unix
            || self.expires_at_unix - self.epoch_unix > MAX_REPUTATION_TTL_SECS
            || now_unix >= self.expires_at_unix
            || !self.verify_realm_binding(expected_realm)
        {
            return false;
        }
        let Some(sig_hex) = &self.quorum_sig_ed25519_hex else { return false };
        let Ok(vk) = VerifyingKey::from_bytes(quorum_pubkey) else { return false };
        let Ok(raw) = hex::decode(sig_hex) else { return false };
        let Ok(sig_bytes) = <[u8; 64]>::try_from(raw) else { return false };
        vk.verify_strict(
            &self.realm_binding_digest,
            &Signature::from_bytes(&sig_bytes),
        )
        .is_ok()
    }

    /// Verify realm binding, current wall-clock expiry, and strict Ed25519 quorum signature.
    #[must_use]
    pub fn verify_quorum_signature(&self, quorum_pubkey: &[u8; 32], expected_realm: &str) -> bool {
        self.verify_quorum_signature_at(quorum_pubkey, expected_realm, current_unix_secs())
    }
}
