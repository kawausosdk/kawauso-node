//! Sticky, cryptographically realm-bound & quorum-signable node reputation records.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use p2p_discovery::{KAWAUSO_NETWORK_REALM, realm_domain_tag, verify_network_realm};
use serde::{Deserialize, Serialize};

use crate::operator_cap::is_canonical_operator_id;
pub use crate::reputation_weights::{
    DROPPED_TRANCHE_PENALTY, LANDLOCK_BONUS, MAX_REPUTATION_MULTIPLIER, TEE_BONUS,
    UNATTESTED_REPUTATION_MULTIPLIER, reputation_multiplier, reputation_multiplier_verified,
    reputation_weighted_traffic_bps, reputation_weighted_traffic_bps_verified,
};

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
    pub realm_binding_digest: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum_sig_ed25519_hex: Option<String>,
}

/// Deterministic realm-bound BLAKE3 digest tying reputation to a single swarm realm.
#[must_use]
pub fn compute_reputation_digest(
    network_realm: &str,
    operator_id: &str,
    m: ReputationMetrics,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    feed_reputation_fields(&mut h, network_realm, operator_id, m);
    *h.finalize().as_bytes()
}

/// Keyed BLAKE3 MAC authenticating reputation observations under a verifier/quorum secret key.
#[must_use]
pub fn compute_keyed_reputation_mac(
    quorum_key: &[u8; 32],
    network_realm: &str,
    operator_id: &str,
    m: ReputationMetrics,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(quorum_key);
    feed_reputation_fields(&mut h, network_realm, operator_id, m);
    *h.finalize().as_bytes()
}

fn feed_reputation_fields(
    h: &mut blake3::Hasher,
    network_realm: &str,
    operator_id: &str,
    m: ReputationMetrics,
) {
    h.update(&realm_domain_tag("node_reputation", network_realm));
    h.update(operator_id.as_bytes());
    h.update(&[0]);
    h.update(&m.settled_jobs.to_le_bytes());
    h.update(&m.uptime_streak_hours.to_le_bytes());
    h.update(&[u8::from(m.landlock_attested), u8::from(m.tee_attested)]);
    h.update(&m.dropped_tranches.to_le_bytes());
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
        let realm = network_realm.into();
        let op = operator_id.into();
        let digest = compute_reputation_digest(&realm, &op, metrics);
        Self {
            network_realm: realm,
            operator_id: op,
            metrics,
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
                == compute_reputation_digest(&self.network_realm, &self.operator_id, self.metrics)
    }

    /// Verify realm binding AND strict Ed25519 signature from `quorum_pubkey`.
    #[must_use]
    pub fn verify_quorum_signature(&self, quorum_pubkey: &[u8; 32], expected_realm: &str) -> bool {
        if !self.verify_realm_binding(expected_realm) {
            return false;
        }
        let Some(sig_hex) = &self.quorum_sig_ed25519_hex else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(quorum_pubkey) else {
            return false;
        };
        let Ok(raw) = hex::decode(sig_hex) else {
            return false;
        };
        let Ok(sig_bytes) = <[u8; 64]>::try_from(raw) else {
            return false;
        };
        vk.verify_strict(
            &self.realm_binding_digest,
            &Signature::from_bytes(&sig_bytes),
        )
        .is_ok()
    }
}
