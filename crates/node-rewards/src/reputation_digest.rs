//! Domain-separated BLAKE3 digest and keyed MAC helpers for [`crate::RealmReputationRecord`].

use p2p_discovery::realm_domain_tag;

use crate::reputation::ReputationMetrics;

/// Deterministic realm-bound BLAKE3 digest tying reputation, epoch, and expiry to a single realm.
#[must_use]
pub fn compute_reputation_digest(
    network_realm: &str,
    operator_id: &str,
    m: ReputationMetrics,
    epoch_unix: u64,
    expires_at_unix: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    feed_reputation_fields(
        &mut h,
        network_realm,
        operator_id,
        m,
        epoch_unix,
        expires_at_unix,
    );
    *h.finalize().as_bytes()
}

/// Keyed BLAKE3 MAC authenticating reputation observations under a verifier/quorum secret key.
#[must_use]
pub fn compute_keyed_reputation_mac(
    quorum_key: &[u8; 32],
    network_realm: &str,
    operator_id: &str,
    m: ReputationMetrics,
    epoch_unix: u64,
    expires_at_unix: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(quorum_key);
    feed_reputation_fields(
        &mut h,
        network_realm,
        operator_id,
        m,
        epoch_unix,
        expires_at_unix,
    );
    *h.finalize().as_bytes()
}

fn feed_reputation_fields(
    h: &mut blake3::Hasher,
    network_realm: &str,
    operator_id: &str,
    m: ReputationMetrics,
    epoch_unix: u64,
    expires_at_unix: u64,
) {
    h.update(&realm_domain_tag("node_reputation", network_realm));
    h.update(operator_id.as_bytes());
    h.update(&[0]);
    h.update(&m.settled_jobs.to_le_bytes());
    h.update(&m.uptime_streak_hours.to_le_bytes());
    h.update(&[u8::from(m.landlock_attested), u8::from(m.tee_attested)]);
    h.update(&m.dropped_tranches.to_le_bytes());
    h.update(&epoch_unix.to_le_bytes());
    h.update(&expires_at_unix.to_le_bytes());
}
