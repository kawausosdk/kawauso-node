//! Swarm network realm domain separation and release-manifest digest binding.

use crate::DiscoveryError;

/// Canonical production network realm identifier for Kawauso's live uniform Tor swarm.
pub const KAWAUSO_NETWORK_REALM: &str = "kawauso-mainnet-v1";

/// Canonical Tor `GossipSub` peer discovery topic for [`KAWAUSO_NETWORK_REALM`].
pub const KAWAUSO_GOSSIP_TOPIC: &str = "kawauso/peers/v1";

const REALM_DOMAIN_PREFIX: &[u8] = b"kawauso.realm.v1\0";
const MANIFEST_DOMAIN_PREFIX: &[u8] = b"kawauso.release_manifest.v1\0";

/// Build a canonical domain-separation tag binding `scope` and `network_realm`.
pub fn realm_domain_tag(scope: &str, network_realm: &str) -> Vec<u8> {
    let realm = network_realm.trim();
    let mut out = Vec::with_capacity(REALM_DOMAIN_PREFIX.len() + scope.len() + realm.len() + 2);
    out.extend_from_slice(REALM_DOMAIN_PREFIX);
    out.extend_from_slice(scope.as_bytes());
    out.push(0);
    out.extend_from_slice(realm.as_bytes());
    out.push(0);
    out
}

/// Compute a deterministic `BLAKE3` digest over `network_realm`, quorum `epoch_unix`,
/// and the sorted set of approved reproducible-build binary SHA-256 hashes.
pub fn realm_manifest_digest(
    network_realm: &str,
    epoch_unix: u64,
    allowlist_hashes: &[[u8; 32]],
) -> [u8; 32] {
    let mut sorted = allowlist_hashes.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut hasher = blake3::Hasher::new();
    hasher.update(MANIFEST_DOMAIN_PREFIX);
    hasher.update(network_realm.trim().as_bytes());
    hasher.update(&[0]);
    hasher.update(&epoch_unix.to_le_bytes());
    for hash in &sorted {
        hasher.update(hash);
    }
    *hasher.finalize().as_bytes()
}

/// Verify that a claimed `network_realm` is non-empty and matches `expected_realm`.
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] if the realm is empty or mismatched.
pub fn verify_network_realm(claimed: &str, expected_realm: &str) -> Result<(), DiscoveryError> {
    let clean_claimed = claimed.trim();
    let clean_expected = expected_realm.trim();
    if clean_claimed.is_empty() || clean_expected.is_empty() || clean_claimed != clean_expected {
        return Err(DiscoveryError::IntegrityFailed("network realm mismatch"));
    }
    Ok(())
}

/// Verify that a gossip envelope topic belongs to `expected_realm`.
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] on cross-realm gossip topic mismatch.
pub fn verify_gossip_topic(topic: &str, expected_realm: &str) -> Result<(), DiscoveryError> {
    let clean_topic = topic.trim();
    let clean_realm = expected_realm.trim();
    if clean_realm == KAWAUSO_NETWORK_REALM && clean_topic == KAWAUSO_GOSSIP_TOPIC {
        return Ok(());
    }
    let expected_topic = format!("{clean_realm}/peers/v1");
    if !clean_realm.is_empty() && clean_topic == expected_topic {
        return Ok(());
    }
    Err(DiscoveryError::IntegrityFailed(
        "gossip realm topic mismatch",
    ))
}
