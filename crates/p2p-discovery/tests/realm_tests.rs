//! Tests for swarm network realm domain separation, release manifest digests, and gossip topic isolation.

use p2p_discovery::{
    DiscoveryError, KAWAUSO_GOSSIP_TOPIC, KAWAUSO_NETWORK_REALM, realm_domain_tag,
    realm_manifest_digest, verify_gossip_topic, verify_network_realm,
};

#[test]
fn realm_tags_and_manifest_digests_are_realm_bound_and_order_independent() {
    let a = [0x11_u8; 32];
    let b = [0x22_u8; 32];
    let m1 = realm_manifest_digest(KAWAUSO_NETWORK_REALM, 1_750_000_000, &[a, b, a]);
    let m2 = realm_manifest_digest(KAWAUSO_NETWORK_REALM, 1_750_000_000, &[b, a]);
    assert_eq!(m1, m2);

    let other_manifest = realm_manifest_digest("other-realm-v1", 1_750_000_000, &[a, b]);
    assert_ne!(m1, other_manifest);

    let next_epoch = realm_manifest_digest(KAWAUSO_NETWORK_REALM, 1_750_000_060, &[a, b]);
    assert_ne!(m1, next_epoch);

    assert_ne!(
        realm_domain_tag("node_attest", KAWAUSO_NETWORK_REALM),
        realm_domain_tag("node_attest", "other-realm-v1")
    );
}

#[test]
fn verify_network_realm_and_gossip_topic_reject_cross_realm_traffic() -> Result<(), DiscoveryError>
{
    verify_network_realm(KAWAUSO_NETWORK_REALM, KAWAUSO_NETWORK_REALM)?;
    verify_gossip_topic(KAWAUSO_GOSSIP_TOPIC, KAWAUSO_NETWORK_REALM)?;
    verify_gossip_topic("kawauso-testnet-v1/peers/v1", "kawauso-testnet-v1")?;

    assert!(matches!(
        verify_network_realm("other-realm-v1", KAWAUSO_NETWORK_REALM),
        Err(DiscoveryError::IntegrityFailed(_))
    ));
    assert!(matches!(
        verify_network_realm("", KAWAUSO_NETWORK_REALM),
        Err(DiscoveryError::IntegrityFailed(_))
    ));
    assert!(matches!(
        verify_gossip_topic("other-realm-v1/peers/v1", KAWAUSO_NETWORK_REALM),
        Err(DiscoveryError::IntegrityFailed(_))
    ));
    Ok(())
}
