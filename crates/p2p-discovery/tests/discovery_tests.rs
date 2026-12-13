//! Integration tests for Tor `GossipSub` peer discovery, `.onion` v3 binding, and anti-hijacking.

use axum::routing::post;
use axum::{Json, Router};
use p2p_discovery::{
    DiscoveryError, GossipEnvelope, KAWAUSO_NETWORK_REALM, PeerDirectory, PeerRoleFlags,
    SignedPeerDescriptor, gossip_sync_over_tor, onion_v3_from_ed25519, sign_descriptor,
    sync_with_client, verify_descriptor,
};
use pqc_auth::HybridKeypair;

fn make_peer(
    kp: &HybridKeypair,
    onion_override: Option<&str>,
    epoch: u64,
    sub_ch: char,
) -> Result<SignedPeerDescriptor, Box<dyn std::error::Error>> {
    let onion = onion_override.map_or_else(
        || onion_v3_from_ed25519(&kp.public_key().ed25519),
        ToOwned::to_owned,
    );
    let mut d = SignedPeerDescriptor {
        network_realm: KAWAUSO_NETWORK_REALM.into(),
        onion_address: onion,
        roles: PeerRoleFlags::default(),
        epoch_unix: epoch,
        xmr_subaddress: Some(format!("8{}", sub_ch.to_string().repeat(94))),
        minor_index: Some(42),
        erc5564_stealth_meta_key: None,
        pubkey_ed25519: [0; 32],
        pubkey_mldsa65: Vec::new(),
        signature_hybrid: Vec::new(),
        integrity: None,
    };
    sign_descriptor(kp, &mut d)?;
    Ok(d)
}

#[tokio::test]
async fn descriptor_validation_anti_rollback_and_tor_gossip_work()
-> Result<(), Box<dyn std::error::Error>> {
    let kp1 = HybridKeypair::from_seeds(&[0x11; 32], &[0x22; 32]);
    let kp2 = HybridKeypair::from_seeds(&[0x33; 32], &[0x44; 32]);
    let seed = make_peer(&kp1, None, 100, 'A')?;
    let remote_peer = make_peer(&kp2, None, 200, 'B')?;
    verify_descriptor(&seed)?;

    let dir = PeerDirectory::new(vec![seed.clone()]);
    assert!(matches!(
        dir.ingest(&make_peer(&kp1, None, 100, 'C')?),
        Err(DiscoveryError::StaleEpoch)
    ));
    assert!(matches!(
        dir.ingest(&make_peer(&kp1, None, 101, 'A')?),
        Err(DiscoveryError::SubaddressReused(_))
    ));
    // Reject future epoch skew (`u64::MAX` lockout attack).
    assert!(matches!(
        dir.ingest_at(&make_peer(&kp1, None, 1_500, 'D')?, 1_000),
        Err(DiscoveryError::StaleEpoch)
    ));
    // Reject .onion peer hijacking (kp2 signing kp1's .onion) and malformed hosts.
    let hijack = make_peer(&kp2, Some(&seed.onion_address), 250, 'E')?;
    assert!(matches!(
        dir.ingest(&hijack),
        Err(DiscoveryError::InvalidDescriptor(_))
    ));
    let slash_host = make_peer(&kp2, Some("evil.com/x.onion"), 250, 'F')?;
    assert!(matches!(
        verify_descriptor(&slash_host),
        Err(DiscoveryError::InvalidDescriptor(_))
    ));
    // Reject cross-realm descriptor replay.
    let mut wrong_realm = make_peer(&kp2, None, 250, 'G')?;
    wrong_realm.network_realm = "other-realm-v1".into();
    sign_descriptor(&kp2, &mut wrong_realm)?;
    assert!(matches!(
        dir.ingest(&wrong_realm),
        Err(DiscoveryError::IntegrityFailed(_))
    ));

    assert!(matches!(
        gossip_sync_over_tor(
            &dir,
            &[format!("http://{}", seed.onion_address)],
            &[],
            "http://127.0.0.1:9050"
        )
        .await,
        Err(DiscoveryError::TorProxyRequired)
    ));

    let rp = remote_peer.clone();
    let app = Router::new().route(
        "/v1/p2p/gossip",
        post(move || {
            let p = rp.clone();
            async move {
                Json(GossipEnvelope {
                    topic: "kawauso/peers/v1".into(),
                    descriptors: vec![p],
                })
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Clearnet / non-.onion seed URL MUST fail closed.
    let bad_url = format!("http://{addr}");
    assert!(matches!(
        sync_with_client(
            &reqwest::Client::new(),
            &dir,
            &[bad_url],
            std::slice::from_ref(&seed),
        )
        .await,
        Err(DiscoveryError::InvalidDescriptor(_))
    ));
    let onion_url = format!("http://{}:{}", seed.onion_address, addr.port());
    let client = reqwest::Client::builder()
        .resolve(&seed.onion_address, addr)
        .build()?;
    let count = sync_with_client(&client, &dir, &[onion_url], &[seed]).await?;
    assert_eq!(count, 1);
    assert!(PeerRoleFlags::default().is_uniform());
    assert_eq!(dir.query_uniform_peers().len(), 2);
    assert_eq!(dir.query_disjoint_operators(4).len(), 2);
    Ok(())
}
