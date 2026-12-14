//! Tests for zero-gas-float paymaster validation (incl. UTF-8 safety) and `/v1/p2p/gossip`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use p2p_discovery::{
    ApprovedBinaryAllowlist, GossipEnvelope, KAWAUSO_NETWORK_REALM, NodeIntegrityAttestation,
    PeerRoleFlags, SignedPeerDescriptor, onion_v3_from_ed25519, sign_descriptor,
};
use pqc_auth::HybridKeypair;
use relay_node::{
    RelayNodeError, RelayNodeState, TorWorker, relay_router_with_state,
    validate_paymaster_funded_user_op,
};
use serde_json::json;
use tower::ServiceExt;

#[test]
fn zero_gas_float_paymaster_validation_enforces_erc4337_eip7702_and_utf8_safety() {
    assert!(matches!(
        validate_paymaster_funded_user_op(&json!({
            "sender": "0x1111111111111111111111111111111111111111"
        })),
        Err(RelayNodeError::ZeroGasFloatViolation(_))
    ));
    assert!(matches!(
        validate_paymaster_funded_user_op(&json!({
            "sender": "0x1111111111111111111111111111111111111111",
            "paymasterAndData": "0x0000000000000000000000000000000000000000aa"
        })),
        Err(RelayNodeError::ZeroGasFloatViolation(_))
    ));
    // Regression test for HIGH-02: multi-byte UTF-8 straddling byte index 40 MUST NOT panic.
    let utf8_boundary_emoji = format!("0x{}🦀deadbeef", "a".repeat(39));
    let utf8_boundary_accent = format!("0x{}", "é".repeat(25));
    for evil in [utf8_boundary_emoji, utf8_boundary_accent] {
        assert!(matches!(
            validate_paymaster_funded_user_op(&json!({
                "sender": "0x1111111111111111111111111111111111111111",
                "paymasterAndData": evil
            })),
            Err(RelayNodeError::ZeroGasFloatViolation(_))
        ));
    }
    assert!(
        validate_paymaster_funded_user_op(&json!({
            "sender": "0x1111111111111111111111111111111111111111",
            "paymaster": "0x2222222222222222222222222222222222222222",
            "paymasterData": "0xabcd"
        }))
        .is_ok()
    );
    assert!(
        validate_paymaster_funded_user_op(&json!({
            "sender": "0x1111111111111111111111111111111111111111",
            "authorizationList": [{ "chainId": 1, "address": "0x3333333333333333333333333333333333333333" }],
            "paymaster": "0x2222222222222222222222222222222222222222"
        }))
        .is_ok()
    );
}

#[tokio::test]
async fn gossip_endpoint_ingests_and_returns_uniform_descriptors()
-> Result<(), Box<dyn std::error::Error>> {
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), Duration::from_secs(5))?;
    let mut state = RelayNodeState::new(worker)?;
    state.peer_directory = state
        .peer_directory
        .with_approved_hashes(ApprovedBinaryAllowlist::new([[0xaa; 32]]));
    let app = relay_router_with_state(state);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    let kp = HybridKeypair::from_seeds(&[0x55; 32], &[0x66; 32]);
    let mut desc = SignedPeerDescriptor {
        network_realm: KAWAUSO_NETWORK_REALM.into(),
        onion_address: onion_v3_from_ed25519(&kp.public_key().ed25519),
        roles: PeerRoleFlags::all_uniform(),
        epoch_unix: now,
        xmr_subaddress: Some(format!("8{}", "A".repeat(94))),
        minor_index: Some(1),
        erc5564_stealth_meta_key: None,
        pubkey_ed25519: [0; 32],
        pubkey_mldsa65: Vec::new(),
        signature_hybrid: Vec::new(),
        integrity: Some(NodeIntegrityAttestation {
            release_version: "0.1.0".into(),
            binary_sha256: [0xaa; 32],
            landlock_active: true,
            seccomp_active: true,
            ram_only: true,
            tee: None,
        }),
    };
    sign_descriptor(&kp, &mut desc)?;
    let kp_unverified = HybridKeypair::from_seeds(&[0x77; 32], &[0x88; 32]);
    let mut unverified = SignedPeerDescriptor {
        network_realm: KAWAUSO_NETWORK_REALM.into(),
        onion_address: onion_v3_from_ed25519(&kp_unverified.public_key().ed25519),
        roles: PeerRoleFlags::all_uniform(),
        epoch_unix: now,
        xmr_subaddress: Some(format!("8{}", "B".repeat(94))),
        minor_index: Some(2),
        erc5564_stealth_meta_key: None,
        pubkey_ed25519: [0; 32],
        pubkey_mldsa65: Vec::new(),
        signature_hybrid: Vec::new(),
        integrity: None,
    };
    sign_descriptor(&kp_unverified, &mut unverified)?;
    let env = GossipEnvelope {
        topic: "kawauso/peers/v1".into(),
        descriptors: vec![desc.clone(), unverified],
    };
    let g_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/p2p/gossip")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&env)?))?,
        )
        .await?;
    assert_eq!(g_resp.status(), StatusCode::OK);
    let g_out: GossipEnvelope =
        serde_json::from_slice(&g_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(g_out.descriptors.len(), 1);
    assert_eq!(g_out.descriptors[0].onion_address, desc.onion_address);
    assert!(g_out.descriptors[0].roles.is_uniform());
    Ok(())
}
