//! Tests for 85/15 & 82.5/15/2.5 fee splits, MRL-0006 Keccak-256 subaddresses, and payouts.

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
use node_rewards::{
    NullifierCache, PeerRoleFlags, SignedNodeAnnouncement, allocate_work_fees,
    announcement_canonical_bytes, build_xmr_multi_outputs, derive_view_only_subaddress_keys,
    derived_operator_id, flat_fee_bps_for_order, sample_subaddress_minor_index,
    verify_and_claim_announcement,
};
use p2p_discovery::{KAWAUSO_NETWORK_REALM, onion_v3_from_ed25519};
use pqc_auth::HybridKeypair;
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;
use trng::MixedRng;
use types::ProcessingMode;

#[test]
fn fee_splits_match_specs_and_avoid_u128_overflow() -> Result<(), Box<dyn std::error::Error>> {
    let s = allocate_work_fees(ProcessingMode::Stream, 10_000, true)?;
    assert_eq!((s.treasury_units, s.quote_node_units), (8_500, 1_500));
    let d = allocate_work_fees(ProcessingMode::Stream, 10_000, false)?;
    assert_eq!((d.treasury_units, d.quote_node_units), (10_000, 0));
    let dp = allocate_work_fees(ProcessingMode::DeepPool, 20_000, true)?;
    assert_eq!(
        (
            dp.treasury_units,
            dp.quote_node_units,
            dp.zk_exit_relayer_units,
            dp.middle_and_rpc_units
        ),
        (16_500, 1_000, 2_000, 500)
    );
    let h = allocate_work_fees(ProcessingMode::DeepPool, u128::MAX, true)?;
    assert_eq!(
        h.treasury_units + h.quote_node_units + h.zk_exit_relayer_units + h.middle_and_rpc_units,
        u128::MAX
    );
    assert_eq!(flat_fee_bps_for_order(ProcessingMode::Stream, 100_000), 75);
    assert_eq!(
        flat_fee_bps_for_order(ProcessingMode::Stream, 25_000_000),
        50
    );
    assert_eq!(
        flat_fee_bps_for_order(ProcessingMode::DeepPool, 25_000_000),
        150
    );
    assert_eq!(
        flat_fee_bps_for_order(ProcessingMode::DeepPool, 100_000),
        200
    );
    Ok(())
}

#[test]
fn mrl0006_keccak256_subaddress_vector_and_payout_binding_work()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut a_bytes, mut b_bytes) = ([0_u8; 32], [0_u8; 32]);
    (a_bytes[0], b_bytes[0]) = (1, 2);
    let (a_sc, b_sc) = (
        Scalar::from_bytes_mod_order(a_bytes),
        Scalar::from_bytes_mod_order(b_bytes),
    );
    let b_pub = (&b_sc * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let (c_pub, d_pub) =
        derive_view_only_subaddress_keys(&a_bytes, &b_pub, 0, 1).ok_or("derive failed")?;

    let mut k = Keccak256::new();
    k.update(b"SubAddr\0");
    k.update(a_bytes);
    k.update(0_u32.to_le_bytes());
    k.update(1_u32.to_le_bytes());
    let m_k = Scalar::from_bytes_mod_order(k.finalize().into());
    assert_eq!(
        d_pub,
        (&(b_sc + m_k) * ED25519_BASEPOINT_TABLE)
            .compress()
            .to_bytes()
    );
    assert_eq!(
        c_pub,
        (&(a_sc * (b_sc + m_k)) * ED25519_BASEPOINT_TABLE)
            .compress()
            .to_bytes()
    );

    let mut s = Sha256::new();
    s.update(b"SubAddr\0");
    s.update(a_bytes);
    s.update(0_u32.to_le_bytes());
    s.update(1_u32.to_le_bytes());
    let m_s = Scalar::from_bytes_mod_order(s.finalize().into());
    assert_ne!(
        d_pub,
        (&(b_sc + m_s) * ED25519_BASEPOINT_TABLE)
            .compress()
            .to_bytes()
    );

    let mut rng = MixedRng::from_seed([0x11; 32], b"xmr-subaddr");
    let (minor1, minor2) = (
        sample_subaddress_minor_index(&mut rng)?,
        sample_subaddress_minor_index(&mut rng)?,
    );
    assert_ne!(minor1, minor2);

    let kp = HybridKeypair::from_seeds(&[0x44; 32], &[0x55; 32]);
    let pk = kp.public_key();
    let sub = format!("8{}", "A".repeat(94));
    let mut ann = SignedNodeAnnouncement {
        network_realm: KAWAUSO_NETWORK_REALM.into(),
        operator_id: derived_operator_id(&pk.ed25519, &pk.mldsa65),
        onion_host: onion_v3_from_ed25519(&pk.ed25519),
        roles: PeerRoleFlags::all_uniform(),
        one_time_xmr_subaddress: sub.clone(),
        minor_index: minor1,
        erc5564_stealth_addr: Some("0x1111111111111111111111111111111111111111".into()),
        expires_at_unix: 1_900_003_600,
        pubkey_ed25519: pk.ed25519,
        pubkey_mldsa65: pk.mldsa65.to_vec(),
        signature_hybrid: Vec::new(),
    };
    let sig = kp.sign(&announcement_canonical_bytes(&ann))?;
    ann.signature_hybrid.extend_from_slice(&sig.ed25519);
    ann.signature_hybrid.extend_from_slice(&sig.mldsa65);
    let used = NullifierCache::new();
    let mut tampered = ann.clone();
    tampered.erc5564_stealth_addr = Some("0x2222222222222222222222222222222222222222".into());
    assert!(verify_and_claim_announcement(&tampered, 1_900_000_000, &used).is_err());
    let mut spoof = ann.clone();
    spoof.operator_id = "op_fake".into();
    assert!(verify_and_claim_announcement(&spoof, 1_900_000_000, &used).is_err());
    verify_and_claim_announcement(&ann, 1_900_000_000, &used)?;
    assert!(verify_and_claim_announcement(&ann, 1_900_000_000, &used).is_err());
    let dp = allocate_work_fees(ProcessingMode::DeepPool, 20_000, true)?;
    let outs = build_xmr_multi_outputs(&sub, 1_000_000, &sub, Some(&sub), Some(&sub), &dp)?;
    assert_eq!(outs.len(), 4);
    Ok(())
}
