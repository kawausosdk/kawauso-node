//! Pre-Production Security Audit v2 regression tests for `node-rewards` (V2-H04, V2-M02).

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
use node_rewards::{
    OfflineFeeInputs, RewardError, allocate_work_fees, build_client_enforced_fee_plan,
    build_xmr_multi_outputs, derive_view_only_subaddress_keys,
};
use trng::MixedRng;
use types::ProcessingMode;

#[test]
fn mrl0006_primary_zero_zero_and_offline_fee_overflow_folding_and_redaction()
-> Result<(), Box<dyn std::error::Error>> {
    let mut a_bytes = [0_u8; 32];
    let mut b_bytes = [0_u8; 32];
    (a_bytes[0], b_bytes[0]) = (7, 11);
    let a_sc = Scalar::from_bytes_mod_order(a_bytes);
    let b_sc = Scalar::from_bytes_mod_order(b_bytes);
    let b_pt = &b_sc * ED25519_BASEPOINT_TABLE;
    let b_pub = b_pt.compress().to_bytes();

    // Primary (0, 0) MUST return (A = a*G, B), distinct from (a*B, B).
    let (c0, d0) =
        derive_view_only_subaddress_keys(&a_bytes, &b_pub, 0, 0).ok_or("primary failed")?;
    let expected_a = (&a_sc * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let wrong_ab = (a_sc * b_pt).compress().to_bytes();
    assert_eq!(d0, b_pub);
    assert_eq!(c0, expected_a);
    assert_ne!(c0, wrong_ab);
    let (c1, d1) =
        derive_view_only_subaddress_keys(&a_bytes, &b_pub, 0, 1).ok_or("subaddress failed")?;
    assert_ne!(d1, b_pub);
    assert_ne!(c1, expected_a);

    // Offline fees: unassigned quote folds into treasury, middle_and_rpc folds into treasury,
    // and Debug redacts treasury_view_key.
    let mut rng = MixedRng::from_seed([0x31; 32], b"sec-v2-fees");
    let sub = format!("8{}", "C".repeat(94));
    let inp = OfflineFeeInputs {
        mode: ProcessingMode::DeepPool,
        total_fee_bps: 200,
        total_fee_units: 20_000,
        seller_xmr_subaddr: &sub,
        seller_piconero: 500_000,
        treasury_xmr_subaddr: &sub,
        treasury_view_key: Some([0xde; 32]),
        treasury_spend_pubkey: Some(b_pub),
        treasury_erc5564_stealth: "0xTreasury",
        quote_xmr_subaddr: Some(&sub),
        quote_erc5564_stealth: None,
        zk_relayer_xmr_subaddr: None,
        zk_relayer_erc5564_stealth: None,
    };
    let dbg = format!("{inp:?}");
    assert!(dbg.contains("[REDACTED]") && !dbg.contains("222"));
    let plan = build_client_enforced_fee_plan(&mut rng, &inp)?;
    assert_eq!(plan.lifi_distribution_fees.len(), 1);
    assert_eq!(plan.lifi_distribution_fees[0].fee_bps, 200);
    let fee_sum: u64 = plan
        .xmr_multi_outputs
        .iter()
        .skip(1)
        .map(|o| o.amount_piconero)
        .sum();
    assert_eq!(fee_sum, 20_000);

    let alloc = allocate_work_fees(ProcessingMode::DeepPool, 100_000, true)?;
    let outs = build_xmr_multi_outputs(&sub, 1_000, &sub, None, None, &alloc)?;
    assert_eq!(outs.len(), 2);
    assert_eq!(outs[1].amount_piconero, 100_000);

    // Verify u128::MAX scaling does not panic/overflow (returns Err(InvalidAmount) cleanly).
    let mut huge_inp = inp.clone();
    huge_inp.total_fee_units = u128::MAX;
    assert!(matches!(
        build_client_enforced_fee_plan(&mut rng, &huge_inp),
        Err(RewardError::InvalidAmount)
    ));
    Ok(())
}
