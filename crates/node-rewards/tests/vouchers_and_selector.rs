//! Tests for NUT-12 blind work vouchers, per-denomination keys, NaN guard, and per-operator 20% cap.

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
use node_rewards::{
    MAX_NODE_TRAFFIC_BPS, NodeCandidate, NullifierCache, VoucherKeysetRegistry,
    bind_privacy_pool_relay_fee, capped_traffic_weights_bps, hash_to_curve, mint_signed_voucher,
    raw_node_score, select_isolated_circuit_nodes, verify_and_redeem_voucher,
};
use trng::MixedRng;

#[test]
fn nut12_dleq_voucher_per_denomination_and_expiry_checks_work()
-> Result<(), Box<dyn std::error::Error>> {
    let mint_sec = Scalar::from_bytes_mod_order([0x77_u8; 32]);
    let a_pub = (&mint_sec * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let nonce_k = Scalar::from_bytes_mod_order([0x88_u8; 32]);
    let now = 1_750_000_000_u64;
    let exp = now + 600;

    let y_pt = hash_to_curve(b"secret_hop_ticket_1")?;
    assert!(y_pt.is_torsion_free());

    let voucher =
        mint_signed_voucher(&mint_sec, &nonce_k, "ks_1", 500, "secret_hop_ticket_1", exp)?;
    let registry = VoucherKeysetRegistry::new().with_key("ks_1", 500, a_pub);
    let spent = NullifierCache::new();

    // Denomination inflation tampering MUST fail!
    let mut inflated = voucher.clone();
    inflated.amount_units = u64::MAX;
    assert!(verify_and_redeem_voucher(&inflated, &registry, now, &spent).is_err());

    // Expired or over-max-TTL voucher MUST fail!
    assert!(verify_and_redeem_voucher(&voucher, &registry, exp + 1, &spent).is_err());
    assert!(verify_and_redeem_voucher(&voucher, &registry, now - 5_000, &spent).is_err());

    // Low-order/identity mint pubkey MUST fail!
    let bad_reg = VoucherKeysetRegistry::new().with_key("ks_1", 500, [0_u8; 32]);
    assert!(verify_and_redeem_voucher(&voucher, &bad_reg, now, &spent).is_err());

    verify_and_redeem_voucher(&voucher, &registry, now, &spent)?;
    assert!(verify_and_redeem_voucher(&voucher, &registry, now, &spent).is_err());
    assert_eq!(
        bind_privacy_pool_relay_fee("0x1111", "2000", "0x2222", "1000")?
            .groth16_context_hash_hex
            .len(),
        64
    );
    Ok(())
}

#[test]
fn selector_rejects_nan_latency_and_caps_sybil_same_operator_at_20pct()
-> Result<(), Box<dyn std::error::Error>> {
    let nan_node = NodeCandidate::uniform("op_nan", "nan.onion", 9_900, 0.99, f64::NAN);
    let inf_node = NodeCandidate::uniform("op_inf", "inf.onion", 9_900, 0.99, f64::INFINITY);
    assert!(raw_node_score(&nan_node).abs() < f64::EPSILON);
    assert!(raw_node_score(&inf_node).abs() < f64::EPSILON);

    // Operator "op_0" submits 4 identical fast candidates alongside 7 other operators:
    // combined traffic across all 4 slots of "op_0" MUST stay <= 2,000 bps!
    let mut nodes: Vec<NodeCandidate> = (0..4)
        .map(|j| NodeCandidate::uniform("op_0", format!("sybil{j}.onion"), 9_900, 0.99, 10.0))
        .collect();
    for i in 1..8 {
        nodes.push(NodeCandidate::uniform(
            format!("op_{i}"),
            format!("op{i}.onion"),
            9_900,
            0.85,
            400.0,
        ));
    }
    let weights = capped_traffic_weights_bps(&nodes);
    let op0_total: u64 = weights[..4].iter().sum();
    assert!(op0_total <= MAX_NODE_TRAFFIC_BPS);
    assert!(weights.iter().all(|&w| w <= MAX_NODE_TRAFFIC_BPS));

    let mut rng = MixedRng::from_seed([0xaa; 32], b"iso");
    let iso = select_isolated_circuit_nodes(&mut rng, &nodes)?;
    let ops: std::collections::HashSet<&str> = [
        iso.quote_node.operator_id.as_str(),
        iso.rpc_asp_node.operator_id.as_str(),
        iso.middle_hop_node.operator_id.as_str(),
        iso.zk_exit_node.operator_id.as_str(),
    ]
    .into_iter()
    .collect();
    assert_eq!(ops.len(), 4);
    Ok(())
}
