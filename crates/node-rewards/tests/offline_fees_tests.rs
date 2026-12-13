//! Tests for client-enforced LI.FI, Relay, `SwapKit`, 0xbow Groth16, and XMR multi-output fees.

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
use node_rewards::{OfflineFeeInputs, build_client_enforced_fee_plan};
use trng::MixedRng;
use types::ProcessingMode;

#[test]
fn offline_client_enforces_825_175_fee_splits_across_all_rails()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = MixedRng::from_seed([0x5a; 32], b"offline-fees");
    let spend_pub = (&Scalar::from_bytes_mod_order([0x33_u8; 32]) * ED25519_BASEPOINT_TABLE)
        .compress()
        .to_bytes();
    let sub = format!("8{}", "B".repeat(94));
    let plan = build_client_enforced_fee_plan(
        &mut rng,
        &OfflineFeeInputs {
            mode: ProcessingMode::DeepPool,
            total_fee_bps: 200,
            total_fee_units: 20_000,
            seller_xmr_subaddr: &sub,
            seller_piconero: 1_000_000,
            treasury_xmr_subaddr: &sub,
            treasury_view_key: Some([0x22; 32]),
            treasury_spend_pubkey: Some(spend_pub),
            treasury_erc5564_stealth: "0xTreasuryStealth",
            quote_xmr_subaddr: Some(&sub),
            quote_erc5564_stealth: Some("0xQuoteStealth"),
            zk_relayer_xmr_subaddr: Some(&sub),
            zk_relayer_erc5564_stealth: Some("0xZkExitStealth"),
        },
    )?;
    assert!(plan.treasury_xmr_sub_keys_hex.is_some());
    assert_eq!(plan.lifi_distribution_fees[0].fee_bps, 165);
    assert_eq!(plan.lifi_distribution_fees[1].fee_bps, 35);
    assert_eq!(plan.relay_app_fees.len(), 2);
    assert_eq!(plan.swapkit_affiliate_bps, 200);
    assert_eq!(plan.oxbow_groth16_binding.relayer_fee_wei, "2000");
    assert_eq!(plan.xmr_multi_outputs.len(), 4);
    Ok(())
}
