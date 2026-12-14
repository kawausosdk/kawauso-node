//! Regression tests for Red/Blue audit fixes in `relay-node`.

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, VerifyingKey};
use node_rewards::mint_signed_voucher;
use pqc_kem::generate_key_pair;
use relay_node::announce::build_signed_announce_payload;
use relay_node::state::MAX_VOUCHER_KEYSET_KEYS;
use relay_node::voucher_sync::merge_voucher_keyset_json;
use relay_node::watch_scanner_evm::{DEFAULT_EVM_RPC_URL, DEFAULT_USDC_CONTRACT};
use relay_node::watch_scanner_post::{MAX_SCANNER_RESPONSE_BYTES, validate_xmr_daemon_url};
use relay_node::watch_scanner_xmr::parse_xmr_tx_extra_pubkeys;
use relay_node::{
    DEFAULT_TOR_TASK_TIMEOUT, DetectedPayment, RelayNodeState, TorWorker, WorkCredit,
    build_signed_detection_attestation,
};
use serde_json::json;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn xmr_tx_extra_advances_past_overflow_0x04_to_capture_trailing_0x01() {
    let mut extra = vec![0x04, 70]; // 70 additional pubkeys (> MAX_TX_PUBKEYS=64)
    for i in 0_u8..70 {
        extra.extend_from_slice(&[i.wrapping_add(1); 32]);
    }
    let primary = [0xee_u8; 32];
    extra.push(0x01);
    extra.extend_from_slice(&primary);
    let pks = parse_xmr_tx_extra_pubkeys(&extra);
    assert_eq!(pks.len(), 64);
    assert!(pks.contains(&primary), "trailing 0x01 primary tx pubkey must be captured");
}

#[test]
fn scanner_url_transport_defaults_and_zero_amount_rejection() -> TestResult {
    assert_eq!(MAX_SCANNER_RESPONSE_BYTES, 1024 * 1024);
    assert_eq!(DEFAULT_EVM_RPC_URL, "https://base-rpc.publicnode.com");
    assert_eq!(DEFAULT_USDC_CONTRACT, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), DEFAULT_TOR_TASK_TIMEOUT)?;
    assert!(validate_xmr_daemon_url(&worker, "http://xmr-node.cakewallet.com:18081").is_err());
    assert!(validate_xmr_daemon_url(&worker, "https://node.sethforprivacy.com").is_ok());
    let onion = format!("http://{}:18081", p2p_discovery::onion_v3_from_ed25519(&[0x11_u8; 32]));
    assert!(validate_xmr_daemon_url(&worker, &onion).is_ok());
    let state = RelayNodeState::new(worker)?;
    let zero_pay = DetectedPayment {
        ticket_id: "tkt_zero".to_owned(),
        network_realm: "kawauso-mainnet-v1".to_owned(),
        tx_hash: "a".repeat(64),
        base_units: 0,
        block_height: 10,
        confirmations: 1,
    };
    assert!(build_signed_detection_attestation(&state, &zero_pay).is_err());
    Ok(())
}

#[test]
fn announce_payload_binds_optional_payout_xmr_in_canonical_signature() -> TestResult {
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), DEFAULT_TOR_TASK_TIMEOUT)?;
    let (dk, _ek) = generate_key_pair();
    let state = RelayNodeState::new(worker)?
        .with_sphinx_decapsulation_key(dk)
        .with_operator_id("op_payout_test");
    let onion = format!("http://{}.onion", "b".repeat(56));
    let payout = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";
    let payload = build_signed_announce_payload(&state, &onion, 1_750_000_000, Some(payout))?;
    assert_eq!(payload.payout_xmr.as_deref(), Some(payout));
    let mut expected_msg = Vec::new();
    for p in [
        b"kawauso.worker.announce.v1|".as_slice(),
        payload.operator_id.as_bytes(),
        b"|",
        onion.as_bytes(),
        b"|",
        payload.xwing_pk_hex.as_bytes(),
        b"|",
        &1_750_000_000_u64.to_be_bytes(),
        b"|",
        payout.as_bytes(),
    ] {
        expected_msg.extend_from_slice(p);
    }
    let pk_arr: [u8; 32] = hex::decode(&payload.ed25519_pk_hex)?.try_into().map_err(|_| "pk")?;
    let sig_arr: [u8; 64] = hex::decode(&payload.signature_hex)?.try_into().map_err(|_| "sig")?;
    VerifyingKey::from_bytes(&pk_arr)?.verify_strict(&expected_msg, &Signature::from_bytes(&sig_arr))?;
    let no_payout = build_signed_announce_payload(&state, &onion, 1_750_000_000, None)?;
    assert!(no_payout.payout_xmr.is_none());
    assert!(!serde_json::to_string(&no_payout)?.contains("payout_xmr"));
    Ok(())
}

#[test]
fn voucher_keyset_sync_merges_map_and_array_formats_and_enforces_64_key_cap() -> TestResult {
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), DEFAULT_TOR_TASK_TIMEOUT)?;
    let state = RelayNodeState::new(worker)?;
    let sk = Scalar::from_bytes_mod_order([7_u8; 32]);
    let pk_hex = hex::encode((&sk * ED25519_BASEPOINT_TABLE).compress().to_bytes());
    let map_json = json!({ "keyset_id": "ks_map", "keys": { "100": pk_hex } });
    assert_eq!(merge_voucher_keyset_json(&state, &map_json)?, 1);
    let arr_json = json!({
        "keyset_id": "ks_arr",
        "keys": [{ "keyset_id": "ks_arr", "amount_units": 200, "pubkey_hex": pk_hex }]
    });
    assert_eq!(merge_voucher_keyset_json(&state, &arr_json)?, 1);
    let nonce = Scalar::from_bytes_mod_order([9_u8; 32]);
    let voucher = mint_signed_voucher(&sk, &nonce, "ks_map", 100, "secret_sync_1", 2_000_000_000)?;
    let summary = state.verify_credit_at(&WorkCredit::BlindVoucher { voucher }, 1_999_999_900)?;
    assert_eq!(summary.payout_units, 100);
    // Verify 64-key hard RAM cap
    let mut big_keys = serde_json::Map::new();
    for denom in 1_u64..=80 {
        big_keys.insert(denom.to_string(), json!(pk_hex));
    }
    let capped = merge_voucher_keyset_json(&state, &json!({ "keyset_id": "ks_cap", "keys": big_keys }))?;
    assert_eq!(capped, MAX_VOUCHER_KEYSET_KEYS - 2);
    Ok(())
}
