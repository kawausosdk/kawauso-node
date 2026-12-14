//! Unit tests for Monero `RingCT` `outPk` verification, EVM USDC logs, and attestation signing.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use pqc_kem::{XWING_CT_LEN, encapsulate, encrypt_with_aad, generate_key_pair};
use relay_node::watch_scanner_evm::{
    DEFAULT_USDC_CONTRACT, ERC20_TRANSFER_TOPIC0, pad_evm_address_topic, parse_evm_usdc_logs,
};
use relay_node::watch_scanner_xmr::{
    MONERO_H_BYTES, ParsedXmrOutput, build_xmr_watch_targets, decode_xmr_address,
    parse_xmr_decoded_tx, scan_xmr_tx_outputs,
};
use relay_node::{
    DEFAULT_TOR_TASK_TIMEOUT, DetectedPayment, RelayNodeState, RelayWatchStore, TorWorker,
    WATCH_TICKET_AAD, build_signed_detection_attestation, verify_detection_attestation,
};
use serde_json::json;
use sha3::{Digest, Keccak256};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn make_primary_xmr_addr(spend_pk: &[u8; 32], view_pk: &[u8; 32]) -> String {
    let mut raw = [0_u8; 69];
    raw[0] = 0x12;
    raw[1..33].copy_from_slice(spend_pk);
    raw[33..65].copy_from_slice(view_pk);
    let cksum = Keccak256::digest(&raw[..65]);
    raw[65..69].copy_from_slice(&cksum[..4]);
    let mut out = [b'1'; 95];
    let enc = |src: &[u8], dst: &mut [u8]| {
        let mut n = src.iter().fold(0_u64, |acc, &b| (acc << 8) | u64::from(b));
        for slot in dst.iter_mut().rev() { *slot = B58[usize::try_from(n % 58).unwrap_or(0)]; n /= 58; }
    };
    for i in 0..8 { enc(&raw[i * 8..i * 8 + 8], &mut out[i * 11..i * 11 + 11]); }
    enc(&raw[64..69], &mut out[88..95]);
    String::from_utf8_lossy(&out).into_owned()
}

fn encrypt_rct_amount(amount: u64, hs: &Scalar) -> [u8; 8] {
    let mask: [u8; 32] = Keccak256::new().chain_update(b"amount").chain_update(hs.as_bytes()).finalize().into();
    let plain = amount.to_le_bytes();
    std::array::from_fn(|i| plain[i] ^ mask[i])
}

fn rct_out_pk(amount: u64, hs: &Scalar) -> Result<[u8; 32], &'static str> {
    let h_pt = CompressedEdwardsY(MONERO_H_BYTES).decompress().ok_or("bad H")?;
    let y = Scalar::from_bytes_mod_order(
        Keccak256::new().chain_update(b"commitment_mask").chain_update(hs.as_bytes()).finalize().into(),
    );
    Ok((EdwardsPoint::mul_base(&y) + Scalar::from(amount) * h_pt).compress().to_bytes())
}

#[test]
fn xmr_primary_subaddress_ringct_and_forged_ecdh_rejection() -> TestResult {
    assert!(CompressedEdwardsY(MONERO_H_BYTES).decompress().is_some());
    let (b_spend, a_view) = (Scalar::from_bytes_mod_order([0x11_u8; 32]), Scalar::from_bytes_mod_order([0x22_u8; 32]));
    let (spend_pt, view_pt) = (EdwardsPoint::mul_base(&b_spend), EdwardsPoint::mul_base(&a_view));
    let (spend_bytes, view_bytes) = (spend_pt.compress().to_bytes(), view_pt.compress().to_bytes());
    let view_hex = hex::encode(a_view.to_bytes());
    let primary_addr = make_primary_xmr_addr(&spend_bytes, &view_bytes);
    let (vk_prim, targets_prim) = build_xmr_watch_targets(&primary_addr, &view_hex).ok_or("prim")?;
    assert_eq!(targets_prim.len(), 33);

    // 1) Primary output at vout[1] with valid RingCT outPk commitment (1.25 XMR)
    let r1 = Scalar::from_bytes_mod_order([0x33_u8; 32]);
    let tx_pub_1 = EdwardsPoint::mul_base(&r1).compress().to_bytes();
    let deriv_1 = (view_pt * r1).mul_by_cofactor().compress().to_bytes();
    let hs_1 = Scalar::from_bytes_mod_order(Keccak256::digest([deriv_1.as_slice(), &[1_u8]].concat()).into());
    let p_1 = (EdwardsPoint::mul_base(&hs_1) + spend_pt).compress().to_bytes();
    let amount_1 = 1_250_000_000_000_u64;
    let enc_1 = encrypt_rct_amount(amount_1, &hs_1);
    let out_pk_1 = rct_out_pk(amount_1, &hs_1)?;
    let mut extra = vec![0x01];
    extra.extend_from_slice(&tx_pub_1);
    let decoded = json!({
        "extra": extra,
        "vout": [
            { "amount": 0, "target": { "tagged_key": { "key": hex::encode([0xaa_u8; 32]) } } },
            { "amount": 0, "target": { "tagged_key": { "key": hex::encode(p_1) } } }
        ],
        "rct_signatures": {
            "ecdhInfo": [{ "amount": "0000000000000000" }, { "amount": hex::encode(enc_1) }],
            "outPk": [hex::encode([0xbb_u8; 32]), { "mask": hex::encode(out_pk_1) }]
        }
    }).to_string();
    let (pks, outs) = parse_xmr_decoded_tx(&decoded).ok_or("parse decoded tx")?;
    assert_eq!(scan_xmr_tx_outputs(&pks, &outs, &vk_prim, &targets_prim), Some(amount_1));

    // 2) Forged ecdhInfo amount against a 0-amount outPk commitment MUST return None!
    let zero_out_pk = rct_out_pk(0, &hs_1)?;
    let forged = [ParsedXmrOutput { output_pubkey: p_1, enc_amount: Some(enc_1), out_pk: Some(zero_out_pk), plaintext_amount: 0 }];
    assert_eq!(scan_xmr_tx_outputs(&[tx_pub_1], &forged, &vk_prim, &targets_prim), None);
    let zero_both = [ParsedXmrOutput { output_pubkey: p_1, enc_amount: Some(encrypt_rct_amount(0, &hs_1)), out_pk: Some(zero_out_pk), plaintext_amount: 0 }];
    assert_eq!(scan_xmr_tx_outputs(&[tx_pub_1], &zero_both, &vk_prim, &targets_prim), None);

    // 3) Subaddress (0, 5) with real outPk
    let sub5 = stealth::derive_monero_subaddress(&hex::encode(spend_bytes), &view_hex, 0, 5)?;
    let (net, d5_b, c5_b) = decode_xmr_address(&sub5.address).ok_or("decode sub5")?;
    assert_eq!(net, 0x2a);
    let (d5_pt, c5_pt) = (CompressedEdwardsY(d5_b).decompress().ok_or("d5")?, CompressedEdwardsY(c5_b).decompress().ok_or("c5")?);
    let r2 = Scalar::from_bytes_mod_order([0x44_u8; 32]);
    let (tx_pub_2, deriv_2) = ((d5_pt * r2).compress().to_bytes(), (c5_pt * r2).mul_by_cofactor().compress().to_bytes());
    let hs_2 = Scalar::from_bytes_mod_order(Keccak256::digest([deriv_2.as_slice(), &[0_u8]].concat()).into());
    let p_2 = (EdwardsPoint::mul_base(&hs_2) + d5_pt).compress().to_bytes();
    let amount_2 = 500_000_000_000_u64;
    let out_2 = ParsedXmrOutput { output_pubkey: p_2, enc_amount: Some(encrypt_rct_amount(amount_2, &hs_2)), out_pk: Some(rct_out_pk(amount_2, &hs_2)?), plaintext_amount: 0 };
    assert_eq!(scan_xmr_tx_outputs(&[tx_pub_2], &[out_2], &vk_prim, &targets_prim), Some(amount_2));
    let (vk_sub, targets_sub) = build_xmr_watch_targets(&sub5.address, &view_hex).ok_or("sub")?;
    assert_eq!(scan_xmr_tx_outputs(&[tx_pub_2], &[out_2], &vk_sub, &targets_sub), Some(amount_2));
    Ok(())
}

#[test]
fn evm_usdc_get_logs_parsing_and_signed_attestation() -> TestResult {
    assert_eq!(ERC20_TRANSFER_TOPIC0, format!("0x{}", hex::encode(Keccak256::digest(b"Transfer(address,address,uint256)"))));
    let watch_addr = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
    let padded = pad_evm_address_topic(watch_addr).ok_or("pad topic")?;
    let mut map = HashMap::from([(padded.clone(), vec![("tkt_usdc_1".to_owned(), "kawauso-mainnet-v1".to_owned())])]);
    let (tx_hex, from_t, amt_hex) = ("a".repeat(64), "0x0000000000000000000000001111111111111111111111111111111111111111", "0x0000000000000000000000000000000000000000000000000000000005f5e100");
    let logs = vec![
        json!({ "address": DEFAULT_USDC_CONTRACT.to_ascii_lowercase(), "removed": false, "topics": [ERC20_TRANSFER_TOPIC0, from_t, padded], "data": amt_hex, "transactionHash": format!("0x{tx_hex}"), "blockNumber": "0x100" }),
        json!({ "address": DEFAULT_USDC_CONTRACT, "removed": true, "topics": [ERC20_TRANSFER_TOPIC0, from_t, padded], "data": amt_hex, "transactionHash": format!("0x{}", "b".repeat(64)), "blockNumber": "0x100" }),
        json!({ "address": "0x000000000000000000000000000000000000dead", "topics": [ERC20_TRANSFER_TOPIC0, from_t, padded], "data": amt_hex, "transactionHash": format!("0x{}", "c".repeat(64)), "blockNumber": "0x100" }),
    ];
    let hits = parse_evm_usdc_logs(&logs, DEFAULT_USDC_CONTRACT, 0x10b, &map);
    map.clear();
    assert_eq!(hits, vec![DetectedPayment { ticket_id: "tkt_usdc_1".to_owned(), network_realm: "kawauso-mainnet-v1".to_owned(), tx_hash: tx_hex, base_units: 100_000_000, block_height: 0x100, confirmations: 12 }]);
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), DEFAULT_TOR_TASK_TIMEOUT)?;
    let state = RelayNodeState::new(worker)?.with_operator_id("op_scanner");
    let att = build_signed_detection_attestation(&state, &hits[0])?;
    verify_detection_attestation(&att)?;
    let ((dk, ek), store) = (generate_key_pair(), RelayWatchStore::new());
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let plain = serde_json::to_vec(&json!({ "v": 1, "ticket_id": "tkt_snap", "network_realm": "kawauso-mainnet-v1", "rail": "USDC", "address": watch_addr, "required_confirmations": 12, "expires_at_unix": now + 600 }))?;
    let (ct, ss) = encapsulate(&ek);
    let mut env = Vec::with_capacity(XWING_CT_LEN + 256);
    env.extend_from_slice(&ct);
    env.extend_from_slice(&encrypt_with_aad(&ss, &plain, WATCH_TICKET_AAD)?);
    store.insert_sealed(&dk, "tkt_snap", &URL_SAFE_NO_PAD.encode(env))?;
    assert_eq!(store.snapshot_active().len(), 1);
    Ok(())
}
