//! Tor-routed Base mainnet EVM USDC `eth_getLogs` scanner and pure ERC-20 `Transfer` log parser.

use std::collections::HashMap;

use reqwest::Url;
use serde_json::{Value, json};

use crate::watch_scanner_post::{DetectedPayment, post_json_bounded};
use crate::{ActiveWatch, RelayNodeError, TorWorker};

/// Default public Base mainnet JSON-RPC endpoint (routed strictly over Tor `socks5h://`).
pub const DEFAULT_EVM_RPC_URL: &str = "https://base-rpc.publicnode.com";
/// Canonical Base mainnet native USDC ERC-20 contract address.
pub const DEFAULT_USDC_CONTRACT: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
/// Canonical Keccak-256 topic0 for `Transfer(address,address,uint256)`.
pub const ERC20_TRANSFER_TOPIC0: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
/// Maximum new EVM blocks queried per 20-second tick.
pub const MAX_EVM_BLOCKS_PER_TICK: u64 = 20;
const MAX_TOPICS_PER_QUERY: usize = 16;
const MAX_STALE_CURSOR_LAG: u64 = 50;

/// Per-scanner EVM block cursor held strictly in RAM.
#[derive(Debug, Default, Clone, Copy)]
pub struct EvmScanCursor {
    pub last_scanned_block: Option<u64>,
}

fn strip_0x(raw: &str) -> Option<&str> {
    let t = raw.trim();
    t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
}

/// Validate a 20-byte `0x...` EVM address and pad it to a canonical lowercase 32-byte topic.
pub fn pad_evm_address_topic(address: &str) -> Option<String> {
    let hex_part = strip_0x(address)?;
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x000000000000000000000000{}", hex_part.to_ascii_lowercase()))
}

pub(crate) fn parse_hex_u64(raw: &str) -> Option<u64> {
    let h = strip_0x(raw)?;
    (!h.is_empty() && h.len() <= 16).then(|| u64::from_str_radix(h, 16).ok()).flatten()
}

fn parse_uint256_to_u64(raw: &str) -> Option<u64> {
    let h = strip_0x(raw)?;
    if h.is_empty() || h.len() > 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0_u8; 32];
    hex::decode_to_slice(format!("{h:0>64}"), &mut bytes).ok()?;
    if bytes[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut low = [0_u8; 8];
    low.copy_from_slice(&bytes[24..32]);
    let val = u64::from_be_bytes(low);
    (val > 0).then_some(val)
}

/// Parse ERC-20 `Transfer` logs into [`DetectedPayment`] records matched against `watches_by_topic`,
/// rejecting removed logs and any log whose `address` does not match `usdc_contract`.
pub fn parse_evm_usdc_logs<S: std::hash::BuildHasher>(
    logs: &[Value],
    usdc_contract: &str,
    tip: u64,
    watches_by_topic: &HashMap<String, Vec<(String, String)>, S>,
) -> Vec<DetectedPayment> {
    let mut out = Vec::new();
    for log in logs {
        if log.get("removed").and_then(Value::as_bool) == Some(true) { continue; }
        let Some(addr) = log.get("address").and_then(Value::as_str) else { continue };
        if !addr.eq_ignore_ascii_case(usdc_contract) { continue; }
        let Some(topics) = log.get("topics").and_then(Value::as_array) else { continue };
        let Some(t0) = topics.first().and_then(Value::as_str) else { continue };
        if !t0.eq_ignore_ascii_case(ERC20_TRANSFER_TOPIC0) { continue; }
        let Some(t2) = topics.get(2).and_then(Value::as_str).map(str::to_ascii_lowercase) else { continue };
        let Some(targets) = watches_by_topic.get(&t2) else { continue };
        let Some(raw_tx) = log.get("transactionHash").and_then(Value::as_str) else { continue };
        let tx_hex = strip_0x(raw_tx).unwrap_or(raw_tx.trim()).to_ascii_lowercase();
        if tx_hex.len() != 64 || !tx_hex.bytes().all(|b| b.is_ascii_hexdigit()) { continue; }
        let Some(log_block) = log.get("blockNumber").and_then(Value::as_str).and_then(parse_hex_u64) else { continue };
        let Some(amount) = log.get("data").and_then(Value::as_str).and_then(parse_uint256_to_u64) else { continue };
        let confs = u32::try_from(tip.saturating_sub(log_block).saturating_add(1)).unwrap_or(u32::MAX);
        for (ticket_id, network_realm) in targets {
            out.push(DetectedPayment {
                ticket_id: ticket_id.clone(), network_realm: network_realm.clone(),
                tx_hash: tx_hex.clone(), base_units: amount, block_height: log_block, confirmations: confs,
            });
        }
    }
    out
}

/// Poll `eth_blockNumber` and `eth_getLogs` over Tor for active EVM USDC watches.
///
/// # Errors
/// Returns [`RelayNodeError`] if `eth_blockNumber` fails over Tor.
pub(crate) async fn poll_evm_usdc_watches(
    worker: &TorWorker, rpc_url: &Url, usdc_contract: &str,
    watches: &[&ActiveWatch], cursor: &mut EvmScanCursor,
) -> Result<(u64, Vec<DetectedPayment>), RelayNodeError> {
    let tip_body = json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": [] });
    let tip_resp = post_json_bounded(worker, rpc_url, &tip_body).await?;
    if tip_resp.get("error").is_some() {
        return Err(RelayNodeError::WatchTicket("eth_blockNumber RPC error".to_owned()));
    }
    let tip = tip_resp.get("result").and_then(Value::as_str).and_then(parse_hex_u64)
        .ok_or_else(|| RelayNodeError::WatchTicket("missing eth_blockNumber result".to_owned()))?;
    let mut by_topic: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for w in watches {
        if let Some(topic) = pad_evm_address_topic(w.address()) {
            by_topic.entry(topic).or_default().push((w.ticket_id.clone(), w.network_realm.clone()));
        }
    }
    if by_topic.is_empty() { cursor.last_scanned_block = Some(tip); return Ok((tip, Vec::new())); }
    let min_from = tip.saturating_sub(MAX_STALE_CURSOR_LAG);
    let from = cursor.last_scanned_block.map_or_else(|| tip.saturating_sub(5), |b| b.saturating_add(1).max(min_from));
    if from > tip { return Ok((tip, Vec::new())); }
    let to = tip.min(from.saturating_add(MAX_EVM_BLOCKS_PER_TICK.saturating_sub(1)));
    let topics_list: Vec<String> = by_topic.keys().cloned().collect();
    let (mut detections, mut all_ok) = (Vec::new(), true);
    for chunk in topics_list.chunks(MAX_TOPICS_PER_QUERY) {
        let recipient = if chunk.len() == 1 { Value::String(chunk[0].clone()) } else { json!(chunk) };
        let req = json!({
            "jsonrpc": "2.0", "id": 2, "method": "eth_getLogs",
            "params": [{
                "fromBlock": format!("0x{from:x}"), "toBlock": format!("0x{to:x}"),
                "address": usdc_contract, "topics": [ERC20_TRANSFER_TOPIC0, Value::Null, recipient]
            }]
        });
        match post_json_bounded(worker, rpc_url, &req).await {
            Ok(resp) if resp.get("error").is_none() => {
                if let Some(logs) = resp.get("result").and_then(Value::as_array) {
                    detections.extend(parse_evm_usdc_logs(logs, usdc_contract, tip, &by_topic));
                } else { all_ok = false; break; }
            }
            _ => { all_ok = false; break; }
        }
    }
    if all_ok { cursor.last_scanned_block = Some(to); }
    Ok((tip, detections))
}
