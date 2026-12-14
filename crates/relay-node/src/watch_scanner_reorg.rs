//! Canonical-chain reorg verification before upgrading confirmations on tracked watch detections.

use std::collections::HashMap;

use reqwest::Url;
use serde_json::{Value, json};

use crate::watch_scanner::WatchScannerConfig;
use crate::watch_scanner_evm::parse_hex_u64;
use crate::watch_scanner_post::{DetectedPayment, post_json_bounded};
use crate::{ActiveWatch, RelayNodeError, TorWorker};

/// Tracked `(ticket_id, tx_hash)` state held strictly in RAM for confirmation upgrades.
#[derive(Debug, Clone)]
pub(crate) struct TrackedTx {
    pub is_xmr: bool,
    pub network_realm: String,
    pub base_units: u64,
    pub block_height: u64,
    pub last_confs: u32,
}

/// Re-verify via pruned `/get_transactions` that a Monero tx is still confirmed at `expected_height`.
/// Returns `Ok(true)` if canonical, `Ok(false)` if orphaned/in-pool/missing, or `Err` on RPC failure.
pub(crate) async fn verify_xmr_tx_canonical(
    worker: &TorWorker,
    daemon_url: &Url,
    tx_hash: &str,
    expected_height: u64,
) -> Result<bool, RelayNodeError> {
    let url = daemon_url
        .join("/get_transactions")
        .map_err(|e| RelayNodeError::InvalidTargetUrl(e.to_string()))?;
    let body = json!({ "txs_hashes": [tx_hash], "decode_as_json": false, "prune": true });
    let resp = post_json_bounded(worker, &url, &body).await?;
    if resp.get("status").and_then(Value::as_str).is_some_and(|s| s != "OK") {
        return Err(RelayNodeError::WatchTicket("XMR reorg check status not OK".to_owned()));
    }
    let Some(tx) = resp.get("txs").and_then(Value::as_array).and_then(|arr| {
        arr.iter().find(|t| {
            t.get("tx_hash").and_then(Value::as_str).is_some_and(|h| h.eq_ignore_ascii_case(tx_hash))
        })
    }) else {
        return Ok(false);
    };
    let in_pool = tx.get("in_pool").and_then(Value::as_bool);
    let height = tx.get("block_height").and_then(Value::as_u64);
    Ok(in_pool == Some(false) && height == Some(expected_height))
}

/// Re-verify via `eth_getTransactionReceipt` + `eth_getBlockByNumber` that an EVM tx is canonical.
/// Returns `Ok(true)` if `status == 0x1` at `expected_height` on the canonical block hash,
/// `Ok(false)` if reorged/reverted/missing, or `Err` on transient RPC failure.
pub(crate) async fn verify_evm_tx_canonical(
    worker: &TorWorker,
    rpc_url: &Url,
    tx_hash: &str,
    expected_height: u64,
) -> Result<bool, RelayNodeError> {
    let tx_0x = if tx_hash.starts_with("0x") || tx_hash.starts_with("0X") {
        tx_hash.to_owned()
    } else {
        format!("0x{tx_hash}")
    };
    let r_req = json!({ "jsonrpc": "2.0", "id": 3, "method": "eth_getTransactionReceipt", "params": [tx_0x] });
    let r_resp = post_json_bounded(worker, rpc_url, &r_req).await?;
    if r_resp.get("error").is_some() {
        return Err(RelayNodeError::WatchTicket("eth_getTransactionReceipt RPC error".to_owned()));
    }
    let result = r_resp
        .get("result")
        .ok_or_else(|| RelayNodeError::WatchTicket("missing receipt result".to_owned()))?;
    if result.is_null() {
        return Ok(false);
    }
    let status_ok = result.get("status").and_then(Value::as_str).and_then(parse_hex_u64) == Some(1);
    let block_ok = result.get("blockNumber").and_then(Value::as_str).and_then(parse_hex_u64) == Some(expected_height);
    let Some(receipt_bhash) = result.get("blockHash").and_then(Value::as_str) else {
        return Ok(false);
    };
    if !status_ok || !block_ok || receipt_bhash.len() != 66 {
        return Ok(false);
    }
    let b_req = json!({
        "jsonrpc": "2.0", "id": 4, "method": "eth_getBlockByNumber",
        "params": [format!("0x{expected_height:x}"), false]
    });
    let b_resp = post_json_bounded(worker, rpc_url, &b_req).await?;
    if b_resp.get("error").is_some() {
        return Err(RelayNodeError::WatchTicket("eth_getBlockByNumber RPC error".to_owned()));
    }
    let block_val = b_resp
        .get("result")
        .ok_or_else(|| RelayNodeError::WatchTicket("missing block result".to_owned()))?;
    if block_val.is_null() {
        return Ok(false);
    }
    Ok(block_val
        .get("hash")
        .and_then(Value::as_str)
        .is_some_and(|h| h.eq_ignore_ascii_case(receipt_bhash)))
}

/// Re-verify every pending confirmation upgrade against the canonical chain, evicting orphaned txs.
pub(crate) async fn collect_verified_conf_upgrades(
    worker: &TorWorker,
    cfg: &WatchScannerConfig,
    active: &[ActiveWatch],
    seen: &mut HashMap<(String, String), TrackedTx>,
    tips: (Option<u64>, Option<u64>),
) -> Vec<(bool, DetectedPayment)> {
    let (xmr_tip, evm_tip) = tips;
    let reqs: HashMap<&str, u32> = active.iter().map(|w| (w.ticket_id.as_str(), w.required_confirmations)).collect();
    let candidates: Vec<(String, String, TrackedTx, u32)> = seen
        .iter()
        .filter_map(|((tid, txh), tr)| {
            let tip = if tr.is_xmr { xmr_tip? } else { evm_tip? };
            if tr.last_confs >= reqs.get(tid.as_str()).copied().unwrap_or(1) { return None; }
            let confs = u32::try_from(tip.saturating_sub(tr.block_height).saturating_add(1)).unwrap_or(u32::MAX);
            (confs > tr.last_confs).then(|| (tid.clone(), txh.clone(), tr.clone(), confs))
        })
        .collect();
    let mut upgrades = Vec::new();
    for (tid, txh, tr, confs) in candidates {
        let verified = if tr.is_xmr {
            verify_xmr_tx_canonical(worker, &cfg.xmr_daemon_url, &txh, tr.block_height).await
        } else {
            verify_evm_tx_canonical(worker, &cfg.evm_rpc_url, &txh, tr.block_height).await
        };
        match verified {
            Ok(true) => upgrades.push((tr.is_xmr, DetectedPayment {
                ticket_id: tid, network_realm: tr.network_realm, tx_hash: txh,
                base_units: tr.base_units, block_height: tr.block_height, confirmations: confs,
            })),
            Ok(false) => { let _ = seen.remove(&(tid, txh)); }
            Err(e) => tracing::debug!(error = %e, ticket_id = %tid, "reorg check skipped on RPC error"),
        }
    }
    upgrades
}
