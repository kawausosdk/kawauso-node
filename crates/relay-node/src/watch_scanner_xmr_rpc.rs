//! Tor-routed Monero daemon JSON-RPC block/tx poller for active watch tickets.

use std::sync::Arc;

use reqwest::Url;
use serde_json::{Value, json};

use crate::watch_scanner_post::{DetectedPayment, post_json_bounded};
use crate::watch_scanner_xmr::{XmrWatchTargets, parse_xmr_decoded_tx, scan_xmr_tx_outputs};
use crate::{RelayNodeError, TorWorker};

/// Default Monero daemon RPC base URL (HTTPS routed strictly through Tor `socks5h://`).
pub const DEFAULT_XMR_DAEMON_URL: &str = "https://node.sethforprivacy.com";
/// Maximum new Monero blocks scanned per 20-second tick.
pub const MAX_XMR_BLOCKS_PER_TICK: u64 = 5;
const MAX_XMR_TXS_PER_BLOCK: usize = 128;
const XMR_TX_BATCH_SIZE: usize = 4;
const MAX_STALE_CURSOR_LAG: u64 = 50;

/// Per-scanner Monero chain height cursor kept strictly in RAM.
#[derive(Debug, Default, Clone, Copy)]
pub struct XmrScanCursor {
    pub last_scanned_height: Option<u64>,
}

/// Pre-compiled Monero watch entry backed by cached `XmrWatchTargets`.
#[derive(Debug, Clone)]
pub(crate) struct CompiledXmrWatch {
    pub ticket_id: String,
    pub network_realm: String,
    pub targets: Arc<XmrWatchTargets>,
}

/// Poll the Monero daemon over Tor for new blocks and scan transactions against cached XMR watches.
///
/// # Errors
/// Returns [`RelayNodeError`] if the daemon tip query fails over Tor.
pub(crate) async fn poll_xmr_watches(
    worker: &TorWorker,
    daemon_url: &Url,
    compiled: Arc<Vec<CompiledXmrWatch>>,
    cursor: &mut XmrScanCursor,
) -> Result<(u64, Vec<DetectedPayment>), RelayNodeError> {
    let tip = fetch_block_tip(worker, daemon_url).await?;
    if compiled.is_empty() {
        cursor.last_scanned_height = Some(tip);
        return Ok((tip, Vec::new()));
    }
    let min_start = tip.saturating_sub(MAX_STALE_CURSOR_LAG);
    let start = cursor
        .last_scanned_height
        .map_or_else(|| tip.saturating_sub(2), |h| h.saturating_add(1).max(min_start));
    if start > tip { return Ok((tip, Vec::new())); }
    let end = tip.min(start.saturating_add(MAX_XMR_BLOCKS_PER_TICK.saturating_sub(1)));
    let mut detections = Vec::new();
    for height in start..=end {
        let Ok(hashes) = fetch_block_tx_hashes(worker, daemon_url, height).await else { break };
        let mut block_ok = true;
        for batch in hashes.chunks(XMR_TX_BATCH_SIZE) {
            let Ok(txs) = fetch_decoded_txs(worker, daemon_url, batch).await else {
                block_ok = false;
                break;
            };
            let watches = Arc::clone(&compiled);
            let Ok(hits) = tokio::task::spawn_blocking(move || match_tx_batch(&txs, height, tip, &watches)).await else {
                block_ok = false;
                break;
            };
            detections.extend(hits);
        }
        if !block_ok { break; }
        cursor.last_scanned_height = Some(height);
    }
    Ok((tip, detections))
}

fn match_tx_batch(
    txs: &[(String, String)], block_height: u64, tip: u64, compiled: &[CompiledXmrWatch],
) -> Vec<DetectedPayment> {
    let confs = u32::try_from(tip.saturating_sub(block_height).saturating_add(1)).unwrap_or(u32::MAX);
    let mut out = Vec::new();
    for (tx_hash, as_json) in txs {
        let Some((pubkeys, outputs)) = parse_xmr_decoded_tx(as_json) else { continue };
        for w in compiled {
            let (view_secret, targets) = w.targets.as_ref();
            if let Some(pico) = scan_xmr_tx_outputs(&pubkeys, &outputs, view_secret, targets) {
                out.push(DetectedPayment {
                    ticket_id: w.ticket_id.clone(), network_realm: w.network_realm.clone(),
                    tx_hash: tx_hash.clone(), base_units: pico, block_height, confirmations: confs,
                });
            }
        }
    }
    out
}

async fn fetch_block_tip(worker: &TorWorker, base: &Url) -> Result<u64, RelayNodeError> {
    let url = base.join("/json_rpc").map_err(|e| RelayNodeError::InvalidTargetUrl(e.to_string()))?;
    let body = json!({ "jsonrpc": "2.0", "id": "0", "method": "get_block_count" });
    let resp = post_json_bounded(worker, &url, &body).await?;
    if resp.get("error").is_some() {
        return Err(RelayNodeError::WatchTicket("get_block_count RPC error".to_owned()));
    }
    let count = resp.get("result").and_then(|r| r.get("count")).and_then(Value::as_u64)
        .ok_or_else(|| RelayNodeError::WatchTicket("missing get_block_count result".to_owned()))?;
    Ok(count.saturating_sub(1))
}

async fn fetch_block_tx_hashes(worker: &TorWorker, base: &Url, height: u64) -> Result<Vec<String>, RelayNodeError> {
    let url = base.join("/json_rpc").map_err(|e| RelayNodeError::InvalidTargetUrl(e.to_string()))?;
    let body = json!({ "jsonrpc": "2.0", "id": "0", "method": "get_block", "params": { "height": height } });
    let resp = post_json_bounded(worker, &url, &body).await?;
    if resp.get("error").is_some() {
        return Err(RelayNodeError::WatchTicket("get_block RPC error".to_owned()));
    }
    let result = resp.get("result")
        .ok_or_else(|| RelayNodeError::WatchTicket("missing get_block result".to_owned()))?;
    Ok(result.get("tx_hashes").and_then(Value::as_array).map(|arr| {
        arr.iter().filter_map(Value::as_str).map(str::to_ascii_lowercase)
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .take(MAX_XMR_TXS_PER_BLOCK).collect()
    }).unwrap_or_default())
}

async fn fetch_decoded_txs(worker: &TorWorker, base: &Url, hashes: &[String]) -> Result<Vec<(String, String)>, RelayNodeError> {
    if hashes.is_empty() { return Ok(Vec::new()); }
    let url = base.join("/get_transactions").map_err(|e| RelayNodeError::InvalidTargetUrl(e.to_string()))?;
    let body = json!({ "txs_hashes": hashes, "decode_as_json": true, "prune": true });
    let resp = post_json_bounded(worker, &url, &body).await?;
    if resp.get("status").and_then(Value::as_str).is_some_and(|s| s != "OK") {
        return Err(RelayNodeError::WatchTicket("get_transactions status not OK".to_owned()));
    }
    let arr = resp.get("txs").and_then(Value::as_array)
        .ok_or_else(|| RelayNodeError::WatchTicket("missing get_transactions txs".to_owned()))?;
    Ok(arr.iter().filter_map(|t| {
        let hash = t.get("tx_hash")?.as_str()?.to_ascii_lowercase();
        let json_str = t.get("as_json")?.as_str()?.to_owned();
        (hash.len() == 64).then_some((hash, json_str))
    }).collect())
}
