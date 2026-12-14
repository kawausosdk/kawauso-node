//! Background Tor-routed on-chain watch scanner loop (Monero + EVM USDC) with deduplicated attestations.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;

use crate::announce::AnnounceConfig;
use crate::watch_scanner_evm::{
    DEFAULT_EVM_RPC_URL, DEFAULT_USDC_CONTRACT, EvmScanCursor, pad_evm_address_topic,
    poll_evm_usdc_watches,
};
use crate::watch_scanner_post::{
    build_signed_detection_attestation, post_attestation_over_tor, validate_xmr_daemon_url,
};
use crate::watch_scanner_reorg::{TrackedTx, collect_verified_conf_upgrades};
use crate::watch_scanner_xmr::{XmrWatchTargets, build_xmr_watch_targets};
use crate::watch_scanner_xmr_rpc::{
    CompiledXmrWatch, DEFAULT_XMR_DAEMON_URL, XmrScanCursor, poll_xmr_watches,
};
use crate::{ActiveWatch, RelayNodeError, RelayNodeState, TorWorker};

/// Periodic interval between on-chain watch scanner ticks (`20 seconds`).
pub const WATCH_SCAN_INTERVAL: Duration = Duration::from_secs(20);
/// Hard RAM ceiling on deduplicated `(ticket_id, tx_hash)` detections.
pub const MAX_SEEN_DETECTIONS: usize = 2_048;

/// Validated Tor-routed RPC endpoints and coordinator target for the background watch scanner.
#[derive(Debug, Clone)]
pub struct WatchScannerConfig {
    pub coordinator_url: String,
    pub xmr_daemon_url: Url,
    pub evm_rpc_url: Url,
    pub usdc_contract: String,
}

impl WatchScannerConfig {
    /// Hydrate and validate scanner URLs from env vars.
    ///
    /// # Errors
    /// Returns [`RelayNodeError`] on any invalid URL or USDC contract address.
    pub fn from_env(worker: &TorWorker, coordinator_url: &str) -> Result<Self, RelayNodeError> {
        let coord = worker.validate_target_url(coordinator_url)?.as_str().trim_end_matches('/').to_owned();
        let xmr_raw = env_or("KAWAUSO_XMR_DAEMON_URL", DEFAULT_XMR_DAEMON_URL);
        let evm_raw = env_or("KAWAUSO_EVM_RPC_URL", DEFAULT_EVM_RPC_URL);
        let usdc_raw = env_or("KAWAUSO_USDC_CONTRACT", DEFAULT_USDC_CONTRACT);
        if pad_evm_address_topic(&usdc_raw).is_none() {
            return Err(RelayNodeError::InvalidTargetUrl("invalid KAWAUSO_USDC_CONTRACT".to_owned()));
        }
        Ok(Self {
            coordinator_url: coord, xmr_daemon_url: validate_xmr_daemon_url(worker, &xmr_raw)?,
            evm_rpc_url: worker.validate_target_url(&evm_raw)?, usdc_contract: usdc_raw,
        })
    }
}

/// Resolve coordinator URL from dynamic announce config or standalone `KAWAUSO_COORDINATOR_URL`.
pub fn resolve_scanner_coordinator_url(announce: Option<&AnnounceConfig>) -> Option<String> {
    announce.map(|a| a.coordinator_url.clone()).or_else(|| {
        std::env::var("KAWAUSO_COORDINATOR_URL").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
    })
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| default.to_owned())
}

fn is_xmr_rail(r: &str) -> bool { matches!(r.trim().to_ascii_lowercase().as_str(), "xmr" | "nativexmr" | "native_xmr") }
fn is_usdc_rail(r: &str) -> bool { matches!(r.trim().to_ascii_lowercase().as_str(), "usdc" | "privateusdc" | "private_usdc") }

#[derive(Debug, Default)]
struct ScannerLoopState {
    xmr_cursor: XmrScanCursor, evm_cursor: EvmScanCursor,
    seen: HashMap<(String, String), TrackedTx>, xmr_targets_cache: HashMap<String, Arc<XmrWatchTargets>>,
}

fn compile_cached_xmr_watches(
    watches: &[&ActiveWatch],
    cache: &mut HashMap<String, Arc<XmrWatchTargets>>,
) -> Arc<Vec<CompiledXmrWatch>> {
    let mut compiled = Vec::with_capacity(watches.len());
    for w in watches {
        let targets = if let Some(cached) = cache.get(&w.ticket_id) {
            Arc::clone(cached)
        } else if let Some(vk) = w.view_key() && let Some(built) = build_xmr_watch_targets(w.address(), vk) {
            let arc = Arc::new(built);
            cache.insert(w.ticket_id.clone(), Arc::clone(&arc));
            arc
        } else { continue };
        compiled.push(CompiledXmrWatch { ticket_id: w.ticket_id.clone(), network_realm: w.network_realm.clone(), targets });
    }
    Arc::new(compiled)
}

async fn scan_tick(state: &RelayNodeState, cfg: &WatchScannerConfig, ls: &mut ScannerLoopState) {
    let active: Vec<ActiveWatch> = state.watch_store.snapshot_active();
    let ids: HashSet<&str> = active.iter().map(|w| w.ticket_id.as_str()).collect();
    ls.seen.retain(|(tid, _), _| ids.contains(tid.as_str()));
    ls.xmr_targets_cache.retain(|tid, _| ids.contains(tid.as_str()));
    if active.is_empty() {
        ls.xmr_cursor.last_scanned_height = None;
        ls.evm_cursor.last_scanned_block = None;
        return;
    }
    let xmr_w: Vec<&ActiveWatch> = active.iter().filter(|w| is_xmr_rail(&w.rail)).collect();
    let evm_w: Vec<&ActiveWatch> = active.iter().filter(|w| is_usdc_rail(&w.rail)).collect();
    let (mut xmr_tip, mut evm_tip, mut detected) = (None, None, Vec::new());
    if xmr_w.is_empty() { ls.xmr_cursor.last_scanned_height = None; } else {
        let compiled = compile_cached_xmr_watches(&xmr_w, &mut ls.xmr_targets_cache);
        match poll_xmr_watches(&state.worker, &cfg.xmr_daemon_url, compiled, &mut ls.xmr_cursor).await {
            Ok((t, hits)) => { xmr_tip = Some(t); detected.extend(hits.into_iter().map(|p| (true, p))); }
            Err(e) => tracing::debug!(error = %e, "Tor Monero watch scan tick failed"),
        }
    }
    if evm_w.is_empty() { ls.evm_cursor.last_scanned_block = None; } else {
        match poll_evm_usdc_watches(&state.worker, &cfg.evm_rpc_url, &cfg.usdc_contract, &evm_w, &mut ls.evm_cursor).await {
            Ok((t, hits)) => { evm_tip = Some(t); detected.extend(hits.into_iter().map(|p| (false, p))); }
            Err(e) => tracing::debug!(error = %e, "Tor EVM USDC watch scan tick failed"),
        }
    }
    detected.extend(collect_verified_conf_upgrades(&state.worker, cfg, &active, &mut ls.seen, (xmr_tip, evm_tip)).await);
    for (is_xmr, p) in detected {
        let key = (p.ticket_id.clone(), p.tx_hash.clone());
        if ls.seen.get(&key).is_some_and(|t| p.confirmations <= t.last_confs) { continue; }
        let Ok(att) = build_signed_detection_attestation(state, &p) else { continue };
        if let Err(e) = post_attestation_over_tor(state, &cfg.coordinator_url, &att).await {
            tracing::debug!(error = %e, ticket_id = %p.ticket_id, "attestation POST failed");
            continue;
        }
        if ls.seen.len() < MAX_SEEN_DETECTIONS || ls.seen.contains_key(&key) {
            ls.seen.insert(key, TrackedTx { is_xmr, network_realm: p.network_realm, base_units: p.base_units, block_height: p.block_height, last_confs: p.confirmations });
        }
    }
}

/// Spawn the background Tor-only on-chain watch scanner task polling every 20 seconds.
pub fn spawn_watch_scanner(state: RelayNodeState, coordinator_url: String) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(cfg) = WatchScannerConfig::from_env(&state.worker, &coordinator_url) else {
            tracing::warn!("watch scanner disabled: invalid config");
            return;
        };
        let (mut ls, mut ticker) = (ScannerLoopState::default(), tokio::time::interval(WATCH_SCAN_INTERVAL));
        loop { ticker.tick().await; scan_tick(&state, &cfg, &mut ls).await; }
    })
}
