//! Background Tor self-announcer registering this `relay-node` with a coordinator and syncing keysets.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use p2p_discovery::is_valid_onion_v3_host;
use pqc_kem::{encapsulation_key_from_dk, encapsulation_key_to_bytes};
use reqwest::Url;
use serde::Serialize;

use crate::voucher_sync::sync_voucher_keyset_once;
use crate::{RelayNodeError, RelayNodeState, TorWorker};

/// Periodic interval between dynamic worker announcements (`90 seconds`).
pub const WORKER_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(90);

/// Validated coordinator + local `.onion` URLs and optional Monero payout address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnounceConfig {
    pub coordinator_url: String,
    pub node_onion_url: String,
    pub payout_xmr: Option<String>,
}

/// Signed JSON payload posted to `{coordinator_url}/v1/watch/workers/announce`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerAnnouncePayload {
    pub operator_id: String,
    pub onion_url: String,
    pub ed25519_pk_hex: String,
    pub xwing_pk_hex: String,
    pub timestamp_unix: u64,
    pub signature_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payout_xmr: Option<String>,
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn validate_node_onion_url(raw: &str) -> Result<String, RelayNodeError> {
    let url = Url::parse(raw.trim())
        .map_err(|e| RelayNodeError::InvalidTargetUrl(format!("invalid KAWAUSO_NODE_ONION_URL: {e}")))?;
    if !url.username().is_empty() || url.password().is_some()
        || url.query().is_some() || url.fragment().is_some()
        || !matches!(url.path(), "" | "/") || !matches!(url.scheme(), "http" | "https")
    {
        return Err(RelayNodeError::InvalidTargetUrl("KAWAUSO_NODE_ONION_URL must be clean http(s) v3 .onion".into()));
    }
    let host = url.host_str().ok_or_else(|| RelayNodeError::InvalidTargetUrl("missing onion host".into()))?;
    if !is_valid_onion_v3_host(host) {
        return Err(RelayNodeError::InvalidTargetUrl("KAWAUSO_NODE_ONION_URL must be valid Tor v3 .onion".into()));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// Load and validate `KAWAUSO_COORDINATOR_URL`, `KAWAUSO_NODE_ONION_URL`, and optional `KAWAUSO_PAYOUT_XMR`.
///
/// # Errors
/// Fails closed if only one required URL is set or either URL fails strict Tor validation.
pub fn announce_config_from_env(worker: &TorWorker) -> Result<Option<AnnounceConfig>, RelayNodeError> {
    match (env_non_empty("KAWAUSO_COORDINATOR_URL"), env_non_empty("KAWAUSO_NODE_ONION_URL")) {
        (None, None) => Ok(None),
        (Some(coord), Some(onion)) => Ok(Some(AnnounceConfig {
            coordinator_url: worker.validate_target_url(&coord)?.as_str().trim_end_matches('/').to_owned(),
            node_onion_url: validate_node_onion_url(&onion)?,
            payout_xmr: env_non_empty("KAWAUSO_PAYOUT_XMR"),
        })),
        _ => Err(RelayNodeError::InvalidTargetUrl("set both KAWAUSO_COORDINATOR_URL and KAWAUSO_NODE_ONION_URL".into())),
    }
}

/// Build and sign a dynamic worker announcement payload using the node's Ed25519 + X-Wing keys,
/// binding optional `|{payout_xmr}` into the canonical signed message.
///
/// # Errors
/// Returns [`RelayNodeError`] if no X-Wing key is loaded or Ed25519 signing fails.
pub fn build_signed_announce_payload(
    state: &RelayNodeState,
    onion_url: &str,
    timestamp_unix: u64,
    payout_xmr: Option<&str>,
) -> Result<WorkerAnnouncePayload, RelayNodeError> {
    let dk = state.watch_dk.as_deref().or(state.sphinx_dk.as_deref()).ok_or(RelayNodeError::WatchKeyUnavailable)?;
    let xwing_pk_hex = hex::encode(encapsulation_key_to_bytes(encapsulation_key_from_dk(dk)));
    let ed_pk = state.attestation.ed25519_pubkey();
    let operator_id = state.local_operator_id.clone()
        .unwrap_or_else(|| format!("node-{}", hex::encode(&ed_pk[..8])));
    let trimmed_payout = payout_xmr.map(str::trim).filter(|s| !s.is_empty());
    let mut msg = Vec::with_capacity(
        38 + operator_id.len() + onion_url.len() + xwing_pk_hex.len() + trimmed_payout.map_or(0, |a| 1 + a.len()),
    );
    for part in [
        b"kawauso.worker.announce.v1|".as_slice(), operator_id.as_bytes(), b"|",
        onion_url.as_bytes(), b"|", xwing_pk_hex.as_bytes(), b"|", &timestamp_unix.to_be_bytes(),
    ] {
        msg.extend_from_slice(part);
    }
    if let Some(addr) = trimmed_payout {
        msg.push(b'|');
        msg.extend_from_slice(addr.as_bytes());
    }
    let sig = state.attestation.sign_ed25519(&msg)?;
    Ok(WorkerAnnouncePayload {
        operator_id, onion_url: onion_url.to_owned(),
        ed25519_pk_hex: hex::encode(ed_pk), xwing_pk_hex, timestamp_unix,
        signature_hex: hex::encode(sig), payout_xmr: trimmed_payout.map(str::to_owned),
    })
}

/// Send one signed announcement over Tor to `{coordinator_url}/v1/watch/workers/announce`.
///
/// # Errors
/// Returns [`RelayNodeError`] on signing failure, transport failure, or non-2xx status.
pub async fn announce_once(state: &RelayNodeState, cfg: &AnnounceConfig) -> Result<(), RelayNodeError> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let payload = build_signed_announce_payload(state, &cfg.node_onion_url, now, cfg.payout_xmr.as_deref())?;
    let resp = state.worker.client().post(format!("{}/v1/watch/workers/announce", cfg.coordinator_url))
        .json(&payload).send().await?;
    if !resp.status().is_success() {
        return Err(RelayNodeError::UpstreamStatus { status: resp.status().as_u16(), body: "announce rejected".into() });
    }
    Ok(())
}

/// Spawn the background Tor worker self-announcer and NUT-12 voucher keyset sync task (startup + 90s).
pub fn spawn_worker_announcer(state: RelayNodeState, cfg: AnnounceConfig) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(WORKER_ANNOUNCE_INTERVAL);
        loop {
            ticker.tick().await;
            if let Err(err) = announce_once(&state, &cfg).await {
                tracing::debug!(error = %err, "dynamic worker announce over Tor failed");
            }
            if let Err(err) = sync_voucher_keyset_once(&state, &cfg.coordinator_url).await {
                tracing::debug!(error = %err, "coordinator voucher keyset sync over Tor failed");
            }
        }
    })
}
