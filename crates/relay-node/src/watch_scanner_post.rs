//! Bounded Tor JSON RPC helpers and signed Ed25519 attestation submission for watch scanning.

use p2p_discovery::is_valid_onion_v3_host;
use reqwest::Url;
use serde_json::Value;
use xmr_watcher::{
    WorkerDetectionAttestation, detection_attestation_digest, verify_detection_attestation,
};

use crate::url_guard::is_forbidden_host;
use crate::{RelayNodeError, RelayNodeState, TorWorker};

/// Strict maximum response body read for scanner RPC and coordinator replies (`1 MiB`).
pub const MAX_SCANNER_RESPONSE_BYTES: usize = 1024 * 1024;

/// On-chain payment detected by the background Monero or EVM watch scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedPayment {
    pub ticket_id: String,
    pub network_realm: String,
    pub tx_hash: String,
    pub base_units: u64,
    pub block_height: u64,
    pub confirmations: u32,
}

/// Validate a Monero daemon URL routed strictly through Tor `socks5h://`.
/// Permits ONLY public `https://` or Tor v3 `http://*.onion` (never clearnet `http://`).
///
/// # Errors
/// Returns [`RelayNodeError::InvalidTargetUrl`] on malformed, clearnet HTTP, local, or private URLs.
pub fn validate_xmr_daemon_url(
    _worker: &TorWorker,
    raw: &str,
) -> Result<Url, RelayNodeError> {
    let url =
        Url::parse(raw.trim()).map_err(|e| RelayNodeError::InvalidTargetUrl(e.to_string()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RelayNodeError::InvalidTargetUrl("URL userinfo forbidden".to_owned()));
    }
    let host = url
        .host_str()
        .ok_or_else(|| RelayNodeError::InvalidTargetUrl("missing host".to_owned()))?;
    match url.scheme() {
        "https" if !is_forbidden_host(host) => Ok(url),
        "http" if is_valid_onion_v3_host(host) => Ok(url),
        #[cfg(test)]
        "http" if host == "127.0.0.1" || host == "[::1]" => Ok(url),
        _ => Err(RelayNodeError::InvalidTargetUrl(
            "disallowed Monero daemon URL: require https:// or http://*.onion".to_owned(),
        )),
    }
}

/// POST JSON exclusively over `worker` (Tor `socks5h://` + PQ-TLS) with a strict `1 MiB` cap.
///
/// # Errors
/// Fails closed on transport errors, oversized replies, non-2xx statuses, or invalid JSON.
pub(crate) async fn post_json_bounded(
    worker: &TorWorker,
    url: &Url,
    body: &Value,
) -> Result<Value, RelayNodeError> {
    let mut resp = worker.client().post(url.clone()).json(body).send().await?;
    let status = resp.status();
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > MAX_SCANNER_RESPONSE_BYTES {
            return Err(RelayNodeError::ResponseTooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        return Err(RelayNodeError::UpstreamStatus {
            status: status.as_u16(),
            body: String::from_utf8_lossy(&buf).into_owned(),
        });
    }
    serde_json::from_slice(&buf)
        .map_err(|_| RelayNodeError::WatchTicket("invalid JSON from upstream RPC".to_owned()))
}

fn detection_proof_commitment(ticket_id: &str, tx_hash: &str, base_units: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"kawauso.watch.output_proof.v1\0");
    h.update(ticket_id.as_bytes());
    h.update(b"\0");
    h.update(tx_hash.as_bytes());
    h.update(b"\0");
    h.update(&base_units.to_le_bytes());
    let mut out = *h.finalize().as_bytes();
    if out == [0_u8; 32] {
        out[0] = 1;
    }
    out
}

/// Build and sign a canonical v2 [`WorkerDetectionAttestation`] with the node's Ed25519 identity.
///
/// # Errors
/// Returns [`RelayNodeError`] on zero amount, signing failure, or strict self-verification failure.
pub fn build_signed_detection_attestation(
    state: &RelayNodeState,
    payment: &DetectedPayment,
) -> Result<WorkerDetectionAttestation, RelayNodeError> {
    if payment.base_units == 0 {
        return Err(RelayNodeError::WatchTicket("zero payment amount".to_owned()));
    }
    let ed_pk = state.attestation.ed25519_pubkey();
    let operator_id = state
        .local_operator_id
        .clone()
        .unwrap_or_else(|| format!("node-{}", hex::encode(&ed_pk[..8])));
    let units = payment.base_units;
    let mut att = WorkerDetectionAttestation {
        network_realm: payment.network_realm.clone(),
        ticket_id: payment.ticket_id.clone(),
        operator_id,
        worker_pubkey_ed25519: ed_pk,
        subaddress: Some(payment.ticket_id.clone()),
        tx_hash: payment.tx_hash.clone(),
        confirmations: u64::from(payment.confirmations),
        piconero: units,
        block_height: payment.block_height,
        output_proof_commitment: detection_proof_commitment(&payment.ticket_id, &payment.tx_hash, units),
        signature_ed25519: Vec::new(),
    };
    let digest = detection_attestation_digest(&att);
    att.signature_ed25519 = state.attestation.sign_ed25519(&digest)?.to_vec();
    verify_detection_attestation(&att).map_err(|e| RelayNodeError::WatchTicket(e.to_string()))?;
    Ok(att)
}

/// POST a signed [`WorkerDetectionAttestation`] over Tor to `{coordinator_url}/v1/watch/attestation`.
///
/// # Errors
/// Returns [`RelayNodeError`] on invalid coordinator URL, Tor failure, oversized reply, or non-2xx.
pub(crate) async fn post_attestation_over_tor(
    state: &RelayNodeState,
    coordinator_url: &str,
    att: &WorkerDetectionAttestation,
) -> Result<(), RelayNodeError> {
    let raw = format!("{}/v1/watch/attestation", coordinator_url.trim_end_matches('/'));
    let url = state.worker.validate_target_url(&raw)?;
    let body = serde_json::to_value(att)
        .map_err(|_| RelayNodeError::WatchTicket("attestation encode failed".to_owned()))?;
    let _ = post_json_bounded(&state.worker, &url, &body).await?;
    Ok(())
}
