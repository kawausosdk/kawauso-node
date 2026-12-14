//! Tor-routed coordinator NUT-12 voucher keyset fetcher and bounded RAM registry merger.

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::traits::IsIdentity;
use serde_json::Value;

use crate::{RelayNodeError, RelayNodeState};

/// Maximum response body read from `GET {coordinator_url}/v1/network/voucher-keyset` (`32 KiB`).
pub const MAX_VOUCHER_KEYSET_BODY_BYTES: usize = 32 * 1024;

fn decode_valid_curve_pk(raw_hex: &str) -> Option<[u8; 32]> {
    let trimmed = raw_hex.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut pk = [0_u8; 32];
    hex::decode_to_slice(trimmed, &mut pk).ok()?;
    let pt = CompressedEdwardsY(pk).decompress()?;
    (!pt.is_identity() && pt.is_torsion_free()).then_some(pk)
}

fn valid_keyset_id(raw: &str) -> Option<&str> {
    let s = raw.trim();
    (!s.is_empty() && s.len() <= 64).then_some(s)
}

/// Parse a coordinator voucher keyset JSON payload and merge valid keys into `state.voucher_keysets`
/// (bounded to 64 total keys). Supports both `{ keyset_id, keys: { "<denom>": "<64-hex>" } }`
/// and `{ keyset_id, keys: [{ keyset_id?, amount_units, pubkey_hex }] }`.
///
/// # Errors
/// Returns [`RelayNodeError::InvalidTaskPayload`] if the JSON structure is missing a valid `keys` field.
pub fn merge_voucher_keyset_json(
    state: &RelayNodeState,
    val: &Value,
) -> Result<usize, RelayNodeError> {
    let top_id = val
        .get("keyset_id")
        .and_then(Value::as_str)
        .and_then(valid_keyset_id);
    let keys = val
        .get("keys")
        .ok_or(RelayNodeError::InvalidTaskPayload("missing voucher keyset keys"))?;
    let mut merged = 0_usize;
    match keys {
        Value::Object(map) => {
            let ks_id =
                top_id.ok_or(RelayNodeError::InvalidTaskPayload("missing voucher keyset_id"))?;
            for (denom_str, pk_val) in map {
                let Some(amount) = denom_str.trim().parse::<u64>().ok().filter(|&v| v > 0) else {
                    continue;
                };
                let Some(pk) = pk_val.as_str().and_then(decode_valid_curve_pk) else {
                    continue;
                };
                if state.register_voucher_mint_key(ks_id.to_owned(), amount, pk) {
                    merged += 1;
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                let Some(ks_id) = item
                    .get("keyset_id")
                    .and_then(Value::as_str)
                    .and_then(valid_keyset_id)
                    .or(top_id)
                else {
                    continue;
                };
                let Some(amount) = item
                    .get("amount_units")
                    .and_then(Value::as_u64)
                    .filter(|&v| v > 0)
                else {
                    continue;
                };
                let Some(pk) = item
                    .get("pubkey_hex")
                    .and_then(Value::as_str)
                    .and_then(decode_valid_curve_pk)
                else {
                    continue;
                };
                if state.register_voucher_mint_key(ks_id.to_owned(), amount, pk) {
                    merged += 1;
                }
            }
        }
        _ => return Err(RelayNodeError::InvalidTaskPayload("invalid voucher keyset keys")),
    }
    Ok(merged)
}

/// Fetch `GET {coordinator_url}/v1/network/voucher-keyset` over Tor (`<= 32 KiB`) and merge valid keys.
///
/// # Errors
/// Returns [`RelayNodeError`] on invalid coordinator URL, Tor failure, oversized body, or bad JSON.
pub async fn sync_voucher_keyset_once(
    state: &RelayNodeState,
    coordinator_url: &str,
) -> Result<usize, RelayNodeError> {
    let raw = format!(
        "{}/v1/network/voucher-keyset",
        coordinator_url.trim_end_matches('/')
    );
    let url = state.worker.validate_target_url(&raw)?;
    let mut resp = state.worker.client().get(url).send().await?;
    let status = resp.status();
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > MAX_VOUCHER_KEYSET_BODY_BYTES {
            return Err(RelayNodeError::ResponseTooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        return Err(RelayNodeError::UpstreamStatus {
            status: status.as_u16(),
            body: "voucher keyset fetch failed".into(),
        });
    }
    let val: Value = serde_json::from_slice(&buf)
        .map_err(|_| RelayNodeError::InvalidTaskPayload("invalid voucher keyset JSON"))?;
    merge_voucher_keyset_json(state, &val)
}
