//! Fail-closed Ed25519 coordinator authentication for `POST/DELETE /v1/watch/ticket`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use ed25519_dalek::{Signature, VerifyingKey};
use node_rewards::NullifierCache;
use pqc_kem::decapsulation_key_from_bytes;

use crate::{RelayNodeError, RelayNodeState};

/// HTTP header carrying the Unix timestamp (seconds) bound into coordinator watch requests.
pub const HEADER_WATCH_TS: &str = "x-kawauso-watch-ts";
/// HTTP header carrying the hex-encoded 64-byte Ed25519 signature over the coordinator digest.
pub const HEADER_WATCH_SIG: &str = "x-kawauso-watch-sig";
/// Maximum allowed clock skew (seconds) for coordinator watch requests.
pub const MAX_WATCH_AUTH_SKEW_SECS: u64 = 60;

const WATCH_COORD_DOMAIN: &[u8] = b"kawauso.watch_coord.v1\0";

/// Domain-separated BLAKE3 digest binding method, `ticket_id`, body hash, and timestamp.
#[must_use]
pub fn watch_coord_digest(method: &str, ticket_id: &str, body: &[u8], ts_unix: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(WATCH_COORD_DOMAIN);
    h.update(method.as_bytes());
    h.update(b"\0");
    h.update(ticket_id.as_bytes());
    h.update(b"\0");
    h.update(blake3::hash(body).as_bytes());
    h.update(b"\0");
    h.update(&ts_unix.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Verify pinned coordinator Ed25519 signature, timestamp freshness, and single-use replay guard.
///
/// # Errors
/// Returns `WatchCoordinatorUnconfigured` (`503`) if no pubkey is pinned, or `WatchUnauthorized`
/// (`401`) on missing/invalid headers, timestamp skew > 60s, weak key, invalid signature, or replay.
pub fn verify_coordinator_request(
    expected_pk: Option<[u8; 32]>,
    replay_cache: &NullifierCache,
    headers: &HeaderMap,
    method: &str,
    ticket_id: &str,
    body: &[u8],
) -> Result<(), RelayNodeError> {
    let pk_bytes = expected_pk.ok_or(RelayNodeError::WatchCoordinatorUnconfigured)?;
    let ts: u64 = headers
        .get(HEADER_WATCH_TS)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or(RelayNodeError::WatchUnauthorized)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if ts.abs_diff(now) > MAX_WATCH_AUTH_SKEW_SECS {
        return Err(RelayNodeError::WatchUnauthorized);
    }
    let sig_hex = headers
        .get(HEADER_WATCH_SIG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or(RelayNodeError::WatchUnauthorized)?;
    let sig_raw = hex::decode(sig_hex).map_err(|_| RelayNodeError::WatchUnauthorized)?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| RelayNodeError::WatchUnauthorized)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| RelayNodeError::WatchUnauthorized)?;
    if vk.is_weak() {
        return Err(RelayNodeError::WatchUnauthorized);
    }
    let sig = Signature::from_bytes(&sig_bytes);
    let digest = watch_coord_digest(method, ticket_id, body, ts);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| RelayNodeError::WatchUnauthorized)?;
    let replay_ttl = Duration::from_secs(2 * MAX_WATCH_AUTH_SKEW_SECS + 10);
    if !replay_cache.try_insert_unique(hex::encode(digest), replay_ttl) {
        return Err(RelayNodeError::WatchUnauthorized);
    }
    Ok(())
}

pub(crate) fn hydrate_watch_env(
    mut state: RelayNodeState,
) -> Result<RelayNodeState, RelayNodeError> {
    if let Some(seed_hex) = env_non_empty("KAWAUSO_WATCH_KEY_SEED_HEX") {
        let seed = decode_32(&seed_hex, "invalid KAWAUSO_WATCH_KEY_SEED_HEX")?;
        let dk = decapsulation_key_from_bytes(&seed).map_err(|_| {
            RelayNodeError::InvalidTaskPayload("invalid KAWAUSO_WATCH_KEY_SEED_HEX")
        })?;
        state = state.with_watch_decapsulation_key(dk);
    }
    if let Some(pk_hex) = env_non_empty("KAWAUSO_WATCH_COORDINATOR_PK_HEX") {
        let pk = decode_32(&pk_hex, "invalid KAWAUSO_WATCH_COORDINATOR_PK_HEX")?;
        let vk = VerifyingKey::from_bytes(&pk).map_err(|_| {
            RelayNodeError::InvalidTaskPayload("invalid KAWAUSO_WATCH_COORDINATOR_PK_HEX")
        })?;
        if vk.is_weak() {
            return Err(RelayNodeError::InvalidTaskPayload(
                "weak KAWAUSO_WATCH_COORDINATOR_PK_HEX",
            ));
        }
        state = state.with_watch_coordinator_pubkey(pk);
    }
    Ok(state)
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn decode_32(raw: &str, msg: &'static str) -> Result<[u8; 32], RelayNodeError> {
    hex::decode(raw.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(RelayNodeError::InvalidTaskPayload(msg))
}
