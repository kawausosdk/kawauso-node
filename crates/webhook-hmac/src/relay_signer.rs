//! Relay-scoped target-bound `HMAC-SHA256` signing and freshness-enforced verification.

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::WebhookError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum allowed clock skew / replay window in seconds (`±300s`).
pub const DEFAULT_TIMESTAMP_TOLERANCE_SECS: u64 = 300;

fn init_relay_mac(
    secret: &[u8],
    timestamp: u64,
    target_url: &str,
    raw_body: &[u8],
) -> Result<HmacSha256, WebhookError> {
    if secret.is_empty() {
        return Err(WebhookError::EmptySecret);
    }
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| WebhookError::EmptySecret)?;
    let url_len = u32::try_from(target_url.len()).unwrap_or(u32::MAX);
    mac.update(b"kawauso.relay.v1.");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(&url_len.to_be_bytes());
    mac.update(target_url.as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    Ok(mac)
}

/// Compute relay-scoped `HMAC-SHA256` binding `timestamp`, length-prefixed `target_url`, and `raw_body`.
///
/// # Errors
/// Returns `WebhookError::EmptySecret` if `secret` is empty.
pub fn sign_relay_request(
    secret: &[u8],
    timestamp: u64,
    target_url: &str,
    raw_body: &[u8],
) -> Result<String, WebhookError> {
    Ok(hex::encode(
        init_relay_mac(secret, timestamp, target_url, raw_body)?
            .finalize()
            .into_bytes(),
    ))
}

/// Verify relay-scoped `HMAC-SHA256` covering `timestamp`, `target_url`, and `raw_body`
/// within `±DEFAULT_TIMESTAMP_TOLERANCE_SECS` of `now_unix`.
///
/// # Errors
/// Returns `WebhookError` on stale timestamp, empty secret, invalid hex, or signature mismatch.
pub fn verify_relay_request(
    secret: &[u8],
    timestamp: u64,
    now_unix: u64,
    target_url: &str,
    raw_body: &[u8],
    signature_hex: &str,
) -> Result<(), WebhookError> {
    if now_unix.abs_diff(timestamp) > DEFAULT_TIMESTAMP_TOLERANCE_SECS {
        return Err(WebhookError::TimestampOutOfRange);
    }
    let expected =
        hex::decode(signature_hex).map_err(|err| WebhookError::InvalidHex(err.to_string()))?;
    init_relay_mac(secret, timestamp, target_url, raw_body)?
        .verify_slice(&expected)
        .map_err(|_| WebhookError::SignatureMismatch)
}
