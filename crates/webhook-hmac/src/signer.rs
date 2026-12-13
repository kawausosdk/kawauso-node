//! Constant-time `HMAC-SHA256(secret, "{timestamp}.{raw_body}")` signing and verification.

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::WebhookError;

type HmacSha256 = Hmac<Sha256>;

fn init_webhook_mac(
    secret: &[u8],
    timestamp: u64,
    raw_body: &[u8],
) -> Result<HmacSha256, WebhookError> {
    if secret.is_empty() {
        return Err(WebhookError::EmptySecret);
    }
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| WebhookError::EmptySecret)?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    Ok(mac)
}

/// Compute lowercase hex-encoded `HMAC-SHA256(secret, "{timestamp}.{raw_body}")`.
///
/// # Errors
/// Returns `WebhookError::EmptySecret` if `secret` is empty.
pub fn sign_webhook(
    secret: &[u8],
    timestamp: u64,
    raw_body: &[u8],
) -> Result<String, WebhookError> {
    Ok(hex::encode(
        init_webhook_mac(secret, timestamp, raw_body)?
            .finalize()
            .into_bytes(),
    ))
}

/// Format `X-PrivacyPay-Signature` header value as `t=<ts>,v1=<hex>`.
pub fn format_signature_header(timestamp: u64, signature_hex: &str) -> String {
    format!("t={timestamp},v1={signature_hex}")
}

/// Parse `t=<ts>,v1=<hex>` header into `(timestamp, signature_hex)`.
///
/// # Errors
/// Returns `WebhookError::MalformedSignatureHeader` if missing or unparseable.
pub fn parse_signature_header(header: &str) -> Result<(u64, String), WebhookError> {
    let (mut timestamp, mut v1_sig) = (None, None);
    for part in header.split(',').map(str::trim) {
        if let Some(ts) = part.strip_prefix("t=") {
            timestamp = Some(
                ts.parse::<u64>()
                    .map_err(|_| WebhookError::MalformedSignatureHeader)?,
            );
        } else if let Some(sig) = part.strip_prefix("v1=").filter(|s| !s.is_empty()) {
            v1_sig = Some(sig.to_owned());
        }
    }
    match (timestamp, v1_sig) {
        (Some(ts), Some(sig)) => Ok((ts, sig)),
        _ => Err(WebhookError::MalformedSignatureHeader),
    }
}

/// Verify a hex-encoded `HMAC-SHA256` signature in constant time using `Mac::verify_slice`.
///
/// # Errors
/// Returns `WebhookError` on empty secret, invalid hex, or signature mismatch.
pub fn verify_webhook_signature(
    secret: &[u8],
    timestamp: u64,
    raw_body: &[u8],
    signature_hex: &str,
) -> Result<(), WebhookError> {
    let expected =
        hex::decode(signature_hex).map_err(|err| WebhookError::InvalidHex(err.to_string()))?;
    init_webhook_mac(secret, timestamp, raw_body)?
        .verify_slice(&expected)
        .map_err(|_| WebhookError::SignatureMismatch)
}

/// Verify `X-PrivacyPay-Timestamp` and `X-PrivacyPay-Signature` (`t=<ts>,v1=<hex>`).
///
/// # Errors
/// Returns `WebhookError` if headers disagree, are malformed, or signature fails verification.
pub fn verify_webhook_header(
    secret: &[u8],
    timestamp_header: u64,
    signature_header: &str,
    raw_body: &[u8],
) -> Result<(), WebhookError> {
    let (parsed_ts, sig_hex) = parse_signature_header(signature_header)?;
    if parsed_ts != timestamp_header {
        return Err(WebhookError::MalformedSignatureHeader);
    }
    verify_webhook_signature(secret, parsed_ts, raw_body, &sig_hex)
}
