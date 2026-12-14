//! Zcash Unified Address (`u1...`) and Sapling (`zs1...`) validation and diversified rotation.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::StealthError;
use crate::bech32::{BECH32_CONST, BECH32M_CONST, verify_bech32_checksum};

const UA_MIN_LEN: usize = 60;
const UA_MAX_LEN: usize = 512;
const UA_MIN_PAYLOAD_BYTES: usize = 48;
const SAPLING_EXACT_LEN: usize = 78;
const SAPLING_EXACT_PAYLOAD_BYTES: usize = 43;
const MAX_RECEIVER_POOL: usize = 128;
const MIN_NONCE_HEX_LEN: usize = 32;
const MAX_NONCE_HEX_LEN: usize = 128;
const ZEC_ROTATION_DOMAIN: &[u8] = b"kawauso.stealth.zec.diversified.v1\0";

/// Supported Zcash shielded address formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZcashAddressKind {
    /// ZIP-316 Unified Address (`u1...`, Bech32m).
    Unified,
    /// Sapling shielded address (`zs1...`, Bech32).
    Sapling,
}

/// Result of deterministic per-checkout Zcash diversified receiver selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZcashSelectionResult {
    /// Selected shielded Zcash address (`u1...` or `zs1...`).
    pub address: String,
    /// Pool index selected (strictly `>= 1`; index `0` is reserved and never reused).
    pub selected_index: u32,
    /// Detected shielded address format.
    pub kind: ZcashAddressKind,
}

/// Validate a Zcash shielded address (`u1...` Bech32m or `zs1...` Bech32).
///
/// Strictly rejects transparent `t1`/`t3`/`t2`/`tm`/`tex1`/`textest1` addresses and mixed-case Bech32.
///
/// # Errors
/// Returns [`StealthError::TransparentZcashRejected`] for transparent addresses, or
/// [`StealthError::InvalidZcashAddress`] for malformed charset, length, padding, or checksum.
pub fn validate_zcash_shielded_address(address: &str) -> Result<ZcashAddressKind, StealthError> {
    let trimmed = address.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("t1")
        || lower.starts_with("t3")
        || lower.starts_with("t2")
        || lower.starts_with("tm")
        || lower.starts_with("tex1")
        || lower.starts_with("textest1")
    {
        return Err(StealthError::TransparentZcashRejected);
    }
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(StealthError::InvalidZcashAddress);
    }
    if let Some(data) = lower.strip_prefix("u1") {
        if !(UA_MIN_LEN..=UA_MAX_LEN).contains(&lower.len()) {
            return Err(StealthError::InvalidZcashAddress);
        }
        let payload_bytes = verify_bech32_checksum("u", data, BECH32M_CONST)?;
        if payload_bytes < UA_MIN_PAYLOAD_BYTES {
            return Err(StealthError::InvalidZcashAddress);
        }
        return Ok(ZcashAddressKind::Unified);
    }
    if let Some(data) = lower.strip_prefix("zs1") {
        if lower.len() != SAPLING_EXACT_LEN {
            return Err(StealthError::InvalidZcashAddress);
        }
        let payload_bytes = verify_bech32_checksum("zs", data, BECH32_CONST)?;
        if payload_bytes != SAPLING_EXACT_PAYLOAD_BYTES {
            return Err(StealthError::InvalidZcashAddress);
        }
        return Ok(ZcashAddressKind::Sapling);
    }
    Err(StealthError::InvalidZcashAddress)
}

/// Deterministically select a diversified Zcash receiver from a merchant's pre-derived pool.
///
/// Index `0` is reserved as the merchant's default receiver and is never returned. All pool
/// entries are validated fail-closed and deduplicated.
///
/// # Errors
/// Returns [`StealthError`] if the pool has `< 2` or `> 128` entries, contains duplicates or
/// invalid/transparent addresses, or `checkout_nonce_hex` is not 32..=128 even hex chars.
pub fn select_zcash_diversified_receiver(
    receivers: &[String],
    checkout_nonce_hex: &str,
) -> Result<ZcashSelectionResult, StealthError> {
    if receivers.len() < 2 || receivers.len() > MAX_RECEIVER_POOL {
        return Err(StealthError::InvalidReceiverPool);
    }
    let trimmed_nonce = checkout_nonce_hex.trim();
    let nonce_hex = trimmed_nonce.strip_prefix("0x").or_else(|| trimmed_nonce.strip_prefix("0X")).unwrap_or(trimmed_nonce);
    if !(MIN_NONCE_HEX_LEN..=MAX_NONCE_HEX_LEN).contains(&nonce_hex.len()) || nonce_hex.len() % 2 != 0 {
        return Err(StealthError::InvalidCheckoutNonce);
    }
    let nonce_bytes = hex::decode(nonce_hex).map_err(|_| StealthError::InvalidCheckoutNonce)?;

    let mut kinds = Vec::with_capacity(receivers.len());
    let mut seen = HashSet::with_capacity(receivers.len());
    for recv in receivers {
        let kind = validate_zcash_shielded_address(recv)?;
        if !seen.insert(recv.trim().to_ascii_lowercase()) {
            return Err(StealthError::InvalidReceiverPool);
        }
        kinds.push(kind);
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(ZEC_ROTATION_DOMAIN);
    hasher.update(&nonce_bytes);
    let digest = hasher.finalize();
    let mut word = [0_u8; 8];
    word.copy_from_slice(&digest.as_bytes()[..8]);

    let rotatable_count = u64::try_from(receivers.len() - 1).map_err(|_| StealthError::InvalidReceiverPool)?;
    let offset = usize::try_from(u64::from_le_bytes(word) % rotatable_count).map_err(|_| StealthError::InvalidReceiverPool)?;
    let selected = 1 + offset;
    let selected_index = u32::try_from(selected).map_err(|_| StealthError::InvalidReceiverPool)?;

    Ok(ZcashSelectionResult {
        address: receivers[selected].trim().to_owned(),
        selected_index,
        kind: kinds[selected],
    })
}
