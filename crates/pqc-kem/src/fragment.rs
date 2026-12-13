//! Canonical `CheckoutFragmentPayload` bytes, base64url encoding, and X-Wing `order_ref`.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use types::{CheckoutFragmentPayload, ProcessingMode, SettlementRail};
use x_wing::{DecapsulationKey, EncapsulationKey};
use zeroize::Zeroizing;

use crate::{
    aes::{AES_NONCE_LEN, AES_TAG_LEN, decrypt_with_aad, encrypt_with_aad},
    error::PqcKemError,
    xwing::{XWING_CT_LEN, decapsulate, encapsulate},
};

/// Domain separator for X-Wing + AES-256-GCM encrypted `order_ref` envelopes.
pub const ORDER_REF_AAD: &[u8] = b"kawauso.order_ref.v1";
/// Fixed padding bucket size (bytes) preventing `#fragment` `order_ref` length leakage.
pub const ORDER_REF_PAD_BUCKET: usize = 256;
/// Domain separator prefix for canonical `CheckoutFragmentPayload` signing bytes.
pub const CHECKOUT_SIGNING_DOMAIN: &[u8] = b"kawauso.checkout.v1\0";

/// Encrypt a length-prefixed, bucket-padded `order_ref` into base64url(`xwing_ct || nonce || ct`).
///
/// # Errors
/// Returns `PqcKemError` if `order_ref` exceeds `u16::MAX`, OS randomness fails, or AEAD fails.
pub fn seal_order_ref(ek: &EncapsulationKey, order_ref: &[u8]) -> Result<String, PqcKemError> {
    let len_u16 = u16::try_from(order_ref.len()).map_err(|_| PqcKemError::FieldTooLarge)?;
    let needed = 2 + order_ref.len();
    let padded_len = needed.div_ceil(ORDER_REF_PAD_BUCKET) * ORDER_REF_PAD_BUCKET;
    let mut padded = Zeroizing::new(vec![0_u8; padded_len]);
    getrandom::fill(&mut padded).map_err(|e| PqcKemError::Entropy(e.to_string()))?;
    padded[..2].copy_from_slice(&len_u16.to_be_bytes());
    padded[2..2 + order_ref.len()].copy_from_slice(order_ref);

    let (xwing_ct, shared_secret) = encapsulate(ek);
    let aes_sealed = encrypt_with_aad(&shared_secret, &padded, ORDER_REF_AAD)?;
    let mut raw = Zeroizing::new(Vec::with_capacity(XWING_CT_LEN + aes_sealed.len()));
    raw.extend_from_slice(&xwing_ct);
    raw.extend_from_slice(&aes_sealed);
    Ok(URL_SAFE_NO_PAD.encode(&*raw))
}

/// Decrypt a base64url-encoded `encrypted_order_ref` envelope with `dk` and strip padding.
///
/// # Errors
/// Returns `PqcKemError` on malformed base64url, short envelope, or failed AEAD/length check.
pub fn open_order_ref(
    dk: &DecapsulationKey,
    encoded_order_ref: &str,
) -> Result<Zeroizing<Vec<u8>>, PqcKemError> {
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(encoded_order_ref)
            .map_err(|err| PqcKemError::Base64Decode(err.to_string()))?,
    );
    let min = XWING_CT_LEN + AES_NONCE_LEN + AES_TAG_LEN + 2;
    if raw.len() < min {
        return Err(PqcKemError::SealedTooShort {
            min,
            actual: raw.len(),
        });
    }
    let (xwing_ct, aes_sealed) = raw.split_at(XWING_CT_LEN);
    let shared_secret = decapsulate(dk, xwing_ct)?;
    let padded = decrypt_with_aad(&shared_secret, aes_sealed, ORDER_REF_AAD)?;
    if padded.len() < 2 {
        return Err(PqcKemError::AeadFailed);
    }
    let len = usize::from(u16::from_be_bytes([padded[0], padded[1]]));
    if len > padded.len() - 2 {
        return Err(PqcKemError::AeadFailed);
    }
    Ok(Zeroizing::new(padded[2..2 + len].to_vec()))
}

/// Deterministic canonical signing bytes for `CheckoutFragmentPayload` (excluding signature).
/// Uses domain prefix + big-endian `u32` length-prefixed UTF-8 fields + big-endian `u64` expiry
/// so JS `@noble/post-quantum` and Rust sign/verify identical bytes.
///
/// # Errors
/// Returns `PqcKemError::FieldTooLarge` if any string field exceeds `u32::MAX` bytes.
pub fn canonical_fragment_bytes(payload: &CheckoutFragmentPayload) -> Result<Vec<u8>, PqcKemError> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(CHECKOUT_SIGNING_DOMAIN);
    push_lp_str(&mut out, &payload.destination)?;
    push_lp_str(&mut out, &payload.amount)?;
    push_lp_str(&mut out, rail_label(payload.settlement_rail))?;
    push_lp_str(&mut out, &payload.asset)?;
    push_lp_str(&mut out, &payload.encrypted_order_ref)?;
    push_lp_str(&mut out, &payload.merchant_pubkey_hybrid)?;
    push_lp_str(&mut out, mode_label(payload.mode))?;
    out.extend_from_slice(&payload.expires_at_unix.to_be_bytes());
    Ok(out)
}

/// Encode `CheckoutFragmentPayload` as unpadded base64url JSON for `window.location.hash`.
///
/// # Errors
/// Returns `PqcKemError::Json` if serialization fails.
pub fn encode_fragment_payload(payload: &CheckoutFragmentPayload) -> Result<String, PqcKemError> {
    let json = serde_json::to_vec(payload).map_err(|err| PqcKemError::Json(err.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

/// Decode `CheckoutFragmentPayload` from an unpadded base64url `#fragment` string.
///
/// # Errors
/// Returns `PqcKemError::Base64Decode` or `PqcKemError::Json` on malformed input.
pub fn decode_fragment_payload(fragment: &str) -> Result<CheckoutFragmentPayload, PqcKemError> {
    let trimmed = fragment.strip_prefix('#').unwrap_or(fragment);
    let raw = URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|err| PqcKemError::Base64Decode(err.to_string()))?;
    serde_json::from_slice(&raw).map_err(|err| PqcKemError::Json(err.to_string()))
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) -> Result<(), PqcKemError> {
    let len = u32::try_from(s.len()).map_err(|_| PqcKemError::FieldTooLarge)?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

const fn rail_label(rail: SettlementRail) -> &'static str {
    match rail {
        SettlementRail::NativeXmr => "native_xmr",
        SettlementRail::PrivateUsdc => "private_usdc",
        SettlementRail::UniversalPrivate => "universal_private",
    }
}

const fn mode_label(mode: ProcessingMode) -> &'static str {
    match mode {
        ProcessingMode::Stream => "stream",
        ProcessingMode::DeepPool => "deep_pool",
    }
}
