//! Monero Cryptonote mainnet subaddress derivation (`8...`, 95-char Monero Base58).

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::StealthError;
use crate::xmr_base58::{
    XMR_PAYLOAD_LEN, decode_monero_base58, encode_monero_base58, keccak256_checksum_4,
};

const MAINNET_SUBADDRESS_PREFIX: u8 = 0x2a;
const SUBADDR_DOMAIN: &[u8] = b"SubAddr\0";

/// Derived Monero mainnet subaddress result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoneroSubaddressResult {
    /// 95-character Monero mainnet subaddress starting with `8`.
    pub address: String,
    /// Major account index.
    pub account_index: u32,
    /// Minor subaddress index.
    pub subaddress_index: u32,
}

/// Derive a Monero mainnet subaddress from a merchant's public spend key `B` and private view key `a`.
///
/// Rejects `(account_index == 0, subaddress_index == 0)` to prevent exposing the primary address.
///
/// # Errors
/// Returns [`StealthError`] on invalid hex, non-canonical Ed25519 key/scalar, `(0, 0)` index, or identity point.
pub fn derive_monero_subaddress(
    public_spend_key_hex: &str,
    private_view_key_hex: &str,
    account_index: u32,
    subaddress_index: u32,
) -> Result<MoneroSubaddressResult, StealthError> {
    if account_index == 0 && subaddress_index == 0 {
        return Err(StealthError::InvalidIndex);
    }
    let spend_bytes = decode_hex_32(public_spend_key_hex)?;
    let spend_point = CompressedEdwardsY(*spend_bytes)
        .decompress()
        .ok_or(StealthError::InvalidPublicKey)?;
    if spend_point.compress().as_bytes() != &*spend_bytes
        || spend_point.is_identity()
        || !spend_point.is_torsion_free()
    {
        return Err(StealthError::InvalidPublicKey);
    }

    let view_bytes = decode_hex_32(private_view_key_hex)?;
    let view_scalar = Zeroizing::new(
        Option::<Scalar>::from(Scalar::from_canonical_bytes(*view_bytes))
            .ok_or(StealthError::InvalidScalar)?,
    );
    if *view_scalar == Scalar::ZERO {
        return Err(StealthError::InvalidScalar);
    }
    let canonical_view = Zeroizing::new(view_scalar.to_bytes());

    let mut hasher = Keccak256::new();
    hasher.update(SUBADDR_DOMAIN);
    hasher.update(canonical_view.as_slice());
    hasher.update(account_index.to_le_bytes());
    hasher.update(subaddress_index.to_le_bytes());
    let m_hash = Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
    let m_scalar = Zeroizing::new(Scalar::from_bytes_mod_order(*m_hash));

    let sub_spend = spend_point + EdwardsPoint::mul_base(&m_scalar);
    if sub_spend.is_identity() {
        return Err(StealthError::IdentityPoint);
    }
    let sub_view = *view_scalar * sub_spend;
    if sub_view.is_identity() {
        return Err(StealthError::IdentityPoint);
    }

    let mut payload = [0_u8; XMR_PAYLOAD_LEN];
    payload[0] = MAINNET_SUBADDRESS_PREFIX;
    payload[1..33].copy_from_slice(sub_spend.compress().as_bytes());
    payload[33..65].copy_from_slice(sub_view.compress().as_bytes());
    let checksum = keccak256_checksum_4(&payload[..65]);
    payload[65..69].copy_from_slice(&checksum);

    Ok(MoneroSubaddressResult {
        address: encode_monero_base58(&payload),
        account_index,
        subaddress_index,
    })
}

/// Verify that a Monero mainnet subaddress is valid 95-char Base58 with prefix `0x2a` and valid checksum.
///
/// # Errors
/// Returns [`StealthError::InvalidMoneroAddress`] if length, alphabet, prefix, or checksum fails.
pub fn verify_monero_subaddress_checksum(address: &str) -> Result<(), StealthError> {
    let raw = decode_monero_base58(address)?;
    if raw[0] != MAINNET_SUBADDRESS_PREFIX {
        return Err(StealthError::InvalidMoneroAddress);
    }
    if raw[65..69] != keccak256_checksum_4(&raw[..65]) {
        return Err(StealthError::InvalidMoneroAddress);
    }
    Ok(())
}

fn decode_hex_32(input: &str) -> Result<Zeroizing<[u8; 32]>, StealthError> {
    let trimmed = input.trim();
    if trimmed.len() != 64 {
        return Err(StealthError::InvalidHex);
    }
    let mut out = Zeroizing::new([0_u8; 32]);
    hex::decode_to_slice(trimmed, out.as_mut()).map_err(|_| StealthError::InvalidHex)?;
    Ok(out)
}
