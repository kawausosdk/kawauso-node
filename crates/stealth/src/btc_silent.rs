//! Bitcoin BIP-352 Silent Payments (`sp1...` / `tsp1...`) Taproot output derivation.

use k256::{ProjectivePoint, Scalar};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use trng::MixedRng;
use zeroize::Zeroizing;

use crate::StealthError;
use crate::bech32::{decode_bech32m, encode_bech32m};
use crate::erc5564_util::{
    compress_point, decode_hex_fixed, parse_compressed_point, parse_nonzero_scalar,
};

/// Two copies of `SHA256(b"BIP0352/SharedSecret")` precomputed for BIP-340 tagged hashing.
const BIP352_TAG_PREFIX: [u8; 64] = [
    0x9f, 0x6d, 0x80, 0x11, 0x58, 0x1e, 0xb6, 0x2d, 0x72, 0xe6, 0x13, 0x60, 0x4c, 0x33, 0x0d, 0xca,
    0x2a, 0x0b, 0xd3, 0x49, 0xe2, 0x4a, 0x46, 0xd9, 0xa2, 0xef, 0x24, 0xb9, 0xa9, 0x8f, 0x41, 0xbd,
    0x9f, 0x6d, 0x80, 0x11, 0x58, 0x1e, 0xb6, 0x2d, 0x72, 0xe6, 0x13, 0x60, 0x4c, 0x33, 0x0d, 0xca,
    0x2a, 0x0b, 0xd3, 0x49, 0xe2, 0x4a, 0x46, 0xd9, 0xa2, 0xef, 0x24, 0xb9, 0xa9, 0x8f, 0x41, 0xbd,
];
const BIP352_PAYLOAD_LEN: usize = 66;
const BIP352_VERSION_ZERO: u8 = 0;
const TAPROOT_WITNESS_VERSION: u8 = 1;

/// Derived Bitcoin BIP-352 Silent Payment Taproot output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bip352StealthResult {
    /// Bech32m Taproot witness v1 address (`bc1p...` mainnet or `tb1p...` testnet).
    pub taproot_address: String,
    /// 33-byte compressed ephemeral secp256k1 public key `A = a * G` (66 lowercase hex chars).
    pub ephemeral_pubkey_hex: String,
    /// 32-byte x-only Taproot output public key `P_k` (64 lowercase hex chars).
    pub output_pubkey_hex: String,
}

/// Parse a BIP-352 Silent Payment address (`sp1...` mainnet or `tsp1...` testnet).
///
/// # Errors
/// Returns [`StealthError::InvalidSilentPaymentAddress`] on invalid encoding, HRP, version, or keys.
pub fn parse_silent_payment_address(
    raw: &str,
) -> Result<(bool, ProjectivePoint, ProjectivePoint), StealthError> {
    let (hrp, version, payload) = decode_bech32m(raw)?;
    let is_testnet = match hrp.as_str() {
        "sp" => false,
        "tsp" => true,
        _ => return Err(StealthError::InvalidSilentPaymentAddress),
    };
    if version != BIP352_VERSION_ZERO || payload.len() != BIP352_PAYLOAD_LEN {
        return Err(StealthError::InvalidSilentPaymentAddress);
    }
    let b_scan = parse_compressed_point(&payload[..33]).map_err(|_| StealthError::InvalidSilentPaymentAddress)?;
    let b_spend = parse_compressed_point(&payload[33..66]).map_err(|_| StealthError::InvalidSilentPaymentAddress)?;
    Ok((is_testnet, b_scan, b_spend))
}

fn derive_t_k(ecdh_compressed: &[u8; 33], output_index: u32) -> Result<Zeroizing<Scalar>, StealthError> {
    let mut hasher = Sha256::new();
    hasher.update(BIP352_TAG_PREFIX);
    hasher.update(ecdh_compressed);
    hasher.update(output_index.to_be_bytes());
    let t_k = Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
    Ok(Zeroizing::new(*parse_nonzero_scalar(&t_k)?))
}

fn derive_with_parsed(
    is_testnet: bool, b_scan: ProjectivePoint, b_spend: ProjectivePoint, a: &Scalar, k: u32,
) -> Result<Bip352StealthResult, StealthError> {
    let eph_compressed = compress_point(&(ProjectivePoint::GENERATOR * *a))?;
    let ecdh_compressed = Zeroizing::new(compress_point(&(b_scan * *a))?);
    let t = derive_t_k(&ecdh_compressed, k)?;
    let p_k_compressed = compress_point(&(b_spend + (ProjectivePoint::GENERATOR * *t)))?;
    let x_only = &p_k_compressed[1..33];
    let hrp = if is_testnet { "tb" } else { "bc" };
    Ok(Bip352StealthResult {
        taproot_address: encode_bech32m(hrp, TAPROOT_WITNESS_VERSION, x_only)?,
        ephemeral_pubkey_hex: hex::encode(eph_compressed),
        output_pubkey_hex: hex::encode(x_only),
    })
}

/// Deterministic BIP-352 Silent Payment Taproot output derivation given ephemeral private key `a`.
///
/// # Errors
/// Returns [`StealthError`] on invalid address, zero/out-of-range scalar, or identity point.
pub fn derive_silent_payment_with_ephemeral(
    sp_address: &str, ephemeral_privkey: &[u8; 32], output_index: u32,
) -> Result<Bip352StealthResult, StealthError> {
    let (is_testnet, b_scan, b_spend) = parse_silent_payment_address(sp_address)?;
    let a = Zeroizing::new(*parse_nonzero_scalar(ephemeral_privkey)?);
    derive_with_parsed(is_testnet, b_scan, b_spend, &a, output_index)
}

/// Derive a fresh BIP-352 Silent Payment Taproot output using CSPRNG `trng` (`output_index = 0`).
///
/// # Errors
/// Returns [`StealthError`] on invalid Silent Payment address or CSPRNG entropy failure.
pub fn derive_silent_payment_output(sp_address: &str) -> Result<Bip352StealthResult, StealthError> {
    let (is_testnet, b_scan, b_spend) = parse_silent_payment_address(sp_address)?;
    let mut rng = MixedRng::from_system(None, 0, None, b"kawauso.stealth.bip352.v1")
        .map_err(|_| StealthError::EntropyFailure)?;
    let mut raw = Zeroizing::new([0_u8; 32]);
    for _ in 0..64 {
        rng.fill_bytes(raw.as_mut());
        if let Ok(nz) = parse_nonzero_scalar(&raw) {
            let a = Zeroizing::new(*nz);
            return derive_with_parsed(is_testnet, b_scan, b_spend, &a, 0);
        }
    }
    Err(StealthError::EntropyFailure)
}

/// Recover the BIP-340 even-Y Taproot spend private key for a received BIP-352 Silent Payment.
///
/// Computes `P_k = B_spend + t_k * G`, verifies x-only matches `expected_output_xonly`, and
/// negates `d = b_spend + t_k` modulo `n` when `P_k` has odd Y (`0x03`).
///
/// # Errors
/// Returns [`StealthError`] on invalid key/hex, scalar out-of-range/zero, or x-only mismatch.
pub fn recover_silent_payment_privkey(
    scan_privkey: &[u8; 32], spend_privkey: &[u8; 32],
    ephemeral_pubkey_hex: &str, expected_output_xonly: &[u8; 32], k: u32,
) -> Result<[u8; 32], StealthError> {
    let b_scan = Zeroizing::new(*parse_nonzero_scalar(scan_privkey)?);
    let b_spend = Zeroizing::new(*parse_nonzero_scalar(spend_privkey)?);
    let eph_pt = parse_compressed_point(&decode_hex_fixed::<33>(ephemeral_pubkey_hex)?)?;
    let ecdh_compressed = Zeroizing::new(compress_point(&(eph_pt * *b_scan))?);
    let t = derive_t_k(&ecdh_compressed, k)?;
    let d = Zeroizing::new(*b_spend + *t);
    if bool::from(d.is_zero()) { return Err(StealthError::InvalidScalar); }
    let p_k_compressed = compress_point(&(ProjectivePoint::GENERATOR * *d))?;
    if &p_k_compressed[1..33] != expected_output_xonly { return Err(StealthError::InvalidPublicKey); }
    let adjusted = Zeroizing::new(if p_k_compressed[0] == 0x03 { -(*d) } else { *d });
    Ok(adjusted.to_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precomputed_tag_prefix_matches_runtime_sha256() {
        let h: [u8; 32] = Sha256::digest(b"BIP0352/SharedSecret").into();
        assert_eq!(&BIP352_TAG_PREFIX[..32], &h);
        assert_eq!(&BIP352_TAG_PREFIX[32..], &h);
    }
}
