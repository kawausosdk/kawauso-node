//! ERC-5564 secp256k1 stealth address derivation (Scheme ID 1) with EIP-55 checksumming.

use k256::elliptic_curve::ops::Reduce;
use k256::{FieldBytes, NonZeroScalar, ProjectivePoint, Scalar, U256};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use trng::MixedRng;
use zeroize::Zeroizing;

use crate::StealthError;
pub use crate::erc5564_util::eip55_checksum_address;
use crate::erc5564_util::{
    compress_point, decode_hex_fixed, eth_address_from_point, parse_compressed_point,
    parse_nonzero_scalar, parse_stealth_meta_address,
};

/// Derived ERC-5564 secp256k1 stealth address output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erc5564StealthResult {
    /// EIP-55 checksummed Ethereum stealth address (`0x...`).
    pub stealth_address: String,
    /// 33-byte compressed ephemeral secp256k1 public key `R = r * G` (`0x...`).
    pub ephemeral_pubkey_hex: String,
    /// Single-byte ERC-5564 view tag (`keccak256(r * P_view)[0]`).
    pub view_tag: u8,
}

/// Derive a fresh ERC-5564 stealth address from `st:eth:0x<spend33><view33>` using CSPRNG `trng`.
///
/// # Errors
/// Returns [`StealthError`] on malformed meta-address, invalid secp256k1 point, or entropy failure.
pub fn derive_erc5564_stealth(meta_address: &str) -> Result<Erc5564StealthResult, StealthError> {
    let mut rng = MixedRng::from_system(None, 0, None, b"kawauso.stealth.erc5564.v1")
        .map_err(|_| StealthError::EntropyFailure)?;
    let mut raw = Zeroizing::new([0_u8; 32]);
    for _ in 0..64 {
        rng.fill_bytes(raw.as_mut());
        if Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*raw).into())).is_some() {
            return derive_erc5564_with_ephemeral(meta_address, &raw);
        }
    }
    Err(StealthError::EntropyFailure)
}

/// Deterministic ERC-5564 stealth derivation given an explicit 32-byte ephemeral private key `r`.
///
/// # Errors
/// Returns [`StealthError`] on invalid meta-address, invalid scalar `r`, or identity point.
pub fn derive_erc5564_with_ephemeral(
    meta_address: &str,
    ephemeral_privkey: &[u8; 32],
) -> Result<Erc5564StealthResult, StealthError> {
    let (spend_pt, view_pt) = parse_stealth_meta_address(meta_address)?;
    let r = parse_nonzero_scalar(ephemeral_privkey)?;

    let eph_pt = ProjectivePoint::GENERATOR * *r;
    let eph_compressed = compress_point(&eph_pt)?;

    let shared_pt = view_pt * *r;
    let shared_compressed = Zeroizing::new(compress_point(&shared_pt)?);
    let s_hash = Zeroizing::new(<[u8; 32]>::from(Keccak256::digest(*shared_compressed)));
    let view_tag = s_hash[0];

    let s_scalar = Zeroizing::new(<Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*s_hash)));
    if bool::from(s_scalar.is_zero()) {
        return Err(StealthError::InvalidScalar);
    }
    let stealth_pt = spend_pt + (ProjectivePoint::GENERATOR * *s_scalar);
    let stealth_address = eth_address_from_point(&stealth_pt)?;

    Ok(Erc5564StealthResult {
        stealth_address,
        ephemeral_pubkey_hex: format!("0x{}", hex::encode(eph_compressed)),
        view_tag,
    })
}

/// Recover the stealth private key `p_stealth = p_spend + keccak256(p_view * R) mod n`.
///
/// Intended for client-side wallet scanning and mathematical round-trip verification tests.
///
/// # Errors
/// Returns [`StealthError`] on invalid hex/key, view-tag mismatch, or zero derived key.
pub fn recover_stealth_privkey(
    spend_priv_hex: &str,
    view_priv_hex: &str,
    ephemeral_pubkey_hex: &str,
    expected_view_tag: u8,
) -> Result<Zeroizing<[u8; 32]>, StealthError> {
    let spend_raw = Zeroizing::new(decode_hex_fixed::<32>(spend_priv_hex)?);
    let view_raw = Zeroizing::new(decode_hex_fixed::<32>(view_priv_hex)?);
    let spend_scalar = parse_nonzero_scalar(&spend_raw)?;
    let view_scalar = parse_nonzero_scalar(&view_raw)?;

    let eph_bytes = decode_hex_fixed::<33>(ephemeral_pubkey_hex)?;
    let eph_pt = parse_compressed_point(&eph_bytes)?;

    let shared_pt = eph_pt * *view_scalar;
    let shared_compressed = Zeroizing::new(compress_point(&shared_pt)?);
    let s_hash = Zeroizing::new(<[u8; 32]>::from(Keccak256::digest(*shared_compressed)));
    if s_hash[0] != expected_view_tag {
        return Err(StealthError::ViewTagMismatch);
    }
    let s_scalar = Zeroizing::new(<Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*s_hash)));
    let stealth_priv = Zeroizing::new(*spend_scalar + *s_scalar);
    if bool::from(stealth_priv.is_zero()) {
        return Err(StealthError::InvalidScalar);
    }
    Ok(Zeroizing::new(stealth_priv.to_bytes().into()))
}

/// Derive an EIP-55 checksummed Ethereum address from a 32-byte secp256k1 private key.
///
/// # Errors
/// Returns [`StealthError`] if `privkey` is zero or outside the secp256k1 curve order.
pub fn eth_address_from_privkey(privkey: &[u8; 32]) -> Result<String, StealthError> {
    let scalar = parse_nonzero_scalar(privkey)?;
    eth_address_from_point(&(ProjectivePoint::GENERATOR * *scalar))
}
