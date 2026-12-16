//! Internal secp256k1 point/scalar parsing and EIP-55 checksum helpers for ERC-5564.

use k256::elliptic_curve::Group;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{NonZeroScalar, ProjectivePoint, PublicKey};
use sha3::{Digest, Keccak256};

use crate::StealthError;

const META_PREFIX: &str = "st:eth:0x";
const META_HEX_LEN: usize = 132;

/// Encode a 20-byte Ethereum address using EIP-55 mixed-case checksumming.
pub fn eip55_checksum_address(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let hash: [u8; 32] = Keccak256::digest(lower.as_bytes()).into();
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (idx, ch) in lower.chars().enumerate() {
        let nibble = if idx % 2 == 0 {
            hash[idx / 2] >> 4
        } else {
            hash[idx / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn parse_stealth_meta_address(
    meta: &str,
) -> Result<(ProjectivePoint, ProjectivePoint), StealthError> {
    let trimmed = meta.trim();
    let (prefix, body) = trimmed
        .get(..META_PREFIX.len())
        .zip(trimmed.get(META_PREFIX.len()..))
        .ok_or(StealthError::InvalidMetaAddress)?;
    if !prefix.eq_ignore_ascii_case(META_PREFIX) || body.len() != META_HEX_LEN {
        return Err(StealthError::InvalidMetaAddress);
    }
    let mut raw = [0_u8; 66];
    hex::decode_to_slice(body, &mut raw).map_err(|_| StealthError::InvalidMetaAddress)?;
    let spend = parse_compressed_point(&raw[..33])?;
    let view = parse_compressed_point(&raw[33..66])?;
    Ok((spend, view))
}

pub(crate) fn parse_compressed_point(bytes: &[u8]) -> Result<ProjectivePoint, StealthError> {
    if bytes.len() != 33 || !matches!(bytes[0], 0x02 | 0x03) {
        return Err(StealthError::InvalidPublicKey);
    }
    let pk = PublicKey::from_sec1_bytes(bytes).map_err(|_| StealthError::InvalidPublicKey)?;
    let pt = pk.to_projective();
    if bool::from(pt.is_identity()) {
        return Err(StealthError::IdentityPoint);
    }
    Ok(pt)
}

pub(crate) fn parse_nonzero_scalar(bytes: &[u8; 32]) -> Result<NonZeroScalar, StealthError> {
    Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*bytes).into()))
        .ok_or(StealthError::InvalidScalar)
}

pub(crate) fn compress_point(pt: &ProjectivePoint) -> Result<[u8; 33], StealthError> {
    if bool::from(pt.is_identity()) {
        return Err(StealthError::IdentityPoint);
    }
    let enc = pt.to_affine().to_encoded_point(true);
    let mut out = [0_u8; 33];
    if enc.as_bytes().len() != 33 {
        return Err(StealthError::IdentityPoint);
    }
    out.copy_from_slice(enc.as_bytes());
    Ok(out)
}

pub(crate) fn eth_address_from_point(pt: &ProjectivePoint) -> Result<String, StealthError> {
    if bool::from(pt.is_identity()) {
        return Err(StealthError::IdentityPoint);
    }
    let enc = pt.to_affine().to_encoded_point(false);
    let bytes = enc.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(StealthError::IdentityPoint);
    }
    let hash: [u8; 32] = Keccak256::digest(&bytes[1..65]).into();
    let mut addr = [0_u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(eip55_checksum_address(&addr))
}

pub(crate) fn decode_hex_fixed<const N: usize>(input: &str) -> Result<[u8; N], StealthError> {
    let trimmed = input.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_str.len() != N * 2 {
        return Err(StealthError::InvalidHex);
    }
    let mut out = [0_u8; N];
    hex::decode_to_slice(hex_str, &mut out).map_err(|_| StealthError::InvalidHex)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::sec1::ToEncodedPoint;

    #[test]
    fn meta_address_accepts_case_insensitive_prefix() {
        let pt = (ProjectivePoint::GENERATOR * k256::Scalar::ONE)
            .to_affine()
            .to_encoded_point(true);
        let h = hex::encode(pt.as_bytes());
        for pfx in ["st:eth:0x", "ST:ETH:0X", "st:eth:0X", "St:EtH:0x"] {
            assert!(parse_stealth_meta_address(&format!("{pfx}{h}{h}")).is_ok());
        }
        assert_eq!(parse_stealth_meta_address("st:btc:0x"), Err(StealthError::InvalidMetaAddress));
    }
}
