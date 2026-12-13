//! Strict Tor v3 `.onion` validation and Ed25519 public-key identity binding (rend-spec-v3).

use sha3::{Digest, Sha3_256};

use crate::DiscoveryError;

const ONION_V3_B32_LEN: usize = 56;
const ONION_V3_RAW_LEN: usize = 35;
const ONION_V3_VERSION: u8 = 0x03;
const ONION_V3_CHECKSUM_PREFIX: &[u8] = b".onion checksum";
const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Derive the canonical lowercase Tor v3 `.onion` hostname from a 32-byte Ed25519 public key.
#[must_use]
pub fn onion_v3_from_ed25519(pubkey: &[u8; 32]) -> String {
    let checksum = onion_v3_checksum(pubkey);
    let mut raw = [0_u8; ONION_V3_RAW_LEN];
    raw[..32].copy_from_slice(pubkey);
    raw[32..34].copy_from_slice(&checksum);
    raw[34] = ONION_V3_VERSION;
    format!("{}.onion", encode_base32_35(&raw))
}

/// Strictly validate a Tor v3 `.onion` hostname (`56` lowercase base32 chars + `.onion`,
/// no scheme/path/port, valid version `0x03` and SHA3-256 checksum) and return its Ed25519 pubkey.
///
/// # Errors
/// Returns [`DiscoveryError::InvalidDescriptor`] if the hostname is malformed or checksum fails.
pub fn validate_onion_v3_hostname(onion: &str) -> Result<[u8; 32], DiscoveryError> {
    let Some(stem) = onion.strip_suffix(".onion") else {
        return Err(DiscoveryError::InvalidDescriptor(
            "must be lowercase Tor v3 .onion hostname",
        ));
    };
    if stem.len() != ONION_V3_B32_LEN {
        return Err(DiscoveryError::InvalidDescriptor(
            "Tor v3 .onion must be 56 base32 chars",
        ));
    }
    let raw = decode_base32_56(stem)?;
    if raw[34] != ONION_V3_VERSION {
        return Err(DiscoveryError::InvalidDescriptor(
            "unsupported .onion version byte",
        ));
    }
    let mut pubkey = [0_u8; 32];
    pubkey.copy_from_slice(&raw[..32]);
    if raw[32..34] != onion_v3_checksum(&pubkey) {
        return Err(DiscoveryError::InvalidDescriptor(
            "invalid Tor v3 .onion checksum",
        ));
    }
    Ok(pubkey)
}

/// Verify that `onion` is a valid Tor v3 `.onion` hostname whose embedded Ed25519 public key
/// cryptographically matches `pubkey_ed25519` (preventing `.onion` peer hijacking).
///
/// # Errors
/// Returns [`DiscoveryError::InvalidDescriptor`] on malformed hostname or public key mismatch.
pub fn verify_onion_v3_matches_pubkey(
    onion: &str,
    pubkey_ed25519: &[u8; 32],
) -> Result<(), DiscoveryError> {
    let embedded_pk = validate_onion_v3_hostname(onion)?;
    if embedded_pk != *pubkey_ed25519 {
        return Err(DiscoveryError::InvalidDescriptor(
            ".onion v3 identity does not match pubkey_ed25519",
        ));
    }
    Ok(())
}

/// Returns `true` if `host` is a syntactically and checksum-valid lowercase Tor v3 `.onion` host.
#[must_use]
pub fn is_valid_onion_v3_host(host: &str) -> bool {
    validate_onion_v3_hostname(host).is_ok()
}

fn onion_v3_checksum(pubkey: &[u8; 32]) -> [u8; 2] {
    let mut h = Sha3_256::new();
    h.update(ONION_V3_CHECKSUM_PREFIX);
    h.update(pubkey);
    h.update([ONION_V3_VERSION]);
    let digest = h.finalize();
    [digest[0], digest[1]]
}

fn encode_base32_35(raw: &[u8; ONION_V3_RAW_LEN]) -> String {
    let mut out = String::with_capacity(ONION_V3_B32_LEN);
    for chunk in raw.chunks_exact(5) {
        let mut val = 0_u64;
        for &b in chunk {
            val = (val << 8) | u64::from(b);
        }
        for shift in (0..8).rev() {
            let idx = usize::try_from((val >> (shift * 5)) & 0x1f).unwrap_or(0);
            out.push(char::from(B32_ALPHABET[idx]));
        }
    }
    out
}

fn decode_base32_56(s: &str) -> Result<[u8; ONION_V3_RAW_LEN], DiscoveryError> {
    let mut out = [0_u8; ONION_V3_RAW_LEN];
    for (block_idx, chunk) in s.as_bytes().chunks_exact(8).enumerate() {
        let mut val = 0_u64;
        for &ch in chunk {
            let digit = match ch {
                b'a'..=b'z' => u64::from(ch - b'a'),
                b'2'..=b'7' => u64::from(ch - b'2' + 26),
                _ => {
                    return Err(DiscoveryError::InvalidDescriptor(
                        "invalid base32 character in .onion hostname",
                    ));
                }
            };
            val = (val << 5) | digit;
        }
        let bytes = val.to_be_bytes();
        out[block_idx * 5..(block_idx + 1) * 5].copy_from_slice(&bytes[3..8]);
    }
    Ok(out)
}
