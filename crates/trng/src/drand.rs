//! drand quicknet beacon struct, SHA-256 randomness binding, round bounds, and verifier hook.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::bls_points::{validate_compressed_g1, validate_compressed_g2};
use crate::error::TrngError;

/// Hex-encoded chain hash for drand quicknet (`bls-unchained-g1-rfc9380`).
pub const QUICKNET_CHAIN_HASH_HEX: &str =
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";

/// Raw 32-byte chain hash for drand quicknet.
pub const QUICKNET_CHAIN_HASH: [u8; 32] = [
    0x52, 0xdb, 0x9b, 0xa7, 0x0e, 0x0c, 0xc0, 0xf6, 0xea, 0xf7, 0x80, 0x3d, 0xd0, 0x74, 0x47, 0xa1,
    0xf5, 0x47, 0x77, 0x35, 0xfd, 0x3f, 0x66, 0x17, 0x92, 0xba, 0x94, 0x60, 0x0c, 0x84, 0xe9, 0x71,
];

/// Hex-encoded compressed BLS12-381 G2 public key for drand quicknet.
pub const QUICKNET_PUBLIC_KEY_HEX: &str = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a";

/// Pinned 96-byte compressed BLS12-381 G2 public key for drand quicknet.
pub const QUICKNET_PUBLIC_KEY: [u8; 96] = [
    0x83, 0xcf, 0x0f, 0x28, 0x96, 0xad, 0xee, 0x7e, 0xb8, 0xb5, 0xf0, 0x1f, 0xca, 0xd3, 0x91, 0x22,
    0x12, 0xc4, 0x37, 0xe0, 0x07, 0x3e, 0x91, 0x1f, 0xb9, 0x00, 0x22, 0xd3, 0xe7, 0x60, 0x18, 0x3c,
    0x8c, 0x4b, 0x45, 0x0b, 0x6a, 0x0a, 0x6c, 0x3a, 0xc6, 0xa5, 0x77, 0x6a, 0x2d, 0x10, 0x64, 0x51,
    0x0d, 0x1f, 0xec, 0x75, 0x8c, 0x92, 0x1c, 0xc2, 0x2b, 0x0e, 0x17, 0xe6, 0x3a, 0xaf, 0x4b, 0xcb,
    0x5e, 0xd6, 0x63, 0x04, 0xde, 0x9c, 0xf8, 0x09, 0xbd, 0x27, 0x4c, 0xa7, 0x3b, 0xab, 0x4a, 0xf5,
    0xa6, 0xe9, 0xc7, 0x6a, 0x4b, 0xc0, 0x9e, 0x76, 0xea, 0xe8, 0x99, 0x1e, 0xf5, 0xec, 0xe4, 0x5a,
];

/// drand quicknet genesis Unix timestamp (2023-08-23T15:09:27Z, round 1).
pub const QUICKNET_GENESIS_TIME: u64 = 1_692_803_367;
/// drand quicknet round period in seconds.
pub const QUICKNET_PERIOD_SECS: u64 = 3;
/// Default allowed forward round skew (30 seconds) above wall-clock expected round.
pub const QUICKNET_MAX_ROUND_SKEW: u64 = 10;

/// Compute the expected drand quicknet round at `now_unix` seconds since Unix epoch.
pub const fn expected_quicknet_round(now_unix: u64) -> u64 {
    if now_unix <= QUICKNET_GENESIS_TIME {
        1
    } else {
        ((now_unix - QUICKNET_GENESIS_TIME) / QUICKNET_PERIOD_SECS).saturating_add(1)
    }
}

/// Hook allowing external cryptographic crates to perform full BLS12-381 pairing verification.
pub trait DrandVerifier {
    /// Verify the beacon signature against `public_key`, `chain_hash`, and `round`.
    ///
    /// # Errors
    /// Returns `TrngError` if cryptographic verification fails.
    fn verify_beacon(&self, beacon: &DrandBeacon) -> Result<(), TrngError>;
}

/// Verified or candidate drand quicknet randomness beacon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrandBeacon {
    pub chain_hash: [u8; 32],
    pub round: u64,
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
    pub randomness: [u8; 32],
}

impl DrandBeacon {
    /// Validate chain hash, round freshness, G1/G2 encoding, `randomness == SHA256(signature)`,
    /// and optional verifier hook.
    ///
    /// # Errors
    /// Returns [`TrngError`] if any check fails.
    pub fn validate(
        &self,
        min_round: u64,
        verifier: Option<&dyn DrandVerifier>,
    ) -> Result<(), TrngError> {
        self.validate_with_max_round(min_round, None, verifier)
    }

    /// Validate beacon with an optional upper round bound `max_round` to prevent `u64::MAX` lockout.
    ///
    /// # Errors
    /// Returns [`TrngError`] on invalid chain hash, out-of-range round, malformed G1/G2 bytes,
    /// mismatched `SHA256(signature)` randomness, or rejection by `verifier`.
    pub fn validate_with_max_round(
        &self,
        min_round: u64,
        max_round: Option<u64>,
        verifier: Option<&dyn DrandVerifier>,
    ) -> Result<(), TrngError> {
        if self.chain_hash != QUICKNET_CHAIN_HASH {
            return Err(TrngError::InvalidChainHash);
        }
        let required = min_round.max(1);
        if self.round < required {
            return Err(TrngError::InvalidRound {
                actual: self.round,
                min_required: required,
            });
        }
        if let Some(max) = max_round
            && self.round > max
        {
            return Err(TrngError::RoundTooHigh {
                actual: self.round,
                max_allowed: max,
            });
        }
        validate_compressed_g1(&self.signature)?;
        validate_compressed_g2(&self.public_key)?;
        if self.public_key.as_slice() != QUICKNET_PUBLIC_KEY.as_slice() {
            return Err(TrngError::BeaconVerification(
                "public key does not match pinned quicknet key",
            ));
        }
        if self.randomness == [0_u8; 32] {
            return Err(TrngError::BeaconVerification("zero randomness payload"));
        }
        let expected_rand: [u8; 32] = Sha256::digest(&self.signature).into();
        if self.randomness != expected_rand {
            return Err(TrngError::BeaconVerification(
                "randomness does not match SHA-256(signature)",
            ));
        }
        if let Some(hook) = verifier {
            hook.verify_beacon(self)?;
        }
        Ok(())
    }
}
