//! Concatenated hybrid Ed25519 + ML-DSA-65 public keys, signatures, and keypair helpers.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    ed25519::{ED25519_PK_LEN, ED25519_SIG_LEN, Ed25519Keypair},
    error::PqcAuthError,
    mldsa::{MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MlDsa65Keypair},
};

/// Concatenated hybrid public key byte length (`32 + 1952 = 1984`).
pub const HYBRID_PK_LEN: usize = ED25519_PK_LEN + MLDSA65_PK_LEN;
/// Concatenated hybrid signature byte length (`64 + 3309 = 3373`).
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// Concatenated hybrid public key (`Ed25519 || ML-DSA-65`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    /// 32-byte Ed25519 verifying key.
    pub ed25519: [u8; ED25519_PK_LEN],
    /// 1952-byte ML-DSA-65 verifying key.
    pub mldsa65: [u8; MLDSA65_PK_LEN],
}

impl HybridPublicKey {
    /// Encode as `Ed25519 (32B) || ML-DSA-65 (1952B)`.
    pub fn to_bytes(&self) -> [u8; HYBRID_PK_LEN] {
        let mut out = [0_u8; HYBRID_PK_LEN];
        out[..ED25519_PK_LEN].copy_from_slice(&self.ed25519);
        out[ED25519_PK_LEN..].copy_from_slice(&self.mldsa65);
        out
    }

    /// Decode from concatenated `Ed25519 (32B) || ML-DSA-65 (1952B)` bytes.
    ///
    /// # Errors
    /// Returns `PqcAuthError::InvalidPublicKeyLength` if `bytes.len() != HYBRID_PK_LEN`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcAuthError> {
        let (ed, ml) = bytes
            .split_at_checked(ED25519_PK_LEN)
            .filter(|(_, rest)| rest.len() == MLDSA65_PK_LEN)
            .ok_or(PqcAuthError::InvalidPublicKeyLength {
                algorithm: "Hybrid(Ed25519+ML-DSA-65)",
                expected: HYBRID_PK_LEN,
                actual: bytes.len(),
            })?;
        let mut ed25519 = [0_u8; ED25519_PK_LEN];
        let mut mldsa65 = [0_u8; MLDSA65_PK_LEN];
        ed25519.copy_from_slice(ed);
        mldsa65.copy_from_slice(ml);
        Ok(Self { ed25519, mldsa65 })
    }
}

/// Concatenated hybrid signature (`Ed25519 || ML-DSA-65`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    /// 64-byte Ed25519 signature.
    pub ed25519: [u8; ED25519_SIG_LEN],
    /// 3309-byte ML-DSA-65 signature.
    pub mldsa65: [u8; MLDSA65_SIG_LEN],
}

impl HybridSignature {
    /// Encode as `Ed25519 (64B) || ML-DSA-65 (3309B)`.
    pub fn to_bytes(&self) -> [u8; HYBRID_SIG_LEN] {
        let mut out = [0_u8; HYBRID_SIG_LEN];
        out[..ED25519_SIG_LEN].copy_from_slice(&self.ed25519);
        out[ED25519_SIG_LEN..].copy_from_slice(&self.mldsa65);
        out
    }

    /// Decode from concatenated `Ed25519 (64B) || ML-DSA-65 (3309B)` bytes.
    ///
    /// # Errors
    /// Returns `PqcAuthError::InvalidSignatureLength` if `bytes.len() != HYBRID_SIG_LEN`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcAuthError> {
        let (ed, ml) = bytes
            .split_at_checked(ED25519_SIG_LEN)
            .filter(|(_, rest)| rest.len() == MLDSA65_SIG_LEN)
            .ok_or(PqcAuthError::InvalidSignatureLength {
                algorithm: "Hybrid(Ed25519+ML-DSA-65)",
                expected: HYBRID_SIG_LEN,
                actual: bytes.len(),
            })?;
        let mut ed25519 = [0_u8; ED25519_SIG_LEN];
        let mut mldsa65 = [0_u8; MLDSA65_SIG_LEN];
        ed25519.copy_from_slice(ed);
        mldsa65.copy_from_slice(ml);
        Ok(Self { ed25519, mldsa65 })
    }
}

/// Client/test hybrid Ed25519 + ML-DSA-65 signing keypair zeroized on drop.
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridKeypair {
    ed25519: Ed25519Keypair,
    mldsa65: MlDsa65Keypair,
}

impl HybridKeypair {
    /// Generate a fresh hybrid keypair from OS CSPRNG entropy.
    ///
    /// # Errors
    /// Returns `PqcAuthError::Entropy` if OS randomness fails.
    pub fn generate() -> Result<Self, PqcAuthError> {
        Ok(Self {
            ed25519: Ed25519Keypair::generate()?,
            mldsa65: MlDsa65Keypair::generate()?,
        })
    }

    /// Construct a hybrid keypair deterministically from independent 32-byte seeds.
    pub const fn from_seeds(ed_seed: &[u8; 32], mldsa_seed: &[u8; 32]) -> Self {
        Self {
            ed25519: Ed25519Keypair::from_seed(ed_seed),
            mldsa65: MlDsa65Keypair::from_seed(mldsa_seed),
        }
    }

    /// Extract the hybrid public key.
    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            ed25519: self.ed25519.verifying_key_bytes(),
            mldsa65: self.mldsa65.verifying_key_bytes(),
        }
    }

    /// Sign `message` with both Ed25519 and ML-DSA-65.
    ///
    /// # Errors
    /// Returns `PqcAuthError::MlDsaSigningFailed` if ML-DSA-65 signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<HybridSignature, PqcAuthError> {
        Ok(HybridSignature {
            ed25519: self.ed25519.sign(message),
            mldsa65: self.mldsa65.sign(message)?,
        })
    }
}
