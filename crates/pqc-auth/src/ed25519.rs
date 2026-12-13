//! Ed25519 strict verification and keypair helpers using `ed25519-dalek`.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::PqcAuthError;

/// Expected byte length of an Ed25519 public key.
pub const ED25519_PK_LEN: usize = 32;
/// Expected byte length of an Ed25519 signature.
pub const ED25519_SIG_LEN: usize = 64;

/// Ed25519 signing keypair holding its 32-byte seed zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ed25519Keypair {
    seed: [u8; 32],
}

impl fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Keypair")
            .field("verifying_key_len", &ED25519_PK_LEN)
            .finish_non_exhaustive()
    }
}

impl Ed25519Keypair {
    /// Generate a fresh Ed25519 keypair from OS CSPRNG entropy.
    ///
    /// # Errors
    /// Returns `PqcAuthError::Entropy` if OS randomness fails.
    pub fn generate() -> Result<Self, PqcAuthError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *seed).map_err(|err| PqcAuthError::Entropy(err.to_string()))?;
        Ok(Self { seed: *seed })
    }

    /// Construct an Ed25519 keypair deterministically from a 32-byte seed.
    pub const fn from_seed(seed: &[u8; 32]) -> Self {
        Self { seed: *seed }
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed)
    }

    /// Return the 32-byte compressed Ed25519 verifying key.
    pub fn verifying_key_bytes(&self) -> [u8; ED25519_PK_LEN] {
        self.signing_key().verifying_key().to_bytes()
    }

    /// Sign `message` with Ed25519.
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIG_LEN] {
        self.signing_key().sign(message).to_bytes()
    }
}

/// Strictly verify an Ed25519 signature, rejecting malleable or small-order keys/points.
///
/// # Errors
/// Returns an error on invalid key/signature lengths, malformed key encoding, or failed verification.
pub fn verify_ed25519_strict(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), PqcAuthError> {
    let pk_arr: &[u8; ED25519_PK_LEN] =
        pk_bytes
            .try_into()
            .map_err(|_| PqcAuthError::InvalidPublicKeyLength {
                algorithm: "Ed25519",
                expected: ED25519_PK_LEN,
                actual: pk_bytes.len(),
            })?;
    let sig_arr: &[u8; ED25519_SIG_LEN] =
        sig_bytes
            .try_into()
            .map_err(|_| PqcAuthError::InvalidSignatureLength {
                algorithm: "Ed25519",
                expected: ED25519_SIG_LEN,
                actual: sig_bytes.len(),
            })?;

    let verifying_key =
        VerifyingKey::from_bytes(pk_arr).map_err(|_| PqcAuthError::MalformedEd25519Key)?;
    let signature = Signature::from_bytes(sig_arr);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| PqcAuthError::Ed25519VerificationFailed)
}
