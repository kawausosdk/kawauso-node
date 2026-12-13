//! NIST FIPS 204 ML-DSA-65 verification and keypair helpers using `ml-dsa`.

use core::fmt;

use ml_dsa::{
    EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey,
    signature::{Keypair, Signer, Verifier},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::PqcAuthError;

/// Expected byte length of an encoded ML-DSA-65 public key.
pub const MLDSA65_PK_LEN: usize = 1952;
/// Expected byte length of an encoded ML-DSA-65 signature.
pub const MLDSA65_SIG_LEN: usize = 3309;

/// ML-DSA-65 signing keypair holding its 32-byte seed zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65Keypair {
    seed: [u8; 32],
}

impl fmt::Debug for MlDsa65Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65Keypair")
            .field("verifying_key_len", &MLDSA65_PK_LEN)
            .finish_non_exhaustive()
    }
}

impl MlDsa65Keypair {
    /// Generate a fresh ML-DSA-65 keypair from OS CSPRNG entropy.
    ///
    /// # Errors
    /// Returns `PqcAuthError::Entropy` if OS randomness fails.
    pub fn generate() -> Result<Self, PqcAuthError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *seed).map_err(|err| PqcAuthError::Entropy(err.to_string()))?;
        Ok(Self { seed: *seed })
    }

    /// Construct an ML-DSA-65 keypair deterministically from a 32-byte seed.
    pub const fn from_seed(seed: &[u8; 32]) -> Self {
        Self { seed: *seed }
    }

    fn signing_key(&self) -> SigningKey<MlDsa65> {
        let seed = Seed::from(self.seed);
        SigningKey::<MlDsa65>::from_seed(&seed)
    }

    /// Return the 1952-byte FIPS 204 encoded ML-DSA-65 verifying key.
    pub fn verifying_key_bytes(&self) -> [u8; MLDSA65_PK_LEN] {
        let sk = self.signing_key();
        let encoded = sk.verifying_key().encode();
        encoded.into()
    }

    /// Sign `message` deterministically with ML-DSA-65.
    ///
    /// # Errors
    /// Returns `PqcAuthError::MlDsaSigningFailed` if signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], PqcAuthError> {
        let sk = self.signing_key();
        let sig = sk
            .try_sign(message)
            .map_err(|_| PqcAuthError::MlDsaSigningFailed)?;
        Ok(sig.encode().into())
    }
}

/// Verify an ML-DSA-65 (FIPS 204) signature against an encoded 1952-byte public key.
///
/// # Errors
/// Returns an error on invalid lengths, malformed signature encoding, or failed verification.
pub fn verify_mldsa65(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), PqcAuthError> {
    let pk_arr: &[u8; MLDSA65_PK_LEN] =
        pk_bytes
            .try_into()
            .map_err(|_| PqcAuthError::InvalidPublicKeyLength {
                algorithm: "ML-DSA-65",
                expected: MLDSA65_PK_LEN,
                actual: pk_bytes.len(),
            })?;
    if sig_bytes.len() != MLDSA65_SIG_LEN {
        return Err(PqcAuthError::InvalidSignatureLength {
            algorithm: "ML-DSA-65",
            expected: MLDSA65_SIG_LEN,
            actual: sig_bytes.len(),
        });
    }

    let encoded_vk = EncodedVerifyingKey::<MlDsa65>::from(*pk_arr);
    let verifying_key = VerifyingKey::<MlDsa65>::decode(&encoded_vk);
    let signature = Signature::<MlDsa65>::try_from(sig_bytes)
        .map_err(|_| PqcAuthError::MalformedMlDsaSignature)?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| PqcAuthError::MlDsaVerificationFailed)
}
