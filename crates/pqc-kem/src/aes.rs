//! AES-256-GCM authenticated encryption with random 96-bit OS-CSPRNG nonces.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

use crate::error::PqcKemError;

/// AES-256-GCM key length in bytes (`32`).
pub const AES_KEY_LEN: usize = 32;
/// AES-256-GCM 96-bit nonce length in bytes (`12`).
pub const AES_NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag length in bytes (`16`).
pub const AES_TAG_LEN: usize = 16;

/// Encrypt `plaintext` under `key` and `aad` with a fresh random 96-bit nonce.
/// Output layout: `nonce (12B) || ciphertext || tag (16B)`.
///
/// # Errors
/// Returns `PqcKemError::Entropy`, `InvalidAesKey`, or `AeadFailed`.
pub fn encrypt_with_aad(
    key: &[u8; AES_KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, PqcKemError> {
    let mut nonce_bytes = [0_u8; AES_NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|err| PqcKemError::Entropy(err.to_string()))?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| PqcKemError::InvalidAesKey)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| PqcKemError::AeadFailed)?;

    let mut out = Vec::with_capacity(AES_NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt `sealed` (`nonce (12B) || ciphertext || tag (16B)`) under `key` and `aad`.
///
/// # Errors
/// Returns `PqcKemError::SealedTooShort`, `InvalidAesKey`, or `AeadFailed`.
pub fn decrypt_with_aad(
    key: &[u8; AES_KEY_LEN],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PqcKemError> {
    let min = AES_NONCE_LEN + AES_TAG_LEN;
    if sealed.len() < min {
        return Err(PqcKemError::SealedTooShort {
            min,
            actual: sealed.len(),
        });
    }
    let (nonce_bytes, ct) = sealed.split_at(AES_NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| PqcKemError::InvalidAesKey)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| PqcKemError::AeadFailed)?;
    Ok(Zeroizing::new(plaintext))
}
