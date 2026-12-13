//! Hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204) strict authentication.

pub mod ed25519;
pub mod error;
pub mod hybrid;
pub mod mldsa;

pub use ed25519::{ED25519_PK_LEN, ED25519_SIG_LEN, Ed25519Keypair, verify_ed25519_strict};
pub use error::PqcAuthError;
pub use hybrid::{HYBRID_PK_LEN, HYBRID_SIG_LEN, HybridKeypair, HybridPublicKey, HybridSignature};
pub use mldsa::{MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MlDsa65Keypair, verify_mldsa65};

/// Strictly verify concatenated hybrid public key (`1984B`) and signature (`3373B`).
/// Both Ed25519 and ML-DSA-65 MUST pass.
///
/// # Errors
/// Returns an error if lengths are invalid or either signature fails verification.
pub fn verify_hybrid_strict(
    concat_pk: &[u8],
    message: &[u8],
    concat_sig: &[u8],
) -> Result<(), PqcAuthError> {
    let pk = HybridPublicKey::from_bytes(concat_pk)?;
    let sig = HybridSignature::from_bytes(concat_sig)?;
    verify_hybrid_parts(
        &pk.ed25519,
        &pk.mldsa65,
        message,
        &sig.ed25519,
        &sig.mldsa65,
    )
}

/// Strictly verify separate Ed25519 and ML-DSA-65 public keys and signatures.
/// Both Ed25519 and ML-DSA-65 MUST pass.
///
/// # Errors
/// Returns an error if either algorithm's key/signature is invalid or fails verification.
pub fn verify_hybrid_parts(
    ed_pk: &[u8],
    mldsa_pk: &[u8],
    message: &[u8],
    ed_sig: &[u8],
    mldsa_sig: &[u8],
) -> Result<(), PqcAuthError> {
    verify_ed25519_strict(ed_pk, message, ed_sig)?;
    verify_mldsa65(mldsa_pk, message, mldsa_sig)
}

#[cfg(test)]
mod tests {
    use super::{
        HYBRID_PK_LEN, HYBRID_SIG_LEN, HybridKeypair, HybridPublicKey, HybridSignature,
        PqcAuthError, verify_hybrid_parts, verify_hybrid_strict,
    };

    #[test]
    fn hybrid_sign_and_verify_strict_succeeds() -> Result<(), PqcAuthError> {
        let kp = HybridKeypair::generate()?;
        let pk = kp.public_key();
        let msg = b"kawauso.auth.v1:nonce_12345";
        let sig = kp.sign(msg)?;

        let pk_bytes = pk.to_bytes();
        let sig_bytes = sig.to_bytes();
        assert_eq!(pk_bytes.len(), HYBRID_PK_LEN);
        assert_eq!(sig_bytes.len(), HYBRID_SIG_LEN);

        verify_hybrid_strict(&pk_bytes, msg, &sig_bytes)?;
        verify_hybrid_parts(&pk.ed25519, &pk.mldsa65, msg, &sig.ed25519, &sig.mldsa65)?;
        assert_eq!(HybridPublicKey::from_bytes(&pk_bytes)?, pk);
        assert_eq!(HybridSignature::from_bytes(&sig_bytes)?, sig);
        Ok(())
    }

    #[test]
    fn hybrid_rejects_when_ed25519_or_mldsa_tampered() -> Result<(), PqcAuthError> {
        let kp = HybridKeypair::from_seeds(&[0x11; 32], &[0x22; 32]);
        let pk = kp.public_key().to_bytes();
        let msg = b"invoice-payload";
        let valid_sig = kp.sign(msg)?.to_bytes();

        let mut bad_ed = valid_sig;
        bad_ed[0] ^= 0xff;
        assert_eq!(
            verify_hybrid_strict(&pk, msg, &bad_ed),
            Err(PqcAuthError::Ed25519VerificationFailed)
        );

        let mut bad_mldsa = valid_sig;
        bad_mldsa[64 + 10] ^= 0xff;
        assert!(matches!(
            verify_hybrid_strict(&pk, msg, &bad_mldsa),
            Err(PqcAuthError::MlDsaVerificationFailed | PqcAuthError::MalformedMlDsaSignature)
        ));

        assert!(matches!(
            verify_hybrid_strict(&pk, b"wrong-msg", &valid_sig),
            Err(PqcAuthError::Ed25519VerificationFailed)
        ));
        Ok(())
    }

    #[test]
    fn hybrid_rejects_bad_lengths_and_redacts_debug() -> Result<(), PqcAuthError> {
        let kp = HybridKeypair::from_seeds(&[0x33; 32], &[0x44; 32]);
        let dbg = format!("{kp:?}");
        assert!(!dbg.contains("33") && !dbg.contains("44"));

        let pk = kp.public_key().to_bytes();
        let sig = kp.sign(b"m")?.to_bytes();
        assert!(matches!(
            verify_hybrid_strict(&pk[..100], b"m", &sig),
            Err(PqcAuthError::InvalidPublicKeyLength { .. })
        ));
        assert!(matches!(
            verify_hybrid_strict(&pk, b"m", &sig[..100]),
            Err(PqcAuthError::InvalidSignatureLength { .. })
        ));
        Ok(())
    }
}
