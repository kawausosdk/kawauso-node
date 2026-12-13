//! Error types for hybrid Ed25519 + ML-DSA-65 authentication.

use thiserror::Error;

/// Errors returned during key parsing, signing, or strict hybrid verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PqcAuthError {
    /// OS CSPRNG failure while generating key material.
    #[error("os entropy failure: {0}")]
    Entropy(String),
    /// Public key byte slice length did not match the expected algorithm size.
    #[error("invalid {algorithm} public key length: expected {expected} bytes, got {actual}")]
    InvalidPublicKeyLength {
        algorithm: &'static str,
        expected: usize,
        actual: usize,
    },
    /// Signature byte slice length did not match the expected algorithm size.
    #[error("invalid {algorithm} signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength {
        algorithm: &'static str,
        expected: usize,
        actual: usize,
    },
    /// Ed25519 public key bytes did not represent a valid compressed Edwards point.
    #[error("malformed Ed25519 public key")]
    MalformedEd25519Key,
    /// ML-DSA-65 signature bytes could not be decoded.
    #[error("malformed ML-DSA-65 signature")]
    MalformedMlDsaSignature,
    /// Ed25519 strict verification failed.
    #[error("Ed25519 signature verification failed")]
    Ed25519VerificationFailed,
    /// ML-DSA-65 verification failed.
    #[error("ML-DSA-65 signature verification failed")]
    MlDsaVerificationFailed,
    /// ML-DSA-65 signing failed unexpectedly.
    #[error("ML-DSA-65 signing failed")]
    MlDsaSigningFailed,
}
