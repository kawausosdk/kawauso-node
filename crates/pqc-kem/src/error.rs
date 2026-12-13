//! Error types for X-Wing KEM, AES-256-GCM, and checkout fragment encoding.

use thiserror::Error;

/// Errors returned by X-Wing KEM, AES-256-GCM, and checkout fragment operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PqcKemError {
    /// OS CSPRNG failure while generating nonces or key material.
    #[error("os entropy failure: {0}")]
    Entropy(String),
    /// Encapsulation key length or encoding was invalid.
    #[error("invalid X-Wing encapsulation key")]
    InvalidEncapsulationKey,
    /// Decapsulation key length was invalid.
    #[error("invalid X-Wing decapsulation key length: expected {expected}, got {actual}")]
    InvalidDecapsulationKeyLength { expected: usize, actual: usize },
    /// X-Wing ciphertext length was invalid.
    #[error("invalid X-Wing ciphertext length: expected {expected}, got {actual}")]
    InvalidCiphertextLength { expected: usize, actual: usize },
    /// AES-256-GCM key length was invalid.
    #[error("invalid AES-256-GCM key length")]
    InvalidAesKey,
    /// AES-256-GCM ciphertext or authentication tag was invalid.
    #[error("AES-256-GCM encryption or authentication failed")]
    AeadFailed,
    /// Sealed payload or envelope was shorter than required header/tag minimum.
    #[error("sealed payload too short: expected at least {min} bytes, got {actual}")]
    SealedTooShort { min: usize, actual: usize },
    /// Base64url decoding failed.
    #[error("base64url decode error: {0}")]
    Base64Decode(String),
    /// JSON serialization or deserialization failed.
    #[error("fragment JSON error: {0}")]
    Json(String),
    /// String field exceeded `u32::MAX` bytes for canonical length-prefixed encoding.
    #[error("canonical field length overflow")]
    FieldTooLarge,
    /// Fixed-size Sphinx packet or SURB envelope validation failed.
    #[error("invalid Sphinx/SURB envelope: {0}")]
    InvalidSphinx(&'static str),
}
