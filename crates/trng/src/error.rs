//! Error types for the hybrid tRNG, drand verifier hook, and rejection sampler.

use thiserror::Error;

/// Errors returned by entropy collection, drand validation, mixing, and sampling.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TrngError {
    /// OS CSPRNG (`getrandom`) failed.
    #[error("os entropy source failed: {0}")]
    OsEntropy(String),
    /// drand chain hash did not match the pinned quicknet chain.
    #[error("invalid drand quicknet chain hash")]
    InvalidChainHash,
    /// drand round was zero or older than the required minimum round.
    #[error("invalid drand round: got {actual}, expected >= {min_required}")]
    InvalidRound { actual: u64, min_required: u64 },
    /// drand round exceeded the allowed wall-clock upper bound.
    #[error("drand round too far in the future: got {actual}, max allowed {max_allowed}")]
    RoundTooHigh { actual: u64, max_allowed: u64 },
    /// BLS12-381 compressed G1/G2 byte length mismatch.
    #[error("invalid {label} length: expected {expected} bytes, got {actual}")]
    InvalidPointLength {
        label: &'static str,
        expected: usize,
        actual: usize,
    },
    /// BLS12-381 compressed point header flags or field coordinate invalid.
    #[error("invalid BLS12-381 {0} encoding")]
    InvalidGroupElement(&'static str),
    /// drand beacon randomness field was all zeros or verification hook rejected it.
    #[error("drand beacon verification failed: {0}")]
    BeaconVerification(&'static str),
    /// Rejection sampling upper bound was zero.
    #[error("uniform upper bound must be greater than zero")]
    ZeroRange,
    /// Rejection sampling inclusive bounds were inverted.
    #[error("invalid range: min ({min}) > max ({max})")]
    InvalidRange { min: u64, max: u64 },
    /// Tranche split amount was zero.
    #[error("tranche total amount in cents must be greater than zero")]
    InvalidAmount,
}
