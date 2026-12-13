//! Errors for pay-per-work XMR node rewards, vouchers, tickets, and role isolation.

use thiserror::Error;

/// Errors returned by `node-rewards`.
#[derive(Debug, Error)]
pub enum RewardError {
    #[error("invalid amount or fee bps")]
    InvalidAmount,
    #[error("invalid subaddress or stealth address")]
    InvalidAddress,
    #[error("node peer announcement signature invalid or expired")]
    InvalidAnnouncement,
    #[error("subaddress reuse rejected: `{0}`")]
    SubaddressReused(String),
    #[error(
        "insufficient distinct nodes for isolated circuit roles (need {needed}, got {available})"
    )]
    InsufficientIsolatedNodes { needed: usize, available: usize },
    #[error("blind e-cash voucher invalid or already spent")]
    InvalidOrSpentVoucher,
    #[error("probabilistic work ticket invalid, out of range, or already spent")]
    InvalidOrSpentTicket,
    #[error("nullifier already spent on-chain; refusing re-relay")]
    NullifierAlreadySpent,
    #[error("read-circuit nullifier verification failed; refusing blind re-relay")]
    NullifierCheckUnavailable,
    #[error("insufficient disjoint operators for quorum (need {needed}, got {observed})")]
    InsufficientQuorumOperators { needed: usize, observed: usize },
    #[error("no strict majority quorum consensus across {observed} disjoint operators")]
    NoQuorumConsensus { observed: usize },
    #[error("non-canonical or empty operator_id")]
    InvalidOperatorId,
    #[error("randomness error: {0}")]
    Rng(#[from] trng::TrngError),
}
