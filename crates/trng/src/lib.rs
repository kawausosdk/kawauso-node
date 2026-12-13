//! Hybrid tRNG mixing OS `getrandom`, `x86_64` `RDSEED`, and `drand` quicknet via `BLAKE3`.

mod bls_points;
pub mod drand;
pub mod entropy;
pub mod error;
pub mod log_tranches;
pub mod mixer;
pub mod sampler;
pub mod tiered;

pub use drand::{
    DrandBeacon, DrandVerifier, QUICKNET_CHAIN_HASH, QUICKNET_CHAIN_HASH_HEX,
    QUICKNET_GENESIS_TIME, QUICKNET_MAX_ROUND_SKEW, QUICKNET_PERIOD_SECS, QUICKNET_PUBLIC_KEY,
    QUICKNET_PUBLIC_KEY_HEX, expected_quicknet_round, validate_compressed_g1,
    validate_compressed_g2,
};
pub use entropy::{
    HardwareSource, SystemEntropy, collect_hardware_entropy, collect_system_entropy,
};
pub use error::TrngError;
pub use log_tranches::{LOG_SCALED_BUCKETS_CENTS, split_tranches_log_capped};
pub use mixer::MixedRng;
pub use sampler::{
    DAY_DWELL_SECS, MAX_DWELL_SECS, MAX_TRANCHES, MIN_DWELL_SECS, STANDARD_BUCKETS_CENTS, Tranche,
    TranchePlan, sample_dwell_secs, split_tranches, uniform_inclusive, uniform_u64,
};
pub use tiered::{
    INSTITUTIONAL_BUCKETS_CENTS, MEDIUM_BUCKETS_CENTS, MEDIUM_TIER_CEILING_CENTS,
    SMALL_BUCKETS_CENTS, SMALL_TIER_CEILING_CENTS, buckets_for_amount_cents, split_tranches_tiered,
};
