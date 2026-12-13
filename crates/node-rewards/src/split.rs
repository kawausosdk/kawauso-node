//! Flat per-job fee split allocation for Stream (85%/15%) and Deep Pool (82.5%/15%/2.5%).

use serde::{Deserialize, Serialize};
use types::{
    DEEP_POOL_DEFAULT_FEE_BPS as TYPES_DP_DEFAULT, DEEP_POOL_WHALE_FEE_BPS as TYPES_DP_WHALE,
    ProcessingMode, STREAM_DEFAULT_FEE_BPS as TYPES_STREAM_DEFAULT,
    STREAM_WHALE_FEE_BPS as TYPES_STREAM_WHALE,
};

use crate::RewardError;

pub const WHALE_FEE_THRESHOLD_CENTS: u64 = 5_000_000;
pub const STREAM_DEFAULT_FEE_BPS: u16 = TYPES_STREAM_DEFAULT;
pub const STREAM_WHALE_FEE_BPS: u16 = TYPES_STREAM_WHALE;
pub const DEEP_POOL_DEFAULT_FEE_BPS: u16 = TYPES_DP_DEFAULT;
pub const DEEP_POOL_WHALE_FEE_BPS: u16 = TYPES_DP_WHALE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkFeeAllocation {
    pub total_fee_units: u128,
    pub treasury_units: u128,
    pub quote_node_units: u128,
    pub zk_exit_relayer_units: u128,
    pub middle_and_rpc_units: u128,
}

/// Overflow-safe `floor(total * bps / 10_000)` across the full `u128` range.
const fn mul_bps(total: u128, bps: u128) -> u128 {
    (total / 10_000) * bps + (total % 10_000) * bps / 10_000
}

/// Compute exact flat per-job split in `u128` smallest units (piconero / wei).
///
/// # Errors
/// Returns [`RewardError::InvalidAmount`] if `total_fee_units == 0`.
pub fn allocate_work_fees(
    mode: ProcessingMode,
    total_fee_units: u128,
    has_swarm_node: bool,
) -> Result<WorkFeeAllocation, RewardError> {
    if total_fee_units == 0 {
        return Err(RewardError::InvalidAmount);
    }
    if !has_swarm_node {
        return Ok(WorkFeeAllocation {
            total_fee_units,
            treasury_units: total_fee_units,
            quote_node_units: 0,
            zk_exit_relayer_units: 0,
            middle_and_rpc_units: 0,
        });
    }
    let (quote_units, exit_units, middle_units) = match mode {
        ProcessingMode::Stream => (mul_bps(total_fee_units, 1_500), 0, 0),
        ProcessingMode::DeepPool => (
            mul_bps(total_fee_units, 500),
            mul_bps(total_fee_units, 1_000),
            mul_bps(total_fee_units, 250),
        ),
    };
    let treasury_units = total_fee_units
        .saturating_sub(quote_units)
        .saturating_sub(exit_units)
        .saturating_sub(middle_units);
    Ok(WorkFeeAllocation {
        total_fee_units,
        treasury_units,
        quote_node_units: quote_units,
        zk_exit_relayer_units: exit_units,
        middle_and_rpc_units: middle_units,
    })
}

/// Select the transparent volume-based protocol fee in bps (no accounts or paid tiers).
pub const fn flat_fee_bps_for_order(mode: ProcessingMode, usd_cents: u64) -> u16 {
    let whale = usd_cents > WHALE_FEE_THRESHOLD_CENTS;
    match mode {
        ProcessingMode::Stream => {
            if whale {
                STREAM_WHALE_FEE_BPS
            } else {
                STREAM_DEFAULT_FEE_BPS
            }
        }
        ProcessingMode::DeepPool => {
            if whale {
                DEEP_POOL_WHALE_FEE_BPS
            } else {
                DEEP_POOL_DEFAULT_FEE_BPS
            }
        }
    }
}
