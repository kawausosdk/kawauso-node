//! Log-scaled, TVL-capped tranche splitting for liquidity-aware privacy routing.

use crate::error::TrngError;
use crate::mixer::MixedRng;
use crate::sampler::{MAX_TRANCHES, Tranche, TranchePlan, pick_index, sample_dwell_secs};

/// Log-scaled bucket ladder in USD cents: $25, $100, $250, $1k, $2.5k, $10k, $25k, $50k.
pub const LOG_SCALED_BUCKETS_CENTS: [u64; 8] = [
    2_500, 10_000, 25_000, 100_000, 250_000, 1_000_000, 2_500_000, 5_000_000,
];

/// Split `total_cents` across log-scaled buckets never exceeding `max_tranche_cents`.
///
/// # Errors
/// Returns [`TrngError::InvalidAmount`] if `total_cents == 0` or `max_tranche_cents == 0`.
pub fn split_tranches_log_capped(
    rng: &mut MixedRng,
    total_cents: u64,
    max_tranche_cents: u64,
) -> Result<TranchePlan, TrngError> {
    if total_cents == 0 || max_tranche_cents == 0 {
        return Err(TrngError::InvalidAmount);
    }
    let adaptive_cap = max_tranche_cents.min((total_cents / 4).max(LOG_SCALED_BUCKETS_CENTS[0]));
    let allowed: Vec<u64> = LOG_SCALED_BUCKETS_CENTS
        .iter()
        .copied()
        .filter(|&b| b <= adaptive_cap)
        .collect();
    let min_bucket = allowed.first().copied().unwrap_or(max_tranche_cents);
    let mut remaining = total_cents;
    let mut tranches = Vec::with_capacity(MAX_TRANCHES);
    let max_step = allowed.last().copied().unwrap_or(max_tranche_cents);
    while remaining >= min_bucket && tranches.len() + 1 < MAX_TRANCHES {
        let pick_slice: &[u64] = if allowed.is_empty() {
            &[max_tranche_cents]
        } else {
            &allowed
        };
        let slots_after = (MAX_TRANCHES - 1).saturating_sub(tranches.len());
        let eligible = pick_slice.iter().filter(|&&b| remaining >= b).count();
        let amount = if u128::from(remaining) > u128::from(max_step) * (slots_after as u128) {
            pick_slice[eligible.saturating_sub(1)].min(max_tranche_cents)
        } else {
            let idx = pick_index(rng, eligible.max(1))?;
            pick_slice[idx].min(max_tranche_cents)
        };
        remaining -= amount;
        tranches.push(Tranche {
            index: 0,
            amount_cents: amount,
            dwell_secs: sample_dwell_secs(rng),
            is_remainder: false,
        });
    }
    let remainder_cents = remaining;
    if remainder_cents > 0 {
        tranches.push(Tranche {
            index: 0,
            amount_cents: remainder_cents,
            dwell_secs: sample_dwell_secs(rng),
            is_remainder: true,
        });
    }
    for i in (1..tranches.len()).rev() {
        let j = pick_index(rng, i + 1)?;
        tranches.swap(i, j);
    }
    for (idx, item) in tranches.iter_mut().enumerate() {
        item.index = idx;
    }
    Ok(TranchePlan {
        tranches,
        remainder_cents,
        total_cents,
    })
}

#[cfg(test)]
mod tests {
    use super::{LOG_SCALED_BUCKETS_CENTS, split_tranches_log_capped};
    use crate::{MixedRng, TrngError};

    #[test]
    fn tvl_cap_bounds_250k_log_tranches_strictly() -> Result<(), TrngError> {
        let mut rng = MixedRng::from_seed([0x77; 32], b"log-tvl");
        let total = 25_000_000_u64;
        let tvl_cap = 1_000_000_u64; // $10,000 cap (2% of $500k pool)
        let plan = split_tranches_log_capped(&mut rng, total, tvl_cap)?;
        assert_eq!(
            plan.tranches.iter().map(|t| t.amount_cents).sum::<u64>(),
            total
        );
        for t in &plan.tranches {
            assert!(t.amount_cents <= tvl_cap);
            if !t.is_remainder {
                assert!(LOG_SCALED_BUCKETS_CENTS.contains(&t.amount_cents));
            }
        }
        Ok(())
    }
}
