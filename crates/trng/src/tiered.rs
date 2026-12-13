//! Tiered tranche splitting for retail, mid-size, and institutional ($50k+) orders.

use crate::error::TrngError;
use crate::mixer::MixedRng;
use crate::sampler::{MAX_TRANCHES, Tranche, TranchePlan, pick_index, sample_dwell_secs};

/// Upper bound (exclusive) for small retail orders ($5,000 = 500,000 cents).
pub const SMALL_TIER_CEILING_CENTS: u64 = 500_000;
/// Upper bound (exclusive) for mid-tier orders ($50,000 = 5,000,000 cents).
pub const MEDIUM_TIER_CEILING_CENTS: u64 = 5_000_000;

/// Small-order tranche buckets ($25, $100, $500).
pub const SMALL_BUCKETS_CENTS: [u64; 3] = [2_500, 10_000, 50_000];
/// Mid-order tranche buckets ($500, $2,500, $5,000).
pub const MEDIUM_BUCKETS_CENTS: [u64; 3] = [50_000, 250_000, 500_000];
/// Institutional whale tranche buckets ($5,000, $15,000, $25,000, $50,000).
pub const INSTITUTIONAL_BUCKETS_CENTS: [u64; 4] = [500_000, 1_500_000, 2_500_000, 5_000_000];

/// Return the bucket tier appropriate for `total_cents`.
pub const fn buckets_for_amount_cents(total_cents: u64) -> &'static [u64] {
    if total_cents < SMALL_TIER_CEILING_CENTS {
        &SMALL_BUCKETS_CENTS
    } else if total_cents < MEDIUM_TIER_CEILING_CENTS {
        &MEDIUM_BUCKETS_CENTS
    } else {
        &INSTITUTIONAL_BUCKETS_CENTS
    }
}

/// Split `total_cents` into randomized tranches scaled to order size.
///
/// # Errors
/// Returns `TrngError::InvalidAmount` if `total_cents == 0`.
pub fn split_tranches_tiered(
    rng: &mut MixedRng,
    total_cents: u64,
) -> Result<TranchePlan, TrngError> {
    if total_cents == 0 {
        return Err(TrngError::InvalidAmount);
    }
    let buckets = buckets_for_amount_cents(total_cents);
    let min_bucket = buckets[0];
    let mut remaining = total_cents;
    let mut tranches = Vec::with_capacity(MAX_TRANCHES);
    while remaining >= min_bucket && tranches.len() + 1 < MAX_TRANCHES {
        let eligible = buckets.iter().filter(|&&b| remaining >= b).count();
        let pick = pick_index(rng, eligible)?;
        let amount = buckets[pick];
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
    use super::{
        INSTITUTIONAL_BUCKETS_CENTS, MEDIUM_BUCKETS_CENTS, SMALL_BUCKETS_CENTS,
        split_tranches_tiered,
    };
    use crate::{MixedRng, TrngError};

    #[test]
    fn institutional_250k_splits_into_bounded_tranches_with_exact_sum() -> Result<(), TrngError> {
        let total = 25_000_000_u64;
        for seed in 0_u8..16 {
            let mut rng = MixedRng::from_seed([seed; 32], b"whale-250k");
            let plan = split_tranches_tiered(&mut rng, total)?;
            assert_eq!(plan.total_cents, total);
            assert!(
                plan.tranches.len() <= 50,
                "expected <= 50 tranches, got {}",
                plan.tranches.len()
            );
            let sum: u64 = plan.tranches.iter().map(|t| t.amount_cents).sum();
            assert_eq!(sum, total);
            for (idx, t) in plan.tranches.iter().enumerate() {
                assert_eq!(t.index, idx);
                if !t.is_remainder {
                    assert!(INSTITUTIONAL_BUCKETS_CENTS.contains(&t.amount_cents));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn small_and_medium_tiers_use_expected_buckets() -> Result<(), TrngError> {
        let mut rng = MixedRng::from_seed([0x42; 32], b"tier-bounds");
        assert_eq!(
            split_tranches_tiered(&mut rng, 0),
            Err(TrngError::InvalidAmount)
        );

        let small = split_tranches_tiered(&mut rng, 134_250)?;
        assert_eq!(
            small.tranches.iter().map(|t| t.amount_cents).sum::<u64>(),
            134_250
        );
        for t in &small.tranches {
            if !t.is_remainder {
                assert!(SMALL_BUCKETS_CENTS.contains(&t.amount_cents));
            }
        }

        let medium = split_tranches_tiered(&mut rng, 1_275_000)?;
        assert_eq!(
            medium.tranches.iter().map(|t| t.amount_cents).sum::<u64>(),
            1_275_000
        );
        for t in &medium.tranches {
            if !t.is_remainder {
                assert!(MEDIUM_BUCKETS_CENTS.contains(&t.amount_cents));
            }
        }
        Ok(())
    }
}
