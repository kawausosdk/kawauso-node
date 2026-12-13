//! Unbiased Lemire rejection sampling, tranche splitting, and log-normal dwell jitter.

use core::f64::consts::TAU;

use crate::error::TrngError;
use crate::mixer::MixedRng;

/// Hard ceiling on total tranches produced by a single split to bound RAM and CPU.
pub const MAX_TRANCHES: usize = 128;
/// Standard Deep Pool tranche bucket sizes in USD cents ($25, $100, $500).
pub const STANDARD_BUCKETS_CENTS: [u64; 3] = [2_500, 10_000, 50_000];
/// Minimum per-tranche dwell jitter in seconds (2 hours).
pub const MIN_DWELL_SECS: u64 = 7_200;
/// Nominal 24-hour dwell marker in seconds (tail extends beyond this).
pub const DAY_DWELL_SECS: u64 = 86_400;
/// Hard ceiling on dwell jitter in seconds (48 hours) to bound extreme tail outliers.
pub const MAX_DWELL_SECS: u64 = 172_800;

/// Single randomized settlement tranche with an independent dwell timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tranche {
    pub index: usize,
    pub amount_cents: u64,
    pub dwell_secs: u64,
    pub is_remainder: bool,
}

/// Complete randomized tranche schedule summing exactly to `total_cents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranchePlan {
    pub tranches: Vec<Tranche>,
    pub remainder_cents: u64,
    pub total_cents: u64,
}

/// Sample `v` uniformly in `0..upper_exclusive` using Lemire unbiased rejection.
///
/// # Errors
/// Returns `TrngError::ZeroRange` if `upper_exclusive == 0`.
pub fn uniform_u64(rng: &mut MixedRng, upper_exclusive: u64) -> Result<u64, TrngError> {
    if upper_exclusive == 0 {
        return Err(TrngError::ZeroRange);
    }
    if upper_exclusive == 1 {
        return Ok(0);
    }
    let s = u128::from(upper_exclusive);
    let threshold = upper_exclusive.wrapping_neg() % upper_exclusive;
    loop {
        let prod = u128::from(rng.next_u64()) * s;
        let low = u64::try_from(prod & u128::from(u64::MAX)).unwrap_or(0);
        if low >= threshold {
            return u64::try_from(prod >> 64).map_err(|_| TrngError::ZeroRange);
        }
    }
}

/// Sample `v` uniformly in the inclusive range `min..=max` without modulo bias.
///
/// # Errors
/// Returns `TrngError::InvalidRange` if `min > max`.
pub fn uniform_inclusive(rng: &mut MixedRng, min: u64, max: u64) -> Result<u64, TrngError> {
    let Some(span) = max.checked_sub(min) else {
        return Err(TrngError::InvalidRange { min, max });
    };
    let Some(upper) = span.checked_add(1) else {
        return Ok(rng.next_u64());
    };
    Ok(min + uniform_u64(rng, upper)?)
}

/// Sample a wide log-normal dwell duration in seconds (`7200..=86400+`, capped at 48h).
pub fn sample_dwell_secs(rng: &mut MixedRng) -> u64 {
    let u1 = unit_open_interval(rng);
    let u2 = unit_open_interval(rng);
    let z = (-2.0 * u1.ln()).sqrt() * (TAU * u2).cos();
    let shifted = 7_200.0 + 14_400.0 * (0.85 * z).exp();
    if !shifted.is_finite() || shifted <= 7_200.0 {
        return MIN_DWELL_SECS;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped"
    )]
    let rounded = shifted.round() as u64;
    rounded.clamp(MIN_DWELL_SECS, MAX_DWELL_SECS)
}

/// Split `total_cents` into randomized standard buckets ($25, $100, $500) + separate remainder.
///
/// # Errors
/// Returns `TrngError::InvalidAmount` if `total_cents == 0`.
pub fn split_tranches(rng: &mut MixedRng, total_cents: u64) -> Result<TranchePlan, TrngError> {
    if total_cents == 0 {
        return Err(TrngError::InvalidAmount);
    }
    let mut remaining = total_cents;
    let mut tranches = Vec::with_capacity(MAX_TRANCHES);
    while remaining >= STANDARD_BUCKETS_CENTS[0] && tranches.len() + 1 < MAX_TRANCHES {
        let eligible = STANDARD_BUCKETS_CENTS
            .iter()
            .filter(|&&b| remaining >= b)
            .count();
        let pick = pick_index(rng, eligible)?;
        let amount = STANDARD_BUCKETS_CENTS[pick];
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

pub(crate) fn pick_index(rng: &mut MixedRng, len: usize) -> Result<usize, TrngError> {
    let upper = u64::try_from(len).unwrap_or(1);
    Ok(usize::try_from(uniform_u64(rng, upper)?).unwrap_or(0))
}

fn unit_open_interval(rng: &mut MixedRng) -> f64 {
    let bits53 = rng.next_u64() >> 11;
    #[expect(clippy::cast_precision_loss, reason = "53 bits fit in f64")]
    let numer = bits53 as f64 + 0.5;
    numer / 9_007_199_254_740_992.0_f64
}
