//! Transparent volume-based protocol fee schedule (zero subscriptions, zero accounts).

use std::ops::RangeInclusive;

use crate::ProcessingMode;

/// Volume threshold in USD above which whale protocol fee discounts apply (`$50,000`).
pub const WHALE_VOLUME_THRESHOLD_USD: u64 = 50_000;
/// Default Stream (*Nagare*) protocol fee in basis points (`0.75%`).
pub const STREAM_DEFAULT_FEE_BPS: u16 = 75;
/// Whale (`> $50,000`) Stream (*Nagare*) protocol fee in basis points (`0.50%`).
pub const STREAM_WHALE_FEE_BPS: u16 = 50;
/// Default Deep Pool (*Fuchi*) protocol fee in basis points (`2.00%`).
pub const DEEP_POOL_DEFAULT_FEE_BPS: u16 = 200;
/// Whale (`> $50,000`) Deep Pool (*Fuchi*) protocol fee in basis points (`1.50%`).
pub const DEEP_POOL_WHALE_FEE_BPS: u16 = 150;
/// Maximum self-serve integrator fee markup in basis points (`2.00%`).
pub const MAX_INTEGRATOR_FEE_BPS: u16 = 200;
/// Absolute ceiling for combined protocol + integrator fee in basis points (`4.00%`).
pub const HARD_MAX_TOTAL_FEE_BPS: u16 = 400;
/// Hard floor for wholesale Partner Key Stream (*Nagare*) fee in basis points (`0.25%`).
pub const MIN_PARTNER_STREAM_FEE_BPS: u16 = 25;
/// Hard floor for wholesale Partner Key Deep Pool (*Fuchi*) fee in basis points (`1.00%`).
pub const MIN_PARTNER_DEEP_POOL_FEE_BPS: u16 = 100;

impl ProcessingMode {
    pub const fn default_fee_bps(self) -> u16 {
        match self {
            Self::Stream => STREAM_DEFAULT_FEE_BPS,
            Self::DeepPool => DEEP_POOL_DEFAULT_FEE_BPS,
        }
    }

    pub const fn whale_fee_bps(self) -> u16 {
        match self {
            Self::Stream => STREAM_WHALE_FEE_BPS,
            Self::DeepPool => DEEP_POOL_WHALE_FEE_BPS,
        }
    }

    pub const fn fee_bps_range(self) -> RangeInclusive<u16> {
        match self {
            Self::Stream => STREAM_WHALE_FEE_BPS..=STREAM_DEFAULT_FEE_BPS,
            Self::DeepPool => DEEP_POOL_WHALE_FEE_BPS..=250,
        }
    }

    /// Resolve transparent volume-based protocol fee bps for an integer USD order value.
    pub const fn fee_bps_for_usd(self, usd_whole: u64) -> u16 {
        if usd_whole > WHALE_VOLUME_THRESHOLD_USD {
            self.whale_fee_bps()
        } else {
            self.default_fee_bps()
        }
    }

const USD_STABLES: &[&str] = &[
    "DAI", "USDS", "FRAX", "LUSD", "GHO", "TUSD", "USDC", "USDT", "PYUSD", "FDUSD", "USD",
    "USDC.E", "USDT.E",
];

    /// Resolve transparent volume-based protocol fee bps from `(source_asset, amount_in)`.
    ///
    /// Expects `amount_in` in human decimal units (e.g. `"50000.01"`).
    pub fn fee_bps_for_amount(self, source_asset: &str, amount_in: &str) -> u16 {
        let asset = source_asset.trim();
        let is_usd = Self::USD_STABLES.iter().any(|s| s.eq_ignore_ascii_case(asset));
        if !is_usd {
            return self.default_fee_bps();
        }
        let trimmed = amount_in.trim();
        let (whole_s, frac_s) = trimmed.split_once('.').unwrap_or((trimmed, ""));
        if (whole_s.is_empty() && frac_s.is_empty())
            || !whole_s.bytes().all(|b| b.is_ascii_digit())
            || !frac_s.bytes().all(|b| b.is_ascii_digit())
        {
            return self.default_fee_bps();
        }
        let whole_nz = whole_s.trim_start_matches('0');
        let whole = if whole_nz.is_empty() {
            0_u128
        } else if let Ok(v) = whole_nz.parse::<u128>() {
            v
        } else {
            return self.whale_fee_bps();
        };
        let threshold = u128::from(WHALE_VOLUME_THRESHOLD_USD);
        let has_nonzero_frac = frac_s.bytes().any(|b| matches!(b, b'1'..=b'9'));
        if whole > threshold || (whole == threshold && has_nonzero_frac) {
            self.whale_fee_bps()
        } else {
            self.default_fee_bps()
        }
    }
}
