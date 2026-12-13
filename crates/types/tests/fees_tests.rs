//! Unit tests for transparent volume-based protocol fee schedule (`crates/types/src/fees.rs`).

use types::{
    DEEP_POOL_DEFAULT_FEE_BPS, DEEP_POOL_WHALE_FEE_BPS, ProcessingMode, STREAM_DEFAULT_FEE_BPS,
    STREAM_WHALE_FEE_BPS,
};

#[test]
fn whale_threshold_exact_and_fractional_boundaries() {
    assert_eq!(
        ProcessingMode::Stream.fee_bps_for_amount("USDC", "50000"),
        STREAM_DEFAULT_FEE_BPS
    );
    assert_eq!(
        ProcessingMode::Stream.fee_bps_for_amount("USDC", "50000.00"),
        STREAM_DEFAULT_FEE_BPS
    );
    assert_eq!(
        ProcessingMode::Stream.fee_bps_for_amount("USDC", "50000.01"),
        STREAM_WHALE_FEE_BPS
    );
    assert_eq!(
        ProcessingMode::DeepPool.fee_bps_for_amount("USDT", "50000"),
        DEEP_POOL_DEFAULT_FEE_BPS
    );
    assert_eq!(
        ProcessingMode::DeepPool.fee_bps_for_amount("USDT", "50000.01"),
        DEEP_POOL_WHALE_FEE_BPS
    );
}

#[test]
fn expanded_stablecoins_whitespace_leading_zeros_and_overflow() {
    for coin in [
        "DAI", "USDS", "FRAX", "LUSD", "GHO", "TUSD", "USDC", "USDT", "PYUSD", "FDUSD", "USD",
        "USDC.e", "USDT.e",
    ] {
        assert_eq!(
            ProcessingMode::Stream.fee_bps_for_amount(coin, "100000"),
            STREAM_WHALE_FEE_BPS,
            "expected whale bps for {coin}"
        );
    }
    assert_eq!(
        ProcessingMode::Stream.fee_bps_for_amount("  dai ", "  00050000.01  "),
        STREAM_WHALE_FEE_BPS
    );
    assert_eq!(
        ProcessingMode::Stream.fee_bps_for_amount("DAI", "00050000.00"),
        STREAM_DEFAULT_FEE_BPS
    );
    assert_eq!(
        ProcessingMode::DeepPool.fee_bps_for_amount(
            "USDC",
            "999999999999999999999999999999999999999999"
        ),
        DEEP_POOL_WHALE_FEE_BPS
    );
}

#[test]
fn non_usd_and_malformed_amounts_return_default() {
    for coin in ["ETH", "BTC", "XMR", "SOL", "WBTC"] {
        assert_eq!(
            ProcessingMode::Stream.fee_bps_for_amount(coin, "100000"),
            STREAM_DEFAULT_FEE_BPS
        );
        assert_eq!(
            ProcessingMode::DeepPool.fee_bps_for_amount(coin, "100000"),
            DEEP_POOL_DEFAULT_FEE_BPS
        );
    }
    for bad in ["", "   ", "-100000", "+100000", "abc", "50000.1.2"] {
        assert_eq!(
            ProcessingMode::Stream.fee_bps_for_amount("USDC", bad),
            STREAM_DEFAULT_FEE_BPS
        );
    }
}
