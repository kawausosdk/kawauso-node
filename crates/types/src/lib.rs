//! Shared wire types for Kawauso API, checkout fragments, quotes, and webhooks.

pub mod auth;
pub mod checkout;
pub mod fees;
pub mod quote;
pub mod swap_status;
pub mod webhook;

use serde::{Deserialize, Serialize};
use typeshare::typeshare;
use utoipa::ToSchema;

pub use auth::{
    AuthChallengeRequest, AuthChallengeResponse, AuthVerifyRequest, AuthVerifyResponse,
};
pub use checkout::{CheckoutFragmentPayload, CheckoutProof};
pub use fees::{
    DEEP_POOL_DEFAULT_FEE_BPS, DEEP_POOL_WHALE_FEE_BPS, STREAM_DEFAULT_FEE_BPS,
    STREAM_WHALE_FEE_BPS, WHALE_VOLUME_THRESHOLD_USD,
};
pub use quote::{
    BuildSwapRequest, BuildSwapResponse, DeepPoolDisclosure, QuoteCandidate, QuoteRequest,
    UnifiedQuoteResponse,
};
pub use swap_status::{SwapStatus, SwapStatusResponse};
pub use webhook::{
    PaymentWebhookEvent, RelayWebhookRequest, RelayWebhookResponse, WebhookEventType,
};

/// Processing mode balancing settlement speed against privacy dwell.
#[typeshare]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProcessingMode {
    Stream,
    DeepPool,
}

/// Target settlement rail for a merchant checkout or swap.
#[typeshare]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SettlementRail {
    NativeXmr,
    PrivateUsdc,
    UniversalPrivate,
}

/// Shielded pool provider selection for `PrivateUsdc` / Deep Pool EVM settlements.
#[typeshare]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyPoolProvider {
    #[default]
    Auto,
    #[serde(rename = "0xbow_v2")]
    OxbowV2,
    Railgun,
}

/// Routing pair classification used by the meta-router.
#[typeshare]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PairClass {
    Xmr,
    CrossChain,
    SameChainEvm,
    SameChainSolana,
}

#[cfg(test)]
mod tests {
    use super::{PairClass, PrivacyPoolProvider, ProcessingMode, SettlementRail};

    #[test]
    fn volume_fee_schedule_and_enums_match_spec() -> Result<(), serde_json::Error> {
        assert_eq!(ProcessingMode::Stream.fee_bps_for_amount("USDC", "100"), 75);
        assert_eq!(
            ProcessingMode::Stream.fee_bps_for_amount("USDC", "50000.01"),
            50
        );
        assert_eq!(
            ProcessingMode::DeepPool.fee_bps_for_amount("USDC", "1000"),
            200
        );
        assert_eq!(
            ProcessingMode::DeepPool.fee_bps_for_amount("USDT", "75000"),
            150
        );
        assert_eq!(ProcessingMode::Stream.fee_bps_range(), 50..=75);
        assert_eq!(ProcessingMode::DeepPool.fee_bps_range(), 150..=250);
        let rail: SettlementRail =
            serde_json::from_str(&serde_json::to_string(&SettlementRail::NativeXmr)?)?;
        assert_eq!(rail, SettlementRail::NativeXmr);
        let pair: PairClass =
            serde_json::from_str(&serde_json::to_string(&PairClass::SameChainSolana)?)?;
        assert_eq!(pair, PairClass::SameChainSolana);
        assert_eq!(
            serde_json::to_string(&PrivacyPoolProvider::OxbowV2)?,
            "\"0xbow_v2\""
        );
        Ok(())
    }
}
