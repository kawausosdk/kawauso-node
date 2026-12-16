//! Meta-router quote, Deep Pool disclosure, and swap build wire types.

use serde::{Deserialize, Serialize};
use typeshare::typeshare;
use utoipa::ToSchema;

pub use crate::swap_status::{SwapStatus, SwapStatusResponse};
use crate::{
    CheckoutProof, PairClass, PrivacyPoolProvider, ProcessingMode, RateType, SettlementRail,
};

/// Input parameters for `POST /v1/quotes`.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct QuoteRequest {
    pub source_chain: String,
    pub source_asset: String,
    pub destination_chain: String,
    pub destination_asset: String,
    pub amount_in: String,
    pub settlement_rail: SettlementRail,
    pub mode: ProcessingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slippage_bps: Option<u16>,
    #[serde(default)]
    pub privacy_pool: PrivacyPoolProvider,
    #[serde(default)]
    pub allow_custodial_exchanges: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrator_fee_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrator_fee_recipient: Option<String>,
    #[serde(default)]
    pub rate_type: RateType,
}

/// Single candidate route returned by an upstream swap or bridge provider.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct QuoteCandidate {
    pub provider: String,
    pub route_id: String,
    pub pair_class: PairClass,
    pub amount_out: String,
    pub min_amount_out: String,
    pub estimated_duration_secs: u32,
    pub affiliate_fee_bps: u16,
    pub positive_slippage_split_bps: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_estimate_usd: Option<String>,
    pub requires_tor: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_pool: Option<PrivacyPoolProvider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_tvl_usd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_protocol_fee_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_guarantee: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_fee_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrator_fee_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partner_revshare_bps: Option<u16>,
}

/// Settlement-window and freeze-protection disclosure attached to Deep Pool quotes.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeepPoolDisclosure {
    pub settlement_window: String,
    pub requires_acknowledgment: bool,
    pub freeze_protection: String,
    pub summary: String,
}

impl DeepPoolDisclosure {
    /// Standard Deep Pool disclosure returned on `POST /v1/quotes` when `mode == deep_pool`.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            settlement_window: "30m-6h+ (multi-tranche staggered)".to_owned(),
            requires_acknowledgment: true,
            freeze_protection: "Permissionless protocols only; protocol auto-refund and pool ragequit/unshield-to-origin supported.".to_owned(),
            summary: "Deep Pool staggers multi-tranche payouts over extended randomized windows for maximum anti-correlation privacy. Pass acknowledge_deep_pool: true on /v1/swap/build to confirm.".to_owned(),
        }
    }
}

/// Aggregated response from `POST /v1/quotes`.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UnifiedQuoteResponse {
    pub request_id: String,
    pub pair_class: PairClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best: Option<QuoteCandidate>,
    pub candidates: Vec<QuoteCandidate>,
    pub expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_pool_disclosure: Option<DeepPoolDisclosure>,
}

/// Request payload for `POST /v1/swap/build`.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BuildSwapRequest {
    pub request_id: String,
    pub route_id: String,
    pub destination_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth_meta_address: Option<String>,
    pub mode: ProcessingMode,
    #[serde(default)]
    pub privacy_pool: PrivacyPoolProvider,
    #[serde(default)]
    pub acknowledge_deep_pool: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_proof: Option<CheckoutProof>,
}

/// Non-custodial swap instruction response from `POST /v1/swap/build`.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BuildSwapResponse {
    pub swap_id: String,
    pub deposit_address: String,
    pub deposit_chain: String,
    pub deposit_asset: String,
    pub expected_amount_in: String,
    pub min_amount_out: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_calldata: Option<String>,
    pub expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_destination_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth_ephemeral_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth_view_tag: Option<u8>,
}
