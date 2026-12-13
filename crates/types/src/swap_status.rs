//! Normalized swap lifecycle status and non-custodial recovery metadata.

use serde::{Deserialize, Serialize};
use typeshare::typeshare;
use utoipa::ToSchema;

use crate::{ProcessingMode, SettlementRail};

/// Normalized lifecycle state for a swap or settlement.
#[typeshare]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SwapStatus {
    Pending,
    Confirming,
    Routing,
    Completed,
    Failed,
    Expired,
    Refunded,
    PoolRejected,
}

/// Status response returned by `GET /v1/status/{tx_or_request_id}`.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SwapStatusResponse {
    pub tx_or_request_id: String,
    pub status: SwapStatus,
    pub settlement_rail: SettlementRail,
    pub mode: ProcessingMode,
    pub confirmations: u32,
    pub required_confirmations: u32,
    pub amount_in: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_out: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_note: Option<String>,
}
