//! Non-custodial payment webhook event and sidecar relay wire types.

use serde::{Deserialize, Serialize};
use typeshare::typeshare;
use utoipa::ToSchema;

use crate::SettlementRail;

/// Lifecycle event emitted when a watched settlement changes state.
#[typeshare]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEventType {
    /// Zero-conf mempool or pool detection.
    PaymentDetected,
    /// Initial block confirmation observed.
    PaymentConfirmed,
    /// Final spendable threshold (e.g. 10-conf XMR or settled Privacy Pool note) reached.
    PaymentSpendable,
}

/// Webhook notification payload signed with HMAC-SHA256.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PaymentWebhookEvent {
    /// Unique event identifier for idempotency.
    pub event_id: String,
    /// Event lifecycle classification.
    pub event_type: WebhookEventType,
    /// Associated swap or checkout identifier.
    pub swap_id: String,
    /// Settlement rail on which payment occurred.
    pub settlement_rail: SettlementRail,
    /// Asset symbol (e.g. `XMR`, `USDC`).
    pub asset: String,
    /// Exact settled amount string.
    pub amount: String,
    /// Confirmation count at emission time.
    pub confirmations: u32,
    /// On-chain transaction hash.
    pub tx_hash: String,
    /// Event creation timestamp in Unix seconds.
    pub occurred_at_unix: u64,
}

/// Request to `POST /v1/sidecar/relay` to forward or buffer a signed webhook.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RelayWebhookRequest {
    /// Merchant callback URL.
    pub target_url: String,
    /// Event payload to deliver.
    pub event: PaymentWebhookEvent,
    /// HMAC timestamp in Unix seconds for replay protection.
    pub hmac_timestamp_unix: u64,
    /// Hex-encoded HMAC-SHA256 signature over timestamp and canonical payload.
    pub hmac_signature: String,
}

/// Response returned by `POST /v1/sidecar/relay`.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RelayWebhookResponse {
    /// Whether immediate delivery succeeded.
    pub relayed: bool,
    /// Echoed event identifier.
    pub event_id: String,
    /// Downstream HTTP status code when an immediate delivery attempt completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// Whether the event was retained in the 30-minute Pro RAM retry buffer.
    pub buffered_in_ram: bool,
}

#[cfg(test)]
mod tests {
    use super::{PaymentWebhookEvent, RelayWebhookRequest, RelayWebhookResponse, WebhookEventType};
    use crate::SettlementRail;

    #[test]
    fn webhook_types_roundtrip() -> Result<(), serde_json::Error> {
        let req = RelayWebhookRequest {
            target_url: "https://merchant.example/hook".into(),
            event: PaymentWebhookEvent {
                event_id: "evt_1".into(),
                event_type: WebhookEventType::PaymentSpendable,
                swap_id: "swp_1".into(),
                settlement_rail: SettlementRail::NativeXmr,
                asset: "XMR".into(),
                amount: "1.250000000000".into(),
                confirmations: 10,
                tx_hash: "0xabc".into(),
                occurred_at_unix: 1_700_000_100,
            },
            hmac_timestamp_unix: 1_700_000_101,
            hmac_signature: "deadbeef".into(),
        };
        let dec_req: RelayWebhookRequest = serde_json::from_str(&serde_json::to_string(&req)?)?;
        assert_eq!(req, dec_req);

        let res = RelayWebhookResponse {
            relayed: true,
            event_id: "evt_1".into(),
            status_code: Some(200),
            buffered_in_ram: false,
        };
        let decoded_reply: RelayWebhookResponse =
            serde_json::from_str(&serde_json::to_string(&res)?)?;
        assert_eq!(res, decoded_reply);
        Ok(())
    }
}
