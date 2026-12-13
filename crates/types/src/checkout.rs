//! Blind `#fragment` checkout payload types never transmitted to Kawauso servers.

use serde::{Deserialize, Serialize};
use typeshare::typeshare;
use utoipa::ToSchema;

use crate::{ProcessingMode, SettlementRail};

/// Stateless invoice payload carried strictly inside `window.location.hash`.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CheckoutFragmentPayload {
    /// Non-custodial merchant destination (XMR subaddress or ERC-5564 stealth meta-address).
    pub destination: String,
    /// Decimal string token amount for exact precision across TypeScript and Rust.
    pub amount: String,
    /// Target settlement rail.
    pub settlement_rail: SettlementRail,
    /// Settlement asset identifier (e.g. `XMR`, `USDC`).
    pub asset: String,
    /// X-Wing post-quantum encrypted order reference opaque to Kawauso servers.
    pub encrypted_order_ref: String,
    /// Merchant hybrid public key (Ed25519 + ML-DSA-65).
    pub merchant_pubkey_hybrid: String,
    /// Merchant hybrid signature over the checkout payload.
    pub merchant_sig_hybrid: String,
    /// Requested processing mode.
    pub mode: ProcessingMode,
    /// Invoice expiration timestamp in Unix seconds.
    pub expires_at_unix: u64,
}

/// Cryptographic merchant signature proof attached to live web checkout swap builds.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CheckoutProof {
    /// Base64url-encoded canonical checkout payload bytes signed by the merchant.
    pub canonical_payload: String,
    /// Base64url-encoded merchant public key (Ed25519 32B or Hybrid 1984B).
    pub pk: String,
    /// Base64url-encoded merchant signature (Ed25519 64B or Hybrid 3373B).
    pub sig: String,
    /// Signed merchant settlement destination address bound inside `canonical_payload`.
    pub dest: String,
}

#[cfg(test)]
mod tests {
    use super::CheckoutFragmentPayload;
    use crate::{ProcessingMode, SettlementRail};

    #[test]
    fn checkout_fragment_roundtrips() -> Result<(), serde_json::Error> {
        let payload = CheckoutFragmentPayload {
            destination: "84...".into(),
            amount: "125.500000".into(),
            settlement_rail: SettlementRail::PrivateUsdc,
            asset: "USDC".into(),
            encrypted_order_ref: "xwing_ct".into(),
            merchant_pubkey_hybrid: "hybrid_pk".into(),
            merchant_sig_hybrid: "hybrid_sig".into(),
            mode: ProcessingMode::DeepPool,
            expires_at_unix: 1_800_000_000,
        };
        let encoded = serde_json::to_string(&payload)?;
        let decoded: CheckoutFragmentPayload = serde_json::from_str(&encoded)?;
        assert_eq!(payload, decoded);
        Ok(())
    }
}
