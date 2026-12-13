//! 0xbow `PrivacyPoolRelay` fee context binding helper.

use serde::{Deserialize, Serialize};

use crate::RewardError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPoolFeeBinding {
    pub relayer_erc5564_address: String,
    pub relayer_fee_wei: String,
    pub quote_erc5564_address: String,
    pub quote_fee_wei: String,
    pub groth16_context_hash_hex: String,
}

/// Bind `relayerAddress` and `relayerFee` cryptographically for 0xbow `PrivacyPoolRelay`.
///
/// # Errors
/// Returns [`RewardError::InvalidAddress`] if EVM stealth addresses are malformed.
pub fn bind_privacy_pool_relay_fee(
    relayer_erc5564: &str,
    relayer_fee_wei: &str,
    quote_erc5564: &str,
    quote_fee_wei: &str,
) -> Result<PrivacyPoolFeeBinding, RewardError> {
    if !relayer_erc5564.starts_with("0x") || !quote_erc5564.starts_with("0x") {
        return Err(RewardError::InvalidAddress);
    }
    let mut h = blake3::Hasher::new();
    h.update(b"kawauso.0xbow.relay_fee.v1\0");
    for s in [
        relayer_erc5564,
        relayer_fee_wei,
        quote_erc5564,
        quote_fee_wei,
    ] {
        h.update(s.as_bytes());
        h.update(b"|");
    }
    Ok(PrivacyPoolFeeBinding {
        relayer_erc5564_address: relayer_erc5564.to_owned(),
        relayer_fee_wei: relayer_fee_wei.to_owned(),
        quote_erc5564_address: quote_erc5564.to_owned(),
        quote_fee_wei: quote_fee_wei.to_owned(),
        groth16_context_hash_hex: hex::encode(h.finalize().as_bytes()),
    })
}
