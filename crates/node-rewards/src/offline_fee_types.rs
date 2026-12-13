//! Data types and zeroizing/redacted inputs for client-enforced offline fee plans.

use std::fmt;

use serde::{Deserialize, Serialize};
use types::ProcessingMode;
use zeroize::ZeroizeOnDrop;

use crate::{PrivacyPoolFeeBinding, XmrDestinationOutput};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiFiDistributionFee {
    pub recipient: String,
    pub fee_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAppFee {
    pub recipient: String,
    pub fee: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientEnforcedFeePlan {
    pub mode: ProcessingMode,
    pub total_fee_bps: u16,
    pub rotated_treasury_minor_index: u32,
    pub treasury_xmr_sub_keys_hex: Option<(String, String)>,
    pub lifi_distribution_fees: Vec<LiFiDistributionFee>,
    pub relay_app_fees: Vec<RelayAppFee>,
    pub swapkit_affiliate_bps: u16,
    pub oxbow_groth16_binding: PrivacyPoolFeeBinding,
    pub xmr_multi_outputs: Vec<XmrDestinationOutput>,
}

#[derive(Clone, ZeroizeOnDrop)]
pub struct OfflineFeeInputs<'a> {
    #[zeroize(skip)]
    pub mode: ProcessingMode,
    #[zeroize(skip)]
    pub total_fee_bps: u16,
    #[zeroize(skip)]
    pub total_fee_units: u128,
    #[zeroize(skip)]
    pub seller_xmr_subaddr: &'a str,
    #[zeroize(skip)]
    pub seller_piconero: u64,
    #[zeroize(skip)]
    pub treasury_xmr_subaddr: &'a str,
    pub treasury_view_key: Option<[u8; 32]>,
    #[zeroize(skip)]
    pub treasury_spend_pubkey: Option<[u8; 32]>,
    #[zeroize(skip)]
    pub treasury_erc5564_stealth: &'a str,
    #[zeroize(skip)]
    pub quote_xmr_subaddr: Option<&'a str>,
    #[zeroize(skip)]
    pub quote_erc5564_stealth: Option<&'a str>,
    #[zeroize(skip)]
    pub zk_relayer_xmr_subaddr: Option<&'a str>,
    #[zeroize(skip)]
    pub zk_relayer_erc5564_stealth: Option<&'a str>,
}

impl fmt::Debug for OfflineFeeInputs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfflineFeeInputs")
            .field("mode", &self.mode)
            .field("total_fee_bps", &self.total_fee_bps)
            .field("total_fee_units", &self.total_fee_units)
            .field(
                "treasury_view_key",
                &self.treasury_view_key.map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}
