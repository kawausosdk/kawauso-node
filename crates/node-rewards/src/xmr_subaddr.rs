//! View-only MRL-0006 XMR subaddress derivation (Keccak-256) and `RingCT` multi-output builder.

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE, edwards::CompressedEdwardsY, scalar::Scalar,
    traits::IsIdentity,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use trng::{MixedRng, uniform_u64};
use zeroize::Zeroize;

use crate::{RewardError, WorkFeeAllocation};

/// Single destination in a Monero `RingCT` multi-output `transfer` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmrDestinationOutput {
    pub address: String,
    pub amount_piconero: u64,
    pub label: String,
}

/// Derive view-only MRL-0006 subaddress keypair `(C, D)` without any private spend key,
/// using Monero's `CryptoNote` `cn_fast_hash` (`Keccak-256`). For primary `(0, 0)`, returns
/// `(A = a*G, B)`; for non-zero `(major, minor)`, returns `(C = a*D, D = B + m*G)`.
pub fn derive_view_only_subaddress_keys(
    private_view_key: &[u8; 32],
    public_spend_key: &[u8; 32],
    major_index: u32,
    minor_index: u32,
) -> Option<([u8; 32], [u8; 32])> {
    let b_point = CompressedEdwardsY(*public_spend_key).decompress()?;
    if b_point.is_identity() || !b_point.is_torsion_free() {
        return None;
    }
    let mut view_scalar = Scalar::from_bytes_mod_order(*private_view_key);
    let (pub_view_c, pub_spend_d) = if major_index == 0 && minor_index == 0 {
        (&view_scalar * ED25519_BASEPOINT_TABLE, b_point)
    } else {
        let mut hasher = Keccak256::new();
        hasher.update(b"SubAddr\0");
        hasher.update(private_view_key);
        hasher.update(major_index.to_le_bytes());
        hasher.update(minor_index.to_le_bytes());
        let mut m_bytes: [u8; 32] = hasher.finalize().into();
        let mut sub_scalar = Scalar::from_bytes_mod_order(m_bytes);
        let d = b_point + (&sub_scalar * ED25519_BASEPOINT_TABLE);
        let c = view_scalar * d;
        m_bytes.zeroize();
        sub_scalar.zeroize();
        (c, d)
    };
    view_scalar.zeroize();
    Some((
        pub_view_c.compress().to_bytes(),
        pub_spend_d.compress().to_bytes(),
    ))
}

/// Sample a fresh unlinkable subaddress `minor_index` in `1..=1_000_000` using `trng`.
///
/// # Errors
/// Returns [`RewardError::Rng`] if sampling fails.
pub fn sample_subaddress_minor_index(rng: &mut MixedRng) -> Result<u32, RewardError> {
    let raw = uniform_u64(rng, 1_000_000)?;
    Ok(u32::try_from(raw + 1).unwrap_or(1))
}

/// Build Monero `RingCT` multi-destination outputs paying Seller, Treasury, and Active Nodes in XMR.
/// Any unassigned role shares (including `middle_and_rpc_units` or missing role subaddresses) are
/// folded into Treasury so zero fee units are silently dropped.
///
/// # Errors
/// Returns [`RewardError`] on zero seller payout or invalid `u64` piconero bounds.
pub fn build_xmr_multi_outputs(
    seller_subaddr: &str,
    seller_piconero: u64,
    treasury_subaddr: &str,
    quote_node_subaddr: Option<&str>,
    exit_relayer_subaddr: Option<&str>,
    alloc: &WorkFeeAllocation,
) -> Result<Vec<XmrDestinationOutput>, RewardError> {
    if seller_piconero == 0
        || seller_subaddr.trim().is_empty()
        || treasury_subaddr.trim().is_empty()
    {
        return Err(RewardError::InvalidAmount);
    }
    let quote_dest = quote_node_subaddr.map(str::trim).filter(|s| !s.is_empty());
    let exit_dest = exit_relayer_subaddr
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut treasury_units = alloc
        .treasury_units
        .saturating_add(alloc.middle_and_rpc_units);
    let quote_units = if quote_dest.is_some() {
        alloc.quote_node_units
    } else {
        treasury_units = treasury_units.saturating_add(alloc.quote_node_units);
        0
    };
    let exit_units = if exit_dest.is_some() {
        alloc.zk_exit_relayer_units
    } else {
        treasury_units = treasury_units.saturating_add(alloc.zk_exit_relayer_units);
        0
    };

    let mut out = vec![XmrDestinationOutput {
        address: seller_subaddr.to_owned(),
        amount_piconero: seller_piconero,
        label: "seller".into(),
    }];
    let mut push_if = |addr: Option<&str>, amt: u128, label: &str| -> Result<(), RewardError> {
        if amt > 0
            && let Some(dest) = addr
        {
            let pico = u64::try_from(amt).map_err(|_| RewardError::InvalidAmount)?;
            out.push(XmrDestinationOutput {
                address: dest.to_owned(),
                amount_piconero: pico,
                label: label.into(),
            });
        }
        Ok(())
    };
    push_if(Some(treasury_subaddr), treasury_units, "treasury")?;
    push_if(quote_dest, quote_units, "quote_node")?;
    push_if(exit_dest, exit_units, "zk_exit_relayer")?;
    Ok(out)
}
