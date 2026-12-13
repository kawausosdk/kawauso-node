//! Client-enforced protocol fee split builders (offline revenue guarantee with zero central server).

use trng::MixedRng;

pub use crate::offline_fee_types::{
    ClientEnforcedFeePlan, LiFiDistributionFee, OfflineFeeInputs, RelayAppFee,
};
use crate::{
    RewardError, allocate_work_fees, bind_privacy_pool_relay_fee, build_xmr_multi_outputs,
    derive_view_only_subaddress_keys, sample_subaddress_minor_index,
};

/// Overflow-safe `floor(total_bps * num / den)` across the full `u128` range.
fn scale_bps_ratio(total_bps: u16, num: u128, den: u128) -> u16 {
    if den == 0 {
        return total_bps;
    }
    let m = u128::from(total_bps);
    let q = num / den;
    let r = num % den;
    let frac = match r.checked_mul(m) {
        Some(prod) => prod / den,
        None => ((r >> 16) * m) / (den >> 16).max(1),
    };
    u16::try_from(q.saturating_mul(m).saturating_add(frac).min(m)).unwrap_or(total_bps)
}

/// Construct deterministic client-enforced fee calldata & XMR multi-outputs without a central server.
///
/// # Errors
/// Returns [`RewardError`] on invalid amounts, addresses, or TRNG failure.
pub fn build_client_enforced_fee_plan(
    rng: &mut MixedRng,
    inp: &OfflineFeeInputs<'_>,
) -> Result<ClientEnforcedFeePlan, RewardError> {
    let quote_eth_opt = inp
        .quote_erc5564_stealth
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let quote_xmr_opt = inp
        .quote_xmr_subaddr
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let relayer_eth_opt = inp
        .zk_relayer_erc5564_stealth
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_swarm = quote_eth_opt.is_some() || quote_xmr_opt.is_some();
    let alloc = allocate_work_fees(inp.mode, inp.total_fee_units, has_swarm)?;
    let minor = sample_subaddress_minor_index(rng)?;
    let sub_keys = match (inp.treasury_view_key, inp.treasury_spend_pubkey) {
        (Some(v), Some(s)) => derive_view_only_subaddress_keys(&v, &s, 0, minor)
            .map(|(c, d)| (hex::encode(c), hex::encode(d))),
        _ => None,
    };
    let (treas_bps, quote_bps) = if quote_eth_opt.is_some() {
        let t = scale_bps_ratio(
            inp.total_fee_bps,
            alloc.treasury_units,
            alloc.total_fee_units,
        );
        (t, inp.total_fee_bps.saturating_sub(t))
    } else {
        (inp.total_fee_bps, 0)
    };
    let mut lifi = vec![LiFiDistributionFee {
        recipient: inp.treasury_erc5564_stealth.to_owned(),
        fee_bps: treas_bps,
    }];
    let mut relay = vec![RelayAppFee {
        recipient: inp.treasury_erc5564_stealth.to_owned(),
        fee: treas_bps.to_string(),
    }];
    if quote_bps > 0
        && let Some(q_eth) = quote_eth_opt
    {
        lifi.push(LiFiDistributionFee {
            recipient: q_eth.to_owned(),
            fee_bps: quote_bps,
        });
        relay.push(RelayAppFee {
            recipient: q_eth.to_owned(),
            fee: quote_bps.to_string(),
        });
    }
    let oxbow = bind_privacy_pool_relay_fee(
        relayer_eth_opt.unwrap_or(inp.treasury_erc5564_stealth),
        &alloc.zk_exit_relayer_units.to_string(),
        quote_eth_opt.unwrap_or(inp.treasury_erc5564_stealth),
        &alloc.quote_node_units.to_string(),
    )?;
    let xmr_multi_outputs = build_xmr_multi_outputs(
        inp.seller_xmr_subaddr,
        inp.seller_piconero,
        inp.treasury_xmr_subaddr,
        quote_xmr_opt,
        inp.zk_relayer_xmr_subaddr,
        &alloc,
    )?;
    Ok(ClientEnforcedFeePlan {
        mode: inp.mode,
        total_fee_bps: inp.total_fee_bps,
        rotated_treasury_minor_index: minor,
        treasury_xmr_sub_keys_hex: sub_keys,
        lifi_distribution_fees: lifi,
        relay_app_fees: relay,
        swapkit_affiliate_bps: inp.total_fee_bps,
        oxbow_groth16_binding: oxbow,
        xmr_multi_outputs,
    })
}
