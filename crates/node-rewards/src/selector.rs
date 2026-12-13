//! Performance-weighted uniform swarm selection (`score = sr^3 / lat`, 20% cap per operator).

use p2p_discovery::PeerRoleFlags;
use trng::{MixedRng, uniform_u64};

use crate::operator_cap::cap_weights_by_operator;
use crate::{NodeRole, RewardError};

pub const MIN_UPTIME_BPS: u16 = 9_500;
pub const MAX_NODE_TRAFFIC_BPS: u64 = 2_000;

#[derive(Debug, Clone, PartialEq)]
pub struct NodeCandidate {
    pub operator_id: String,
    pub onion_host: String,
    pub roles: PeerRoleFlags,
    pub uptime_bps: u16,
    pub success_rate: f64,
    pub ema_latency_ms: f64,
}

impl NodeCandidate {
    /// Construct a default uniform all-role community swarm node candidate.
    pub fn uniform(
        operator_id: impl Into<String>,
        onion_host: impl Into<String>,
        uptime_bps: u16,
        success_rate: f64,
        ema_latency_ms: f64,
    ) -> Self {
        Self {
            operator_id: operator_id.into(),
            onion_host: onion_host.into(),
            roles: PeerRoleFlags::all_uniform(),
            uptime_bps,
            success_rate,
            ema_latency_ms,
        }
    }

    pub const fn supports_role(&self, role: NodeRole) -> bool {
        match role {
            NodeRole::QuoteIntent => self.roles.quote,
            NodeRole::RpcAspRead => self.roles.rpc_asp,
            NodeRole::MiddleTorHop => self.roles.tor_hop,
            NodeRole::ZkExitRelayer => self.roles.zk_relay,
        }
    }
}

/// Compute `score = success_rate^3 / ema_latency_ms` for eligible nodes (`uptime >= 95%`).
pub fn raw_node_score(node: &NodeCandidate) -> f64 {
    if node.uptime_bps < MIN_UPTIME_BPS
        || !node.ema_latency_ms.is_finite()
        || node.ema_latency_ms <= 0.0
        || !node.success_rate.is_finite()
    {
        return 0.0;
    }
    let sr = node.success_rate.clamp(0.0, 1.0);
    (sr * sr * sr) / node.ema_latency_ms.max(1.0)
}

/// Compute normalized selection weights in basis points capped at 20% per `operator_id`.
pub fn capped_traffic_weights_bps(nodes: &[NodeCandidate]) -> Vec<u64> {
    let raw: Vec<f64> = nodes.iter().map(raw_node_score).collect();
    cap_weights_by_operator(nodes, &raw)
}

/// Sample one node via `trng` weighted by `capped_traffic_weights_bps`.
///
/// # Errors
/// Returns [`RewardError`] if no eligible nodes exist.
pub fn select_weighted_node<'a>(
    rng: &mut MixedRng,
    nodes: &'a [NodeCandidate],
) -> Result<&'a NodeCandidate, RewardError> {
    let weights = capped_traffic_weights_bps(nodes);
    let total: u64 = weights.iter().sum();
    if total == 0 {
        return Err(RewardError::InsufficientIsolatedNodes {
            needed: 1,
            available: 0,
        });
    }
    let pick = uniform_u64(rng, total)?;
    let mut acc = 0_u64;
    for (idx, w) in weights.iter().enumerate() {
        acc = acc.saturating_add(*w);
        if pick < acc {
            return Ok(&nodes[idx]);
        }
    }
    Ok(&nodes[nodes.len() - 1])
}
