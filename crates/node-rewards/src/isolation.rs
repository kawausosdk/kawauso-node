//! Per-payment 4-role disjoint operator isolation across the uniform community swarm.

use std::collections::HashSet;

use trng::MixedRng;

use crate::{MIN_UPTIME_BPS, NodeCandidate, NodeRole, RewardError, select_weighted_node};

#[derive(Debug, Clone, PartialEq)]
pub struct IsolatedCircuitAssignment {
    pub quote_node: NodeCandidate,
    pub rpc_asp_node: NodeCandidate,
    pub middle_hop_node: NodeCandidate,
    pub zk_exit_node: NodeCandidate,
}

/// Select 4 distinct operators from the uniform swarm for Quote, RPC/ASP, Middle Hop & ZK Exit.
///
/// # Errors
/// Returns [`RewardError::InsufficientIsolatedNodes`] if 4 distinct operators cannot be filled.
pub fn select_isolated_circuit_nodes(
    rng: &mut MixedRng,
    candidates: &[NodeCandidate],
) -> Result<IsolatedCircuitAssignment, RewardError> {
    let mut used = HashSet::new();
    let roles = [
        NodeRole::QuoteIntent,
        NodeRole::RpcAspRead,
        NodeRole::MiddleTorHop,
        NodeRole::ZkExitRelayer,
    ];
    let mut picked = Vec::with_capacity(4);
    for (step, role) in roles.into_iter().enumerate() {
        let pool: Vec<NodeCandidate> = candidates
            .iter()
            .filter(|c| {
                c.supports_role(role)
                    && c.uptime_bps >= MIN_UPTIME_BPS
                    && !used.contains(&c.operator_id)
            })
            .cloned()
            .collect();
        if pool.is_empty() {
            return Err(RewardError::InsufficientIsolatedNodes {
                needed: 4,
                available: step,
            });
        }
        let chosen = select_weighted_node(rng, &pool)?.clone();
        used.insert(chosen.operator_id.clone());
        picked.push(chosen);
    }
    Ok(IsolatedCircuitAssignment {
        quote_node: picked[0].clone(),
        rpc_asp_node: picked[1].clone(),
        middle_hop_node: picked[2].clone(),
        zk_exit_node: picked[3].clone(),
    })
}
