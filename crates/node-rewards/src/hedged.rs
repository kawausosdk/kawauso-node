//! `BitTorrent` Endgame hedged racing and nullifier-checked Deep Pool tranche failover.

use std::collections::HashSet;
use std::hash::BuildHasher;

use serde::{Deserialize, Serialize};
use trng::MixedRng;

use crate::{MIN_UPTIME_BPS, NodeCandidate, NodeRole, RewardError, select_weighted_node};

const MIN_EMA_LATENCY_MS: f64 = 1.0;
const MAX_EMA_LATENCY_MS: f64 = 60_000.0;

/// Configuration for `BitTorrent`-style speculative hedged racing on stateless reads/chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HedgedRaceConfig {
    pub hedge_delay_ms: u64,
    pub max_concurrent_racers: usize,
}

impl Default for HedgedRaceConfig {
    fn default() -> Self {
        Self {
            hedge_delay_ms: 350,
            max_concurrent_racers: 3,
        }
    }
}

/// On-chain nullifier verification state obtained over an isolated Tor read circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NullifierReadStatus {
    Unspent,
    AlreadySpentOnChain,
    ReadCircuitFailed,
}

fn clamp_finite(v: f64, lo: f64, hi: f64, fallback: f64) -> f64 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

/// Update EMA latency & success rate (clamped to `[1.0, 60_000.0]`; errors never shrink latency).
pub fn update_candidate_ema(candidate: &mut NodeCandidate, won_or_ok: bool, latency_ms: f64) {
    let prev_sr = clamp_finite(candidate.success_rate, 0.0, 1.0, 0.0);
    candidate.success_rate = 0.8 * prev_sr + if won_or_ok { 0.2 } else { 0.0 };
    if !latency_ms.is_finite() {
        return;
    }
    let (lo, hi) = (MIN_EMA_LATENCY_MS, MAX_EMA_LATENCY_MS);
    let prev_lat = clamp_finite(candidate.ema_latency_ms, lo, hi, hi);
    let next_lat = 0.7 * prev_lat + 0.3 * latency_ms.clamp(lo, hi);
    if won_or_ok || next_lat >= prev_lat {
        candidate.ema_latency_ms = next_lat;
    }
}

/// Select up to `count` distinct operators for primary + speculative hedged racing.
///
/// # Errors
/// Returns [`RewardError::InsufficientIsolatedNodes`] if zero eligible nodes are available.
pub fn select_hedged_racers<S: BuildHasher>(
    rng: &mut MixedRng,
    candidates: &[NodeCandidate],
    role: NodeRole,
    count: usize,
    exclude_operators: &HashSet<String, S>,
) -> Result<Vec<NodeCandidate>, RewardError> {
    let mut used: HashSet<String> = exclude_operators.iter().cloned().collect();
    let mut racers = Vec::with_capacity(count);
    for _ in 0..count.max(1) {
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
            break;
        }
        let picked = select_weighted_node(rng, &pool)?.clone();
        used.insert(picked.operator_id.clone());
        racers.push(picked);
    }
    if racers.is_empty() {
        return Err(RewardError::InsufficientIsolatedNodes {
            needed: 1,
            available: 0,
        });
    }
    Ok(racers)
}

/// Plan parallel Deep Pool ZK exit tranches across distinct uniform community swarm nodes.
///
/// # Errors
/// Returns [`RewardError::InsufficientIsolatedNodes`] if no eligible ZK exit nodes exist.
pub fn plan_parallel_tranche_nodes<S: BuildHasher>(
    rng: &mut MixedRng,
    candidates: &[NodeCandidate],
    tranche_count: usize,
    exclude_operators: &HashSet<String, S>,
) -> Result<Vec<NodeCandidate>, RewardError> {
    if tranche_count == 0 {
        return Ok(Vec::new());
    }
    let distinct = select_hedged_racers(
        rng,
        candidates,
        NodeRole::ZkExitRelayer,
        tranche_count,
        exclude_operators,
    )?;
    Ok((0..tranche_count)
        .map(|i| distinct[i % distinct.len()].clone())
        .collect())
}

/// Select a backup ZK exit relayer only after verifying the nullifier is unspent via a read circuit.
///
/// # Errors
/// Fails closed if the nullifier is already spent on-chain, the read circuit failed, or no backup exists.
pub fn failover_zk_exit_node<S: BuildHasher>(
    rng: &mut MixedRng,
    candidates: &[NodeCandidate],
    nullifier_status: NullifierReadStatus,
    failed_operators: &HashSet<String, S>,
) -> Result<NodeCandidate, RewardError> {
    match nullifier_status {
        NullifierReadStatus::AlreadySpentOnChain => Err(RewardError::NullifierAlreadySpent),
        NullifierReadStatus::ReadCircuitFailed => Err(RewardError::NullifierCheckUnavailable),
        NullifierReadStatus::Unspent => {
            let racers = select_hedged_racers(
                rng,
                candidates,
                NodeRole::ZkExitRelayer,
                1,
                failed_operators,
            )?;
            Ok(racers[0].clone())
        }
    }
}
