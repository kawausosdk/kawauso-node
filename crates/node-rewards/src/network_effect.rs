//! Swarm network-effect telemetry (3-hop Tor anonymity entropy and hedged throughput scaling).
//!
//! Computes 3-hop disjoint-circuit anonymity entropy, hedged-race latency speedup,
//! and aggregate daily operator reward volume across peer snapshots.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwarmHealthSnapshot {
    pub network_realm: String,
    pub active_attested_peers: u32,
    pub disjoint_subnet_count: u32,
    pub median_tor_ms: f64,
    pub daily_volume_usd: f64,
    pub operator_pool_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwarmComparisonReport {
    pub primary_anonymity_bits: f64,
    pub baseline_anonymity_bits: f64,
    pub privacy_entropy_gain_bits: f64,
    pub primary_hedged_speedup: f64,
    pub baseline_hedged_speedup: f64,
    pub primary_daily_operator_pool_usd: f64,
    pub baseline_daily_operator_pool_usd: f64,
    pub operator_yield_ratio: f64,
}

/// Shannon entropy in bits for a 3-hop disjoint Tor circuit drawn from `disjoint_subnet_count`.
#[must_use]
pub fn anonymity_set_bits(active_attested_peers: u32, disjoint_subnet_count: u32) -> f64 {
    let effective = active_attested_peers.min(disjoint_subnet_count);
    if effective < 3 {
        return 0.0;
    }
    let n = f64::from(effective);
    // Distinct ordered 3-hop paths: n * (n - 1) * (n - 2)
    (n * (n - 1.0) * (n - 2.0)).log2()
}

/// Expected hedged-race latency speedup (`min` of up to 3 parallel Tor peers) as swarm scales.
#[must_use]
pub fn hedged_race_speedup(active_attested_peers: u32) -> f64 {
    if active_attested_peers <= 1 {
        return 1.0;
    }
    let n = f64::from(active_attested_peers);
    // Saturating logarithmic gain from hedging across diverse low-congestion Tor guards.
    (1.0 + (n.ln() * 0.24)).min(2.6)
}

/// Total daily USD value distributed to community node operators (`volume * operator_pool_bps`).
#[must_use]
pub fn daily_operator_pool_usd(snapshot: &SwarmHealthSnapshot) -> f64 {
    if snapshot.daily_volume_usd <= 0.0 || !snapshot.daily_volume_usd.is_finite() {
        return 0.0;
    }
    snapshot.daily_volume_usd * (f64::from(snapshot.operator_pool_bps) / 10_000.0)
}

/// Compare two swarm snapshots across anonymity-set entropy, hedged speed, and daily reward pool.
#[must_use]
pub fn compare_swarm_snapshots(
    primary: &SwarmHealthSnapshot,
    baseline: &SwarmHealthSnapshot,
) -> SwarmComparisonReport {
    let p_bits = anonymity_set_bits(primary.active_attested_peers, primary.disjoint_subnet_count);
    let b_bits = anonymity_set_bits(
        baseline.active_attested_peers,
        baseline.disjoint_subnet_count,
    );
    let p_speed = hedged_race_speedup(primary.active_attested_peers);
    let b_speed = hedged_race_speedup(baseline.active_attested_peers);
    let p_pool = daily_operator_pool_usd(primary);
    let b_pool = daily_operator_pool_usd(baseline);
    let ratio = if b_pool > 0.0 {
        p_pool / b_pool
    } else {
        f64::INFINITY
    };

    SwarmComparisonReport {
        primary_anonymity_bits: p_bits,
        baseline_anonymity_bits: b_bits,
        privacy_entropy_gain_bits: p_bits - b_bits,
        primary_hedged_speedup: p_speed,
        baseline_hedged_speedup: b_speed,
        primary_daily_operator_pool_usd: p_pool,
        baseline_daily_operator_pool_usd: b_pool,
        operator_yield_ratio: ratio,
    }
}
