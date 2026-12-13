//! Reputation multiplier scaling and operator-capped traffic weight computation.

use crate::operator_cap::{cap_weights_by_operator, is_canonical_operator_id};
use crate::reputation::{RealmReputationRecord, ReputationMetrics};
use crate::selector::{NodeCandidate, raw_node_score};

pub const MAX_REPUTATION_MULTIPLIER: f64 = 2.5;
pub const LANDLOCK_BONUS: f64 = 0.15;
pub const TEE_BONUS: f64 = 0.20;
pub const DROPPED_TRANCHE_PENALTY: f64 = 0.25;
/// Floor multiplier for unattested (`None`) reputation records, matching the slashed minimum
/// so omitting a penalized reputation record can never inflate traffic weight.
pub const UNATTESTED_REPUTATION_MULTIPLIER: f64 = 0.25;

fn score_metrics(m: ReputationMetrics) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "logarithmic score scaling")]
    let jobs_boost = ((m.settled_jobs as f64) + 1.0).log10() * 0.28;
    let streak_boost = (f64::from(m.uptime_streak_hours.min(720)) / 720.0) * 0.45;
    let attest = if m.landlock_attested {
        LANDLOCK_BONUS
    } else {
        0.0
    } + if m.tee_attested { TEE_BONUS } else { 0.0 };
    #[expect(clippy::cast_possible_wrap, reason = "clamped to 0..=8")]
    let penalty = (1.0 - DROPPED_TRANCHE_PENALTY).powi(m.dropped_tranches.min(8) as i32);
    ((1.0 + jobs_boost + streak_boost + attest) * penalty).clamp(0.25, MAX_REPUTATION_MULTIPLIER)
}

/// Non-transferable priority multiplier (`0.0` if cross-realm/tampered, else `0.25..=2.5`).
#[must_use]
pub fn reputation_multiplier(record: &RealmReputationRecord, expected_realm: &str) -> f64 {
    if !record.verify_realm_binding(expected_realm) {
        return 0.0;
    }
    score_metrics(record.metrics)
}

/// Quorum-verified priority multiplier (`0.0` if unsigned, forged, or cross-realm).
#[must_use]
pub fn reputation_multiplier_verified(
    record: &RealmReputationRecord,
    quorum_pubkey: &[u8; 32],
    expected_realm: &str,
) -> f64 {
    if !record.verify_quorum_signature(quorum_pubkey, expected_realm) {
        return 0.0;
    }
    score_metrics(record.metrics)
}

/// Reputation-weighted traffic shares in bps, verifying canonical `operator_id` equality
/// and strictly enforcing the 20% cap aggregated per `operator_id`.
#[must_use]
pub fn reputation_weighted_traffic_bps(
    nodes: &[NodeCandidate],
    reputations: &[Option<&RealmReputationRecord>],
    expected_realm: &str,
) -> Vec<u64> {
    let raw: Vec<f64> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            if !is_canonical_operator_id(&n.operator_id) {
                return 0.0;
            }
            let base = raw_node_score(n);
            if base == 0.0 {
                return 0.0;
            }
            let mult = reputations.get(i).and_then(|r| *r).map_or(
                UNATTESTED_REPUTATION_MULTIPLIER,
                |rec| {
                    if is_canonical_operator_id(&rec.operator_id)
                        && rec.operator_id == n.operator_id
                    {
                        reputation_multiplier(rec, expected_realm)
                    } else {
                        0.0
                    }
                },
            );
            base * mult
        })
        .collect();
    cap_weights_by_operator(nodes, &raw)
}

/// Quorum-signed reputation-weighted traffic shares in bps with operator-ID matching and 20% cap.
#[must_use]
pub fn reputation_weighted_traffic_bps_verified(
    nodes: &[NodeCandidate],
    reputations: &[Option<&RealmReputationRecord>],
    quorum_pubkey: &[u8; 32],
    expected_realm: &str,
) -> Vec<u64> {
    let raw: Vec<f64> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            if !is_canonical_operator_id(&n.operator_id) {
                return 0.0;
            }
            let base = raw_node_score(n);
            if base == 0.0 {
                return 0.0;
            }
            let mult = reputations.get(i).and_then(|r| *r).map_or(
                UNATTESTED_REPUTATION_MULTIPLIER,
                |rec| {
                    if is_canonical_operator_id(&rec.operator_id)
                        && rec.operator_id == n.operator_id
                    {
                        reputation_multiplier_verified(rec, quorum_pubkey, expected_realm)
                    } else {
                        0.0
                    }
                },
            );
            base * mult
        })
        .collect();
    cap_weights_by_operator(nodes, &raw)
}
