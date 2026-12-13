//! Multi-operator quorum consensus & RAM-only tamper quarantine (`K >= 2` disjoint operators).

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::time::Duration;

use ttl_store::TtlStore;

use crate::RewardError;
use crate::operator_cap::is_canonical_operator_id;

/// Default quarantine duration for operators that dissent from quorum consensus or equivocate.
pub const DEFAULT_QUARANTINE_TTL: Duration = Duration::from_secs(1_800);

/// A single response observed from a specific cryptographic `operator_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorObservation<T> {
    pub operator_id: String,
    pub value: T,
}

/// Majority consensus outcome along with agreeing and dissenting `operator_id`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumVerdict<T> {
    pub consensus: T,
    pub agreeing_operators: Vec<String>,
    pub dissenting_operators: Vec<String>,
    pub unique_operators: usize,
}

/// RAM-only TTL quarantine table for operators caught serving tampered or equivocating data.
#[derive(Debug, Clone, Default)]
pub struct OperatorQuarantine {
    quarantined: TtlStore<String, u64>,
}

impl OperatorQuarantine {
    pub fn new() -> Self {
        Self {
            quarantined: TtlStore::new(),
        }
    }

    /// Quarantine a slice of canonical dissenting `operator_id`s in RAM for `ttl`.
    pub fn quarantine_all(&self, operators: &[String], ttl: Duration) {
        for op in operators {
            if !is_canonical_operator_id(op) {
                continue;
            }
            let count = self
                .quarantined
                .get_if_valid(op)
                .unwrap_or(0)
                .saturating_add(1);
            self.quarantined.insert_with_ttl(op.clone(), count, ttl);
        }
    }

    /// Return `true` if `operator_id` is quarantined or non-canonical (fail-closed).
    pub fn is_quarantined(&self, operator_id: &str) -> bool {
        if !is_canonical_operator_id(operator_id) {
            return true;
        }
        self.quarantined
            .get_if_valid(&operator_id.to_owned())
            .is_some()
    }
}

/// Compare responses across `K >= 2` disjoint operators, returning strict majority consensus
/// over ALL unique participating operators and all dissenting/equivocating `operator_id`s.
///
/// # Errors
/// Returns [`RewardError::InvalidOperatorId`] on any non-canonical `operator_id`,
/// [`RewardError::InsufficientQuorumOperators`] if fewer than `max(2, min_quorum)` unique
/// operators responded, or [`RewardError::NoQuorumConsensus`] if no strict majority exists.
pub fn resolve_quorum_consensus<T: Eq + Hash + Clone>(
    observations: &[OperatorObservation<T>],
    min_quorum: usize,
) -> Result<QuorumVerdict<T>, RewardError> {
    let required = min_quorum.max(2);
    let mut by_operator: BTreeMap<String, Option<T>> = BTreeMap::new();
    for obs in observations {
        if !is_canonical_operator_id(&obs.operator_id) {
            return Err(RewardError::InvalidOperatorId);
        }
        match by_operator.get_mut(&obs.operator_id) {
            None => {
                by_operator.insert(obs.operator_id.clone(), Some(obs.value.clone()));
            }
            Some(existing) if existing.as_ref() != Some(&obs.value) => {
                *existing = None;
            }
            Some(_) => {}
        }
    }
    let unique_operators = by_operator.len();
    if unique_operators < required {
        return Err(RewardError::InsufficientQuorumOperators {
            needed: required,
            observed: unique_operators,
        });
    }
    let mut tallies: HashMap<&T, usize> = HashMap::new();
    for val in by_operator.values().flatten() {
        *tallies.entry(val).or_insert(0) += 1;
    }
    let best = tallies
        .iter()
        .max_by_key(|(_, count)| *count)
        .map(|(val, count)| ((*val).clone(), *count));
    let Some((consensus, top_count)) = best else {
        return Err(RewardError::NoQuorumConsensus {
            observed: unique_operators,
        });
    };
    if top_count < required || top_count * 2 <= unique_operators {
        return Err(RewardError::NoQuorumConsensus {
            observed: unique_operators,
        });
    }
    let mut agreeing_operators = Vec::new();
    let mut dissenting_operators = Vec::new();
    for (op, val) in by_operator {
        if val.as_ref() == Some(&consensus) {
            agreeing_operators.push(op);
        } else {
            dissenting_operators.push(op);
        }
    }
    Ok(QuorumVerdict {
        consensus,
        agreeing_operators,
        dissenting_operators,
        unique_operators,
    })
}
