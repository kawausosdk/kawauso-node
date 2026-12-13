//! Per-operator traffic weight aggregation and 20% (`2,000` bps) decentralization cap.

use std::collections::HashMap;

use crate::selector::NodeCandidate;

const MAX_OPERATOR_CAP_F64: f64 = 2_000.0;

/// Return `true` iff `operator_id` is non-empty, trimmed, and contains no whitespace or control chars.
#[must_use]
pub fn is_canonical_operator_id(operator_id: &str) -> bool {
    !operator_id.is_empty()
        && operator_id == operator_id.trim()
        && !operator_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
}

#[inline]
fn sanitize_score(s: f64) -> f64 {
    if s.is_finite() && s > 0.0 { s } else { 0.0 }
}

/// Aggregate raw scores per unique canonical `operator_id`, enforce the 20% (`2,000` bps) cap
/// whenever `eligible_ops >= 5`, and distribute each operator's allocation across its slots.
pub(crate) fn cap_weights_by_operator(nodes: &[NodeCandidate], raw: &[f64]) -> Vec<u64> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let mut op_index: HashMap<&str, usize> = HashMap::with_capacity(nodes.len());
    let mut op_totals: Vec<f64> = Vec::with_capacity(nodes.len());
    let mut node_op: Vec<Option<usize>> = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter().enumerate() {
        if !is_canonical_operator_id(&node.operator_id) {
            node_op.push(None);
            continue;
        }
        let score = sanitize_score(raw.get(i).copied().unwrap_or(0.0));
        let idx = *op_index
            .entry(node.operator_id.as_str())
            .or_insert_with(|| {
                let next = op_totals.len();
                op_totals.push(0.0);
                next
            });
        op_totals[idx] += score;
        node_op.push(Some(idx));
    }
    let total: f64 = op_totals.iter().sum();
    if total <= 0.0 {
        return vec![0; nodes.len()];
    }
    let mut op_weights: Vec<f64> = Vec::with_capacity(op_totals.len());
    let mut eligible_ops = 0_usize;
    for &s in &op_totals {
        if s > 0.0 {
            eligible_ops += 1;
        }
        op_weights.push((s / total) * 10_000.0);
    }
    if eligible_ops >= 5 {
        for _ in 0..op_weights.len() {
            let (mut excess, mut uncapped) = (0.0, 0.0);
            for w in &mut op_weights {
                if *w > MAX_OPERATOR_CAP_F64 {
                    excess += *w - MAX_OPERATOR_CAP_F64;
                    *w = MAX_OPERATOR_CAP_F64;
                } else if *w > 0.0 && *w < MAX_OPERATOR_CAP_F64 {
                    uncapped += *w;
                }
            }
            if excess <= 0.01 || uncapped <= 0.0 {
                break;
            }
            for w in &mut op_weights {
                if *w > 0.0 && *w < MAX_OPERATOR_CAP_F64 {
                    *w += excess * (*w / uncapped);
                }
            }
        }
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "bounded 0..=10000"
    )]
    node_op
        .iter()
        .enumerate()
        .map(|(i, &op_opt)| {
            let Some(op_i) = op_opt else { return 0 };
            let op_tot = op_totals.get(op_i).copied().unwrap_or(0.0);
            let op_w = op_weights.get(op_i).copied().unwrap_or(0.0);
            let raw_s = sanitize_score(raw.get(i).copied().unwrap_or(0.0));
            if op_tot <= 0.0 {
                0
            } else {
                (op_w * (raw_s / op_tot)).floor() as u64
            }
        })
        .collect()
}
