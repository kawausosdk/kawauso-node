//! Unit tests for multi-operator quorum consensus and RAM-only tamper quarantine.

use node_rewards::{
    DEFAULT_QUARANTINE_TTL, OperatorObservation, OperatorQuarantine, RewardError,
    resolve_quorum_consensus,
};

fn obs(op: &str, root: &str) -> OperatorObservation<String> {
    OperatorObservation {
        operator_id: op.into(),
        value: root.into(),
    }
}

#[test]
fn resolves_majority_and_quarantines_tampered_dissenter() -> Result<(), Box<dyn std::error::Error>>
{
    let inputs = vec![
        obs("op_a", "0xroot_good"),
        obs("op_b", "0xroot_good"),
        obs("op_evil", "0xroot_tampered"),
    ];
    let verdict = resolve_quorum_consensus(&inputs, 2)?;
    assert_eq!(verdict.consensus, "0xroot_good");
    assert_eq!(verdict.agreeing_operators, vec!["op_a", "op_b"]);
    assert_eq!(verdict.dissenting_operators, vec!["op_evil"]);
    assert_eq!(verdict.unique_operators, 3);

    let quarantine = OperatorQuarantine::new();
    quarantine.quarantine_all(&verdict.dissenting_operators, DEFAULT_QUARANTINE_TTL);
    assert!(quarantine.is_quarantined("op_evil"));
    assert!(!quarantine.is_quarantined("op_a"));
    Ok(())
}

#[test]
fn rejects_single_operator_ties_and_flags_equivocation() {
    let single = vec![obs("op_a", "0xroot"), obs("op_a", "0xroot")];
    assert!(matches!(
        resolve_quorum_consensus(&single, 1),
        Err(RewardError::InsufficientQuorumOperators {
            needed: 2,
            observed: 1
        })
    ));

    let tie = vec![obs("op_a", "0xroot_1"), obs("op_b", "0xroot_2")];
    assert!(matches!(
        resolve_quorum_consensus(&tie, 2),
        Err(RewardError::NoQuorumConsensus { observed: 2 })
    ));

    let equiv = vec![
        obs("op_a", "0xroot_good"),
        obs("op_b", "0xroot_good"),
        obs("op_shady", "0xroot_good"),
        obs("op_shady", "0xroot_evil"),
    ];
    let verdict = resolve_quorum_consensus(&equiv, 2);
    assert!(verdict.is_ok());
    if let Ok(v) = verdict {
        assert_eq!(v.consensus, "0xroot_good");
        assert_eq!(v.dissenting_operators, vec!["op_shady"]);
    }
}
