//! Pre-Production Security Audit v2 regression tests for `node-rewards` (V2-C11, V2-H11, V2-M03).

use node_rewards::{
    MAX_NODE_TRAFFIC_BPS, NodeCandidate, OperatorObservation, OperatorQuarantine,
    RealmReputationRecord, ReputationMetrics, RewardError, capped_traffic_weights_bps,
    reputation_weighted_traffic_bps, resolve_quorum_consensus, update_candidate_ema,
};
use p2p_discovery::KAWAUSO_NETWORK_REALM;

#[test]
fn canonical_operator_id_five_op_cap_unattested_floor_and_quorum_majority() {
    let m = ReputationMetrics {
        settled_jobs: 100,
        uptime_streak_hours: 48,
        landlock_attested: true,
        tee_attested: false,
        dropped_tranches: 0,
    };
    assert!(
        !RealmReputationRecord::new_mainnet(" op_pad ", m)
            .verify_realm_binding(KAWAUSO_NETWORK_REALM)
    );
    assert!(
        !RealmReputationRecord::new_mainnet("op\tbad", m)
            .verify_realm_binding(KAWAUSO_NETWORK_REALM)
    );
    let q = OperatorQuarantine::new();
    assert!(q.is_quarantined(" op_pad "));
    assert!(q.is_quarantined(""));
    assert!(matches!(
        resolve_quorum_consensus(
            &[OperatorObservation {
                operator_id: " op_a".into(),
                value: 1,
            }],
            2,
        ),
        Err(RewardError::InvalidOperatorId)
    ));

    // Exactly 5 eligible operators MUST enforce the 20% (2,000 bps) cap!
    let mut five = vec![NodeCandidate::uniform(
        "op_fast", "f.onion", 9_990, 0.99, 5.0,
    )];
    for i in 1..5 {
        five.push(NodeCandidate::uniform(
            format!("op_{i}"),
            format!("n{i}.onion"),
            9_600,
            0.80,
            400.0,
        ));
    }
    let w5 = capped_traffic_weights_bps(&five);
    assert!(w5[0] <= MAX_NODE_TRAFFIC_BPS);

    // Omitting a slashed reputation record (passing None) MUST NOT increase traffic weight!
    let slashed = RealmReputationRecord::new_mainnet(
        "op_fast",
        ReputationMetrics {
            dropped_tranches: 8,
            ..m
        },
    );
    let w_with_slashed = reputation_weighted_traffic_bps(
        &five,
        &[Some(&slashed), None, None, None, None],
        KAWAUSO_NETWORK_REALM,
    );
    let w_omitted = reputation_weighted_traffic_bps(
        &five,
        &[None, None, None, None, None],
        KAWAUSO_NETWORK_REALM,
    );
    assert!(w_omitted[0] <= w_with_slashed[0]);

    // Equivocating minority colluders (2/5 agreeing, 3/5 equivocating) MUST NOT win quorum!
    let obs = |op: &str, v: &str| OperatorObservation {
        operator_id: op.to_owned(),
        value: v.to_owned(),
    };
    let hijack = vec![
        obs("c1", "evil"),
        obs("c2", "evil"),
        obs("e1", "a"),
        obs("e1", "b"),
        obs("e2", "a"),
        obs("e2", "b"),
        obs("e3", "a"),
        obs("e3", "b"),
    ];
    assert!(matches!(
        resolve_quorum_consensus(&hijack, 2),
        Err(RewardError::NoQuorumConsensus { observed: 5 })
    ));
}

#[test]
fn ema_ignores_non_finite_clamps_and_never_shrinks_on_failure() {
    let mut n = NodeCandidate::uniform("op_ema", "e.onion", 9_900, 0.95, 200.0);
    update_candidate_ema(&mut n, false, f64::NAN);
    assert!((n.ema_latency_ms - 200.0).abs() < f64::EPSILON);
    update_candidate_ema(&mut n, false, 1.0);
    assert!((n.ema_latency_ms - 200.0).abs() < f64::EPSILON);
    update_candidate_ema(&mut n, true, 50.0);
    assert!(n.ema_latency_ms < 200.0);
    update_candidate_ema(&mut n, true, 999_999.0);
    assert!(n.ema_latency_ms <= 60_000.0);
}
