use ed25519_dalek::SigningKey;
use node_rewards::{
    MAX_NODE_TRAFFIC_BPS, NodeCandidate, RealmReputationRecord, ReputationMetrics,
    SwarmHealthSnapshot, anonymity_set_bits, compare_swarm_snapshots, reputation_multiplier,
    reputation_weighted_traffic_bps, reputation_weighted_traffic_bps_verified,
};
use p2p_discovery::KAWAUSO_NETWORK_REALM;

const VETERAN_METRICS: ReputationMetrics = ReputationMetrics {
    settled_jobs: 2_500,
    uptime_streak_hours: 720,
    landlock_attested: true,
    tee_attested: true,
    dropped_tranches: 0,
};

#[test]
fn realm_reputation_rejects_mismatched_realm_and_supports_quorum_signatures() {
    let q_sec = [0x33_u8; 32];
    let q_pub = SigningKey::from_bytes(&q_sec).verifying_key().to_bytes();
    let veteran =
        RealmReputationRecord::new_mainnet("op-veteran", VETERAN_METRICS).signed_by_quorum(&q_sec);
    let unsigned = RealmReputationRecord::new_mainnet("op-veteran", VETERAN_METRICS);
    let fresh = RealmReputationRecord::new_mainnet(
        "op-fresh",
        ReputationMetrics {
            settled_jobs: 0,
            uptime_streak_hours: 1,
            landlock_attested: false,
            tee_attested: false,
            dropped_tranches: 0,
        },
    );
    let degraded = RealmReputationRecord::new_mainnet(
        "op-degraded",
        ReputationMetrics {
            dropped_tranches: 4,
            ..VETERAN_METRICS
        },
    );
    let other_realm =
        RealmReputationRecord::new_for_realm("other-realm-v1", "op-veteran", VETERAN_METRICS);

    assert!(veteran.verify_realm_binding(KAWAUSO_NETWORK_REALM));
    assert!(veteran.verify_quorum_signature(&q_pub, KAWAUSO_NETWORK_REALM));
    assert!(!unsigned.verify_quorum_signature(&q_pub, KAWAUSO_NETWORK_REALM));
    assert!(!veteran.verify_realm_binding("other-realm-v1"));
    assert!(reputation_multiplier(&other_realm, KAWAUSO_NETWORK_REALM).abs() < f64::EPSILON);

    let m_veteran = reputation_multiplier(&veteran, KAWAUSO_NETWORK_REALM);
    let m_fresh = reputation_multiplier(&fresh, KAWAUSO_NETWORK_REALM);
    let m_degraded = reputation_multiplier(&degraded, KAWAUSO_NETWORK_REALM);
    assert!(m_veteran > m_fresh * 1.8);
    assert!(m_veteran > m_degraded * 2.0);
}

#[test]
fn reputation_weighted_selection_checks_operator_id_and_caps_per_operator() {
    let q_sec = [0x44_u8; 32];
    let q_pub = SigningKey::from_bytes(&q_sec).verifying_key().to_bytes();
    let mut nodes: Vec<NodeCandidate> = (0..8)
        .map(|i| {
            NodeCandidate::uniform(
                format!("op-{i}"),
                format!("peer{i}.onion"),
                9_950,
                0.99,
                140.0,
            )
        })
        .collect();
    // Add a second slot for op-0 to verify Sybil aggregation <= 20%.
    nodes.push(NodeCandidate::uniform(
        "op-0",
        "peer0b.onion",
        9_950,
        0.99,
        140.0,
    ));

    let veteran = RealmReputationRecord::new_mainnet(
        "op-0",
        ReputationMetrics {
            settled_jobs: 10_000,
            ..VETERAN_METRICS
        },
    )
    .signed_by_quorum(&q_sec);
    // Deliberately pass op-0's record for op-1 to prove mismatched operator_id is zeroed.
    let reps: Vec<Option<&RealmReputationRecord>> = (0..nodes.len())
        .map(|i| {
            if i == 0 || i == 1 || i == 8 {
                Some(&veteran)
            } else {
                None
            }
        })
        .collect();

    let weights = reputation_weighted_traffic_bps(&nodes, &reps, KAWAUSO_NETWORK_REALM);
    assert_eq!(weights.len(), 9);
    assert_eq!(weights[1], 0);
    assert!(weights[0] + weights[8] <= MAX_NODE_TRAFFIC_BPS);

    let v_weights =
        reputation_weighted_traffic_bps_verified(&nodes, &reps, &q_pub, KAWAUSO_NETWORK_REALM);
    assert_eq!(v_weights[1], 0);
    assert!(v_weights[0] + v_weights[8] <= MAX_NODE_TRAFFIC_BPS);
}

#[test]
fn larger_disjoint_swarm_yields_higher_anonymity_entropy_and_pool_throughput() {
    let primary = SwarmHealthSnapshot {
        network_realm: KAWAUSO_NETWORK_REALM.to_owned(),
        active_attested_peers: 320,
        disjoint_subnet_count: 260,
        median_tor_ms: 145.0,
        daily_volume_usd: 2_500_000.0,
        operator_pool_bps: 75,
    };
    let baseline = SwarmHealthSnapshot {
        network_realm: "small-swarm-v1".to_owned(),
        active_attested_peers: 12,
        disjoint_subnet_count: 10,
        median_tor_ms: 210.0,
        daily_volume_usd: 45_000.0,
        operator_pool_bps: 150,
    };

    let report = compare_swarm_snapshots(&primary, &baseline);
    assert!(anonymity_set_bits(320, 260) > 23.0);
    assert!(report.privacy_entropy_gain_bits > 12.0);
    assert!(report.primary_hedged_speedup > report.baseline_hedged_speedup);
    assert!(report.operator_yield_ratio > 20.0);
}
