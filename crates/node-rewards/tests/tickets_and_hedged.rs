//! Tests for HOPR-style probabilistic winning tickets, hedged racers & nullifier failover.

use std::collections::HashSet;

use ed25519_dalek::SigningKey;
use node_rewards::{
    NodeCandidate, NodeRole, NullifierCache, NullifierReadStatus, RewardError, TICKET_PPM_SCALE,
    failover_zk_exit_node, issue_probabilistic_ticket, plan_parallel_tranche_nodes,
    select_hedged_racers, update_candidate_ema, verify_and_redeem_ticket,
};
use trng::MixedRng;

#[test]
fn hopr_probabilistic_tickets_verify_expiry_and_atomic_nullifiers()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = MixedRng::from_seed([0x55; 32], b"hopr-tickets");
    let issuer_sec = [0x99_u8; 32];
    let issuer_pub = SigningKey::from_bytes(&issuer_sec)
        .verifying_key()
        .to_bytes();
    let spent = NullifierCache::new();
    let now = 1_750_000_000_u64;
    let exp = now + 600;
    let rand32 = [0x42_u8; 32];

    let sure_win = issue_probabilistic_ticket(
        &mut rng,
        &issuer_sec,
        "op_winner_1",
        50_000,
        TICKET_PPM_SCALE,
        now,
        exp,
        42,
    )?;
    // Expired or over-TTL tickets must fail closed.
    assert!(matches!(
        verify_and_redeem_ticket(&sure_win, &issuer_pub, &rand32, exp + 1, &spent),
        Err(RewardError::InvalidOrSpentTicket)
    ));
    let out = verify_and_redeem_ticket(&sure_win, &issuer_pub, &rand32, now, &spent)?;
    assert!(out.is_winner);
    assert_eq!(out.payout_units, 50_000);
    assert_eq!(out.expected_value_units, 50_000);
    assert!(matches!(
        verify_and_redeem_ticket(&sure_win, &issuer_pub, &rand32, now, &spent),
        Err(RewardError::InvalidOrSpentTicket)
    ));

    let mut prob = issue_probabilistic_ticket(
        &mut rng,
        &issuer_sec,
        "op_winner_2",
        100_000,
        100_000,
        now + 1,
        exp,
        43,
    )?;
    let prob_out = verify_and_redeem_ticket(&prob, &issuer_pub, &[0x43; 32], now + 1, &spent)?;
    assert_eq!(prob_out.expected_value_units, 10_000);
    prob.face_value_units = 999_999;
    assert!(matches!(
        verify_and_redeem_ticket(&prob, &issuer_pub, &[0x43; 32], now + 1, &spent),
        Err(RewardError::InvalidOrSpentTicket)
    ));
    Ok(())
}

#[test]
fn hedged_racers_parallel_tranches_and_nullifier_failover_preserve_isolation()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = MixedRng::from_seed([0x77; 32], b"hedged-swarm");
    let mut swarm: Vec<NodeCandidate> = (0..6)
        .map(|i| {
            NodeCandidate::uniform(format!("op_{i}"), format!("n{i}.onion"), 9_900, 0.98, 80.0)
        })
        .collect();

    let exclude = HashSet::from(["op_0".to_owned()]);
    let racers = select_hedged_racers(&mut rng, &swarm, NodeRole::RpcAspRead, 3, &exclude)?;
    assert_eq!(racers.len(), 3);
    assert!(racers.iter().all(|r| r.operator_id != "op_0"));
    let uniq: HashSet<&str> = racers.iter().map(|r| r.operator_id.as_str()).collect();
    assert_eq!(uniq.len(), 3);

    let tranches = plan_parallel_tranche_nodes(&mut rng, &swarm, 4, &exclude)?;
    assert_eq!(tranches.len(), 4);
    let t_ops: HashSet<&str> = tranches.iter().map(|r| r.operator_id.as_str()).collect();
    assert_eq!(t_ops.len(), 4);

    assert!(matches!(
        failover_zk_exit_node(
            &mut rng,
            &swarm,
            NullifierReadStatus::AlreadySpentOnChain,
            &exclude
        ),
        Err(RewardError::NullifierAlreadySpent)
    ));
    assert!(matches!(
        failover_zk_exit_node(
            &mut rng,
            &swarm,
            NullifierReadStatus::ReadCircuitFailed,
            &exclude
        ),
        Err(RewardError::NullifierCheckUnavailable)
    ));
    let backup = failover_zk_exit_node(&mut rng, &swarm, NullifierReadStatus::Unspent, &exclude)?;
    assert_ne!(backup.operator_id, "op_0");

    let before_lat = swarm[0].ema_latency_ms;
    update_candidate_ema(&mut swarm[0], false, 2_000.0);
    assert!(swarm[0].ema_latency_ms > before_lat);
    assert!(swarm[0].success_rate < 0.98);
    Ok(())
}
