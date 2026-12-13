//! Security audit remediation tests for worker pinning, key replay, and monotonic upgrades.

use ed25519_dalek::SigningKey;
use relay_node::{
    DEFAULT_NETWORK_REALM, DetectionObservation, MAX_ASSIGNED_OPERATORS, PaymentStage,
    RelayNodeError, RelayWatchTicketCoordinator, WatchTicket, WorkerDetectionAttestation,
    sign_detection_attestation,
};

const TX_A: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const TX_B: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const SUB: &str = "84subaddr_audit_test";
const PROOF: [u8; 32] = [0x5A; 32];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn ticket(id: &str, expected_tx: Option<&str>, expected_pico: u64) -> WatchTicket {
    WatchTicket {
        network_realm: DEFAULT_NETWORK_REALM.into(),
        ticket_id: id.into(),
        subaddress: Some(SUB.into()),
        expected_tx_hash: expected_tx.map(str::to_owned),
        view_key: None,
        expected_piconero: expected_pico,
        min_confirmations: 2,
        ttl_secs: 300,
        assigned_operators: vec!["op-1".into(), "op-2".into(), "op-3".into()],
    }
}

fn sign_att(
    k: &SigningKey,
    tkt: &str,
    op: &str,
    tx: &str,
    confs: u64,
    height: u64,
) -> Result<WorkerDetectionAttestation, Box<dyn std::error::Error>> {
    Ok(sign_detection_attestation(
        k,
        DEFAULT_NETWORK_REALM.into(),
        tkt.into(),
        op.into(),
        DetectionObservation {
            subaddress: Some(SUB.into()),
            tx_hash: tx.into(),
            confirmations: confs,
            piconero: 2_000_000_000_000,
            block_height: height,
            output_proof_commitment: PROOF,
        },
    )?)
}

#[test]
fn rejects_single_key_replay_unpinned_default_weak_keys_and_bad_tickets()
-> Result<(), Box<dyn std::error::Error>> {
    let k1 = key(0x41);
    let coord = RelayWatchTicketCoordinator::new();
    coord.register_ticket(ticket("sec-1", Some(TX_A), 1_000_000_000_000))?;

    // Unpinned operators are rejected by default (`require_pinned_operators == true`).
    assert!(matches!(
        coord.submit_attestation(sign_att(&k1, "sec-1", "op-1", TX_A, 3, 3_200_000)?),
        Err(RelayNodeError::WatchTicket(_))
    ));

    // Weak/small-order Ed25519 identity point is eagerly rejected.
    let mut weak_id = [0_u8; 32];
    weak_id[0] = 1;
    assert!(matches!(
        coord.pin_operator_pubkey("op-1", weak_id),
        Err(RelayNodeError::WatchTicket(_))
    ));

    // 1-to-1 pubkey pinning blocks sharing one key across different operator_ids.
    coord.pin_operator_pubkey("op-1", k1.verifying_key().to_bytes())?;
    assert!(matches!(
        coord.pin_operator_pubkey("op-2", k1.verifying_key().to_bytes()),
        Err(RelayNodeError::WatchTicket(_))
    ));

    // Even when pinning is explicitly disabled, single-key replay across operator_ids is blocked!
    let unpinned = RelayWatchTicketCoordinator::new().with_require_pinned_operators(false);
    unpinned.register_ticket(ticket("sec-2", Some(TX_A), 1_000_000_000_000))?;
    let _ = unpinned.submit_attestation(sign_att(&k1, "sec-2", "op-1", TX_A, 3, 3_200_000)?)?;
    assert!(matches!(
        unpinned.submit_attestation(sign_att(&k1, "sec-2", "op-2", TX_A, 3, 3_200_000)?),
        Err(RelayNodeError::WatchTicket(_))
    ));

    // Untrimmed realm/operator and > MAX_ASSIGNED_OPERATORS rejected.
    let mut untrimmed = ticket("sec-3", Some(TX_A), 1_000);
    untrimmed.network_realm = " kawauso-mainnet-v1".into();
    assert!(coord.register_ticket(untrimmed).is_err());
    let mut too_many = ticket("sec-4", Some(TX_A), 1_000);
    too_many.assigned_operators = (0..=MAX_ASSIGNED_OPERATORS).map(|i| format!("op-{i}")).collect();
    assert!(coord.register_ticket(too_many).is_err());
    Ok(())
}

#[test]
fn monotonic_upgrades_succeed_equivocation_rejected_and_rogue_cannot_downgrade()
-> Result<(), Box<dyn std::error::Error>> {
    let (k1, k2, k3) = (key(0x51), key(0x52), key(0x53));
    let coord = RelayWatchTicketCoordinator::new();
    coord.pin_operator_pubkey("op-1", k1.verifying_key().to_bytes())?;
    coord.pin_operator_pubkey("op-2", k2.verifying_key().to_bytes())?;
    coord.pin_operator_pubkey("op-3", k3.verifying_key().to_bytes())?;
    coord.register_ticket(ticket("mono-1", None, 1_000_000_000_000))?;

    let _ = coord.submit_attestation(sign_att(&k1, "mono-1", "op-1", TX_A, 0, 0)?)?;
    let v0 = coord.submit_attestation(sign_att(&k2, "mono-1", "op-2", TX_A, 0, 0)?)?;
    assert_eq!(v0.stage, PaymentStage::Detected);

    let _ = coord.submit_attestation(sign_att(&k1, "mono-1", "op-1", TX_A, 2, 3_200_000)?)?;
    let v2 = coord.submit_attestation(sign_att(&k2, "mono-1", "op-2", TX_A, 2, 3_200_000)?)?;
    assert_eq!(v2.stage, PaymentStage::Confirmed);
    assert_eq!(v2.confirmations, 2);

    assert!(coord.submit_attestation(sign_att(&k1, "mono-1", "op-1", TX_B, 5, 3_200_000)?).is_err());
    assert!(coord.submit_attestation(sign_att(&k1, "mono-1", "op-1", TX_A, 1, 3_200_000)?).is_err());

    let _ = coord.submit_attestation(sign_att(&k1, "mono-1", "op-1", TX_A, 10, 3_200_000)?)?;
    let _ = coord.submit_attestation(sign_att(&k2, "mono-1", "op-2", TX_A, 10, 3_200_000)?)?;
    let v10 = coord.submit_attestation(sign_att(&k3, "mono-1", "op-3", TX_A, 1, 3_200_099)?)?;
    assert_eq!(v10.stage, PaymentStage::Spendable);
    assert_eq!(v10.confirmations, 10);
    assert_eq!(v10.agreeing_operators, 2);
    Ok(())
}
