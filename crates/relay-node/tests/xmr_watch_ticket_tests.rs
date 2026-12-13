//! Tests for decentralized RAM-only worker XMR watch-ticket quorum and v2 output-proof binding.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use relay_node::{
    DEFAULT_NETWORK_REALM, DetectionObservation, MAX_WATCH_TICKETS, PaymentStage, RelayNodeError,
    RelayWatchTicketCoordinator, RemoteDaemonQuorum, VerifiedOutputEvidence, WatchTicket,
    WorkerDetectionAttestation, attest_watch_ticket_via_quorum, sign_detection_attestation,
};
use tokio::{io::AsyncReadExt, io::AsyncWriteExt, net::TcpListener};
use zeroize::Zeroizing;

const TX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SUBADDR: &str = "84subaddr_example";
const PROOF_COMMIT: [u8; 32] = [0xAB; 32];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sign(
    k: &SigningKey,
    op: &str,
    confs: u64,
) -> Result<WorkerDetectionAttestation, Box<dyn std::error::Error>> {
    Ok(sign_detection_attestation(
        k,
        DEFAULT_NETWORK_REALM.into(),
        "tkt-1".into(),
        op.into(),
        DetectionObservation {
            subaddress: Some(SUBADDR.into()),
            tx_hash: TX.into(),
            confirmations: confs,
            piconero: 1_250_000_000_000,
            block_height: 3_200_000,
            output_proof_commitment: PROOF_COMMIT,
        },
    )?)
}

fn sample_ticket(id: &str) -> WatchTicket {
    WatchTicket {
        network_realm: DEFAULT_NETWORK_REALM.into(),
        ticket_id: id.into(),
        subaddress: Some(SUBADDR.into()),
        expected_tx_hash: Some(TX.into()),
        view_key: Some(Zeroizing::new("secret_private_view_key_hex_012345".into())),
        expected_piconero: 1_000_000_000_000,
        min_confirmations: 1,
        ttl_secs: 300,
        assigned_operators: vec!["op-alpha".into(), "op-bravo".into(), "op-charlie".into()],
    }
}

async fn spawn_daemon(top_height: u64) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let body = format!(
        r#"{{"status":"OK","top_block_height":{top_height},"txs":[{{"tx_hash":"{TX}","block_height":3200000,"in_pool":false,"double_spend_seen":false}}]}}"#
    );
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(format!("http://{addr}"))
}

#[test]
fn single_or_duplicate_operator_cannot_reach_quorum_but_disjoint_operators_do()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(MAX_WATCH_TICKETS, 2_000);
    let ticket = sample_ticket("tkt-1");
    let dbg = format!("{ticket:?}");
    assert!(!dbg.contains("secret_private_view_key_hex_012345") && !dbg.contains(SUBADDR));
    assert!(dbg.contains("<redacted>"));

    let (k_alpha, k_alpha_alt, k_bravo) = (key(0x11), key(0x12), key(0x22));
    let coord = RelayWatchTicketCoordinator::new();
    coord.pin_operator_pubkey("op-alpha", k_alpha.verifying_key().to_bytes())?;
    coord.pin_operator_pubkey("op-bravo", k_bravo.verifying_key().to_bytes())?;
    coord.register_ticket(ticket)?;
    assert_eq!(coord.active_tickets(), 1);

    let v1 = coord.submit_attestation(sign(&k_alpha, "op-alpha", 100)?)?;
    assert_eq!(v1.stage, PaymentStage::None);
    assert_eq!(v1.tx_hash, None);

    for dup in [sign(&k_alpha, "op-alpha", 100)?, sign(&k_alpha_alt, "op-alpha", 100)?] {
        assert!(matches!(coord.submit_attestation(dup), Err(RelayNodeError::WatchTicket(_))));
    }
    let mut forged = sign(&k_bravo, "op-bravo", 1)?;
    forged.confirmations = 50;
    assert!(matches!(coord.submit_attestation(forged), Err(RelayNodeError::WatchTicket(_))));

    let v2 = coord.submit_attestation(sign(&k_bravo, "op-bravo", 1)?)?;
    assert_eq!(v2.stage, PaymentStage::Confirmed);
    assert_eq!(v2.confirmations, 1);
    assert_eq!(v2.agreeing_operators, 2);
    assert_eq!(v2.tx_hash.as_deref(), Some(TX));
    assert!(coord.remove_ticket("tkt-1") && coord.active_tickets() == 0);
    Ok(())
}

#[tokio::test]
async fn end_to_end_stateless_workers_reach_spendable_without_local_monerod()
-> Result<(), Box<dyn std::error::Error>> {
    let (d1, d2) = (spawn_daemon(3_200_014).await?, spawn_daemon(3_200_012).await?);
    let remote = RemoteDaemonQuorum::new_loopback_for_test(vec![d1, d2], 2, Duration::from_secs(3))?;
    let coord = RelayWatchTicketCoordinator::new();
    let (k1, k2) = (key(0x31), key(0x32));
    coord.pin_operator_pubkey("op-alpha", k1.verifying_key().to_bytes())?;
    coord.pin_operator_pubkey("op-bravo", k2.verifying_key().to_bytes())?;
    coord.register_ticket(sample_ticket("tkt-spend"))?;

    let wt = sample_ticket("tkt-spend");
    let ev = VerifiedOutputEvidence {
        tx_hash: TX.into(),
        subaddress: Some(SUBADDR.into()),
        verified_piconero: 1_500_000_000_000,
        proof_commitment: PROOF_COMMIT,
    };
    let a1 = attest_watch_ticket_via_quorum(&wt, &remote, "op-alpha", &k1, ev.clone()).await?;
    let a2 = attest_watch_ticket_via_quorum(&wt, &remote, "op-bravo", &k2, ev).await?;
    assert_eq!(coord.submit_attestation(a1)?.stage, PaymentStage::None);
    let verdict = coord.submit_attestation(a2)?;
    assert_eq!(verdict.stage, PaymentStage::Spendable);
    assert_eq!(verdict.confirmations, 13);
    assert_eq!(verdict.agreeing_operators, 2);
    Ok(())
}
