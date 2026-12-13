//! Tests for `VerifiedOutputEvidence` enforcement, RAM sweeper zeroization, and Tor proxy fallback.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use relay_node::{
    DEFAULT_NETWORK_REALM, RelayWatchTicketCoordinator, RemoteDaemonQuorum, TorProxyUrl,
    VerifiedOutputEvidence, WatchTicket, attest_watch_ticket_via_quorum,
};
use tokio::{io::AsyncReadExt, io::AsyncWriteExt, net::TcpListener};
use zeroize::Zeroizing;

const TX_A: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const SUB: &str = "84subaddr_evidence_test";

fn ticket(id: &str, expected_pico: u64, ttl_secs: u64) -> WatchTicket {
    WatchTicket {
        network_realm: DEFAULT_NETWORK_REALM.into(),
        ticket_id: id.into(),
        subaddress: Some(SUB.into()),
        expected_tx_hash: Some(TX_A.into()),
        view_key: Some(Zeroizing::new("ephemeral_secret_view_key".into())),
        expected_piconero: expected_pico,
        min_confirmations: 2,
        ttl_secs,
        assigned_operators: vec!["op-1".into(), "op-2".into()],
    }
}

async fn spawn_ok_daemon() -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let body = format!(
        r#"{{"status":"OK","top_block_height":3200005,"txs":[{{"tx_hash":"{TX_A}","block_height":3200000,"in_pool":false,"double_spend_seen":false}}]}}"#
    );
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let rep = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(rep.as_bytes()).await;
            });
        }
    });
    Ok(format!("http://{addr}"))
}

#[tokio::test]
async fn rejects_unverified_output_evidence_and_allows_confirmation_only_swaps()
-> Result<(), Box<dyn std::error::Error>> {
    let remote = RemoteDaemonQuorum::new_loopback_for_test(
        vec![spawn_ok_daemon().await?, spawn_ok_daemon().await?],
        2,
        Duration::from_secs(3),
    )?;
    let k1 = SigningKey::from_bytes(&[0x61; 32]);
    let nonzero_tkt = ticket("ev-1", 1_000_000_000_000, 300);

    // Zero proof commitment on nonzero-amount ticket -> REJECTED!
    let zero_proof = VerifiedOutputEvidence {
        tx_hash: TX_A.into(),
        subaddress: Some(SUB.into()),
        verified_piconero: 1_000_000_000_000,
        proof_commitment: [0_u8; 32],
    };
    assert!(attest_watch_ticket_via_quorum(&nonzero_tkt, &remote, "op-1", &k1, zero_proof).await.is_err());

    // Zero piconero on nonzero-amount ticket -> REJECTED!
    let zero_amt = VerifiedOutputEvidence {
        tx_hash: TX_A.into(),
        subaddress: Some(SUB.into()),
        verified_piconero: 0,
        proof_commitment: [0x11; 32],
    };
    assert!(attest_watch_ticket_via_quorum(&nonzero_tkt, &remote, "op-1", &k1, zero_amt).await.is_err());

    // Confirmation-only ticket (`expected_piconero == 0`) succeeds with zero proof commitment.
    let conf_tkt = ticket("ev-conf", 0, 300);
    let conf_ev = VerifiedOutputEvidence {
        tx_hash: TX_A.into(),
        subaddress: Some(SUB.into()),
        verified_piconero: 0,
        proof_commitment: [0_u8; 32],
    };
    let att = attest_watch_ticket_via_quorum(&conf_tkt, &remote, "op-1", &k1, conf_ev).await?;
    assert_eq!(att.confirmations, 6);
    assert_eq!(att.piconero, 0);
    Ok(())
}

#[tokio::test]
async fn sweeper_purges_expired_tickets_and_tor_proxies_fallback_works()
-> Result<(), Box<dyn std::error::Error>> {
    // L3: TOR_SOCKS5_PROXIES fallback validates all entries and picks the first.
    let p = TorProxyUrl::resolve_from_sources(
        None,
        Some("socks5h://127.0.0.1:9050, socks5h://127.0.0.1:9052"),
    )?;
    assert_eq!(p.as_str(), "socks5h://127.0.0.1:9050");
    assert!(
        TorProxyUrl::resolve_from_sources(None, Some("http://bad:8080,socks5h://127.0.0.1:9050"))
            .is_err()
    );

    // M2: Background sweeper actively purges expired tickets from RAM.
    let coord = RelayWatchTicketCoordinator::new();
    coord.register_ticket(ticket("sweep-1", 1_000, 1))?;
    assert_eq!(coord.active_tickets(), 1);
    let handle = coord.spawn_sweeper(Duration::from_millis(50));
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    assert_eq!(coord.active_tickets(), 0);
    handle.shutdown().await;
    Ok(())
}
