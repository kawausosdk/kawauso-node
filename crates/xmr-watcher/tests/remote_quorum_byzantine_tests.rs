//! Byzantine fault tolerance, `top_block_height` verification, and early-quorum latency tests.

use std::time::{Duration, Instant};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use xmr_watcher::{RemoteDaemonQuorum, XmrWatcherError};

const TX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn spawn_mock_daemon(
    body: &'static str,
    delay: Duration,
) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let _ = s.read(&mut buf).await;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let rep = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(rep.as_bytes()).await;
            });
        }
    });
    Ok(format!("http://{addr}"))
}

#[tokio::test]
async fn rogue_daemon_in_2_of_3_cannot_veto_or_downgrade_honest_peers()
-> Result<(), Box<dyn std::error::Error>> {
    let honest_10 = r#"{"status":"OK","top_block_height":3100009,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":false,"confirmations":10}]}"#;
    let h1 = spawn_mock_daemon(honest_10, Duration::ZERO).await?;
    let h2 = spawn_mock_daemon(honest_10, Duration::ZERO).await?;

    // 1) Rogue claiming 1 conf at same height CANNOT downgrade 2 honest daemons at 10 confs.
    let rogue_downgrade = spawn_mock_daemon(
        r#"{"status":"OK","top_block_height":3100000,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":false,"confirmations":1}]}"#,
        Duration::ZERO,
    )
    .await?;
    let q1 = RemoteDaemonQuorum::new_loopback_for_test(
        vec![h1.clone(), h2.clone(), rogue_downgrade],
        2,
        Duration::from_secs(3),
    )?;
    let st1 = q1.verify_tx(TX_A).await?;
    assert_eq!(st1.confirmations, 10);
    assert_eq!(st1.quorum_size, 3);

    // 2) Rogue claiming divergent fork height (+50 blocks) CANNOT veto 2 honest daemons.
    let rogue_fork = spawn_mock_daemon(
        r#"{"status":"OK","top_block_height":3100059,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100050,"in_pool":false,"double_spend_seen":false,"confirmations":10}]}"#,
        Duration::ZERO,
    )
    .await?;
    let q2 = RemoteDaemonQuorum::new_loopback_for_test(
        vec![h1.clone(), h2.clone(), rogue_fork],
        2,
        Duration::from_secs(3),
    )?;
    let st2 = q2.verify_tx(TX_A).await?;
    assert_eq!(st2.confirmations, 10);
    assert_eq!(st2.block_height, 3_100_000);
    assert_eq!(st2.quorum_size, 2);

    // 3) Rogue claiming in_pool CANNOT veto 2 honest confirmed daemons.
    let rogue_pool = spawn_mock_daemon(
        r#"{"status":"OK","txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":0,"in_pool":true,"double_spend_seen":false}]}"#,
        Duration::ZERO,
    )
    .await?;
    let q3 = RemoteDaemonQuorum::new_loopback_for_test(
        vec![h1, h2, rogue_pool],
        2,
        Duration::from_secs(3),
    )?;
    let st3 = q3.verify_tx(TX_A).await?;
    assert!(!st3.in_pool);
    assert_eq!(st3.confirmations, 10);
    assert_eq!(st3.quorum_size, 2);
    Ok(())
}

#[tokio::test]
async fn rejects_missing_or_inconsistent_top_block_height()
-> Result<(), Box<dyn std::error::Error>> {
    // Missing top_block_height on confirmed tx MUST be rejected (cannot trust raw confirmations).
    let no_top_1 = spawn_mock_daemon(
        r#"{"status":"OK","txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":false,"confirmations":12}]}"#,
        Duration::ZERO,
    )
    .await?;
    let bad_top = spawn_mock_daemon(
        r#"{"status":"OK","top_block_height":3099999,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":false,"confirmations":12}]}"#,
        Duration::ZERO,
    )
    .await?;
    let q = RemoteDaemonQuorum::new_loopback_for_test(
        vec![no_top_1, bad_top],
        2,
        Duration::from_secs(3),
    )?;
    assert!(matches!(
        q.verify_tx(TX_A).await,
        Err(XmrWatcherError::QuorumUnavailable(_))
    ));
    Ok(())
}

#[tokio::test]
async fn early_quorum_returns_quickly_when_third_daemon_stalls()
-> Result<(), Box<dyn std::error::Error>> {
    let body = r#"{"status":"OK","top_block_height":3100005,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":false,"confirmations":6}]}"#;
    let fast1 = spawn_mock_daemon(body, Duration::ZERO).await?;
    let fast2 = spawn_mock_daemon(body, Duration::ZERO).await?;
    let stalled = spawn_mock_daemon(body, Duration::from_secs(10)).await?;

    let q = RemoteDaemonQuorum::new_loopback_for_test(
        vec![fast1, fast2, stalled],
        2,
        Duration::from_secs(10),
    )?;
    let start = Instant::now();
    let st = q.verify_tx(TX_A).await?;
    let elapsed = start.elapsed();
    assert_eq!(st.confirmations, 6);
    assert_eq!(st.quorum_size, 2);
    assert!(
        elapsed < Duration::from_secs(2),
        "expected early quorum (~500ms grace), took {elapsed:?}"
    );
    Ok(())
}
