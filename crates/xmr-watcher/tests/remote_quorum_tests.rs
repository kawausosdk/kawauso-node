//! Tests for fail-closed Tor v3 `.onion`/`socks5h://` validation and Byzantine daemon quorum.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use xmr_watcher::{RemoteDaemonQuorum, XmrWatcherError};

const TX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ONION_1: &str =
    "http://monerodaemonalpha222222222222222222222222222222222222222.onion:18081";
const ONION_2: &str =
    "http://monerodaemonbravo333333333333333333333333333333333333333.onion:18081";

async fn spawn_mock_daemon(body: &'static str) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let _ = s.read(&mut buf).await;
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

#[test]
fn rejects_clearnet_non_v3_onion_bad_path_proxy_duplicates_and_small_quorum() {
    let proxy = "socks5h://127.0.0.1:9050";
    assert!(RemoteDaemonQuorum::new(vec![ONION_1.into(), ONION_2.into()], proxy, 2).is_ok());
    assert!(
        RemoteDaemonQuorum::new(vec![format!("{ONION_1}/get_transactions"), ONION_2.into()], proxy, 2)
            .is_ok()
    );
    for bad_proxy in ["", "socks5://127.0.0.1:9050", "http://127.0.0.1:8118"] {
        assert!(matches!(
            RemoteDaemonQuorum::new(vec![ONION_1.into(), ONION_2.into()], bad_proxy, 2),
            Err(XmrWatcherError::InvalidConfig(_))
        ));
    }
    let bad_sets = [
        vec![ONION_1.into()],
        vec![ONION_1.into(), ONION_1.into()],
        vec![ONION_1.into(), "http://node.xmr.example:18081".into()],
        vec![ONION_1.into(), "http://127.0.0.1:18081".into()],
        vec![ONION_1.into(), "http://shortv2onionhost.onion:18081".into()],
        vec![ONION_1.into(), "http://monerodaemonbravo018933333333333333333333333333333333333.onion:18081".into()],
        vec![ONION_1.into(), format!("{ONION_2}/admin")],
        vec![ONION_1.into(), "https://monerodaemonbravo333333333333333333333333333333333333333.onion:18081".into()],
    ];
    for eps in bad_sets {
        assert!(matches!(
            RemoteDaemonQuorum::new(eps, proxy, 2),
            Err(XmrWatcherError::InvalidConfig(_))
        ));
    }
    assert!(matches!(
        RemoteDaemonQuorum::new(vec![ONION_1.into(), ONION_2.into()], proxy, 1),
        Err(XmrWatcherError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn single_rogue_daemon_cannot_inflate_confirmations_or_spoof_quorum()
-> Result<(), Box<dyn std::error::Error>> {
    let h1 = spawn_mock_daemon(
        r#"{"status":"OK","top_block_height":3100000,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":false,"confirmations":1}]}"#,
    )
    .await?;
    let h2 = spawn_mock_daemon(
        r#"{"status":"OK","top_block_height":3100000,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":false,"confirmations":1}]}"#,
    )
    .await?;
    let rogue_high_conf = spawn_mock_daemon(
        r#"{"status":"OK","top_block_height":3100099,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":false,"confirmations":100}]}"#,
    )
    .await?;

    let quorum = RemoteDaemonQuorum::new_loopback_for_test(
        vec![h1.clone(), h2, rogue_high_conf],
        2,
        Duration::from_secs(3),
    )?;
    let status = quorum.verify_tx(TX_A).await?;
    assert_eq!(status.confirmations, 1);
    assert_eq!(status.block_height, 3_100_000);
    assert_eq!(status.quorum_size, 3);
    assert!(!status.in_pool);

    let rogue_fork = spawn_mock_daemon(
        r#"{"status":"OK","top_block_height":3100149,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100050,"in_pool":false,"double_spend_seen":false,"confirmations":100}]}"#,
    )
    .await?;
    let fork_quorum =
        RemoteDaemonQuorum::new_loopback_for_test(vec![h1.clone(), rogue_fork], 2, Duration::from_secs(3))?;
    assert!(matches!(fork_quorum.verify_tx(TX_A).await, Err(XmrWatcherError::QuorumDisagreement(_))));

    let honest_pool = spawn_mock_daemon(
        r#"{"status":"OK","txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":0,"in_pool":true,"double_spend_seen":false}]}"#,
    )
    .await?;
    let pool_split =
        RemoteDaemonQuorum::new_loopback_for_test(vec![h1.clone(), honest_pool], 2, Duration::from_secs(3))?;
    assert!(matches!(pool_split.verify_tx(TX_A).await, Err(XmrWatcherError::QuorumDisagreement(_))));

    let ds = spawn_mock_daemon(
        r#"{"status":"OK","top_block_height":3100004,"txs":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":3100000,"in_pool":false,"double_spend_seen":true,"confirmations":5}]}"#,
    )
    .await?;
    let ds_quorum = RemoteDaemonQuorum::new_loopback_for_test(vec![h1, ds], 2, Duration::from_secs(3))?;
    assert!(matches!(ds_quorum.verify_tx(TX_A).await, Err(XmrWatcherError::QuorumDisagreement(_))));
    Ok(())
}
