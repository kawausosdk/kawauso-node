//! Security tests for `XmrPoller`: dust, `unlock_time`, major account, `double_spend`, and reorgs.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use types::WebhookEventType;
use webhook_hmac::{WebhookDispatcher, WebhookSecret};
use xmr_watcher::{MoneroWalletRpc, PaymentStage, WatchedSubaddress, XmrPoller};

async fn spawn_rpc(responses: Vec<&'static str>) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let q = Arc::clone(&queue);
            tokio::spawn(async move {
                let mut b = [0_u8; 4096];
                let _ = s.read(&mut b).await;
                let body = q
                    .lock()
                    .ok()
                    .and_then(|mut g| g.pop_front())
                    .unwrap_or("{}");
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

async fn spawn_ok_sink() -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0_u8; 8192];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok(format!("http://{addr}/hook"))
}

#[tokio::test]
async fn rejects_dust_timelock_wrong_major_and_confirmed_double_spend()
-> Result<(), Box<dyn std::error::Error>> {
    let rpc_url = spawn_rpc(vec![
        // 1: 1-piconero dust at 15 confirmations -> rejected
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"dust","amount":1,"confirmations":15,"double_spend_seen":false,"unlock_time":0,"subaddr_index":{"major":0,"minor":7}}]}}"#,
        // 2: Full amount with unlock_time > 0 at 15 confirmations -> rejected
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"locked","amount":1250000000000,"confirmations":15,"double_spend_seen":false,"unlock_time":5000000,"subaddr_index":{"major":0,"minor":7}}]}}"#,
        // 3: Wrong major account (major: 1) -> rejected
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"wrong_acct","amount":1250000000000,"confirmations":15,"double_spend_seen":false,"unlock_time":0,"subaddr_index":{"major":1,"minor":7}}]}}"#,
        // 4: double_spend_seen=true even at 1 and 10 confirmations -> rejected
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"ds1","amount":1250000000000,"confirmations":1,"double_spend_seen":true,"unlock_time":0,"subaddr_index":{"major":0,"minor":7}},{"txid":"ds10","amount":1250000000000,"confirmations":10,"double_spend_seen":true,"unlock_time":0,"subaddr_index":{"major":0,"minor":7}}]}}"#,
        // 5: Split payment summing to expected (600B + 650B = 1.25T) at 1 conf -> Confirmed!
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"part_a","amount":600000000000,"confirmations":2,"double_spend_seen":false,"unlock_time":0,"subaddr_index":{"major":0,"minor":7}},{"txid":"part_b","amount":650000000000,"confirmations":1,"double_spend_seen":false,"unlock_time":0,"subaddr_index":{"major":0,"minor":7}}]}}"#,
    ])
    .await?;
    let hook_url = spawn_ok_sink().await?;
    let poller = XmrPoller::new(
        MoneroWalletRpc::new(rpc_url, Duration::from_secs(2))?,
        WebhookDispatcher::new()?.with_allow_loopback(true),
        WebhookSecret::new(b"0123456789abcdef0123456789abcdef".to_vec())?,
        0,
        Duration::from_secs(3),
    );
    poller.watch(WatchedSubaddress {
        swap_id: "swp_sec".into(),
        subaddress_index: 7,
        expected_piconero: 1_250_000_000_000,
        target_url: hook_url,
    })?;

    for _ in 0..4 {
        assert!(poller.poll_once().await?.is_empty());
        assert_eq!(poller.stage_for("swp_sec"), PaymentStage::None);
    }
    assert_eq!(
        poller.poll_once().await?,
        vec![WebhookEventType::PaymentConfirmed]
    );
    assert_eq!(poller.stage_for("swp_sec"), PaymentStage::Confirmed);
    Ok(())
}

#[tokio::test]
async fn reorg_downgrades_orphaned_tx_stage_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let rpc_url = spawn_rpc(vec![
        // Poll 1: tx1 confirmed at 1 conf
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"tx_orphan","amount":1250000000000,"confirmations":1,"double_spend_seen":false,"unlock_time":0,"subaddr_index":{"major":0,"minor":9}}]}}"#,
        // Poll 2: chain reorg orphans tx_orphan (disappears from transfers)
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[],"pool":[]}}"#,
        // Poll 3: replacement tx_new arrives and confirms
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"tx_new","amount":1250000000000,"confirmations":1,"double_spend_seen":false,"unlock_time":0,"subaddr_index":{"major":0,"minor":9}}]}}"#,
    ])
    .await?;
    let hook_url = spawn_ok_sink().await?;
    let poller = XmrPoller::new(
        MoneroWalletRpc::new(rpc_url, Duration::from_secs(2))?,
        WebhookDispatcher::new()?.with_allow_loopback(true),
        WebhookSecret::new(b"0123456789abcdef0123456789abcdef".to_vec())?,
        0,
        Duration::from_secs(3),
    );
    poller.watch(WatchedSubaddress {
        swap_id: "swp_reorg".into(),
        subaddress_index: 9,
        expected_piconero: 1_250_000_000_000,
        target_url: hook_url,
    })?;

    assert_eq!(
        poller.poll_once().await?,
        vec![WebhookEventType::PaymentConfirmed]
    );
    assert_eq!(poller.stage_for("swp_reorg"), PaymentStage::Confirmed);

    assert!(poller.poll_once().await?.is_empty());
    assert_eq!(poller.stage_for("swp_reorg"), PaymentStage::None);

    assert_eq!(
        poller.poll_once().await?,
        vec![WebhookEventType::PaymentConfirmed]
    );
    assert_eq!(poller.stage_for("swp_reorg"), PaymentStage::Confirmed);
    Ok(())
}
