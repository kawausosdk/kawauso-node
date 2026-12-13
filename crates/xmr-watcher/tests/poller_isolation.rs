//! Tests for `XmrPoller::watch` validation, per-swap dispatch isolation, BLAKE3 IDs, and pruning.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use types::{PaymentWebhookEvent, WebhookEventType};
use webhook_hmac::{WebhookDispatcher, WebhookSecret};
use xmr_watcher::{MoneroWalletRpc, PaymentStage, WatchedSubaddress, XmrPoller, XmrWatcherError};

async fn spawn_mock_rpc() -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0_u8; 4096];
            let _ = s.read(&mut b).await;
            let body = r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"tx_bad","amount":1000,"confirmations":10,"double_spend_seen":false,"unlock_time":0,"subaddr_index":{"major":0,"minor":2}},{"txid":"tx_good","amount":2000,"confirmations":10,"double_spend_seen":false,"unlock_time":0,"subaddr_index":{"major":0,"minor":3}}]}}"#;
            let rep = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(rep.as_bytes()).await;
        }
    });
    Ok(format!("http://{addr}"))
}

async fn spawn_capture_sink()
-> Result<(String, Arc<Mutex<Vec<PaymentWebhookEvent>>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_ref = Arc::clone(&captured);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0_u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]);
            if let Some((_, body)) = raw.split_once("\r\n\r\n")
                && let Ok(ev) = serde_json::from_str::<PaymentWebhookEvent>(body)
                && let Ok(mut g) = cap_ref.lock()
            {
                g.push(ev);
            }
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok((format!("http://{addr}/hook"), captured))
}

#[tokio::test]
async fn watch_rejects_zero_or_reused_and_isolates_dispatch_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let rpc_url = spawn_mock_rpc().await?;
    let (ok_url, captured) = spawn_capture_sink().await?;
    let dead = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead.local_addr()?;
    drop(dead);

    let poller = XmrPoller::new(
        MoneroWalletRpc::new(rpc_url, Duration::from_secs(2))?,
        WebhookDispatcher::with_client_and_backoffs(reqwest::Client::new(), Vec::new())
            .with_allow_loopback(true),
        WebhookSecret::new_strict(b"0123456789abcdef0123456789abcdef".to_vec())?,
        0,
        Duration::from_secs(3),
    );

    assert!(matches!(
        poller.watch(WatchedSubaddress {
            swap_id: "bad0".into(),
            subaddress_index: 0,
            expected_piconero: 100,
            target_url: ok_url.clone(),
        }),
        Err(XmrWatcherError::InvalidWatch(_))
    ));
    assert!(matches!(
        poller.watch(WatchedSubaddress {
            swap_id: "badamt".into(),
            subaddress_index: 1,
            expected_piconero: 0,
            target_url: ok_url.clone(),
        }),
        Err(XmrWatcherError::InvalidWatch(_))
    ));
    poller.watch(WatchedSubaddress {
        swap_id: "swp_dead".into(),
        subaddress_index: 2,
        expected_piconero: 1_000,
        target_url: format!("http://{dead_addr}/hook"),
    })?;
    poller.watch(WatchedSubaddress {
        swap_id: "swp_live".into(),
        subaddress_index: 3,
        expected_piconero: 2_000,
        target_url: ok_url.clone(),
    })?;
    assert!(
        poller
            .watch(WatchedSubaddress {
                swap_id: "swp_dup".into(),
                subaddress_index: 3,
                expected_piconero: 2_000,
                target_url: ok_url.clone(),
            })
            .is_err()
    );

    let emitted = poller.poll_once().await?;
    assert!(emitted.contains(&WebhookEventType::PaymentSpendable));
    assert_eq!(poller.stage_for("swp_live"), PaymentStage::Spendable);
    assert_eq!(poller.stage_for("swp_dead"), PaymentStage::None);
    assert_eq!(poller.active_watch_count(), 1);
    assert!(
        poller
            .watch(WatchedSubaddress {
                swap_id: "swp_reuse".into(),
                subaddress_index: 3,
                expected_piconero: 500,
                target_url: ok_url,
            })
            .is_err()
    );

    let evs = captured.lock().map_or_else(|_| Vec::new(), |g| g.clone());
    assert!(!evs.is_empty());
    assert!(
        evs.iter()
            .all(|e| e.event_id.len() == 64 && e.event_id.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    Ok(())
}
