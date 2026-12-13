//! Integration tests for view-only `monero-wallet-rpc`, XMR confirmation transitions, and HMAC webhooks.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use types::{PaymentWebhookEvent, WebhookEventType};
use webhook_hmac::{WebhookDispatcher, WebhookSecret, verify_webhook_header};
use xmr_watcher::{MoneroWalletRpc, WatchedSubaddress, XmrPoller};

async fn spawn_rpc_server(
    responses: Vec<&'static str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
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

async fn spawn_webhook_sink(
    secret_bytes: Vec<u8>,
) -> Result<(String, Arc<Mutex<Vec<PaymentWebhookEvent>>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let events = Arc::new(Mutex::new(Vec::new()));
    let events_ref = Arc::clone(&events);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0_u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
            if let Some((hdrs, body)) = raw.split_once("\r\n\r\n") {
                let ts = hdrs
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("x-privacypay-timestamp: ")
                            .or_else(|| l.strip_prefix("X-PrivacyPay-Timestamp: "))
                    })
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let sig = hdrs
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("x-privacypay-signature: ")
                            .or_else(|| l.strip_prefix("X-PrivacyPay-Signature: "))
                    })
                    .unwrap_or("")
                    .trim();
                if verify_webhook_header(&secret_bytes, ts, sig, body.as_bytes()).is_ok() {
                    if let Ok(ev) = serde_json::from_str::<PaymentWebhookEvent>(body) {
                        if let Ok(mut g) = events_ref.lock() {
                            g.push(ev);
                        }
                    }
                }
            }
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok((format!("http://{addr}/hook"), events))
}

#[tokio::test]
async fn emits_detected_confirmed_spendable_and_skips_double_spend()
-> Result<(), Box<dyn std::error::Error>> {
    let rpc_url = spawn_rpc_server(vec![
        r#"{"jsonrpc":"2.0","id":"0","result":{"address":"84subaddr","address_index":7}}"#,
        r#"{"jsonrpc":"2.0","id":"0","result":{"pool":[{"txid":"tx1","amount":1250000000000,"confirmations":0,"double_spend_seen":true,"subaddr_index":{"major":0,"minor":7}}]}}"#,
        r#"{"jsonrpc":"2.0","id":"0","result":{"pool":[{"txid":"tx1","amount":1250000000000,"confirmations":0,"double_spend_seen":false,"subaddr_index":{"major":0,"minor":7}}]}}"#,
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"tx1","amount":1250000000000,"confirmations":1,"double_spend_seen":false,"subaddr_index":{"major":0,"minor":7}}]}}"#,
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"tx1","amount":1250000000000,"confirmations":10,"double_spend_seen":false,"subaddr_index":{"major":0,"minor":7}}]}}"#,
        r#"{"jsonrpc":"2.0","id":"0","result":{"in":[{"txid":"tx1","amount":1250000000000,"confirmations":11,"double_spend_seen":false,"subaddr_index":{"major":0,"minor":7}}]}}"#,
    ]).await?;
    let secret_bytes = b"whsec_xmr_test_secret_32_bytes!!".to_vec();
    let (hook_url, received) = spawn_webhook_sink(secret_bytes.clone()).await?;
    let rpc = MoneroWalletRpc::new(rpc_url, Duration::from_secs(2))?;
    let created = rpc.create_address(0, Some("swp_1")).await?;
    assert_eq!(created.address_index, 7);
    let poller = XmrPoller::new(
        rpc,
        WebhookDispatcher::new()?.with_allow_loopback(true),
        WebhookSecret::new(secret_bytes)?,
        0,
        Duration::from_secs(3),
    );
    poller.watch(WatchedSubaddress {
        swap_id: "swp_1".into(),
        subaddress_index: 7,
        expected_piconero: 1_250_000_000_000,
        target_url: hook_url,
    })?;
    assert!(poller.poll_once().await?.is_empty());
    assert_eq!(
        poller.poll_once().await?,
        vec![WebhookEventType::PaymentDetected]
    );
    assert_eq!(
        poller.poll_once().await?,
        vec![WebhookEventType::PaymentConfirmed]
    );
    assert_eq!(
        poller.poll_once().await?,
        vec![WebhookEventType::PaymentSpendable]
    );
    assert!(poller.poll_once().await?.is_empty());
    let verified = received.lock().map_or(0, |g| g.len());
    assert_eq!(verified, 3);
    Ok(())
}
