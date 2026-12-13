//! Tests for `WatcherConfig` fail-closed secret validation and `MoneroWalletRpc` basic auth.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use xmr_watcher::{MoneroWalletRpc, WatcherConfig, XmrWatcherError};

#[test]
fn webhook_secret_fails_closed_when_missing_or_short() {
    let empty: HashMap<&str, &str> = HashMap::new();
    assert!(matches!(
        WatcherConfig::from_lookup(|k| empty.get(k).map(|v| (*v).to_owned())),
        Err(XmrWatcherError::InvalidConfig(_))
    ));

    let short = HashMap::from([("KAWAUSO_WEBHOOK_SECRET", "dev-secret")]);
    assert!(matches!(
        WatcherConfig::from_lookup(|k| short.get(k).map(|v| (*v).to_owned())),
        Err(XmrWatcherError::InvalidConfig(_))
    ));

    let thirty_one = "a".repeat(31);
    let almost = HashMap::from([("KAWAUSO_WEBHOOK_SECRET", thirty_one.as_str())]);
    assert!(matches!(
        WatcherConfig::from_lookup(|k| almost.get(k).map(|v| (*v).to_owned())),
        Err(XmrWatcherError::InvalidConfig(_))
    ));
}

#[test]
fn valid_config_parses_ports_and_redacts_secret_in_debug() -> Result<(), XmrWatcherError> {
    let secret = "s".repeat(32);
    let env = HashMap::from([
        ("KAWAUSO_WEBHOOK_SECRET", secret.as_str()),
        ("MONERO_WALLET_RPC_URL", "http://127.0.0.1:28083"),
        ("XMR_WEBHOOK_PORT", "8443"),
        ("MONERO_RPC_USER", "watcher_user"),
        ("MONERO_RPC_PASS", "watcher_pass_super_secret"),
    ]);
    let cfg = WatcherConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned()))?;
    assert_eq!(cfg.rpc_port, 28083);
    assert_eq!(cfg.webhook_port, 8443);
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(&secret));
    assert!(!dbg.contains("watcher_pass_super_secret"));

    let bad_auth = HashMap::from([
        ("KAWAUSO_WEBHOOK_SECRET", secret.as_str()),
        ("MONERO_RPC_PASS", "orphan_pass"),
    ]);
    assert!(matches!(
        WatcherConfig::from_lookup(|k| bad_auth.get(k).map(|v| (*v).to_owned())),
        Err(XmrWatcherError::InvalidConfig(_))
    ));
    Ok(())
}

#[tokio::test]
async fn rpc_basic_auth_sends_authorization_header_and_redacts_debug()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let captured = Arc::new(Mutex::new(String::new()));
    let cap_ref = Arc::clone(&captured);
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            if let Ok(mut g) = cap_ref.lock() {
                *g = String::from_utf8_lossy(&buf[..n]).into_owned();
            }
            let body =
                r#"{"jsonrpc":"2.0","id":"0","result":{"address":"84auth","address_index":3}}"#;
            let rep = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(rep.as_bytes()).await;
        }
    });

    let rpc = MoneroWalletRpc::new(format!("http://{addr}"), Duration::from_secs(2))?
        .with_basic_auth("xmr_rpc_user", Some("ultra_secret_pass".into()))?;
    let dbg = format!("{rpc:?}");
    assert!(!dbg.contains("xmr_rpc_user"));
    assert!(!dbg.contains("ultra_secret_pass"));
    assert!(dbg.contains("<redacted>"));

    let created = rpc.create_address(0, None).await?;
    assert_eq!(created.address_index, 3);

    let req_raw = captured
        .lock()
        .map_or_else(|_| String::new(), |g| g.clone());
    assert!(
        req_raw
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("authorization: basic ")),
        "expected Basic auth header, got:\n{req_raw}"
    );
    Ok(())
}

#[test]
fn rpc_url_rejects_embedded_userinfo_and_sanitizes_endpoint() -> Result<(), XmrWatcherError> {
    let secret = "s".repeat(32);
    let with_creds = HashMap::from([
        ("KAWAUSO_WEBHOOK_SECRET", secret.as_str()),
        ("MONERO_WALLET_RPC_URL", "http://alice:secret@127.0.0.1:18083/json_rpc"),
    ]);
    assert!(matches!(
        WatcherConfig::from_lookup(|k| with_creds.get(k).map(|v| (*v).to_owned())),
        Err(XmrWatcherError::InvalidConfig(_))
    ));
    assert!(matches!(
        MoneroWalletRpc::new("http://alice:secret@127.0.0.1:18083", Duration::from_secs(2)),
        Err(XmrWatcherError::InvalidConfig(_))
    ));
    let with_query = HashMap::from([
        ("KAWAUSO_WEBHOOK_SECRET", secret.as_str()),
        ("MONERO_WALLET_RPC_URL", "http://127.0.0.1:18083/custom?token=xyz"),
    ]);
    let cfg = WatcherConfig::from_lookup(|k| with_query.get(k).map(|v| (*v).to_owned()))?;
    assert_eq!(cfg.sanitized_rpc_endpoint(), "127.0.0.1:18083");
    assert!(!format!("{cfg:?}").contains("token=xyz"));
    Ok(())
}
