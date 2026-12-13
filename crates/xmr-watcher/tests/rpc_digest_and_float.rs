//! Tests for RPC RFC 7616 Digest auth, HTTP error/body-cap checks, and multi-account `hot_float`.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xmr_watcher::{FloatSlot, HotFloatPool, MoneroWalletRpc, XmrWatcherError};

#[tokio::test]
async fn rpc_supports_digest_auth_rejects_errors_and_hot_float_keys_by_account()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0_u8; 4096];
            let _ = s.read(&mut b).await;
            let _ = s
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"monero-rpc\", nonce=\"abc123\", qop=\"auth\", algorithm=SHA-256\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        if let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0_u8; 4096];
            let n = s.read(&mut b).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&b[..n]).to_ascii_lowercase();
            assert!(req.contains("authorization: digest "));
            assert!(req.contains("algorithm=sha-256"));
            let body =
                r#"{"jsonrpc":"2.0","id":"0","result":{"address":"84dig","address_index":4}}"#;
            let rep = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(rep.as_bytes()).await;
        }
        if let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0_u8; 4096];
            let _ = s.read(&mut b).await;
            let _ = s
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        if let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0_u8; 4096];
            let _ = s.read(&mut b).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5242880\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    let rpc = MoneroWalletRpc::new(format!("http://{addr}"), Duration::from_secs(2))?
        .with_basic_auth("monero_user", Some("monero_pass".into()))?;
    assert_eq!(rpc.create_address(0, None).await?.address_index, 4);
    assert!(matches!(
        rpc.create_address(0, None).await,
        Err(XmrWatcherError::HttpStatus(500))
    ));
    assert!(matches!(
        rpc.create_address(0, None).await,
        Err(XmrWatcherError::ResponseTooLarge { .. })
    ));

    let pool = HotFloatPool::new();
    for acct in [0_u32, 1_u32] {
        pool.upsert_slot(FloatSlot {
            account_index: acct,
            subaddress_index: 5,
            address: format!("84acct{acct}"),
            unlocked_piconero: 1_000,
            reserved_for_swap: None,
            last_synced_unix: 100,
        });
    }
    assert_eq!(pool.total_available_piconero(), 2_000);
    let slot = pool.reserve_for_swap("swp-a1", 500)?;
    pool.release_slot(slot.account_index, slot.subaddress_index, "swp-a1")?;
    assert_eq!(pool.total_available_piconero(), 2_000);
    Ok(())
}
