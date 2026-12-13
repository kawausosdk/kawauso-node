//! Integration tests for SSRF URL guards, redirect blocking, HMAC headers, and retry exhaustion.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use reqwest::redirect::Policy;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use webhook_hmac::{
    DEFAULT_BACKOFFS, WebhookDispatcher, WebhookError, validate_target_url,
    validate_target_url_with_policy,
};

#[test]
fn url_validation_blocks_ssrf_and_non_global_ips() {
    assert_eq!(
        DEFAULT_BACKOFFS,
        [
            Duration::from_secs(1),
            Duration::from_secs(4),
            Duration::from_secs(15),
        ]
    );
    assert!(validate_target_url("https://merchant.example/hook").is_ok());
    assert!(validate_target_url("https://1.1.1.1/hook").is_ok());

    for bad in [
        "http://127.0.0.1:8080/hook",
        "http://localhost:3000/hook",
        "http://[::1]:3000/hook",
        "https://127.0.0.1/hook",
        "https://localhost/hook",
        "https://10.0.0.1/hook",
        "https://172.16.0.1/hook",
        "https://192.168.1.1/hook",
        "https://100.64.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fc00::1]/hook",
        "https://[fe80::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://user:pass@merchant.example/hook",
        "http://merchant.example/hook",
        "ftp://1.1.1.1/hook",
    ] {
        assert!(
            matches!(
                validate_target_url(bad),
                Err(WebhookError::InvalidTargetUrl(_))
            ),
            "expected rejection for {bad}"
        );
    }

    assert!(validate_target_url_with_policy("http://127.0.0.1:8080/hook", true).is_ok());
    assert!(validate_target_url_with_policy("http://localhost:3000/hook", true).is_ok());
    assert!(validate_target_url_with_policy("http://[::1]:3000/hook", true).is_ok());
}

#[tokio::test]
async fn dispatcher_blocks_redirects_retries_and_handles_exhaustion()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let srv = tokio::spawn(async move {
        for idx in 0..8 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0_u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(req.contains("x-privacypay-timestamp: 1700000123"));
            assert!(req.contains("x-privacypay-signature: t=1700000123,v1="));
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let reply = if idx == 0 {
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n"
            } else if idx == 2 {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            } else {
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
            };
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });

    let url = format!("http://{addr}/hook");
    let strict_dispatcher = WebhookDispatcher::new()?;
    assert!(matches!(
        strict_dispatcher
            .dispatch(
                &url,
                b"whsec_abc",
                1_700_000_123,
                br#"{"ok":true}"#.to_vec()
            )
            .await,
        Err(WebhookError::InvalidTargetUrl(_))
    ));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .redirect(Policy::none())
        .build()?;
    let dispatcher =
        WebhookDispatcher::with_client_and_backoffs(client, vec![Duration::from_millis(5); 3])
            .with_allow_loopback(true);

    let report = dispatcher
        .dispatch(
            &url,
            b"whsec_abc",
            1_700_000_123,
            br#"{"ok":true}"#.to_vec(),
        )
        .await?;
    assert_eq!((report.status_code, report.attempts), (200, 3));

    let exhausted = dispatcher
        .dispatch(
            &url,
            b"whsec_abc",
            1_700_000_123,
            br#"{"ok":false}"#.to_vec(),
        )
        .await;
    assert!(matches!(
        exhausted,
        Err(WebhookError::DeliveryExhausted { attempts: 4, .. })
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 7);
    drop(srv);
    Ok(())
}
