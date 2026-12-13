//! Tests for fail-closed Tor proxy enforcement, SSRF blocking, response cap, and auth gating.

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use p2p_discovery::onion_v3_from_ed25519;
use relay_node::{RelayNodeError, RelayTask, TorProxyUrl, TorWorker, relay_router};
use serde_json::{Value, json};
use tower::ServiceExt;

#[test]
fn tor_proxy_fails_closed_when_missing_or_non_socks5h() {
    assert!(matches!(
        TorProxyUrl::require(None),
        Err(RelayNodeError::MissingTorProxy)
    ));
    assert!(matches!(
        TorProxyUrl::require(Some("  ")),
        Err(RelayNodeError::MissingTorProxy)
    ));
    assert!(matches!(
        TorProxyUrl::require(Some("socks5://127.0.0.1:9050")),
        Err(RelayNodeError::InvalidTorProxyScheme(_))
    ));
    assert!(matches!(
        TorProxyUrl::require(Some("http://127.0.0.1:8118")),
        Err(RelayNodeError::InvalidTorProxyScheme(_))
    ));
    assert!(TorWorker::new(Some("socks5h://127.0.0.1:9050"), Duration::from_secs(5)).is_ok());
}

#[test]
fn target_url_enforces_public_https_and_v3_onion_blocking_ssrf() -> Result<(), RelayNodeError> {
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), Duration::from_secs(5))?;
    let v3 = onion_v3_from_ed25519(&[0x11_u8; 32]);
    assert!(
        worker
            .validate_target_url("https://api.relay.link/quote/v3")
            .is_ok()
    );
    assert!(
        worker
            .validate_target_url(&format!("http://{v3}/v1/new_rate"))
            .is_ok()
    );
    for forbidden in [
        "http://clearnet.example/api",
        "http://short1234.onion/api",
        "https://127.0.0.1/rpc",
        "https://10.0.0.1/rpc",
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:127.0.0.1]/rpc",
        "https://localhost/admin",
    ] {
        assert!(matches!(
            worker.validate_target_url(forbidden),
            Err(RelayNodeError::InvalidTargetUrl(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn relay_executes_tasks_caps_upstream_body_and_blocks_bare_open_proxy()
-> Result<(), Box<dyn std::error::Error>> {
    let (socks_addr, target_addr) = common::spawn_local_socks5_and_target().await?;
    let proxy = format!("socks5h://{socks_addr}");
    let worker =
        TorWorker::new(Some(&proxy), Duration::from_secs(5))?.with_loopback_test_mode(true);
    let url = format!("http://{target_addr}/rpc");

    let tasks = vec![
        RelayTask::BlindQuoteForward {
            target_url: url.clone(),
            quote_request_json: json!({"pair": "XMR-USDC"}),
        },
        RelayTask::AspMerkleRootRead {
            rpc_url: url.clone(),
            pool_address: "0xPool".into(),
            block_tag: None,
        },
        RelayTask::ZkProofUserOpRelay {
            bundler_url: url.clone(),
            entry_point: "0xEntry".into(),
            user_op_json: json!({
                "sender": "0x1111111111111111111111111111111111111111",
                "paymasterAndData": "0x2222222222222222222222222222222222222222deadbeef"
            }),
        },
    ];
    for task in tasks {
        let out = worker.execute(task).await?;
        assert!(out.via_tor);
        assert_eq!(out.status_code, 200);
    }

    // Upstream response > 1 MiB MUST fail closed.
    let huge = worker
        .execute(RelayTask::BlindQuoteForward {
            target_url: format!("http://{target_addr}/huge"),
            quote_request_json: json!({}),
        })
        .await;
    assert!(matches!(huge, Err(RelayNodeError::ResponseTooLarge)));

    let app = relay_router(worker)?;
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await?.to_bytes();
    let val: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(val.get("tor_enforced").and_then(Value::as_bool), Some(true));

    // Unauthenticated bare task on /v1/relay/task MUST be rejected (401 Unauthorized).
    let bare = RelayTask::BlindQuoteForward {
        target_url: url,
        quote_request_json: json!({"pair": "XMR-USDC"}),
    };
    let bare_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/relay/task")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&bare)?))?,
        )
        .await?;
    assert_eq!(bare_resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}
