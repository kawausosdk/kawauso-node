//! Pre-Production Security Audit v2 regression tests for `relay-node` (V2-H08, V2-H09, V2-L01).

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pqc_kem::{SphinxHop, build_sphinx_packet, generate_key_pair};
use relay_node::{
    RelayNodeError, RelayNodeState, RelayTask, TorWorker, parse_tor_socks_port,
    relay_router_with_state,
};
use tower::ServiceExt;

#[test]
fn url_guard_blocks_full_rfc6890_non_global_ranges_and_tor_port_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), Duration::from_secs(5))?;
    for bad in [
        "https://[::1]/a",
        "https://[::127.0.0.1]/a",
        "https://[64:ff9b::1.2.3.4]/a",
        "https://[64:ff9b:1::1]/a",
        "https://[::ffff:1.1.1.1]/a",
        "https://[::ffff:0:1.2.3.4]/a",
        "https://[2002:0a00:0001::1]/a",
        "https://[2001::1]/a",
        "https://[fec0::1]/a",
        "https://198.18.0.1/a",
        "https://240.0.0.1/a",
    ] {
        assert!(
            matches!(
                worker.validate_target_url(bad),
                Err(RelayNodeError::InvalidTargetUrl(_))
            ),
            "expected RFC 6890 rejection for {bad}"
        );
    }
    assert_eq!(parse_tor_socks_port("socks5h://127.0.0.1:9050")?, 9050);
    for bad_proxy in [
        "socks5h://127.0.0.1:0",
        "socks5h://127.0.0.1:443",
        "socks5h://127.0.0.1",
        "socks5://127.0.0.1:9050",
    ] {
        assert!(parse_tor_socks_port(bad_proxy).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn sphinx_rejects_https_fragment_ssrf_and_router_adds_security_headers()
-> Result<(), Box<dyn std::error::Error>> {
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), Duration::from_secs(5))?;
    let (dk1, ek1) = generate_key_pair();
    let (_dk2, ek2) = generate_key_pair();
    let ssrf_route = [
        SphinxHop {
            next_hop_onion: "https://attacker.example/steal#".into(),
            xwing_ek: ek1,
        },
        SphinxHop {
            next_hop_onion: String::new(),
            xwing_ek: ek2,
        },
    ];
    let pkt = build_sphinx_packet(
        &ssrf_route,
        br#"{"kind":"sphinx_relay","packet_hex":""}"#,
        None,
    )?;
    let state = RelayNodeState::new(worker)?
        .with_sphinx_decapsulation_key(dk1)
        .with_allow_bare_tasks_for_test(true);
    let app = relay_router_with_state(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/relay/task")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&RelayTask::SphinxRelay {
                    packet_hex: hex::encode(pkt.bytes),
                })?))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    for (hdr, expected) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
    ] {
        assert_eq!(
            resp.headers().get(hdr).and_then(|v| v.to_str().ok()),
            Some(expected)
        );
    }
    Ok(())
}
