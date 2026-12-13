//! Integration tests for RFC 6890 IPv6/IPv4 SSRF blocking and Tor `socks5h://` webhook routing.

use std::time::Duration;

use webhook_hmac::{WebhookDispatcher, WebhookError, validate_target_url};

#[test]
fn rfc6890_special_ipv4_and_ipv6_ranges_are_blocked() {
    for bad in [
        "https://[64:ff9b::1.2.3.4]/hook",
        "https://[64:ff9b:1::1]/hook",
        "https://[::ffff:0:1.2.3.4]/hook",
        "https://[2002:c000:0204::1]/hook",
        "https://[2001::1]/hook",
        "https://[fec0::1]/hook",
        "https://[100::1]/hook",
        "https://[2001:2::1]/hook",
        "https://[2001:db8::1]/hook",
        "https://198.18.0.1/hook",
        "https://198.19.255.254/hook",
        "https://240.0.0.1/hook",
        "https://192.88.99.1/hook",
    ] {
        assert!(
            matches!(
                validate_target_url(bad),
                Err(WebhookError::InvalidTargetUrl(_))
            ),
            "expected RFC 6890 rejection for {bad}"
        );
    }
    assert!(validate_target_url("https://[2606:4700:4700::1111]/hook").is_ok());
}

#[tokio::test]
async fn tor_proxy_rejects_clearnet_schemes_and_skips_clearnet_dns()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        WebhookDispatcher::new()?.with_tor_proxy("socks5://127.0.0.1:9050"),
        Err(WebhookError::ClientBuild(_))
    ));
    assert!(matches!(
        WebhookDispatcher::new()?.with_tor_proxy("http://127.0.0.1:8080"),
        Err(WebhookError::ClientBuild(_))
    ));

    // Bind an unused local port and immediately drop so the proxy refuses TCP immediately.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_port = listener.local_addr()?.port();
    drop(listener);

    let tor_dispatcher = WebhookDispatcher::with_client_and_backoffs(
        reqwest::Client::new(),
        vec![Duration::from_millis(1)],
    )
    .with_tor_proxy(format!("socks5h://127.0.0.1:{dead_port}"))?;

    // `.onion` fails at Tor proxy connect (DeliveryExhausted), NOT clearnet DNS (InvalidTargetUrl).
    let res = tor_dispatcher
        .dispatch(
            "https://examplevalidonionhostv3.onion/hook",
            b"whsec_tor_test_32_bytes_minimum!",
            1_700_000_000,
            br#"{"ok":true}"#.to_vec(),
        )
        .await;
    assert!(
        matches!(res, Err(WebhookError::DeliveryExhausted { .. })),
        "expected DeliveryExhausted via Tor proxy, got {res:?}"
    );
    Ok(())
}
