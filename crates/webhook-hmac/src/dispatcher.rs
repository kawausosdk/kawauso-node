//! Async `reqwest` webhook POST dispatcher with SSRF checks, optional Tor routing, and zeroization.

use std::time::Duration;

use reqwest::Client;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    WebhookError,
    client_pool::{PinnedClientPool, build_hardened_client, resolve_client_for_target},
    signer::{format_signature_header, sign_webhook},
};

pub const HEADER_TIMESTAMP: &str = "X-PrivacyPay-Timestamp";
pub const HEADER_SIGNATURE: &str = "X-PrivacyPay-Signature";
pub const DEFAULT_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_BACKOFFS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(4),
    Duration::from_secs(15),
];

/// Outcome of a successful webhook delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryReport {
    pub status_code: u16,
    pub attempts: usize,
}

/// Async HMAC-signed webhook dispatcher with SSRF protection, optional Tor proxy, and retries.
#[derive(Debug, Clone)]
pub struct WebhookDispatcher {
    client: Client,
    pinned_clients: PinnedClientPool,
    backoffs: Vec<Duration>,
    timeout: Duration,
    allow_loopback: bool,
    tor_proxy_url: Option<String>,
}

impl WebhookDispatcher {
    /// Construct a dispatcher with 5s timeout, no redirects, PQ TLS 1.3, and `(1s, 4s, 15s)` backoff.
    ///
    /// # Errors
    /// Returns `WebhookError::ClientBuild` if `reqwest::Client` fails to initialize.
    pub fn new() -> Result<Self, WebhookError> {
        let client = build_hardened_client(DEFAULT_WEBHOOK_TIMEOUT, None)?;
        Ok(Self {
            client,
            pinned_clients: PinnedClientPool::default(),
            backoffs: DEFAULT_BACKOFFS.to_vec(),
            timeout: DEFAULT_WEBHOOK_TIMEOUT,
            allow_loopback: false,
            tor_proxy_url: None,
        })
    }

    pub fn with_client_and_backoffs(client: Client, backoffs: Vec<Duration>) -> Self {
        Self {
            client,
            pinned_clients: PinnedClientPool::default(),
            backoffs,
            timeout: DEFAULT_WEBHOOK_TIMEOUT,
            allow_loopback: false,
            tor_proxy_url: None,
        }
    }

    #[must_use]
    pub const fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Route outbound webhook POSTs through a `socks5h://` Tor proxy without clearnet DNS lookups.
    ///
    /// # Errors
    /// Returns [`WebhookError::ClientBuild`] if `proxy_url` is not a valid `socks5h://host:port` URL.
    pub fn with_tor_proxy(mut self, proxy_url: impl Into<String>) -> Result<Self, WebhookError> {
        let url = proxy_url.into();
        self.client = build_hardened_client(self.timeout, Some(&url))?;
        self.tor_proxy_url = Some(url);
        Ok(self)
    }

    /// Sign and POST `payload` to `target_url`, validating SSRF rules and pinning clearnet DNS.
    ///
    /// # Errors
    /// Returns `WebhookError` on SSRF/URL rejection, empty secret, or exhausted delivery attempts.
    pub async fn dispatch(
        &self,
        target_url: &str,
        secret: &[u8],
        timestamp: u64,
        mut payload: Vec<u8>,
    ) -> Result<DeliveryReport, WebhookError> {
        let (url, client) = resolve_client_for_target(
            &self.client,
            &self.pinned_clients,
            target_url,
            self.allow_loopback,
            self.tor_proxy_url.is_some(),
            self.timeout,
        )
        .await?;
        let sig_hex = Zeroizing::new(sign_webhook(secret, timestamp, &payload)?);
        let sig_header = Zeroizing::new(format_signature_header(timestamp, &sig_hex));
        let ts_header = timestamp.to_string();
        let total_attempts = 1 + self.backoffs.len();
        let mut last_error = String::from("no attempts executed");

        for attempt in 0..total_attempts {
            let resp = client
                .post(url.clone())
                .timeout(self.timeout)
                .header("Content-Type", "application/json")
                .header(HEADER_TIMESTAMP, &ts_header)
                .header(HEADER_SIGNATURE, sig_header.as_str())
                .body(payload.clone())
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => {
                    payload.zeroize();
                    return Ok(DeliveryReport {
                        status_code: r.status().as_u16(),
                        attempts: attempt + 1,
                    });
                }
                Ok(r) => last_error = format!("HTTP {}", r.status().as_u16()),
                Err(err) => last_error = err.to_string(),
            }
            if let Some(delay) = self.backoffs.get(attempt) {
                tokio::time::sleep(*delay).await;
            }
        }
        payload.zeroize();
        Err(WebhookError::DeliveryExhausted {
            attempts: total_attempts,
            last_error,
        })
    }
}
