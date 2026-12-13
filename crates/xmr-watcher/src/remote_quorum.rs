//! Stateless Tor-only `.onion` Monero daemon quorum verifier (zero local `monerod`).

use std::{pin::Pin, time::Duration};

use reqwest::{Client, Proxy};
use tokio::{task::JoinSet, time::Sleep};

use crate::XmrWatcherError;
use crate::remote_quorum_consensus::compute_quorum_consensus;
use crate::remote_quorum_http::{build_http_client, query_daemon};
pub use crate::remote_quorum_types::{
    DEFAULT_QUORUM_GRACE, DEFAULT_QUORUM_TIMEOUT, MAX_HEIGHT_SKEW_BLOCKS, MIN_REMOTE_QUORUM,
    TxQuorumStatus, validate_tx_hash,
};
use crate::remote_quorum_types::{validate_onion_endpoints, validate_tor_proxy};

/// Stateless multi-daemon Monero confirmation verifier over Tor (`socks5h://` + `http://*.onion`).
#[derive(Debug, Clone)]
pub struct RemoteDaemonQuorum {
    http: Client,
    endpoints: Vec<String>,
    tor_proxy: String,
    min_quorum: usize,
    quorum_grace: Duration,
}

impl RemoteDaemonQuorum {
    /// Construct a fail-closed `.onion` Monero daemon quorum client with default timeout.
    /// # Errors
    /// Fails closed on non-`socks5h://` proxy, non-`.onion`/duplicate endpoints, or `min_quorum < 2`.
    pub fn new(
        endpoints: Vec<String>,
        tor_proxy: &str,
        min_quorum: usize,
    ) -> Result<Self, XmrWatcherError> {
        Self::with_timeout(endpoints, tor_proxy, min_quorum, DEFAULT_QUORUM_TIMEOUT)
    }

    /// Construct a fail-closed `.onion` Monero daemon quorum client with an explicit HTTP timeout.
    /// # Errors
    /// Fails closed on non-`socks5h://` proxy, non-`.onion`/duplicate endpoints, or `min_quorum < 2`.
    pub fn with_timeout(
        endpoints: Vec<String>,
        tor_proxy: &str,
        min_quorum: usize,
        timeout: Duration,
    ) -> Result<Self, XmrWatcherError> {
        let proxy_url = validate_tor_proxy(tor_proxy)?;
        let normalized = validate_onion_endpoints(endpoints, min_quorum)?;
        let http = build_http_client(Some(Proxy::all(&proxy_url)?), timeout)?;
        Ok(Self {
            http,
            endpoints: normalized,
            tor_proxy: proxy_url,
            min_quorum,
            quorum_grace: DEFAULT_QUORUM_GRACE,
        })
    }

    /// Test-only loopback constructor for mock HTTP daemon servers (`127.0.0.1` / `[::1]` only).
    /// # Errors
    /// Returns [`XmrWatcherError::InvalidConfig`] on non-loopback endpoints or invalid quorum size.
    #[cfg(any(test, feature = "test-loopback"))]
    pub fn new_loopback_for_test(
        endpoints: Vec<String>,
        min_quorum: usize,
        timeout: Duration,
    ) -> Result<Self, XmrWatcherError> {
        let normalized =
            crate::remote_quorum_loopback::validate_loopback_endpoints(endpoints, min_quorum)?;
        let http = build_http_client(None, timeout)?;
        Ok(Self {
            http,
            endpoints: normalized,
            tor_proxy: "loopback-test".to_owned(),
            min_quorum,
            quorum_grace: DEFAULT_QUORUM_GRACE,
        })
    }

    pub const fn min_quorum(&self) -> usize {
        self.min_quorum
    }
    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }
    pub fn tor_proxy(&self) -> &str {
        &self.tor_proxy
    }

    /// Concurrently query all remote daemons with early-quorum resolution + 500ms grace window.
    /// # Errors
    /// Returns [`XmrWatcherError`] on invalid hash, insufficient quorum, or conflicting responses.
    pub async fn verify_tx(&self, tx_hash: &str) -> Result<TxQuorumStatus, XmrWatcherError> {
        validate_tx_hash(tx_hash)?;
        let body = format!(r#"{{"txs_hashes":["{tx_hash}"],"decode_as_json":false}}"#);
        let mut join_set = JoinSet::new();
        for ep in &self.endpoints {
            let (client, url, req_body, hash) =
                (self.http.clone(), ep.clone(), body.clone(), tx_hash.to_owned());
            join_set.spawn(async move { query_daemon(client, url, req_body, hash).await });
        }
        let mut observations = Vec::with_capacity(self.endpoints.len());
        let mut grace: Option<Pin<Box<Sleep>>> = None;
        loop {
            if observations.len() + join_set.len() < self.min_quorum {
                break;
            }
            let next = match grace.as_mut() {
                Some(timer) => tokio::select! {
                    res = join_set.join_next() => res,
                    () = timer => break,
                },
                None => join_set.join_next().await,
            };
            let Some(joined) = next else { break };
            if let Ok(Some(obs)) = joined {
                if obs.double_spend_seen {
                    join_set.abort_all();
                    return Err(XmrWatcherError::QuorumDisagreement(
                        "double spend seen by daemon",
                    ));
                }
                observations.push(obs);
                if grace.is_none()
                    && !join_set.is_empty()
                    && compute_quorum_consensus(tx_hash, &observations, self.min_quorum).is_ok()
                {
                    grace = Some(Box::pin(tokio::time::sleep(self.quorum_grace)));
                }
            }
        }
        join_set.abort_all();
        compute_quorum_consensus(tx_hash, &observations, self.min_quorum)
    }
}
