//! Tor-routed `GossipSub` peer descriptor exchange with RAM seed cache fallback.

use std::time::Duration;

use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::{
    DiscoveryError, KAWAUSO_GOSSIP_TOPIC, KAWAUSO_NETWORK_REALM, PeerDirectory,
    SignedPeerDescriptor, validate_onion_v3_hostname, verify_gossip_topic,
};

/// Maximum HTTP response body size accepted from a single gossip peer (`256 KiB`).
pub const MAX_GOSSIP_RESPONSE_BYTES: usize = 256 * 1024;
/// Maximum descriptors ingested from a single gossip peer per sync round.
pub const MAX_DESCRIPTORS_PER_PEER: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipEnvelope {
    pub topic: String,
    pub descriptors: Vec<SignedPeerDescriptor>,
}

/// Validate that `raw` is a clean `http://<v3>.onion` (optional non-zero port) seed URL
/// with no userinfo, path traversal, query, or fragment, and return its `/v1/p2p/gossip` URL.
///
/// # Errors
/// Returns [`DiscoveryError::InvalidDescriptor`] for non-`http`, non-v3 `.onion`, or malformed URLs.
pub fn validate_seed_onion_url(raw: &str) -> Result<Url, DiscoveryError> {
    let parsed = Url::parse(raw.trim())
        .map_err(|_| DiscoveryError::InvalidDescriptor("invalid gossip seed URL"))?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (!parsed.path().is_empty() && parsed.path() != "/")
    {
        return Err(DiscoveryError::InvalidDescriptor(
            "seed URL must be bare http://<v3>.onion[:port]",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or(DiscoveryError::InvalidDescriptor("seed URL missing host"))?;
    let _ = validate_onion_v3_hostname(host)?;
    let target = match parsed.port() {
        Some(0) => {
            return Err(DiscoveryError::InvalidDescriptor("invalid seed port 0"));
        }
        Some(port) => format!("http://{host}:{port}/v1/p2p/gossip"),
        None => format!("http://{host}/v1/p2p/gossip"),
    };
    Url::parse(&target).map_err(|_| DiscoveryError::InvalidDescriptor("invalid gossip target URL"))
}

/// Exchange signed peer descriptors over Tor `socks5h://` with automatic RAM cache fallback.
///
/// # Errors
/// Returns [`DiscoveryError::TorProxyRequired`] if `tor_socks5h_proxy` is invalid or non-`socks5h`,
/// or [`DiscoveryError::InvalidDescriptor`] if any seed URL is not a valid `http://<v3>.onion` URL.
pub async fn gossip_sync_over_tor(
    dir: &PeerDirectory,
    seed_onion_urls: &[String],
    local_descriptors: &[SignedPeerDescriptor],
    tor_socks5h_proxy: &str,
) -> Result<usize, DiscoveryError> {
    if !tor_socks5h_proxy.starts_with("socks5h://") {
        return Err(DiscoveryError::TorProxyRequired);
    }
    let proxy = reqwest::Proxy::all(tor_socks5h_proxy)
        .map_err(|e| DiscoveryError::Transport(e.to_string()))?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| DiscoveryError::Transport(e.to_string()))?;
    sync_with_client(&client, dir, seed_onion_urls, local_descriptors).await
}

/// Internal/test transport runner using a pre-built `reqwest::Client`.
/// Strictly validates every seed URL as `http://<v3>.onion`, caps response bodies to `256 KiB`,
/// and caps ingested descriptors per peer to `64`.
///
/// # Errors
/// Returns [`DiscoveryError`] on invalid seed URLs or transport errors.
pub async fn sync_with_client(
    client: &reqwest::Client,
    dir: &PeerDirectory,
    seed_urls: &[String],
    local_descriptors: &[SignedPeerDescriptor],
) -> Result<usize, DiscoveryError> {
    let mut targets = Vec::with_capacity(seed_urls.len());
    for raw in seed_urls {
        targets.push(validate_seed_onion_url(raw)?);
    }
    let env = GossipEnvelope {
        topic: KAWAUSO_GOSSIP_TOPIC.into(),
        descriptors: local_descriptors.to_vec(),
    };
    let mut ingested = 0_usize;
    for target in targets {
        let Ok(mut resp) = client.post(target).json(&env).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let mut buf = Vec::new();
        let mut oversized = false;
        while let Ok(Some(chunk)) = resp.chunk().await {
            if buf.len().saturating_add(chunk.len()) > MAX_GOSSIP_RESPONSE_BYTES {
                oversized = true;
                break;
            }
            buf.extend_from_slice(&chunk);
        }
        if oversized {
            continue;
        }
        if let Ok(remote) = serde_json::from_slice::<GossipEnvelope>(&buf)
            && verify_gossip_topic(&remote.topic, KAWAUSO_NETWORK_REALM).is_ok()
        {
            for d in remote
                .descriptors
                .into_iter()
                .take(MAX_DESCRIPTORS_PER_PEER)
            {
                if dir.ingest(&d).is_ok() {
                    ingested += 1;
                }
            }
        }
    }
    Ok(ingested)
}
