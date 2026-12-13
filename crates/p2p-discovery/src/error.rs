//! Errors for Tor-routed `GossipSub` peer discovery.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("invalid peer descriptor: {0}")]
    InvalidDescriptor(&'static str),
    #[error("node integrity verification failed: {0}")]
    IntegrityFailed(&'static str),
    #[error("stale or replayed peer epoch")]
    StaleEpoch,
    #[error("subaddress reuse rejected: `{0}`")]
    SubaddressReused(String),
    #[error("Tor socks5h:// proxy required for P2P gossip")]
    TorProxyRequired,
    #[error("gossip transport error: {0}")]
    Transport(String),
}
