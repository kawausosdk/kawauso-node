//! Types and fail-closed Tor v3 `.onion` / `socks5h://` validators for remote Monero daemons.

use std::{collections::HashSet, time::Duration};

use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::XmrWatcherError;

/// Minimum number of distinct `.onion` Monero daemons required for quorum.
pub const MIN_REMOTE_QUORUM: usize = 2;
/// Default per-daemon HTTP timeout over Tor.
pub const DEFAULT_QUORUM_TIMEOUT: Duration = Duration::from_secs(15);
/// Grace window after reaching quorum to collect other fast daemons before aborting slow peers.
pub const DEFAULT_QUORUM_GRACE: Duration = Duration::from_millis(500);
/// Maximum permitted `block_height` divergence across agreeing daemons (1-block tip skew).
pub const MAX_HEIGHT_SKEW_BLOCKS: u64 = 1;
const TOR_V3_ONION_STEM_LEN: usize = 56;

/// Consensus confirmation status of a Monero transaction across `>= 2` `.onion` daemons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxQuorumStatus {
    pub tx_hash: String,
    pub confirmations: u64,
    pub block_height: u64,
    pub in_pool: bool,
    pub quorum_size: usize,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct DaemonGetTxsResponse {
    pub(crate) status: String,
    pub(crate) txs: Vec<DaemonTxEntry>,
    pub(crate) top_block_height: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct DaemonTxEntry {
    pub(crate) tx_hash: String,
    pub(crate) block_height: u64,
    pub(crate) in_pool: bool,
    pub(crate) double_spend_seen: bool,
    pub(crate) confirmations: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DaemonTxObservation {
    pub(crate) confirmations: u64,
    pub(crate) block_height: u64,
    pub(crate) in_pool: bool,
    pub(crate) double_spend_seen: bool,
}

/// Validate a canonical 64-character lowercase hexadecimal Monero transaction hash.
/// # Errors
/// Returns [`XmrWatcherError::InvalidTxHash`] if length or characters are invalid.
pub fn validate_tx_hash(tx_hash: &str) -> Result<(), XmrWatcherError> {
    let ok = tx_hash.len() == 64
        && tx_hash.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    if !ok {
        return Err(XmrWatcherError::InvalidTxHash("tx_hash must be 64 lowercase hex chars"));
    }
    Ok(())
}

pub(crate) fn validate_tor_proxy(tor_proxy: &str) -> Result<String, XmrWatcherError> {
    let raw = tor_proxy.trim();
    if !raw.starts_with("socks5h://") {
        return Err(XmrWatcherError::InvalidConfig("tor_proxy must use socks5h:// scheme"));
    }
    let parsed =
        Url::parse(raw).map_err(|_| XmrWatcherError::InvalidConfig("invalid tor_proxy URL"))?;
    parsed
        .host_str()
        .ok_or(XmrWatcherError::InvalidConfig("tor_proxy missing host"))?;
    Ok(raw.to_owned())
}

pub(crate) fn validate_onion_endpoints(
    endpoints: Vec<String>,
    min_quorum: usize,
) -> Result<Vec<String>, XmrWatcherError> {
    if min_quorum < MIN_REMOTE_QUORUM || endpoints.len() < min_quorum {
        return Err(XmrWatcherError::InvalidConfig(
            "require min_quorum >= 2 and endpoints >= min_quorum",
        ));
    }
    let mut seen_hosts = HashSet::with_capacity(endpoints.len());
    let mut normalized = Vec::with_capacity(endpoints.len());
    for raw in endpoints {
        let trimmed = raw.trim();
        let host = parse_onion_host(trimmed)?;
        if !seen_hosts.insert(host) {
            return Err(XmrWatcherError::InvalidConfig("duplicate .onion daemon host rejected"));
        }
        normalized.push(normalize_get_txs_url(trimmed));
    }
    Ok(normalized)
}

fn parse_onion_host(raw: &str) -> Result<String, XmrWatcherError> {
    let url = Url::parse(raw).map_err(|_| XmrWatcherError::InvalidConfig("invalid daemon URL"))?;
    if url.scheme() != "http"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/" | "/get_transactions")
    {
        return Err(XmrWatcherError::InvalidConfig(
            "daemon URL must be plain http://*.onion with / or /get_transactions path",
        ));
    }
    let host = url
        .host_str()
        .ok_or(XmrWatcherError::InvalidConfig("daemon URL missing host"))?
        .to_ascii_lowercase();
    let Some(stem) = host.strip_suffix(".onion") else {
        return Err(XmrWatcherError::InvalidConfig("daemon host must end with .onion"));
    };
    if stem.len() != TOR_V3_ONION_STEM_LEN
        || !stem.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    {
        return Err(XmrWatcherError::InvalidConfig(
            "daemon host must be a valid 56-char Tor v3 .onion hostname",
        ));
    }
    Ok(host)
}

pub(crate) fn normalize_get_txs_url(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.ends_with("/get_transactions") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/get_transactions")
    }
}
