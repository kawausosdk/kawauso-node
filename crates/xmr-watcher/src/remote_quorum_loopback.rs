//! Test-only loopback endpoint validator (`127.0.0.1` / `[::1]` only) for `RemoteDaemonQuorum`.

use std::collections::HashSet;

use crate::XmrWatcherError;
use crate::remote_quorum_types::{MIN_REMOTE_QUORUM, normalize_get_txs_url};

pub(crate) fn validate_loopback_endpoints(
    endpoints: Vec<String>,
    min_quorum: usize,
) -> Result<Vec<String>, XmrWatcherError> {
    if min_quorum < MIN_REMOTE_QUORUM || endpoints.len() < min_quorum {
        return Err(XmrWatcherError::InvalidConfig(
            "require min_quorum >= 2 and endpoints >= min_quorum",
        ));
    }
    let mut seen = HashSet::with_capacity(endpoints.len());
    let mut normalized = Vec::with_capacity(endpoints.len());
    for raw in endpoints {
        let trimmed = raw.trim();
        let url = reqwest::Url::parse(trimmed)
            .map_err(|_| XmrWatcherError::InvalidConfig("invalid loopback URL"))?;
        let host = url.host_str().unwrap_or("");
        if url.scheme() != "http" || (host != "127.0.0.1" && host != "[::1]") {
            return Err(XmrWatcherError::InvalidConfig(
                "loopback test mode only allows http://127.0.0.1 or http://[::1]",
            ));
        }
        let key = format!("{host}:{}", url.port_or_known_default().unwrap_or(80));
        if !seen.insert(key) {
            return Err(XmrWatcherError::InvalidConfig("duplicate loopback daemon"));
        }
        normalized.push(normalize_get_txs_url(trimmed));
    }
    Ok(normalized)
}
