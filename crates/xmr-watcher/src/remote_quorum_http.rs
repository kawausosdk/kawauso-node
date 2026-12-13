//! HTTP client builder and single-daemon `get_transactions` query for `RemoteDaemonQuorum`.

use std::time::Duration;

use reqwest::{Client, Proxy, header::CONTENT_TYPE, redirect::Policy};

use crate::XmrWatcherError;
use crate::remote_quorum_consensus::extract_observation;
use crate::remote_quorum_types::{DaemonGetTxsResponse, DaemonTxObservation};
use crate::rpc_http::read_capped_body;

pub(crate) fn build_http_client(
    proxy: Option<Proxy>,
    timeout: Duration,
) -> Result<Client, XmrWatcherError> {
    let mut b = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(timeout.min(Duration::from_secs(8)))
        .timeout(timeout)
        .pool_max_idle_per_host(4)
        .pool_idle_timeout(Duration::from_secs(60))
        .tcp_nodelay(true);
    if let Some(p) = proxy {
        b = b.proxy(p);
    }
    Ok(b.build()?)
}

pub(crate) async fn query_daemon(
    http: Client,
    endpoint: String,
    req_body: String,
    tx_hash: String,
) -> Option<DaemonTxObservation> {
    let resp = http
        .post(&endpoint)
        .header(CONTENT_TYPE, "application/json")
        .body(req_body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_capped_body(resp).await.ok()?;
    let parsed: DaemonGetTxsResponse = serde_json::from_slice(&bytes).ok()?;
    extract_observation(&parsed, &tx_hash)
}
