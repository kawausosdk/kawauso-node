//! View-only `monero-wallet-rpc` JSON-RPC 2.0 client (`create_address`, `get_transfers`).

use std::{fmt, time::Duration};

use reqwest::{Client, redirect::Policy};
use serde_json::{Value, json};

use crate::XmrWatcherError;
pub use crate::rpc_http::MAX_RPC_RESPONSE_BYTES;
use crate::rpc_http::{RpcBasicAuth, post_json_rpc};
use crate::rpc_types::JsonRpcEnvelope;
pub use crate::rpc_types::{
    CreatedAddress, DEFAULT_POLL_INTERVAL, GetTransfersResponse, SubaddrIndex, TransferEntry,
};

/// Async client for a view-only `monero-wallet-rpc` daemon (never holds spend keys).
#[derive(Clone)]
pub struct MoneroWalletRpc {
    http: Client,
    endpoint: String,
    request_uri: String,
    auth: Option<RpcBasicAuth>,
}

impl fmt::Debug for MoneroWalletRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MoneroWalletRpc")
            .field("endpoint", &self.endpoint)
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl MoneroWalletRpc {
    /// # Errors
    /// Returns [`XmrWatcherError`] on invalid URL, TLS config, or `reqwest` build failure.
    pub fn new(base_url: impl Into<String>, timeout: Duration) -> Result<Self, XmrWatcherError> {
        let base = base_url.into();
        if base.trim().is_empty() {
            return Err(XmrWatcherError::InvalidConfig("rpc_url must not be empty"));
        }
        let tls_cfg = tls::build_outbound_client_config()
            .map_err(|_| XmrWatcherError::InvalidConfig("outbound PQ TLS config failed"))?;
        let http = Client::builder()
            .timeout(timeout)
            .redirect(Policy::none())
            .no_proxy()
            .tls_backend_preconfigured(tls_cfg)
            .build()?;
        let trimmed = base.trim_end_matches('/');
        let endpoint = if trimmed.ends_with("/json_rpc") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}/json_rpc")
        };
        let parsed = reqwest::Url::parse(&endpoint)
            .map_err(|_| XmrWatcherError::InvalidConfig("MONERO_WALLET_RPC_URL is invalid"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(XmrWatcherError::InvalidConfig(
                "MONERO_WALLET_RPC_URL must not contain embedded userinfo",
            ));
        }
        let request_uri = parsed.path().to_owned();
        Ok(Self {
            http,
            endpoint,
            request_uri,
            auth: None,
        })
    }

    /// Configure optional HTTP Basic / RFC 7616 Digest authentication (`MONERO_RPC_USER` / `PASS`).
    ///
    /// # Errors
    /// Returns [`XmrWatcherError::InvalidConfig`] if `username` is empty.
    pub fn with_basic_auth(
        mut self,
        username: impl Into<String>,
        password: Option<String>,
    ) -> Result<Self, XmrWatcherError> {
        let user = username.into();
        if user.trim().is_empty() {
            return Err(XmrWatcherError::InvalidConfig(
                "MONERO_RPC_USER must not be empty",
            ));
        }
        self.auth = Some(RpcBasicAuth {
            username: user,
            password,
        });
        Ok(self)
    }

    /// Derive a fresh subaddress via `create_address` on the view-only wallet.
    /// # Errors
    /// Returns [`XmrWatcherError`] on RPC or HTTP failure.
    pub async fn create_address(
        &self,
        account_index: u32,
        label: Option<&str>,
    ) -> Result<CreatedAddress, XmrWatcherError> {
        let mut params = json!({ "account_index": account_index });
        if let (Some(map), Some(lbl)) = (params.as_object_mut(), label) {
            map.insert("label".into(), json!(lbl));
        }
        self.call("create_address", params).await
    }

    /// Query incoming confirmed and mempool (`pool`) transfers via `get_transfers`.
    /// # Errors
    /// Returns [`XmrWatcherError`] on RPC or HTTP failure.
    pub async fn get_transfers(
        &self,
        account_index: u32,
        subaddr_indices: &[u32],
    ) -> Result<GetTransfersResponse, XmrWatcherError> {
        let params = json!({
            "in": true, "pool": true, "pending": false,
            "account_index": account_index, "subaddr_indices": subaddr_indices,
        });
        self.call("get_transfers", params).await
    }

    async fn call<R: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<R, XmrWatcherError> {
        let body = json!({ "jsonrpc": "2.0", "id": "0", "method": method, "params": params });
        let bytes = post_json_rpc(
            &self.http,
            &self.endpoint,
            &self.request_uri,
            self.auth.as_ref(),
            &body,
        )
        .await?;
        let env: JsonRpcEnvelope<R> = serde_json::from_slice(&bytes)?;
        if let Some(err) = env.error {
            return Err(XmrWatcherError::JsonRpc {
                code: err.code,
                message: err.message,
            });
        }
        env.result.ok_or(XmrWatcherError::MissingResult)
    }
}
