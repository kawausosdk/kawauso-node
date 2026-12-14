//! Tor-only blind single-hop worker executing ephemeral Deep Pool tasks.

use std::time::Duration;

use reqwest::{Client, Proxy, Url, redirect::Policy};

use crate::{
    RelayTask, RelayTaskOutcome, error::RelayNodeError, executor,
    url_guard::validate_tor_target_url,
};

/// Default per-hop timeout for Tor circuit operations.
pub const DEFAULT_TOR_TASK_TIMEOUT: Duration = Duration::from_secs(12);

/// Validated `socks5h://` Tor proxy URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorProxyUrl(String);

impl TorProxyUrl {
    /// Enforce that a non-empty `socks5h://` proxy URL is provided.
    ///
    /// # Errors
    /// Returns `RelayNodeError` if missing or not `socks5h://`.
    pub fn require(maybe_proxy: Option<&str>) -> Result<Self, RelayNodeError> {
        let raw = maybe_proxy
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(RelayNodeError::MissingTorProxy)?;
        if !raw.starts_with("socks5h://") {
            return Err(RelayNodeError::InvalidTorProxyScheme(raw.to_owned()));
        }
        let parsed = Url::parse(raw)
            .map_err(|e| RelayNodeError::InvalidTorProxyScheme(format!("{raw}: {e}")))?;
        if parsed.host_str().is_none() {
            return Err(RelayNodeError::InvalidTorProxyScheme(raw.to_owned()));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Resolve a `socks5h://` proxy from `TOR_SOCKS5_PROXY`, falling back to the first validated
    /// entry in comma-separated `TOR_SOCKS5_PROXIES` (validating all entries fail-closed).
    ///
    /// # Errors
    /// Fails closed if neither source yields a valid `socks5h://` URL or any entry is invalid.
    pub fn resolve_from_sources(
        single: Option<&str>,
        proxies: Option<&str>,
    ) -> Result<Self, RelayNodeError> {
        if let Some(raw) = single.map(str::trim).filter(|s| !s.is_empty()) {
            return Self::require(Some(raw));
        }
        let Some(list) = proxies.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(RelayNodeError::MissingTorProxy);
        };
        let mut first: Option<Self> = None;
        for entry in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let valid = Self::require(Some(entry))?;
            if first.is_none() {
                first = Some(valid);
            }
        }
        first.ok_or(RelayNodeError::MissingTorProxy)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Fail-closed Tor-only blind swarm worker (zero custody, zero disk persistence).
#[derive(Debug, Clone)]
pub struct TorWorker {
    client: Client,
    proxy: TorProxyUrl,
    allow_loopback_http: bool,
}

impl TorWorker {
    /// Construct a `TorWorker` bound strictly to a `socks5h://` proxy with redirects disabled
    /// and system proxy env vars ignored (`.no_proxy()`).
    ///
    /// # Errors
    /// Fails closed if `tor_socks5_proxy` is missing or not `socks5h://`.
    pub fn new(tor_socks5_proxy: Option<&str>, timeout: Duration) -> Result<Self, RelayNodeError> {
        let proxy = TorProxyUrl::require(tor_socks5_proxy)?;
        let req_proxy =
            Proxy::all(proxy.as_str()).map_err(|e| RelayNodeError::ClientBuild(e.to_string()))?;
        let tls_cfg = tls::build_outbound_client_config()
            .map_err(|e| RelayNodeError::ClientBuild(e.to_string()))?;
        let client = Client::builder()
            .no_proxy()
            .proxy(req_proxy)
            .tls_backend_preconfigured(tls_cfg)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .tcp_nodelay(true)
            .tcp_keepalive(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(60))
            .timeout(timeout)
            .build()
            .map_err(|e| RelayNodeError::ClientBuild(e.to_string()))?;
        Ok(Self { client, proxy, allow_loopback_http: false })
    }

    /// Construct a `TorWorker` from `TOR_SOCKS5_PROXY` (fallback: first validated entry in
    /// `TOR_SOCKS5_PROXIES`).
    ///
    /// # Errors
    /// Fails closed if neither env var provides a valid `socks5h://` proxy URL.
    pub fn from_env() -> Result<Self, RelayNodeError> {
        let single = std::env::var("TOR_SOCKS5_PROXY").ok();
        let multi = std::env::var("TOR_SOCKS5_PROXIES").ok();
        let proxy = TorProxyUrl::resolve_from_sources(single.as_deref(), multi.as_deref())?;
        Self::new(Some(proxy.as_str()), DEFAULT_TOR_TASK_TIMEOUT)
    }

    #[doc(hidden)]
    #[must_use]
    pub const fn with_loopback_test_mode(mut self, enabled: bool) -> Self {
        self.allow_loopback_http = enabled;
        self
    }

    pub fn proxy_url(&self) -> &str {
        self.proxy.as_str()
    }

    pub(crate) const fn client(&self) -> &Client {
        &self.client
    }

    /// Validate that a target URL is a public `https://` or Tor v3 `http://*.onion` URL.
    ///
    /// # Errors
    /// Returns `RelayNodeError::InvalidTargetUrl` for disallowed schemes, hosts, or private IPs.
    pub fn validate_target_url(&self, raw: &str) -> Result<Url, RelayNodeError> {
        validate_tor_target_url(raw, self.allow_loopback_http)
    }

    /// Execute one isolated single-hop blind Deep Pool task exclusively via Tor.
    ///
    /// # Errors
    /// Returns `RelayNodeError` if target URL is invalid or upstream Tor request fails.
    pub async fn execute(&self, task: RelayTask) -> Result<RelayTaskOutcome, RelayNodeError> {
        executor::execute_task(self, task).await
    }
}
