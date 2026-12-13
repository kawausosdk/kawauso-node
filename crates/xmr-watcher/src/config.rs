//! Fail-closed runtime configuration parsing for `xmr-watcher` with `ZeroizeOnDrop`.

use std::{env, fmt, time::Duration};

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{DEFAULT_POLL_INTERVAL, XmrWatcherError};

/// Minimum required length (in bytes) for `KAWAUSO_WEBHOOK_SECRET`.
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 32;
/// Default local `monero-wallet-rpc` URL.
pub const DEFAULT_RPC_URL: &str = "http://127.0.0.1:18083";
/// Default outbound webhook TCP port allowed by Landlock.
pub const DEFAULT_WEBHOOK_PORT: u16 = 443;

/// Validated runtime configuration for the `xmr-watcher` daemon (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WatcherConfig {
    #[zeroize(skip)]
    pub rpc_url: String,
    #[zeroize(skip)]
    pub rpc_port: u16,
    #[zeroize(skip)]
    pub webhook_port: u16,
    pub webhook_secret: Vec<u8>,
    pub rpc_user: Option<String>,
    pub rpc_pass: Option<String>,
    #[zeroize(skip)]
    pub account_index: u32,
    #[zeroize(skip)]
    pub poll_interval: Duration,
}

impl fmt::Debug for WatcherConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatcherConfig")
            .field("rpc_endpoint", &self.sanitized_rpc_endpoint())
            .field("rpc_port", &self.rpc_port)
            .field("webhook_port", &self.webhook_port)
            .field("webhook_secret", &"<redacted>")
            .field("rpc_user", &self.rpc_user.as_ref().map(|_| "<redacted>"))
            .field("rpc_pass", &self.rpc_pass.as_ref().map(|_| "<redacted>"))
            .field("account_index", &self.account_index)
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

impl WatcherConfig {
    /// Return sanitized `host:port` for logging (never path, query, or userinfo).
    #[must_use]
    pub fn sanitized_rpc_endpoint(&self) -> String {
        let host = reqwest::Url::parse(&self.rpc_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "<invalid>".to_owned());
        format!("{host}:{}", self.rpc_port)
    }

    /// Parse and validate configuration from process environment variables.
    ///
    /// # Errors
    /// Fails closed if `KAWAUSO_WEBHOOK_SECRET` is missing/short or RPC URL/auth is invalid.
    pub fn from_env() -> Result<Self, XmrWatcherError> {
        Self::from_lookup(|k| env::var(k).ok())
    }

    /// Parse and validate configuration using a custom lookup closure (for deterministic testing).
    ///
    /// # Errors
    /// Returns [`XmrWatcherError::InvalidConfig`] on missing/short secrets or invalid ports/auth.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, XmrWatcherError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let secret_str = lookup("KAWAUSO_WEBHOOK_SECRET").ok_or(XmrWatcherError::InvalidConfig(
            "KAWAUSO_WEBHOOK_SECRET must be set",
        ))?;
        if secret_str.len() < MIN_WEBHOOK_SECRET_BYTES {
            return Err(XmrWatcherError::InvalidConfig(
                "KAWAUSO_WEBHOOK_SECRET must be at least 32 bytes",
            ));
        }
        let rpc_url = lookup("MONERO_WALLET_RPC_URL")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_RPC_URL.to_owned());
        let parsed_rpc = reqwest::Url::parse(&rpc_url)
            .map_err(|_| XmrWatcherError::InvalidConfig("MONERO_WALLET_RPC_URL is invalid"))?;
        if !parsed_rpc.username().is_empty() || parsed_rpc.password().is_some() {
            return Err(XmrWatcherError::InvalidConfig(
                "MONERO_WALLET_RPC_URL must not contain embedded userinfo; use MONERO_RPC_USER/PASS",
            ));
        }
        let rpc_port = parsed_rpc
            .port_or_known_default()
            .filter(|&p| p > 0)
            .ok_or(XmrWatcherError::InvalidConfig(
                "MONERO_WALLET_RPC_URL missing valid TCP port",
            ))?;
        let webhook_port = match lookup("XMR_WEBHOOK_PORT") {
            Some(v) if !v.trim().is_empty() => {
                v.trim().parse::<u16>().ok().filter(|&p| p > 0).ok_or(
                    XmrWatcherError::InvalidConfig(
                        "XMR_WEBHOOK_PORT must be a valid non-zero port",
                    ),
                )?
            }
            _ => DEFAULT_WEBHOOK_PORT,
        };
        let rpc_user = lookup("MONERO_RPC_USER").filter(|v| !v.trim().is_empty());
        let rpc_pass = lookup("MONERO_RPC_PASS");
        if rpc_user.is_none() && rpc_pass.as_ref().is_some_and(|p| !p.is_empty()) {
            return Err(XmrWatcherError::InvalidConfig(
                "MONERO_RPC_PASS set without MONERO_RPC_USER",
            ));
        }
        let account_index = lookup("XMR_ACCOUNT_INDEX")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let poll_interval = lookup("XMR_POLL_INTERVAL_SECS")
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&secs| secs > 0)
            .map_or(DEFAULT_POLL_INTERVAL, Duration::from_secs);
        Ok(Self {
            rpc_url,
            rpc_port,
            webhook_port,
            webhook_secret: secret_str.into_bytes(),
            rpc_user,
            rpc_pass,
            account_index,
            poll_interval,
        })
    }
}
