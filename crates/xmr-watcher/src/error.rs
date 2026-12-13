//! Error types for view-only Monero watcher, JSON-RPC client, and `hot_float`.

use thiserror::Error;

/// Errors returned by `xmr-watcher` RPC, polling, webhook dispatch, sandbox, and `hot_float`.
#[derive(Debug, Error)]
pub enum XmrWatcherError {
    #[error("invalid xmr-watcher configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid watched subaddress registration: {0}")]
    InvalidWatch(&'static str),
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("monero-wallet-rpc returned non-success HTTP status {0}")]
    HttpStatus(u16),
    #[error("monero-wallet-rpc response exceeded {max_bytes} byte limit")]
    ResponseTooLarge { max_bytes: usize },
    #[error("HTTP Digest auth error: {0}")]
    DigestAuth(&'static str),
    #[error("monero-wallet-rpc error {code}: {message}")]
    JsonRpc { code: i64, message: String },
    #[error("monero-wallet-rpc response missing result object")]
    MissingResult,
    #[error(transparent)]
    Webhook(#[from] webhook_hmac::WebhookError),
    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error(transparent)]
    Sandbox(#[from] sandbox::SandboxError),
    #[error("runtime initialization error: {0}")]
    Runtime(#[from] std::io::Error),
    #[error("no unlocked hot-float subaddress satisfies requested amount")]
    NoAvailableHotFloat,
    #[error("hot-float slot reservation mismatch")]
    HotFloatMismatch,
    #[error("remote daemon quorum unavailable: {0}")]
    QuorumUnavailable(&'static str),
    #[error("remote daemon quorum disagreement: {0}")]
    QuorumDisagreement(&'static str),
    #[error("invalid Monero transaction hash: {0}")]
    InvalidTxHash(&'static str),
    #[error("worker detection rejected: {0}")]
    WorkerDetection(&'static str),
}
