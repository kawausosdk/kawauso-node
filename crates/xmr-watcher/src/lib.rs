//! View-only Monero (`monero-wallet-rpc`) watcher, HMAC webhook emitter, and Stream `hot_float`.

mod aggregate;
mod aggregate_types;
pub mod config;
mod digest_auth;
pub mod error;
pub mod hot_float;
mod hot_float_types;
mod md5;
pub mod poller;
mod poller_dispatch;
pub mod remote_quorum;
mod remote_quorum_consensus;
mod remote_quorum_http;
#[cfg(any(test, feature = "test-loopback"))]
mod remote_quorum_loopback;
mod remote_quorum_types;
pub mod rpc;
mod rpc_http;
mod rpc_types;
pub mod worker_detect;
mod worker_detect_crypto;
mod worker_detect_eval;
mod worker_detect_guard;
mod worker_detect_types;

pub use config::{MIN_WEBHOOK_SECRET_BYTES, WatcherConfig};
pub use error::XmrWatcherError;
pub use hot_float::{FloatSlot, HotFloatPool, MAX_SEEN_TXS};
pub use poller::XmrPoller;
pub use remote_quorum::{
    DEFAULT_QUORUM_GRACE, DEFAULT_QUORUM_TIMEOUT, MAX_HEIGHT_SKEW_BLOCKS, MIN_REMOTE_QUORUM,
    RemoteDaemonQuorum, TxQuorumStatus, validate_tx_hash,
};
pub use rpc::{
    CreatedAddress, DEFAULT_POLL_INTERVAL, GetTransfersResponse, MAX_RPC_RESPONSE_BYTES,
    MoneroWalletRpc, SubaddrIndex, TransferEntry,
};
pub use ttl_store::{DEFAULT_SWEEP_INTERVAL, SweeperHandle};
pub use worker_detect::{
    DEFAULT_NETWORK_REALM, DetectionObservation, MAX_ASSIGNED_OPERATORS, MAX_WATCH_TICKET_TTL_SECS,
    MAX_WATCH_TICKETS, MIN_WORKER_QUORUM, SPENDABLE_CONFIRMATIONS, WatchTicket,
    WorkerDetectionAttestation, WorkerDetectionQuorum, WorkerQuorumVerdict,
    detection_attestation_digest, sign_detection_attestation, verify_detection_attestation,
};

#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    serde::Serialize,
    serde::Deserialize,
)]
pub enum PaymentStage {
    #[default]
    None = 0,
    Detected = 1,
    Confirmed = 2,
    Spendable = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchedSubaddress {
    pub swap_id: String,
    pub subaddress_index: u32,
    pub expected_piconero: u64,
    pub target_url: String,
}

pub fn format_piconero_xmr(piconero: u64) -> String {
    let whole = piconero / 1_000_000_000_000;
    let frac = piconero % 1_000_000_000_000;
    format!("{whole}.{frac:012}")
}

/// Build an RFC 7616 `Authorization: Digest ...` header in response to `WWW-Authenticate`.
///
/// # Errors
/// Returns [`XmrWatcherError::DigestAuth`] on malformed or unsupported Digest challenges.
pub fn build_digest_header(
    www_authenticate: &str,
    username: &str,
    password: &str,
    method: &str,
    uri: &str,
) -> Result<String, XmrWatcherError> {
    digest_auth::build_digest_header(www_authenticate, username, password, method, uri)
}
