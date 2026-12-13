//! Error types for the uniform Tor-only blind community swarm node.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

/// Fail-closed errors returned by the Tor-only blind swarm worker.
#[derive(Debug, Error)]
pub enum RelayNodeError {
    /// No `socks5h://` Tor proxy was configured; clearnet fallback is forbidden.
    #[error("Tor socks5h:// proxy is required; clearnet fallback is forbidden")]
    MissingTorProxy,
    /// Configured proxy did not use the `socks5h://` remote-DNS scheme.
    #[error("invalid Tor proxy scheme `{0}`; expected socks5h://")]
    InvalidTorProxyScheme(String),
    /// Target URL failed validation (must be public https:// or valid Tor v3 http://*.onion).
    #[error("invalid relay target URL: {0}")]
    InvalidTargetUrl(String),
    /// Task payload was missing required fields.
    #[error("invalid relay task payload: {0}")]
    InvalidTaskPayload(&'static str),
    /// ERC-4337 / EIP-7702 `UserOperation` violated the zero-gas-float paymaster invariant.
    #[error("zero-gas-float violation: {0}")]
    ZeroGasFloatViolation(&'static str),
    /// ASP Merkle state chunk hash failed BLAKE3 content-addressed verification.
    #[error("ASP state chunk BLAKE3 hash mismatch")]
    ChunkHashMismatch,
    /// Requested ASP Merkle state chunk was not found in RAM or fallback.
    #[error("ASP state chunk not found")]
    ChunkNotFound,
    /// RAM ASP chunk store reached hard capacity limit.
    #[error("ASP state chunk store at capacity")]
    ChunkStoreFull,
    /// Attached NUT-12 blind work voucher or HOPR probabilistic ticket was invalid or replayed.
    #[error("work voucher or probabilistic ticket invalid or already spent")]
    VoucherOrTicketRejected,
    /// Route rate limit exceeded (protects against ML-DSA-65 CPU and relay flooding).
    #[error("rate limit exceeded")]
    RateLimited,
    /// Upstream Tor response exceeded maximum allowed body size (`1 MiB`).
    #[error("upstream response exceeded 1 MiB limit")]
    ResponseTooLarge,
    /// Fixed-size Sphinx onion packet unwrap or SURB reply error.
    #[error("Sphinx relay error: {0}")]
    Sphinx(String),
    /// Node live integrity attestation challenge or verification error.
    #[error("node integrity attestation failed: {0}")]
    AttestationFailed(&'static str),
    /// Decentralized XMR watch-ticket registration or detection quorum failure.
    #[error("XMR watch-ticket error: {0}")]
    WatchTicket(String),
    /// RAM watch-ticket store reached hard capacity limit.
    #[error("watch-ticket store at capacity")]
    WatchStoreFull,
    /// Node has no X-Wing decapsulation key configured for sealed watch tickets.
    #[error("watch decapsulation key unavailable")]
    WatchKeyUnavailable,
    /// Node has no pinned coordinator Ed25519 pubkey configured for watch endpoints.
    #[error("watch coordinator pubkey unconfigured")]
    WatchCoordinatorUnconfigured,
    /// Watch ticket request failed coordinator Ed25519 signature or freshness verification.
    #[error("watch coordinator authentication failed")]
    WatchUnauthorized,
    /// Active watch ticket with this `ticket_id` already exists (overwrites forbidden).
    #[error("duplicate active watch ticket_id")]
    WatchTicketDuplicate,
    /// HTTP client construction failure.
    #[error("failed to construct Tor HTTP client: {0}")]
    ClientBuild(String),
    /// Upstream HTTP transport error over Tor.
    #[error("Tor HTTP transport error: {0}")]
    UpstreamHttp(#[from] reqwest::Error),
    /// Upstream peer/RPC returned a non-2xx status code.
    #[error("upstream returned HTTP {status}: {body}")]
    UpstreamStatus { status: u16, body: String },
    /// Kernel sandbox enforcement failure.
    #[error("sandbox enforcement failed: {0}")]
    Sandbox(#[from] sandbox::SandboxError),
    /// Server socket bind/serve I/O error.
    #[error("relay server I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl RelayNodeError {
    pub(crate) fn to_http_response(&self) -> Response {
        let status = match self {
            Self::InvalidTargetUrl(_)
            | Self::InvalidTaskPayload(_)
            | Self::ZeroGasFloatViolation(_)
            | Self::ChunkHashMismatch
            | Self::Sphinx(_)
            | Self::AttestationFailed(_)
            | Self::WatchTicket(_) => StatusCode::BAD_REQUEST,
            Self::ChunkNotFound => StatusCode::NOT_FOUND,
            Self::WatchTicketDuplicate => StatusCode::CONFLICT,
            Self::VoucherOrTicketRejected | Self::WatchUnauthorized => StatusCode::UNAUTHORIZED,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::MissingTorProxy
            | Self::InvalidTorProxyScheme(_)
            | Self::ChunkStoreFull
            | Self::WatchStoreFull
            | Self::WatchKeyUnavailable
            | Self::WatchCoordinatorUnconfigured => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_GATEWAY,
        };
        (status, Json(json!({ "error": self.to_string() }))).into_response()
    }
}
