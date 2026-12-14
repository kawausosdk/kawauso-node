//! Uniform all-role Tor-only blind community swarm worker (`kawauso-verify` boundary).

pub mod announce;
pub mod attestation;
mod attestation_digest;
mod attestation_handler;
pub mod attestation_verify;
mod chunk_exec;
mod chunk_lru;
pub mod chunk_store;
pub mod cli;
pub mod config;
mod credit_types;
pub mod error;
pub mod executor;
mod middleware;
pub mod rate_limit;
pub mod routes;
mod routes_aux;
mod routes_watch;
pub mod server;
mod sphinx_hop;
pub mod state;
mod state_credit;
mod state_sweeper;
pub mod tamagotchi_art;
pub mod tamagotchi_render;
pub mod tamagotchi_tui;
pub mod telemetry;
pub mod tor_worker;
mod url_guard;
pub mod userop;
pub mod voucher_sync;
pub mod watch_auth;
pub mod watch_scanner;
pub mod watch_scanner_evm;
pub mod watch_scanner_post;
mod watch_scanner_reorg;
pub mod watch_scanner_xmr;
mod watch_scanner_xmr_parse;
mod watch_scanner_xmr_rpc;
pub mod watch_store;
mod watch_store_open;
mod xmr_watch_attest;
pub mod xmr_watch_ticket;

use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use announce::{AnnounceConfig, WORKER_ANNOUNCE_INTERVAL, spawn_worker_announcer};
pub use attestation::{AttestationQuery, NodeAttestationIdentity};
pub use attestation_verify::{
    NodeAttestationResponse, attestation_signing_digest, attestation_signing_digest_for_realm,
    current_binary_sha256, verify_node_attestation_for_realm_with_verifier,
    verify_node_attestation_response, verify_node_attestation_response_for_realm,
    verify_node_attestation_with_verifier,
};
pub use chunk_store::{
    ASP_CHUNK_TTL, AspChunkStore, AspStateChunk, MAX_ASP_CHUNK_BYTES, MAX_ASP_CHUNKS,
};
pub use cli::{NodeCliOptions, cli_help_text, parse_cli_args};
pub use config::{RelayRuntimeConfig, hydrate_state_from_env, parse_tor_socks_port};
pub use error::RelayNodeError;
pub use executor::MAX_UPSTREAM_RESPONSE_BYTES;
pub use middleware::{MAX_CONCURRENT_REQUESTS, REQUEST_HANDLER_TIMEOUT};
pub use rate_limit::{RelayRateLimiter, RouteBucket};
pub use routes::{
    AspChunkSubmission, MAX_RELAY_BODY_BYTES, RelayTaskSubmission, relay_router_with_state,
};
pub use server::{HEADER_READ_TIMEOUT, HardenedListener, MAX_CONCURRENT_CONNECTIONS};
pub use state::{
    RedeemedCreditSummary, RelayNodeState, WorkCredit, bind_voucher_secret_to_transcript,
    credit_transcript_digest,
};
pub use tamagotchi_tui::{
    TamagotchiViewConfig, format_uptime, format_usd_est, format_xmr_compact,
    render_tamagotchi_frame, run_demo_tui, should_enable_tui, spawn_tamagotchi_loop,
};
pub use telemetry::{NodeTelemetry, PetMood, TelemetrySnapshot};
pub use tor_worker::{DEFAULT_TOR_TASK_TIMEOUT, TorProxyUrl, TorWorker};
pub use userop::validate_paymaster_funded_user_op;
pub use watch_auth::{
    HEADER_WATCH_SIG, HEADER_WATCH_TS, MAX_WATCH_AUTH_SKEW_SECS, verify_coordinator_request,
    watch_coord_digest,
};
pub use watch_scanner::{WatchScannerConfig, resolve_scanner_coordinator_url, spawn_watch_scanner};
pub use watch_scanner_post::{DetectedPayment, build_signed_detection_attestation};
pub use watch_store::{ActiveWatch, RelayWatchStore, WATCH_TICKET_AAD};
pub use xmr_watch_ticket::{
    DEFAULT_NETWORK_REALM, DEFAULT_QUORUM_GRACE, DetectionObservation, MAX_ASSIGNED_OPERATORS,
    MAX_PINNED_OPERATORS, MAX_WATCH_TICKETS, MIN_WORKER_QUORUM, PaymentStage,
    RelayWatchTicketCoordinator, RemoteDaemonQuorum, SPENDABLE_CONFIRMATIONS, SweeperHandle,
    TxQuorumStatus, VerifiedOutputEvidence, WatchTicket, WorkerDetectionAttestation,
    WorkerDetectionQuorum, WorkerQuorumVerdict, attest_watch_ticket_via_quorum,
    detection_attestation_digest, sign_detection_attestation, verify_detection_attestation,
};

/// Isolated single-hop task executed blindly by any uniform community node (zero custody/disk).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RelayTask {
    /// Forward a blind quote payload over a Tor circuit.
    BlindQuoteForward {
        target_url: String,
        quote_request_json: Value,
    },
    /// Read an on-chain/ASP Merkle root over a Tor read circuit.
    AspMerkleRootRead {
        rpc_url: String,
        pool_address: String,
        block_tag: Option<String>,
    },
    /// Fetch a `BitTorrent`/IPFS-style content-addressed ASP Merkle state chunk verified by BLAKE3.
    AspStateChunkFetch {
        tree_root: String,
        chunk_index: u32,
        expected_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback_rpc_url: Option<String>,
    },
    /// Relay a pre-built ZK proof / paymaster-funded ERC-4337 or EIP-7702 `UserOp` over Tor.
    ZkProofUserOpRelay {
        bundler_url: String,
        entry_point: String,
        user_op_json: Value,
    },
    /// Peel and forward/execute one hop of a fixed-size (`8192`-byte) PQ Sphinx onion packet.
    SphinxRelay { packet_hex: String },
}

/// Result returned by a single-hop blind relay task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTaskOutcome {
    pub task_kind: String,
    pub status_code: u16,
    pub payload: Value,
    pub via_tor: bool,
}

/// Build the stateless Tor-only uniform community swarm HTTP router from a [`TorWorker`].
///
/// # Errors
/// Returns [`RelayNodeError::AttestationFailed`] on ephemeral identity or binary hash failure.
pub fn relay_router(worker: TorWorker) -> Result<Router, RelayNodeError> {
    Ok(relay_router_with_state(RelayNodeState::new(worker)?))
}
