//! Decentralized RAM-only XMR watch-ticket coordination for Tor community swarm workers.

use std::{sync::Arc, time::Duration};

use dashmap::DashMap;
pub use xmr_watcher::{
    DEFAULT_NETWORK_REALM, DEFAULT_QUORUM_GRACE, DetectionObservation, MAX_ASSIGNED_OPERATORS,
    MAX_WATCH_TICKETS, MIN_WORKER_QUORUM, PaymentStage, RemoteDaemonQuorum,
    SPENDABLE_CONFIRMATIONS, SweeperHandle, TxQuorumStatus, WatchTicket,
    WorkerDetectionAttestation, WorkerDetectionQuorum, WorkerQuorumVerdict,
    detection_attestation_digest, sign_detection_attestation, verify_detection_attestation,
};

use crate::RelayNodeError;
use crate::xmr_watch_attest::{pin_operator_bijection, wt_err};
pub use crate::xmr_watch_attest::{VerifiedOutputEvidence, attest_watch_ticket_via_quorum};

/// Hard RAM cap on pinned worker operator Ed25519 public keys.
pub const MAX_PINNED_OPERATORS: usize = 2_048;

/// RAM-only coordinator enforcing fail-closed 1-to-1 operator pubkey pinning and `>= 2` quorum.
#[derive(Debug, Clone)]
pub struct RelayWatchTicketCoordinator {
    quorum: WorkerDetectionQuorum,
    pinned_operators: Arc<DashMap<String, [u8; 32]>>,
    pinned_pubkeys: Arc<DashMap<[u8; 32], String>>,
    require_pinned_operators: bool,
}

impl Default for RelayWatchTicketCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayWatchTicketCoordinator {
    /// Construct a fail-closed RAM-only coordinator (`require_pinned_operators: true`).
    pub fn new() -> Self {
        Self::with_max_tickets(MAX_WATCH_TICKETS)
    }

    /// Construct a fail-closed RAM-only coordinator with an explicit watch-ticket ceiling.
    pub fn with_max_tickets(max_tickets: usize) -> Self {
        Self {
            quorum: WorkerDetectionQuorum::with_max_tickets(max_tickets),
            pinned_operators: Arc::new(DashMap::new()),
            pinned_pubkeys: Arc::new(DashMap::new()),
            require_pinned_operators: true,
        }
    }

    #[must_use]
    pub const fn with_require_pinned_operators(mut self, required: bool) -> Self {
        self.require_pinned_operators = required;
        self
    }

    /// Bind an `operator_id` 1-to-1 to its non-weak Ed25519 public key (capped at 2,048).
    /// # Errors
    /// Rejects empty/untrimmed IDs, invalid/weak Ed25519 keys, duplicate pubkeys, or full map.
    pub fn pin_operator_pubkey(
        &self,
        operator_id: impl Into<String>,
        pubkey_ed25519: [u8; 32],
    ) -> Result<(), RelayNodeError> {
        let id = operator_id.into();
        pin_operator_bijection(
            &self.pinned_operators,
            &self.pinned_pubkeys,
            MAX_PINNED_OPERATORS,
            &id,
            pubkey_ed25519,
        )
    }

    /// Register an ephemeral, auto-zeroizing [`WatchTicket`] in RAM (zero disk persistence).
    /// # Errors
    /// Returns [`RelayNodeError::WatchTicket`] on invalid ticket, duplicate ID, or full store.
    pub fn register_ticket(&self, ticket: WatchTicket) -> Result<(), RelayNodeError> {
        self.quorum
            .register_ticket(ticket)
            .map_err(|e| wt_err(&e.to_string()))
    }

    /// Verify and aggregate a worker detection attestation into the disjoint-operator quorum.
    /// # Errors
    /// Rejects unpinned/mismatched operator keys, bad signatures, duplicates, or unknown tickets.
    pub fn submit_attestation(
        &self,
        att: WorkerDetectionAttestation,
    ) -> Result<WorkerQuorumVerdict, RelayNodeError> {
        match self.pinned_operators.get(&att.operator_id) {
            Some(pk) if *pk != att.worker_pubkey_ed25519 => {
                return Err(wt_err("operator pubkey mismatch"));
            }
            None if self.require_pinned_operators => return Err(wt_err("unpinned operator_id")),
            _ => {}
        }
        self.quorum
            .submit_attestation(att)
            .map_err(|e| wt_err(&e.to_string()))
    }

    /// Spawn a background sweeper purging expired tickets (actively zeroizing RAM view keys).
    pub fn spawn_sweeper(&self, interval: Duration) -> SweeperHandle {
        self.quorum.spawn_sweeper(interval)
    }

    pub fn verdict(&self, ticket_id: &str) -> Option<WorkerQuorumVerdict> {
        self.quorum.verdict(ticket_id)
    }
    pub fn remove_ticket(&self, ticket_id: &str) -> bool {
        self.quorum.remove_ticket(ticket_id)
    }
    pub fn purge_expired(&self) -> usize {
        self.quorum.purge_expired()
    }
    pub fn active_tickets(&self) -> usize {
        self.quorum.active_tickets()
    }
}
