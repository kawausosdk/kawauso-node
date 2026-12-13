//! Ephemeral RAM-only watch-ticket types and conservative quorum verdict structs.

use std::{collections::HashSet, fmt};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{PaymentStage, XmrWatcherError, remote_quorum_types::validate_tx_hash};

/// Default canonical network realm bound into v2 worker detection attestations.
pub const DEFAULT_NETWORK_REALM: &str = "kawauso-mainnet-v1";
/// Hard RAM cap on concurrent ephemeral watch tickets (`TtlStore`).
pub const MAX_WATCH_TICKETS: usize = 2_000;
/// Minimum disjoint worker `operator_id`s required to reach detection quorum.
pub const MIN_WORKER_QUORUM: usize = 2;
/// Maximum number of assigned operators per watch ticket.
pub const MAX_ASSIGNED_OPERATORS: usize = 32;
/// Standard Monero spendability depth (10 blocks).
pub const SPENDABLE_CONFIRMATIONS: u64 = 10;
/// Maximum allowed TTL for an ephemeral RAM-only watch ticket (24 hours).
pub const MAX_WATCH_TICKET_TTL_SECS: u64 = 86_400;

pub(crate) fn is_trimmed_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.trim() == s
}

/// Ephemeral, RAM-only worker watch ticket with auto-zeroizing optional view key.
/// Intentionally non-`Clone` so view keys are never accidentally duplicated in RAM.
pub struct WatchTicket {
    pub network_realm: String,
    pub ticket_id: String,
    pub subaddress: Option<String>,
    pub expected_tx_hash: Option<String>,
    pub view_key: Option<Zeroizing<String>>,
    pub expected_piconero: u64,
    pub min_confirmations: u64,
    pub ttl_secs: u64,
    pub assigned_operators: Vec<String>,
}

impl fmt::Debug for WatchTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchTicket")
            .field("network_realm", &self.network_realm)
            .field("ticket_id", &self.ticket_id)
            .field("subaddress", &self.subaddress.as_ref().map(|_| "<redacted>"))
            .field("expected_tx_hash", &self.expected_tx_hash)
            .field("view_key", &self.view_key.as_ref().map(|_| "<redacted>"))
            .field("expected_piconero", &self.expected_piconero)
            .field("min_confirmations", &self.min_confirmations)
            .field("ttl_secs", &self.ttl_secs)
            .field("assigned_operators", &self.assigned_operators)
            .finish()
    }
}

impl WatchTicket {
    /// Validate ticket invariants and enforce `2..=32` disjoint trimmed assigned operators.
    ///
    /// # Errors
    /// Returns [`XmrWatcherError::WorkerDetection`] or [`XmrWatcherError::InvalidTxHash`].
    pub fn validate(&self) -> Result<(), XmrWatcherError> {
        if !is_trimmed_token(&self.network_realm) {
            return Err(XmrWatcherError::WorkerDetection("invalid network_realm"));
        }
        if !is_trimmed_token(&self.ticket_id) {
            return Err(XmrWatcherError::WorkerDetection("invalid ticket_id"));
        }
        if let Some(ref sub) = self.subaddress
            && !is_trimmed_token(sub)
        {
            return Err(XmrWatcherError::WorkerDetection("invalid subaddress"));
        }
        if let Some(ref tx) = self.expected_tx_hash {
            validate_tx_hash(tx)?;
        } else if self.subaddress.is_none() || self.expected_piconero == 0 {
            return Err(XmrWatcherError::WorkerDetection(
                "subaddress or expected_tx_hash required",
            ));
        }
        if self.min_confirmations == 0 {
            return Err(XmrWatcherError::WorkerDetection(
                "min_confirmations must be > 0",
            ));
        }
        if self.ttl_secs == 0 || self.ttl_secs > MAX_WATCH_TICKET_TTL_SECS {
            return Err(XmrWatcherError::WorkerDetection("ttl_secs out of bounds"));
        }
        if self.assigned_operators.len() > MAX_ASSIGNED_OPERATORS {
            return Err(XmrWatcherError::WorkerDetection(
                "assigned_operators exceeds cap",
            ));
        }
        let mut ops = HashSet::with_capacity(self.assigned_operators.len());
        for op in &self.assigned_operators {
            if !is_trimmed_token(op) || !ops.insert(op.as_str()) {
                return Err(XmrWatcherError::WorkerDetection(
                    "duplicate, untrimmed, or empty operator_id",
                ));
            }
        }
        if ops.len() < MIN_WORKER_QUORUM {
            return Err(XmrWatcherError::WorkerDetection(
                "at least 2 disjoint operators required",
            ));
        }
        Ok(())
    }
}

/// On-chain Monero payment fields observed by a single worker prior to Ed25519 signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionObservation {
    pub subaddress: Option<String>,
    pub tx_hash: String,
    pub confirmations: u64,
    pub piconero: u64,
    pub block_height: u64,
    pub output_proof_commitment: [u8; 32],
}

/// Signed v2 payment-detection attestation emitted by one community swarm worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerDetectionAttestation {
    pub network_realm: String,
    pub ticket_id: String,
    pub operator_id: String,
    pub worker_pubkey_ed25519: [u8; 32],
    pub subaddress: Option<String>,
    pub tx_hash: String,
    pub confirmations: u64,
    pub piconero: u64,
    pub block_height: u64,
    pub output_proof_commitment: [u8; 32],
    pub signature_ed25519: Vec<u8>,
}

/// Conservative quorum verdict produced once `>= 2` disjoint operators attest a payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerQuorumVerdict {
    pub ticket_id: String,
    pub stage: PaymentStage,
    pub tx_hash: Option<String>,
    pub confirmations: u64,
    pub piconero: u64,
    pub block_height: u64,
    pub agreeing_operators: usize,
}
