//! RAM-only bounded `TtlStore` quorum aggregator for decentralized worker XMR payment detection.

use std::{sync::Arc, time::Duration};

use dashmap::mapref::entry::Entry;
use ttl_store::{SweeperHandle, TtlStore};

use crate::XmrWatcherError;
pub use crate::worker_detect_crypto::{
    detection_attestation_digest, sign_detection_attestation, verify_detection_attestation,
};
use crate::worker_detect_eval::evaluate_attestations;
use crate::worker_detect_guard::{TicketSlot, is_monotonic_upgrade, precheck_slot};
pub use crate::worker_detect_types::{
    DEFAULT_NETWORK_REALM, DetectionObservation, MAX_ASSIGNED_OPERATORS, MAX_WATCH_TICKET_TTL_SECS,
    MAX_WATCH_TICKETS, MIN_WORKER_QUORUM, SPENDABLE_CONFIRMATIONS, WatchTicket,
    WorkerDetectionAttestation, WorkerQuorumVerdict,
};

/// Strictly RAM-only worker watch-ticket quorum store (zero disk persistence, auto-zeroizing keys).
#[derive(Debug, Clone)]
pub struct WorkerDetectionQuorum {
    tickets: TtlStore<String, Arc<TicketSlot>>,
}

impl Default for WorkerDetectionQuorum {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerDetectionQuorum {
    /// Construct a bounded RAM-only quorum store capped at [`MAX_WATCH_TICKETS`] (`2_000`).
    pub fn new() -> Self {
        Self::with_max_tickets(MAX_WATCH_TICKETS)
    }

    /// Construct a bounded RAM-only quorum store with an explicit capacity ceiling.
    pub fn with_max_tickets(max_tickets: usize) -> Self {
        Self {
            tickets: TtlStore::with_max_entries(max_tickets.min(MAX_WATCH_TICKETS)),
        }
    }

    /// Register an ephemeral watch ticket in RAM for `ticket.ttl_secs`.
    ///
    /// # Errors
    /// Returns [`XmrWatcherError`] on invalid ticket, duplicate `ticket_id`, or store capacity full.
    pub fn register_ticket(&self, ticket: WatchTicket) -> Result<(), XmrWatcherError> {
        ticket.validate()?;
        let id = ticket.ticket_id.clone();
        let ttl = Duration::from_secs(ticket.ttl_secs);
        let slot = Arc::new(TicketSlot::new(ticket));
        if !self.tickets.insert_if_absent_with_ttl(id, slot, ttl) {
            return Err(XmrWatcherError::WorkerDetection(
                "watch ticket duplicate or RAM store full",
            ));
        }
        Ok(())
    }

    /// Verify and record one worker detection attestation, returning the updated quorum verdict.
    ///
    /// # Errors
    /// Rejects unknown tickets, mismatched metadata, duplicate pubkeys, bad signatures, or equivocation.
    pub fn submit_attestation(
        &self,
        att: WorkerDetectionAttestation,
    ) -> Result<WorkerQuorumVerdict, XmrWatcherError> {
        let slot = self.tickets.get_if_valid_ref(&att.ticket_id).ok_or(
            XmrWatcherError::WorkerDetection("unknown or expired watch ticket"),
        )?;
        precheck_slot(&slot, &att)?;
        verify_detection_attestation(&att)?;
        match slot.attestations.entry(att.operator_id.clone()) {
            Entry::Occupied(mut occ) => {
                if !is_monotonic_upgrade(occ.get(), &att) {
                    return Err(XmrWatcherError::WorkerDetection(
                        "conflicting or non-monotonic operator submission",
                    ));
                }
                *occ.get_mut() = att;
            }
            Entry::Vacant(vac) => {
                match slot.pubkey_owners.entry(att.worker_pubkey_ed25519) {
                    Entry::Occupied(pk_occ) if pk_occ.get() != &att.operator_id => {
                        return Err(XmrWatcherError::WorkerDetection(
                            "duplicate worker_pubkey_ed25519 across operators",
                        ));
                    }
                    Entry::Vacant(pk_vac) => {
                        pk_vac.insert(att.operator_id.clone());
                    }
                    Entry::Occupied(_) => {}
                }
                vac.insert(att);
            }
        }
        Ok(evaluate_attestations(&slot.ticket, &slot.attestations))
    }

    /// Inspect the current conservative quorum verdict for `ticket_id`.
    pub fn verdict(&self, ticket_id: &str) -> Option<WorkerQuorumVerdict> {
        self.tickets
            .get_if_valid_ref(ticket_id)
            .map(|slot| evaluate_attestations(&slot.ticket, &slot.attestations))
    }

    /// Immediately remove a ticket from RAM (dropping and zeroizing any attached view key).
    pub fn remove_ticket(&self, ticket_id: &str) -> bool {
        self.tickets.take_if_valid_ref(ticket_id).is_some()
    }

    /// Spawn a background sweeper purging expired tickets (actively zeroizing RAM view keys).
    pub fn spawn_sweeper(&self, interval: Duration) -> SweeperHandle {
        ttl_store::spawn_sweeper(self.tickets.clone(), interval)
    }

    pub fn purge_expired(&self) -> usize {
        self.tickets.purge_expired()
    }

    pub fn active_tickets(&self) -> usize {
        self.tickets.len()
    }
}
