//! Fast O(1) pre-verification slot guards and monotonic upgrade checks for worker attestations.

use dashmap::DashMap;

use crate::XmrWatcherError;
use crate::worker_detect_types::{WatchTicket, WorkerDetectionAttestation};

#[derive(Debug)]
pub(crate) struct TicketSlot {
    pub(crate) ticket: WatchTicket,
    pub(crate) attestations: DashMap<String, WorkerDetectionAttestation>,
    pub(crate) pubkey_owners: DashMap<[u8; 32], String>,
}

impl TicketSlot {
    pub(crate) fn new(ticket: WatchTicket) -> Self {
        let cap = ticket.assigned_operators.len().max(2);
        Self {
            ticket,
            attestations: DashMap::with_capacity_and_shard_amount(cap, 2),
            pubkey_owners: DashMap::with_capacity_and_shard_amount(cap, 2),
        }
    }
}

pub(crate) fn is_monotonic_upgrade(
    old: &WorkerDetectionAttestation,
    new: &WorkerDetectionAttestation,
) -> bool {
    old.worker_pubkey_ed25519 == new.worker_pubkey_ed25519
        && old.tx_hash == new.tx_hash
        && old.piconero == new.piconero
        && old.output_proof_commitment == new.output_proof_commitment
        && new.confirmations > old.confirmations
        && new.block_height >= old.block_height
}

pub(crate) fn precheck_slot(
    slot: &TicketSlot,
    att: &WorkerDetectionAttestation,
) -> Result<(), XmrWatcherError> {
    if att.network_realm != slot.ticket.network_realm {
        return Err(XmrWatcherError::WorkerDetection("network_realm mismatch"));
    }
    if att.subaddress != slot.ticket.subaddress {
        return Err(XmrWatcherError::WorkerDetection("subaddress mismatch"));
    }
    if !slot
        .ticket
        .assigned_operators
        .iter()
        .any(|op| op == &att.operator_id)
    {
        return Err(XmrWatcherError::WorkerDetection(
            "operator_id not assigned to watch ticket",
        ));
    }
    if let Some(ref exp_tx) = slot.ticket.expected_tx_hash
        && exp_tx != &att.tx_hash
    {
        return Err(XmrWatcherError::WorkerDetection(
            "attested tx_hash does not match ticket",
        ));
    }
    if slot.ticket.expected_piconero > 0 && att.output_proof_commitment == [0_u8; 32] {
        return Err(XmrWatcherError::WorkerDetection(
            "missing output proof commitment for nonzero-amount ticket",
        ));
    }
    if slot
        .pubkey_owners
        .get(&att.worker_pubkey_ed25519)
        .is_some_and(|owner| owner.value() != &att.operator_id)
    {
        return Err(XmrWatcherError::WorkerDetection(
            "duplicate worker_pubkey_ed25519 across operators",
        ));
    }
    if slot
        .attestations
        .get(&att.operator_id)
        .is_some_and(|old| !is_monotonic_upgrade(old.value(), att))
    {
        return Err(XmrWatcherError::WorkerDetection(
            "conflicting or non-monotonic operator submission",
        ));
    }
    Ok(())
}
