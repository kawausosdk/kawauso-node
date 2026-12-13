//! Typed output-proof evidence and stateless `.onion` quorum attestation builder.

use dashmap::{DashMap, mapref::entry::Entry};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use xmr_watcher::{
    DetectionObservation, RemoteDaemonQuorum, WatchTicket, WorkerDetectionAttestation,
    sign_detection_attestation,
};

use crate::RelayNodeError;

pub(crate) fn wt_err(msg: &str) -> RelayNodeError {
    RelayNodeError::WatchTicket(msg.to_owned())
}

pub(crate) fn pin_operator_bijection(
    pinned_operators: &DashMap<String, [u8; 32]>,
    pinned_pubkeys: &DashMap<[u8; 32], String>,
    max_pinned: usize,
    id: &str,
    pubkey_ed25519: [u8; 32],
) -> Result<(), RelayNodeError> {
    if id.is_empty() || id.len() > 128 || id.trim() != id {
        return Err(wt_err("invalid or untrimmed operator_id"));
    }
    let vk = VerifyingKey::from_bytes(&pubkey_ed25519)
        .map_err(|_| wt_err("invalid operator Ed25519 pubkey"))?;
    if vk.is_weak() {
        return Err(wt_err("weak operator Ed25519 pubkey rejected"));
    }
    if !pinned_operators.contains_key(id) && pinned_operators.len() >= max_pinned {
        return Err(wt_err("pinned_operators capacity reached"));
    }
    let claim = |pk: [u8; 32], owner: &str| match pinned_pubkeys.entry(pk) {
        Entry::Occupied(occ) if occ.get() != owner => {
            Err(wt_err("Ed25519 pubkey already pinned to another operator"))
        }
        Entry::Vacant(vac) => {
            vac.insert(owner.to_owned());
            Ok(())
        }
        Entry::Occupied(_) => Ok(()),
    };
    match pinned_operators.entry(id.to_owned()) {
        Entry::Occupied(mut op_occ) => {
            let old_pk = *op_occ.get();
            if old_pk != pubkey_ed25519 {
                claim(pubkey_ed25519, id)?;
                let _ = pinned_pubkeys.remove(&old_pk);
                *op_occ.get_mut() = pubkey_ed25519;
            }
        }
        Entry::Vacant(op_vac) => {
            claim(pubkey_ed25519, id)?;
            op_vac.insert(pubkey_ed25519);
        }
    }
    Ok(())
}

/// Cryptographically verified Monero output evidence bound to a watch ticket.
///
/// For nonzero-amount tickets (`ticket.expected_piconero > 0`), `proof_commitment` MUST be
/// non-zero (e.g., BLAKE3 commitment over the verified Monero output proof / view-key check)
/// and `subaddress` MUST match `ticket.subaddress`. For confirmation-only swap tracking
/// (`ticket.expected_piconero == 0`), `verified_piconero = 0` and `[0u8; 32]` are permitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedOutputEvidence {
    pub tx_hash: String,
    pub subaddress: Option<String>,
    pub verified_piconero: u64,
    pub proof_commitment: [u8; 32],
}

/// Stateless worker routine: verify `evidence` via `.onion` daemon quorum and sign a v2 attestation.
///
/// # Errors
/// Fails closed if the ticket is invalid, operator is unassigned, output evidence is unverified
/// or mismatched, or `.onion` daemon quorum fails.
pub async fn attest_watch_ticket_via_quorum(
    ticket: &WatchTicket,
    remote_quorum: &RemoteDaemonQuorum,
    operator_id: &str,
    signing_key: &SigningKey,
    evidence: VerifiedOutputEvidence,
) -> Result<WorkerDetectionAttestation, RelayNodeError> {
    ticket.validate().map_err(|e| wt_err(&e.to_string()))?;
    if !ticket.assigned_operators.iter().any(|op| op == operator_id) {
        return Err(wt_err("unassigned operator_id"));
    }
    if ticket
        .expected_tx_hash
        .as_deref()
        .is_some_and(|exp| exp != evidence.tx_hash)
    {
        return Err(wt_err("tx_hash mismatch"));
    }
    if evidence.subaddress != ticket.subaddress {
        return Err(wt_err("subaddress mismatch"));
    }
    if ticket.expected_piconero > 0 {
        if evidence.verified_piconero == 0 {
            return Err(wt_err("verified_piconero must be > 0 for nonzero-amount ticket"));
        }
        if evidence.proof_commitment == [0_u8; 32] {
            return Err(wt_err("non-zero output proof_commitment required for nonzero-amount ticket"));
        }
        if evidence.verified_piconero < ticket.expected_piconero {
            return Err(wt_err("verified amount below expected"));
        }
    } else if evidence.verified_piconero > 0 && evidence.proof_commitment == [0_u8; 32] {
        return Err(wt_err("non-zero output proof_commitment required for claimed piconero"));
    }
    let st = remote_quorum
        .verify_tx(&evidence.tx_hash)
        .await
        .map_err(|e| wt_err(&e.to_string()))?;
    if st.tx_hash != evidence.tx_hash {
        return Err(wt_err("quorum status tx_hash mismatch"));
    }
    sign_detection_attestation(
        signing_key,
        ticket.network_realm.clone(),
        ticket.ticket_id.clone(),
        operator_id.to_owned(),
        DetectionObservation {
            subaddress: evidence.subaddress,
            tx_hash: st.tx_hash,
            confirmations: st.confirmations,
            piconero: evidence.verified_piconero,
            block_height: st.block_height,
            output_proof_commitment: evidence.proof_commitment,
        },
    )
    .map_err(|e| wt_err(&e.to_string()))
}
