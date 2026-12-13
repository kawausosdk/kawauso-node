//! Canonical v2 BLAKE3 digest and strict Ed25519 signing/verification for worker detections.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::XmrWatcherError;
use crate::remote_quorum_types::validate_tx_hash;
use crate::worker_detect_types::{
    DetectionObservation, WorkerDetectionAttestation, is_trimmed_token,
};

const ATTESTATION_DOMAIN: &[u8] = b"kawauso:xmr-worker-detect:v2\0";

fn hash_len_prefixed(h: &mut blake3::Hasher, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    h.update(&len.to_be_bytes());
    h.update(s.as_bytes());
}

/// Domain-separated v2 canonical BLAKE3 digest binding all attestation fields with
/// `u32` big-endian length prefixes for variable-length strings and fixed LE integers.
pub fn detection_attestation_digest(att: &WorkerDetectionAttestation) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(ATTESTATION_DOMAIN);
    hash_len_prefixed(&mut h, &att.network_realm);
    hash_len_prefixed(&mut h, &att.operator_id);
    h.update(&att.worker_pubkey_ed25519);
    match att.subaddress.as_deref() {
        None => {
            h.update(&[0_u8]);
        }
        Some(sub) => {
            h.update(&[1_u8]);
            hash_len_prefixed(&mut h, sub);
        }
    }
    hash_len_prefixed(&mut h, &att.ticket_id);
    hash_len_prefixed(&mut h, &att.tx_hash);
    h.update(&att.confirmations.to_le_bytes());
    h.update(&att.piconero.to_le_bytes());
    h.update(&att.block_height.to_le_bytes());
    h.update(&att.output_proof_commitment);
    *h.finalize().as_bytes()
}

fn validate_attestation_fields(
    network_realm: &str,
    ticket_id: &str,
    operator_id: &str,
    subaddress: Option<&str>,
    tx_hash: &str,
) -> Result<(), XmrWatcherError> {
    if !is_trimmed_token(network_realm)
        || !is_trimmed_token(ticket_id)
        || !is_trimmed_token(operator_id)
    {
        return Err(XmrWatcherError::WorkerDetection(
            "network_realm, ticket_id, and operator_id must be trimmed and non-empty",
        ));
    }
    if let Some(sub) = subaddress
        && !is_trimmed_token(sub)
    {
        return Err(XmrWatcherError::WorkerDetection(
            "subaddress must be trimmed and non-empty",
        ));
    }
    validate_tx_hash(tx_hash)
}

/// Sign a v2 [`WorkerDetectionAttestation`] using `signing_key` over the canonical BLAKE3 digest.
///
/// # Errors
/// Returns [`XmrWatcherError`] on invalid fields, weak Ed25519 key, or invalid `tx_hash`.
pub fn sign_detection_attestation(
    signing_key: &SigningKey,
    network_realm: String,
    ticket_id: String,
    operator_id: String,
    obs: DetectionObservation,
) -> Result<WorkerDetectionAttestation, XmrWatcherError> {
    validate_attestation_fields(
        &network_realm,
        &ticket_id,
        &operator_id,
        obs.subaddress.as_deref(),
        &obs.tx_hash,
    )?;
    let vk = signing_key.verifying_key();
    if vk.is_weak() {
        return Err(XmrWatcherError::WorkerDetection(
            "weak Ed25519 pubkey rejected",
        ));
    }
    let mut att = WorkerDetectionAttestation {
        network_realm,
        ticket_id,
        operator_id,
        worker_pubkey_ed25519: vk.to_bytes(),
        subaddress: obs.subaddress,
        tx_hash: obs.tx_hash,
        confirmations: obs.confirmations,
        piconero: obs.piconero,
        block_height: obs.block_height,
        output_proof_commitment: obs.output_proof_commitment,
        signature_ed25519: Vec::new(),
    };
    let digest = detection_attestation_digest(&att);
    let sig = signing_key.sign(&digest);
    att.signature_ed25519 = sig.to_bytes().to_vec();
    Ok(att)
}

/// Strictly verify an Ed25519 [`WorkerDetectionAttestation`] signature over its v2 BLAKE3 digest.
///
/// # Errors
/// Returns [`XmrWatcherError`] if any field, weak/malformed pubkey, or signature is invalid.
pub fn verify_detection_attestation(
    att: &WorkerDetectionAttestation,
) -> Result<(), XmrWatcherError> {
    validate_attestation_fields(
        &att.network_realm,
        &att.ticket_id,
        &att.operator_id,
        att.subaddress.as_deref(),
        &att.tx_hash,
    )?;
    let sig_bytes: [u8; 64] = att
        .signature_ed25519
        .as_slice()
        .try_into()
        .map_err(|_| XmrWatcherError::WorkerDetection("signature must be 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(&att.worker_pubkey_ed25519)
        .map_err(|_| XmrWatcherError::WorkerDetection("invalid Ed25519 pubkey"))?;
    if vk.is_weak() {
        return Err(XmrWatcherError::WorkerDetection(
            "weak Ed25519 pubkey rejected",
        ));
    }
    let sig = Signature::from_bytes(&sig_bytes);
    let digest = detection_attestation_digest(att);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| XmrWatcherError::WorkerDetection("invalid Ed25519 attestation signature"))
}
