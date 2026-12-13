//! Client-side realm and integrity verification for `/v1/node/attestation` responses.

use p2p_discovery::{
    ApprovedBinaryAllowlist, KAWAUSO_NETWORK_REALM, TeeSignatureVerifier, verify_network_realm,
};
use pqc_auth::verify_hybrid_parts;

use crate::RelayNodeError;
use crate::attestation_digest::decode_nonce_hex;
pub use crate::attestation_digest::{
    NodeAttestationResponse, attestation_signing_digest, attestation_signing_digest_for_realm,
    current_binary_sha256,
};
use crate::attestation_handler::verify_tee_section;

fn decode_hex_32(raw: &str, msg: &'static str) -> Result<[u8; 32], RelayNodeError> {
    hex::decode(raw.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(RelayNodeError::AttestationFailed(msg))
}

/// Verify `/v1/node/attestation` against [`KAWAUSO_NETWORK_REALM`] (fails closed on TEE without verifier).
///
/// # Errors
/// Returns [`RelayNodeError::AttestationFailed`] on any realm, signature, sandbox, or TEE failure.
pub fn verify_node_attestation_response(
    resp: &NodeAttestationResponse,
    expected_nonce_hex: &str,
    allowlist: &ApprovedBinaryAllowlist,
) -> Result<(), RelayNodeError> {
    verify_node_attestation_for_realm_with_verifier(
        resp,
        expected_nonce_hex,
        allowlist,
        KAWAUSO_NETWORK_REALM,
        None,
    )
}

/// Verify `/v1/node/attestation` against [`KAWAUSO_NETWORK_REALM`] using a hardware [`TeeSignatureVerifier`].
///
/// # Errors
/// Returns [`RelayNodeError::AttestationFailed`] on any integrity, realm, or TEE verification failure.
pub fn verify_node_attestation_with_verifier(
    resp: &NodeAttestationResponse,
    expected_nonce_hex: &str,
    allowlist: &ApprovedBinaryAllowlist,
    verifier: Option<&dyn TeeSignatureVerifier>,
) -> Result<(), RelayNodeError> {
    verify_node_attestation_for_realm_with_verifier(
        resp,
        expected_nonce_hex,
        allowlist,
        KAWAUSO_NETWORK_REALM,
        verifier,
    )
}

/// Verify `/v1/node/attestation` against `expected_realm` (fails closed on TEE without verifier).
///
/// # Errors
/// Returns [`RelayNodeError::AttestationFailed`] on any integrity or realm check failure.
pub fn verify_node_attestation_response_for_realm(
    resp: &NodeAttestationResponse,
    expected_nonce_hex: &str,
    allowlist: &ApprovedBinaryAllowlist,
    expected_realm: &str,
) -> Result<(), RelayNodeError> {
    verify_node_attestation_for_realm_with_verifier(
        resp,
        expected_nonce_hex,
        allowlist,
        expected_realm,
        None,
    )
}

/// Verify `/v1/node/attestation` against `expected_realm`, nonce, binary allowlist, sandbox flags,
/// hybrid PQC signature, and fail-closed hardware TEE quote verification.
///
/// # Errors
/// Returns [`RelayNodeError::AttestationFailed`] if any check or `verifier` fails.
pub fn verify_node_attestation_for_realm_with_verifier(
    resp: &NodeAttestationResponse,
    expected_nonce_hex: &str,
    allowlist: &ApprovedBinaryAllowlist,
    expected_realm: &str,
    verifier: Option<&dyn TeeSignatureVerifier>,
) -> Result<(), RelayNodeError> {
    verify_network_realm(&resp.network_realm, expected_realm)
        .map_err(|_| RelayNodeError::AttestationFailed("network realm mismatch"))?;
    let (exp_n, resp_n) = (
        decode_nonce_hex(expected_nonce_hex)?,
        decode_nonce_hex(&resp.nonce)?,
    );
    if resp_n != exp_n {
        return Err(RelayNodeError::AttestationFailed("nonce mismatch"));
    }
    if !(resp.landlock_active && resp.seccomp_active && resp.ram_only) {
        return Err(RelayNodeError::AttestationFailed(
            "sandbox and RAM-only required",
        ));
    }
    let bin = decode_hex_32(&resp.binary_sha256, "invalid binary_sha256")?;
    if !allowlist.contains(&bin) {
        return Err(RelayNodeError::AttestationFailed(
            "binary_sha256 not allowlisted",
        ));
    }
    let ed_pk = decode_hex_32(&resp.pubkey_ed25519, "invalid pubkey_ed25519")?;
    let ml_pk = hex::decode(resp.pubkey_mldsa65.trim())
        .map_err(|_| RelayNodeError::AttestationFailed("invalid pubkey_mldsa65"))?;
    let sig = hex::decode(resp.signature_hybrid.trim())
        .map_err(|_| RelayNodeError::AttestationFailed("invalid signature_hybrid"))?;
    if sig.len() < 64 {
        return Err(RelayNodeError::AttestationFailed(
            "signature_hybrid too short",
        ));
    }
    let digest = attestation_signing_digest_for_realm(
        &resp.network_realm,
        &resp_n,
        &resp.release_version,
        &bin,
        resp.landlock_active,
        resp.seccomp_active,
        resp.ram_only,
        resp.tee.as_ref(),
    );
    verify_hybrid_parts(&ed_pk, &ml_pk, &digest, &sig[..64], &sig[64..])
        .map_err(|_| RelayNodeError::AttestationFailed("invalid hybrid PQC signature"))?;
    verify_tee_section(&ed_pk, &ml_pk, &bin, resp.tee.as_ref(), allowlist, verifier)
}
