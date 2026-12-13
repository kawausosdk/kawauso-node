//! Integrity attestation verification for peer descriptors (binary, sandbox, and hardware TEE).

use crate::allowlist::{ApprovedBinaryAllowlist, decode_fixed_hex};
use crate::integrity::{NodeIntegrityAttestation, TeeAttestation, expected_tee_report_data};
use crate::tee_quote::{
    ParsedTeeQuote, TeeSignatureVerifier, parse_and_validate_tee_quote, parse_and_verify_tee_quote,
};
use crate::{DiscoveryError, SignedPeerDescriptor};

fn check_parsed_binding(
    ed: &[u8; 32],
    ml: &[u8],
    bin: &[u8; 32],
    tee: &TeeAttestation,
    parsed: &ParsedTeeQuote,
) -> Result<[u8; 48], DiscoveryError> {
    let expected = expected_tee_report_data(ed, ml, bin);
    let claimed_rd = decode_fixed_hex::<32>(&tee.report_data_hex, "bad report_data")?;
    if claimed_rd != expected || parsed.report_data_prefix != expected {
        return Err(DiscoveryError::IntegrityFailed("TEE report_data mismatch"));
    }
    let claimed_m = decode_fixed_hex::<48>(&tee.measurement_hex, "bad measurement_hex")?;
    if claimed_m != parsed.measurement {
        return Err(DiscoveryError::IntegrityFailed("TEE measurement mismatch"));
    }
    Ok(parsed.measurement)
}

/// Verify structural TEE quote layout, non-debug flags, `report_data`, and `measurement` binding.
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] on `TeeKind::None`, debug quote, or mismatch.
pub fn verify_report_data_binding(
    ed: &[u8; 32],
    ml: &[u8],
    bin: &[u8; 32],
    tee: &TeeAttestation,
) -> Result<[u8; 48], DiscoveryError> {
    let parsed = parse_and_validate_tee_quote(tee.kind, &tee.quote_b64)?;
    check_parsed_binding(ed, ml, bin, tee, &parsed)
}

/// Verify structural layout, non-debug flags, hardware signature via `verifier`, and binding.
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] if signature verification or binding fails.
pub fn verify_report_data_binding_with_verifier(
    ed: &[u8; 32],
    ml: &[u8],
    bin: &[u8; 32],
    tee: &TeeAttestation,
    verifier: &dyn TeeSignatureVerifier,
) -> Result<[u8; 48], DiscoveryError> {
    let parsed = parse_and_verify_tee_quote(tee.kind, &tee.quote_b64, verifier)?;
    check_parsed_binding(ed, ml, bin, tee, &parsed)
}

/// Verify sandbox flags and optional TEE binding (fails closed if TEE is present without verifier).
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] if sandbox flags are off or TEE verification fails.
pub fn verify_sandbox_and_tee(
    d: &SignedPeerDescriptor,
    att: &NodeIntegrityAttestation,
) -> Result<(), DiscoveryError> {
    verify_sandbox_and_tee_with_verifier(d, att, None)
}

/// Verify sandbox flags and optional TEE binding using an explicit hardware [`TeeSignatureVerifier`].
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] if sandbox is off or TEE lacks a passing verifier.
pub fn verify_sandbox_and_tee_with_verifier(
    d: &SignedPeerDescriptor,
    att: &NodeIntegrityAttestation,
    verifier: Option<&dyn TeeSignatureVerifier>,
) -> Result<(), DiscoveryError> {
    if !(att.landlock_active && att.seccomp_active && att.ram_only) {
        return Err(DiscoveryError::IntegrityFailed("sandbox required"));
    }
    if let Some(t) = &att.tee {
        let v = verifier.ok_or(DiscoveryError::IntegrityFailed("TEE verifier required"))?;
        let _ = verify_report_data_binding_with_verifier(
            &d.pubkey_ed25519,
            &d.pubkey_mldsa65,
            &att.binary_sha256,
            t,
            v,
        )?;
    }
    Ok(())
}

/// Verify a peer descriptor's integrity attestation (fails closed on TEE without a verifier).
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] on missing/unapproved binary, sandbox, or TEE policy.
pub fn verify_attestation(
    d: &SignedPeerDescriptor,
    allowlist: &ApprovedBinaryAllowlist,
) -> Result<(), DiscoveryError> {
    verify_attestation_with_verifier(d, allowlist, None)
}

/// Verify a peer descriptor's integrity attestation with an explicit [`TeeSignatureVerifier`].
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] on unapproved binary, sandbox, or failing TEE check.
pub fn verify_attestation_with_verifier(
    d: &SignedPeerDescriptor,
    allowlist: &ApprovedBinaryAllowlist,
    verifier: Option<&dyn TeeSignatureVerifier>,
) -> Result<(), DiscoveryError> {
    let Some(att) = &d.integrity else {
        return Err(DiscoveryError::IntegrityFailed("missing"));
    };
    if !allowlist.contains(&att.binary_sha256) {
        return Err(DiscoveryError::IntegrityFailed("binary not allowlisted"));
    }
    if !(att.landlock_active && att.seccomp_active && att.ram_only) {
        return Err(DiscoveryError::IntegrityFailed("sandbox required"));
    }
    match &att.tee {
        Some(t) => {
            let v = verifier.ok_or(DiscoveryError::IntegrityFailed("TEE verifier required"))?;
            let m = verify_report_data_binding_with_verifier(
                &d.pubkey_ed25519,
                &d.pubkey_mldsa65,
                &att.binary_sha256,
                t,
                v,
            )?;
            if (allowlist.requires_tee() || allowlist.has_tee_measurement_allowlist())
                && !allowlist.contains_tee_measurement(&m)
            {
                return Err(DiscoveryError::IntegrityFailed("TEE measurement denied"));
            }
        }
        None if allowlist.requires_tee() => {
            return Err(DiscoveryError::IntegrityFailed("TEE attestation required"));
        }
        None => {}
    }
    Ok(())
}
