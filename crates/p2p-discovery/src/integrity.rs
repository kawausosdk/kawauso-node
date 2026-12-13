//! Built-in node binary, kernel sandbox, and hardware TEE integrity attestation types.

use serde::{Deserialize, Serialize};

pub use crate::allowlist::ApprovedBinaryAllowlist;
pub use crate::integrity_verify::{
    verify_attestation, verify_attestation_with_verifier, verify_report_data_binding,
    verify_report_data_binding_with_verifier, verify_sandbox_and_tee,
    verify_sandbox_and_tee_with_verifier,
};

const TEE_BIND_DOMAIN: &[u8] = b"kawauso.tee_bind.v1\0";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeeKind {
    #[default]
    None,
    AmdSevSnp,
    IntelTdx,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeAttestation {
    pub kind: TeeKind,
    pub measurement_hex: String,
    pub quote_b64: String,
    pub report_data_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIntegrityAttestation {
    pub release_version: String,
    pub binary_sha256: [u8; 32],
    pub landlock_active: bool,
    pub seccomp_active: bool,
    pub ram_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee: Option<TeeAttestation>,
}

/// Compute `BLAKE3("kawauso.tee_bind.v1\0" || ed25519_pk || mldsa65_pk || binary_sha256)`.
pub fn expected_tee_report_data(ed: &[u8; 32], ml: &[u8], bin: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TEE_BIND_DOMAIN).update(ed).update(ml).update(bin);
    *h.finalize().as_bytes()
}
