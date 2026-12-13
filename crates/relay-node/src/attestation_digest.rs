//! Realm-bound digest derivation and payload types for `/v1/node/attestation`.

use p2p_discovery::{KAWAUSO_NETWORK_REALM, TeeAttestation, TeeKind, realm_domain_tag};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::RelayNodeError;

const NODE_ATTEST_DOMAIN: &[u8] = b"kawauso.node_attest.v2\0";
const MIN_NONCE_BYTES: usize = 16;
const MAX_NONCE_BYTES: usize = 64;

fn default_network_realm() -> String {
    KAWAUSO_NETWORK_REALM.to_owned()
}

/// Signed challenge-response payload returned by `GET /v1/node/attestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAttestationResponse {
    #[serde(default = "default_network_realm")]
    pub network_realm: String,
    pub release_version: String,
    pub binary_sha256: String,
    pub landlock_active: bool,
    pub seccomp_active: bool,
    pub ram_only: bool,
    pub nonce: String,
    pub pubkey_ed25519: String,
    pub pubkey_mldsa65: String,
    pub signature_hybrid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee: Option<TeeAttestation>,
}

fn push_len(h: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    h.update(&len.to_be_bytes());
    h.update(bytes);
}

/// Compute realm-bound attestation digest for [`KAWAUSO_NETWORK_REALM`].
#[expect(clippy::too_many_arguments, reason = "explicit attestation fields")]
pub fn attestation_signing_digest(
    nonce: &[u8],
    release_version: &str,
    binary_sha256: &[u8; 32],
    ll: bool,
    sc: bool,
    ram: bool,
    tee: Option<&TeeAttestation>,
) -> [u8; 32] {
    attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        nonce,
        release_version,
        binary_sha256,
        ll,
        sc,
        ram,
        tee,
    )
}

/// Compute length-prefixed canonical `BLAKE3` attestation digest committing to `network_realm`,
/// `nonce`, `release_version`, `binary_sha256`, sandbox flags, and canonical `tee` fields.
#[expect(clippy::too_many_arguments, reason = "explicit attestation fields")]
pub fn attestation_signing_digest_for_realm(
    network_realm: &str,
    nonce: &[u8],
    release_version: &str,
    binary_sha256: &[u8; 32],
    ll: bool,
    sc: bool,
    ram: bool,
    tee: Option<&TeeAttestation>,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(NODE_ATTEST_DOMAIN);
    push_len(&mut h, &realm_domain_tag("node_attest", network_realm));
    push_len(&mut h, nonce);
    push_len(&mut h, release_version.as_bytes());
    h.update(binary_sha256);
    h.update(&[u8::from(ll), u8::from(sc), u8::from(ram)]);
    match tee {
        Some(t) => {
            h.update(&[1]);
            h.update(&[match t.kind {
                TeeKind::None => 0,
                TeeKind::AmdSevSnp => 1,
                TeeKind::IntelTdx => 2,
            }]);
            push_len(&mut h, t.measurement_hex.as_bytes());
            push_len(&mut h, t.quote_b64.as_bytes());
            push_len(&mut h, t.report_data_hex.as_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }
    *h.finalize().as_bytes()
}

/// Compute SHA-256 of the running executable (call before Landlock locks filesystem reads).
/// Fails closed if `current_exe()` cannot be resolved or read.
///
/// # Errors
/// Returns [`RelayNodeError::AttestationFailed`] if the binary image cannot be read.
pub fn current_binary_sha256() -> Result<[u8; 32], RelayNodeError> {
    let exe = std::env::current_exe()
        .map_err(|_| RelayNodeError::AttestationFailed("unable to resolve current_exe"))?;
    let raw = std::fs::read(exe)
        .map_err(|_| RelayNodeError::AttestationFailed("unable to read current_exe image"))?;
    let mut hasher = Sha256::new();
    hasher.update(&raw);
    Ok(hasher.finalize().into())
}

pub(crate) fn decode_nonce_hex(raw: &str) -> Result<Vec<u8>, RelayNodeError> {
    let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    let bytes =
        hex::decode(clean).map_err(|_| RelayNodeError::AttestationFailed("invalid nonce hex"))?;
    if !(MIN_NONCE_BYTES..=MAX_NONCE_BYTES).contains(&bytes.len()) {
        return Err(RelayNodeError::AttestationFailed(
            "nonce must be 16..=64 bytes",
        ));
    }
    Ok(bytes)
}
