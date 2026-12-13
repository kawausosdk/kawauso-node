//! Signed `.onion` peer descriptors defaulting to uniform all-role community capability.

use pqc_auth::{HybridKeypair, verify_hybrid_parts};
use serde::{Deserialize, Serialize};

pub use crate::descriptor_codec::canonical_descriptor_bytes;
use crate::integrity::NodeIntegrityAttestation;
use crate::onion::verify_onion_v3_matches_pubkey;
use crate::{DiscoveryError, KAWAUSO_NETWORK_REALM, PeerRoleFlags, verify_network_realm};

fn default_network_realm() -> String {
    KAWAUSO_NETWORK_REALM.to_owned()
}

/// Minimal signed `.onion` peer descriptor exchanged via `GossipSub` (zero central directory).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPeerDescriptor {
    #[serde(default = "default_network_realm")]
    pub network_realm: String,
    pub onion_address: String,
    #[serde(default)]
    pub roles: PeerRoleFlags,
    pub epoch_unix: u64,
    pub xmr_subaddress: Option<String>,
    pub minor_index: Option<u32>,
    pub erc5564_stealth_meta_key: Option<String>,
    pub pubkey_ed25519: [u8; 32],
    pub pubkey_mldsa65: Vec<u8>,
    pub signature_hybrid: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<NodeIntegrityAttestation>,
}

impl SignedPeerDescriptor {
    /// Deterministic cryptographic operator identifier derived from the hybrid PQC public key.
    pub fn operator_id(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"kawauso.operator_id.v1\0");
        h.update(&self.pubkey_ed25519);
        h.update(&self.pubkey_mldsa65);
        hex::encode(h.finalize().as_bytes())
    }
}

/// Sign a descriptor using the node's hybrid `Ed25519 + ML-DSA-65` identity keypair.
///
/// # Errors
/// Returns [`DiscoveryError`] if signing fails.
pub fn sign_descriptor(
    kp: &HybridKeypair,
    d: &mut SignedPeerDescriptor,
) -> Result<(), DiscoveryError> {
    let pk = kp.public_key();
    d.pubkey_ed25519 = pk.ed25519;
    d.pubkey_mldsa65 = pk.mldsa65.to_vec();
    let sig = kp
        .sign(&canonical_descriptor_bytes(d))
        .map_err(|_| DiscoveryError::InvalidDescriptor("sign failed"))?;
    d.signature_hybrid.clear();
    d.signature_hybrid.extend_from_slice(&sig.ed25519);
    d.signature_hybrid.extend_from_slice(&sig.mldsa65);
    Ok(())
}

/// Strictly validate Tor v3 `.onion` identity binding, roles, payout, and hybrid PQC signature.
///
/// # Errors
/// Returns [`DiscoveryError`] on any validation or signature failure.
pub fn verify_descriptor(d: &SignedPeerDescriptor) -> Result<(), DiscoveryError> {
    verify_descriptor_for_realm(d, &d.network_realm)
}

/// Strictly validate a descriptor and require `d.network_realm == expected_realm`.
///
/// # Errors
/// Returns [`DiscoveryError`] on realm mismatch, `.onion` mismatch, or invalid signature.
pub fn verify_descriptor_for_realm(
    d: &SignedPeerDescriptor,
    expected_realm: &str,
) -> Result<(), DiscoveryError> {
    verify_network_realm(&d.network_realm, expected_realm)?;
    verify_onion_v3_matches_pubkey(&d.onion_address, &d.pubkey_ed25519)?;
    if !(d.roles.quote || d.roles.rpc_asp || d.roles.tor_hop || d.roles.zk_relay) {
        return Err(DiscoveryError::InvalidDescriptor(
            "at least one role required",
        ));
    }
    let has_xmr = d
        .xmr_subaddress
        .as_deref()
        .is_some_and(|s| s.starts_with('8') && s.len() >= 95);
    let has_evm = d
        .erc5564_stealth_meta_key
        .as_deref()
        .is_some_and(|s| s.starts_with("st:"));
    if !has_xmr && !has_evm {
        return Err(DiscoveryError::InvalidDescriptor(
            "fresh XMR subaddress or ERC-5564 meta-key required",
        ));
    }
    if d.signature_hybrid.len() < 64 {
        return Err(DiscoveryError::InvalidDescriptor(
            "missing hybrid signature",
        ));
    }
    verify_hybrid_parts(
        &d.pubkey_ed25519,
        &d.pubkey_mldsa65,
        &canonical_descriptor_bytes(d),
        &d.signature_hybrid[..64],
        &d.signature_hybrid[64..],
    )
    .map_err(|_| DiscoveryError::InvalidDescriptor("invalid PQC hybrid signature"))
}
