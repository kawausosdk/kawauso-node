//! Signed `.onion` uniform peer announcements and atomic zero-subaddress-reuse enforcement.

use std::time::Duration;

use p2p_discovery::{
    KAWAUSO_NETWORK_REALM, PeerRoleFlags, verify_network_realm, verify_onion_v3_matches_pubkey,
};
use pqc_auth::verify_hybrid_parts;
use serde::{Deserialize, Serialize};

use crate::RewardError;
use crate::nullifiers::NullifierCache;

const MAX_ANNOUNCEMENT_TTL_SECS: u64 = 86_400;
const SUBADDR_RETENTION_TTL: Duration = Duration::from_secs(86_400);

fn default_network_realm() -> String {
    KAWAUSO_NETWORK_REALM.to_owned()
}

/// Per-payment execution role assigned to distinct operators within a single payment flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    QuoteIntent,
    RpcAspRead,
    MiddleTorHop,
    ZkExitRelayer,
}

/// Signed uniform community node announcement carrying a fresh one-time XMR subaddress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNodeAnnouncement {
    #[serde(default = "default_network_realm")]
    pub network_realm: String,
    pub operator_id: String,
    pub onion_host: String,
    #[serde(default)]
    pub roles: PeerRoleFlags,
    pub one_time_xmr_subaddress: String,
    pub minor_index: u32,
    pub erc5564_stealth_addr: Option<String>,
    pub expires_at_unix: u64,
    pub pubkey_ed25519: [u8; 32],
    pub pubkey_mldsa65: Vec<u8>,
    pub signature_hybrid: Vec<u8>,
}

/// Derive the canonical `operator_id` hex digest from `pubkey_ed25519 || pubkey_mldsa65`.
#[must_use]
pub fn derived_operator_id(pubkey_ed25519: &[u8; 32], pubkey_mldsa65: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"kawauso.operator_id.v1\0");
    h.update(pubkey_ed25519);
    h.update(pubkey_mldsa65);
    hex::encode(h.finalize().as_bytes())
}

/// Verify hybrid PQC signature, realm, operator ID, `.onion` v3 binding, expiry, and atomic reuse check.
///
/// # Errors
/// Returns [`RewardError`] if signature, realm, key binding, expiry, address, or reuse checks fail.
pub fn verify_and_claim_announcement(
    ann: &SignedNodeAnnouncement,
    now_unix: u64,
    used_subaddresses: &NullifierCache,
) -> Result<(), RewardError> {
    verify_and_claim_announcement_for_realm(ann, KAWAUSO_NETWORK_REALM, now_unix, used_subaddresses)
}

/// Verify and claim an announcement bound to an explicit `expected_realm`.
///
/// # Errors
/// Returns [`RewardError`] on realm mismatch, bad key/onion binding, bad signature, or reuse.
pub fn verify_and_claim_announcement_for_realm(
    ann: &SignedNodeAnnouncement,
    expected_realm: &str,
    now_unix: u64,
    used_subaddresses: &NullifierCache,
) -> Result<(), RewardError> {
    verify_network_realm(&ann.network_realm, expected_realm)
        .map_err(|_| RewardError::InvalidAnnouncement)?;
    if ann.expires_at_unix <= now_unix
        || ann.expires_at_unix > now_unix.saturating_add(MAX_ANNOUNCEMENT_TTL_SECS)
        || ann.operator_id != derived_operator_id(&ann.pubkey_ed25519, &ann.pubkey_mldsa65)
        || !(ann.roles.quote || ann.roles.rpc_asp || ann.roles.tor_hop || ann.roles.zk_relay)
        || ann.signature_hybrid.len() < 64
    {
        return Err(RewardError::InvalidAnnouncement);
    }
    verify_onion_v3_matches_pubkey(&ann.onion_host, &ann.pubkey_ed25519)
        .map_err(|_| RewardError::InvalidAnnouncement)?;
    if !(ann.one_time_xmr_subaddress.starts_with('8') && ann.one_time_xmr_subaddress.len() >= 95) {
        return Err(RewardError::InvalidAddress);
    }
    let msg = announcement_canonical_bytes(ann);
    verify_hybrid_parts(
        &ann.pubkey_ed25519,
        &ann.pubkey_mldsa65,
        &msg,
        &ann.signature_hybrid[..64],
        &ann.signature_hybrid[64..],
    )
    .map_err(|_| RewardError::InvalidAnnouncement)?;
    if !used_subaddresses
        .try_insert_unique(ann.one_time_xmr_subaddress.clone(), SUBADDR_RETENTION_TTL)
    {
        return Err(RewardError::SubaddressReused(
            ann.one_time_xmr_subaddress.clone(),
        ));
    }
    Ok(())
}

fn push_len(buf: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

/// Canonical length-prefixed announcement bytes binding `network_realm` and `erc5564_stealth_addr`.
pub fn announcement_canonical_bytes(ann: &SignedNodeAnnouncement) -> Vec<u8> {
    let mut buf = Vec::from(&b"kawauso.node_ann.v3\0"[..]);
    push_len(&mut buf, ann.network_realm.trim());
    push_len(&mut buf, &ann.operator_id);
    push_len(&mut buf, &ann.onion_host);
    buf.extend_from_slice(&[
        u8::from(ann.roles.quote),
        u8::from(ann.roles.rpc_asp),
        u8::from(ann.roles.tor_hop),
        u8::from(ann.roles.zk_relay),
    ]);
    push_len(&mut buf, &ann.one_time_xmr_subaddress);
    buf.extend_from_slice(&ann.minor_index.to_be_bytes());
    match &ann.erc5564_stealth_addr {
        Some(addr) => {
            buf.push(1);
            push_len(&mut buf, addr);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&ann.expires_at_unix.to_be_bytes());
    buf
}
