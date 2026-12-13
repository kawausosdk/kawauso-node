//! Read-only peer filtering and verified disjoint-operator queries for [`PeerDirectory`].

use std::collections::HashSet;

use crate::directory::PeerDirectory;
use crate::integrity::{verify_attestation, verify_sandbox_and_tee};
use crate::{PeerRoleFlags, SignedPeerDescriptor};

impl PeerDirectory {
    /// Return active peers matching optional role filters, falling back to RAM seed list if empty.
    pub fn query_peers(&self, role_filter: Option<PeerRoleFlags>) -> Vec<SignedPeerDescriptor> {
        let mut active: Vec<SignedPeerDescriptor> = self
            .last_epochs
            .iter()
            .filter_map(|e| self.peers.get_if_valid(e.key()))
            .filter(|p| matches_filter(p.roles, role_filter))
            .collect();
        if active.is_empty() {
            active = self
                .fallback_seeds
                .iter()
                .filter(|p| matches_filter(p.roles, role_filter))
                .cloned()
                .collect();
        }
        active
    }

    /// Return all active uniform all-role community swarm peers.
    pub fn query_uniform_peers(&self) -> Vec<SignedPeerDescriptor> {
        self.query_peers(Some(PeerRoleFlags::all_uniform()))
    }

    /// Return up to `limit` uniform peers guaranteed to belong to distinct cryptographic operators.
    pub fn query_disjoint_operators(&self, limit: usize) -> Vec<SignedPeerDescriptor> {
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(limit);
        for peer in self.query_uniform_peers() {
            if seen.insert(peer.operator_id()) {
                out.push(peer);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    /// Return up to `limit` disjoint uniform peers verified against the configured binary allowlist
    /// and kernel sandbox/RAM-only/TEE integrity requirements.
    pub fn query_verified_disjoint_operators(&self, limit: usize) -> Vec<SignedPeerDescriptor> {
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(limit);
        for peer in self.query_uniform_peers() {
            let passes = match &self.approved_hashes {
                Some(allowlist) => verify_attestation(&peer, allowlist).is_ok(),
                None => peer
                    .integrity
                    .as_ref()
                    .is_some_and(|att| verify_sandbox_and_tee(&peer, att).is_ok()),
            };
            if passes && seen.insert(peer.operator_id()) {
                out.push(peer);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }
}

const fn matches_filter(roles: PeerRoleFlags, filter: Option<PeerRoleFlags>) -> bool {
    let Some(f) = filter else { return true };
    (!f.quote || roles.quote)
        && (!f.rpc_asp || roles.rpc_asp)
        && (!f.tor_hop || roles.tor_hop)
        && (!f.zk_relay || roles.zk_relay)
}
