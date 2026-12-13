//! Uniform all-role community node capability flags.

use serde::{Deserialize, Serialize};

#[expect(
    clippy::struct_excessive_bools,
    reason = "four explicit role capability flags in wire JSON"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRoleFlags {
    pub quote: bool,
    pub rpc_asp: bool,
    pub tor_hop: bool,
    pub zk_relay: bool,
}

impl PeerRoleFlags {
    /// Uniform all-role community node capability (default for all Kawauso swarm nodes).
    pub const fn all_uniform() -> Self {
        Self {
            quote: true,
            rpc_asp: true,
            tor_hop: true,
            zk_relay: true,
        }
    }

    /// Empty role filter mask (useful when building single-role query filters).
    pub const fn none() -> Self {
        Self {
            quote: false,
            rpc_asp: false,
            tor_hop: false,
            zk_relay: false,
        }
    }

    /// Returns `true` when this peer supports every uniform community swarm role.
    pub const fn is_uniform(self) -> bool {
        self.quote && self.rpc_asp && self.tor_hop && self.zk_relay
    }
}

impl Default for PeerRoleFlags {
    fn default() -> Self {
        Self::all_uniform()
    }
}
