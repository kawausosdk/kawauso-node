//! Tor-routed `GossipSub` peer discovery (zero central directory, zero disk logs).

pub mod allowlist;
pub mod descriptor;
mod descriptor_codec;
pub mod directory;
mod directory_query;
mod directory_state;
pub mod error;
pub mod gossip;
pub mod integrity;
mod integrity_verify;
pub mod onion;
pub mod realm;
pub mod roles;
pub mod tee_quote;

pub use allowlist::ApprovedBinaryAllowlist;
pub use descriptor::{
    SignedPeerDescriptor, canonical_descriptor_bytes, sign_descriptor, verify_descriptor,
    verify_descriptor_for_realm,
};
pub use directory::PeerDirectory;
pub use error::DiscoveryError;
pub use gossip::{
    GossipEnvelope, MAX_DESCRIPTORS_PER_PEER, MAX_GOSSIP_RESPONSE_BYTES, gossip_sync_over_tor,
    sync_with_client, validate_seed_onion_url,
};
pub use integrity::{
    NodeIntegrityAttestation, TeeAttestation, TeeKind, expected_tee_report_data,
    verify_attestation, verify_attestation_with_verifier, verify_report_data_binding,
    verify_report_data_binding_with_verifier, verify_sandbox_and_tee,
    verify_sandbox_and_tee_with_verifier,
};
pub use onion::{
    is_valid_onion_v3_host, onion_v3_from_ed25519, validate_onion_v3_hostname,
    verify_onion_v3_matches_pubkey,
};
pub use realm::{
    KAWAUSO_GOSSIP_TOPIC, KAWAUSO_NETWORK_REALM, realm_domain_tag, realm_manifest_digest,
    verify_gossip_topic, verify_network_realm,
};
pub use roles::PeerRoleFlags;
pub use tee_quote::{
    ParsedTeeQuote, SEV_SNP_REPORT_LEN, TDX_QUOTE_MIN_LEN, TeeSignatureVerifier,
    parse_and_validate_tee_quote, parse_and_verify_tee_quote,
};
