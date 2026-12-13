//! Live challenge-response node integrity attestation identity (`GET /v1/node/attestation`).

use p2p_discovery::{KAWAUSO_NETWORK_REALM, TeeAttestation};
use pqc_auth::HybridKeypair;
use serde::Deserialize;

use crate::RelayNodeError;
use crate::attestation_digest::{
    NodeAttestationResponse, attestation_signing_digest_for_realm, current_binary_sha256,
    decode_nonce_hex,
};

/// Query parameters for `GET /v1/node/attestation?nonce=<hex>`.
#[derive(Debug, Deserialize)]
pub struct AttestationQuery {
    pub nonce: String,
}

/// Ephemeral or configured hybrid signing identity and runtime integrity claims for this node.
#[must_use]
pub struct NodeAttestationIdentity {
    keypair: HybridKeypair,
    pub network_realm: String,
    pub release_version: String,
    pub binary_sha256: [u8; 32],
    pub landlock_active: bool,
    pub seccomp_active: bool,
    pub ram_only: bool,
    pub tee: Option<TeeAttestation>,
}

impl std::fmt::Debug for NodeAttestationIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeAttestationIdentity")
            .field("network_realm", &self.network_realm)
            .field("release_version", &self.release_version)
            .field("ram_only", &self.ram_only)
            .finish_non_exhaustive()
    }
}

impl NodeAttestationIdentity {
    /// Generate a fresh CSPRNG hybrid identity and hash the running binary (fail-closed).
    ///
    /// # Errors
    /// Returns [`RelayNodeError::AttestationFailed`] on CSPRNG or executable read failure.
    pub fn new_ephemeral() -> Result<Self, RelayNodeError> {
        let keypair = HybridKeypair::generate()
            .map_err(|_| RelayNodeError::AttestationFailed("CSPRNG keygen failed"))?;
        let binary_sha256 = current_binary_sha256()?;
        Ok(Self {
            keypair,
            network_realm: KAWAUSO_NETWORK_REALM.to_owned(),
            release_version: env!("CARGO_PKG_VERSION").to_owned(),
            binary_sha256,
            landlock_active: false,
            seccomp_active: false,
            ram_only: true,
            tee: None,
        })
    }

    pub fn with_keypair(mut self, kp: HybridKeypair) -> Self {
        self.keypair = kp;
        self
    }

    pub fn with_network_realm(mut self, realm: impl Into<String>) -> Self {
        self.network_realm = realm.into();
        self
    }

    pub const fn with_binary_sha256(mut self, hash: [u8; 32]) -> Self {
        self.binary_sha256 = hash;
        self
    }

    pub const fn with_sandbox_flags(mut self, ll: bool, sc: bool, ram: bool) -> Self {
        self.landlock_active = ll;
        self.seccomp_active = sc;
        self.ram_only = ram;
        self
    }

    pub fn with_tee(mut self, tee: TeeAttestation) -> Self {
        self.tee = Some(tee);
        self
    }

    /// Return the node's 32-byte Ed25519 verifying key.
    #[must_use]
    pub fn ed25519_pubkey(&self) -> [u8; 32] {
        self.keypair.public_key().ed25519
    }

    /// Sign `message` with the node's Ed25519 key.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::AttestationFailed`] on signing failure.
    pub fn sign_ed25519(&self, message: &[u8]) -> Result<[u8; 64], RelayNodeError> {
        self.keypair
            .sign(message)
            .map(|sig| sig.ed25519)
            .map_err(|_| RelayNodeError::AttestationFailed("ed25519 signing failed"))
    }

    /// Sign a fresh client nonce challenge bound to realm, version, binary digest, sandbox, and TEE.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::AttestationFailed`] on invalid nonce or signing error.
    pub fn sign_challenge(
        &self,
        nonce_hex: &str,
    ) -> Result<NodeAttestationResponse, RelayNodeError> {
        let nb = decode_nonce_hex(nonce_hex)?;
        let digest = attestation_signing_digest_for_realm(
            &self.network_realm,
            &nb,
            &self.release_version,
            &self.binary_sha256,
            self.landlock_active,
            self.seccomp_active,
            self.ram_only,
            self.tee.as_ref(),
        );
        let pk = self.keypair.public_key();
        let sig = self
            .keypair
            .sign(&digest)
            .map_err(|_| RelayNodeError::AttestationFailed("signing failed"))?;
        Ok(NodeAttestationResponse {
            network_realm: self.network_realm.clone(),
            release_version: self.release_version.clone(),
            binary_sha256: hex::encode(self.binary_sha256),
            landlock_active: self.landlock_active,
            seccomp_active: self.seccomp_active,
            ram_only: self.ram_only,
            nonce: hex::encode(nb),
            pubkey_ed25519: hex::encode(pk.ed25519),
            pubkey_mldsa65: hex::encode(pk.mldsa65),
            signature_hybrid: hex::encode(sig.to_bytes()),
            tee: self.tee.clone(),
        })
    }
}
