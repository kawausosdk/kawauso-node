//! Zero-identity hybrid Ed25519 + ML-DSA-65 authentication wire types.

use std::fmt;

use serde::{Deserialize, Serialize};
use typeshare::typeshare;
use utoipa::ToSchema;

/// Request a single-use 60-second RAM challenge nonce for a hybrid public keypair.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthChallengeRequest {
    /// Encoded Ed25519 public key (32 bytes).
    pub ed25519_pubkey: String,
    /// Encoded ML-DSA-65 (NIST FIPS 204) public key.
    pub ml_dsa_pubkey: String,
}

/// Ephemeral challenge nonce returned by `POST /v1/auth/challenge`.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthChallengeResponse {
    /// Single-use random challenge nonce.
    pub nonce: String,
    /// Domain separation context that must be signed alongside the nonce.
    pub challenge_domain: String,
    /// Challenge expiration timestamp in Unix seconds.
    pub expires_at_unix: u64,
}

/// Verify hybrid Ed25519 + ML-DSA-65 signatures over the issued challenge nonce.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthVerifyRequest {
    /// Challenge nonce received from `/v1/auth/challenge`.
    pub nonce: String,
    /// Encoded Ed25519 public key.
    pub ed25519_pubkey: String,
    /// Encoded ML-DSA-65 public key.
    pub ml_dsa_pubkey: String,
    /// Encoded Ed25519 signature over the challenge payload.
    pub ed25519_sig: String,
    /// Encoded ML-DSA-65 signature over the challenge payload.
    pub ml_dsa_sig: String,
}

/// Ephemeral session bearer token returned on successful verification.
#[typeshare]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthVerifyResponse {
    /// Ephemeral RAM-only session token.
    pub session_token: String,
    /// Session expiration timestamp in Unix seconds.
    pub expires_at_unix: u64,
}

impl fmt::Debug for AuthVerifyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthVerifyResponse")
            .field("session_token", &"<redacted>")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AuthChallengeRequest, AuthChallengeResponse, AuthVerifyRequest, AuthVerifyResponse,
    };

    #[test]
    fn auth_wire_types_roundtrip() -> Result<(), serde_json::Error> {
        let req = AuthChallengeRequest {
            ed25519_pubkey: "ed_pk".into(),
            ml_dsa_pubkey: "mldsa_pk".into(),
        };
        let dec_req: AuthChallengeRequest = serde_json::from_str(&serde_json::to_string(&req)?)?;
        assert_eq!(req, dec_req);

        let ch = AuthChallengeResponse {
            nonce: "n1".into(),
            challenge_domain: "kawauso.auth.v1".into(),
            expires_at_unix: 1_700_000_060,
        };
        let dec_ch: AuthChallengeResponse = serde_json::from_str(&serde_json::to_string(&ch)?)?;
        assert_eq!(ch, dec_ch);

        let ver = AuthVerifyRequest {
            nonce: "n1".into(),
            ed25519_pubkey: "ed_pk".into(),
            ml_dsa_pubkey: "mldsa_pk".into(),
            ed25519_sig: "ed_sig".into(),
            ml_dsa_sig: "mldsa_sig".into(),
        };
        let dec_ver: AuthVerifyRequest = serde_json::from_str(&serde_json::to_string(&ver)?)?;
        assert_eq!(ver, dec_ver);

        let res = AuthVerifyResponse {
            session_token: "tok".into(),
            expires_at_unix: 1_700_003_600,
        };
        let decoded_verify: AuthVerifyResponse =
            serde_json::from_str(&serde_json::to_string(&res)?)?;
        assert_eq!(res, decoded_verify);
        Ok(())
    }
}
