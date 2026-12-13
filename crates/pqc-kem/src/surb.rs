//! Fixed-size Single-Use Reply Block (SURB) encrypted reply envelopes (`2048` bytes).

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aes::{AES_KEY_LEN, AES_NONCE_LEN, AES_TAG_LEN, decrypt_with_aad, encrypt_with_aad};
use crate::error::PqcKemError;

/// Constant on-wire size in bytes of every encrypted SURB reply cell.
pub const SURB_REPLY_BYTES: usize = 2048;
/// Maximum plaintext bytes carried inside a fixed-size SURB reply cell.
pub const SURB_MAX_PLAINTEXT_BYTES: usize = SURB_REPLY_BYTES - AES_NONCE_LEN - AES_TAG_LEN - 2;
const SURB_AAD_PREFIX: &[u8] = b"kawauso.surb.reply.v1\0";

/// Single-Use Reply Block attached to a Sphinx relay packet so the exit hop can reply blindly.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SurbEnvelope {
    pub first_hop_onion: String,
    pub reply_key: [u8; AES_KEY_LEN],
    pub route_tag: [u8; 16],
}

impl fmt::Debug for SurbEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SurbEnvelope")
            .field("first_hop_onion", &self.first_hop_onion)
            .field("reply_key", &"[REDACTED]")
            .field("route_tag", &self.route_tag)
            .finish()
    }
}

/// Fixed-size (`2048`-byte) encrypted reply produced by a relay exit hop using a [`SurbEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurbReply {
    pub route_tag: [u8; 16],
    pub bytes: Vec<u8>,
}

impl SurbEnvelope {
    /// Generate a fresh random [`SurbEnvelope`] bound to `first_hop_onion`.
    ///
    /// # Errors
    /// Returns [`PqcKemError::Entropy`] if OS CSPRNG fails.
    pub fn generate(first_hop_onion: impl Into<String>) -> Result<Self, PqcKemError> {
        let mut reply_key = [0_u8; AES_KEY_LEN];
        let mut route_tag = [0_u8; 16];
        getrandom::fill(&mut reply_key).map_err(|e| PqcKemError::Entropy(e.to_string()))?;
        getrandom::fill(&mut route_tag).map_err(|e| PqcKemError::Entropy(e.to_string()))?;
        Ok(Self {
            first_hop_onion: first_hop_onion.into(),
            reply_key,
            route_tag,
        })
    }
}

/// Encrypt `plaintext` into a constant-size `2048`-byte [`SurbReply`].
///
/// # Errors
/// Returns [`PqcKemError`] if `plaintext` exceeds [`SURB_MAX_PLAINTEXT_BYTES`] or AEAD fails.
pub fn seal_surb_reply(surb: &SurbEnvelope, plaintext: &[u8]) -> Result<SurbReply, PqcKemError> {
    if plaintext.len() > SURB_MAX_PLAINTEXT_BYTES {
        return Err(PqcKemError::InvalidSphinx("SURB reply plaintext too large"));
    }
    let body_len = SURB_REPLY_BYTES - AES_NONCE_LEN - AES_TAG_LEN;
    let mut padded = Zeroizing::new(vec![0_u8; body_len]);
    getrandom::fill(&mut padded).map_err(|e| PqcKemError::Entropy(e.to_string()))?;
    let len_u16 = u16::try_from(plaintext.len()).map_err(|_| PqcKemError::FieldTooLarge)?;
    padded[..2].copy_from_slice(&len_u16.to_be_bytes());
    padded[2..2 + plaintext.len()].copy_from_slice(plaintext);

    let aad = surb_aad(&surb.route_tag);
    let sealed = encrypt_with_aad(&surb.reply_key, &padded, &aad)?;
    if sealed.len() != SURB_REPLY_BYTES {
        return Err(PqcKemError::InvalidSphinx("unexpected SURB cell length"));
    }
    Ok(SurbReply {
        route_tag: surb.route_tag,
        bytes: sealed,
    })
}

/// Decrypt a constant-size `2048`-byte [`SurbReply`] using the sender's [`SurbEnvelope`].
///
/// # Errors
/// Returns [`PqcKemError`] on size mismatch, tag mismatch, or AEAD failure.
pub fn open_surb_reply(
    surb: &SurbEnvelope,
    reply: &SurbReply,
) -> Result<Zeroizing<Vec<u8>>, PqcKemError> {
    if reply.bytes.len() != SURB_REPLY_BYTES || reply.route_tag != surb.route_tag {
        return Err(PqcKemError::InvalidSphinx("invalid SURB reply size or tag"));
    }
    let aad = surb_aad(&surb.route_tag);
    let padded = decrypt_with_aad(&surb.reply_key, &reply.bytes, &aad)?;
    if padded.len() < 2 {
        return Err(PqcKemError::InvalidSphinx("truncated SURB body"));
    }
    let len = usize::from(u16::from_be_bytes([padded[0], padded[1]]));
    if len > padded.len() - 2 {
        return Err(PqcKemError::InvalidSphinx("corrupt SURB length prefix"));
    }
    Ok(Zeroizing::new(padded[2..2 + len].to_vec()))
}

fn surb_aad(route_tag: &[u8; 16]) -> [u8; SURB_AAD_PREFIX.len() + 16] {
    let mut aad = [0_u8; SURB_AAD_PREFIX.len() + 16];
    aad[..SURB_AAD_PREFIX.len()].copy_from_slice(SURB_AAD_PREFIX);
    aad[SURB_AAD_PREFIX.len()..].copy_from_slice(route_tag);
    aad
}
