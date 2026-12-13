//! Per-hop key derivation, BLAKE3 XOF header blinding, filler generation, and header MACs.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::aes::{AES_KEY_LEN, AES_NONCE_LEN, AES_TAG_LEN, encrypt_with_aad};
use crate::error::PqcKemError;
use crate::sphinx::{
    BODY_AAD, SLOT_AAD, SPHINX_BODY_BYTES, SPHINX_HEADER_BYTES, SPHINX_SLOT_BYTES,
};
use crate::surb::SurbEnvelope;

const SLOT_KEY_CTX: &str = "kawauso.sphinx.slot_key.v2";
const HDR_MASK_CTX: &str = "kawauso.sphinx.hdr_mask.v2";
const HDR_MAC_CTX: &str = "kawauso.sphinx.hdr_mac.v2";
const REPLAY_TAG_CTX: &str = "kawauso.sphinx.replay.v1";

/// Domain-separated per-hop subkeys derived from an X-Wing shared secret.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct HopKeys {
    pub(crate) slot_aead: [u8; AES_KEY_LEN],
    pub(crate) hdr_mask: [u8; AES_KEY_LEN],
    pub(crate) mac_key: [u8; AES_KEY_LEN],
    pub(crate) replay_tag: [u8; 32],
}

pub(crate) fn derive_hop_keys(shared_secret: &[u8; 32]) -> HopKeys {
    HopKeys {
        slot_aead: blake3::derive_key(SLOT_KEY_CTX, shared_secret),
        hdr_mask: blake3::derive_key(HDR_MASK_CTX, shared_secret),
        mac_key: blake3::derive_key(HDR_MAC_CTX, shared_secret),
        replay_tag: blake3::derive_key(REPLAY_TAG_CTX, shared_secret),
    }
}

/// Compute a keyed BLAKE3 authenticator binding `SLOT_AAD`, shifted header slots, and `body`.
pub(crate) fn header_slot_aad(
    mac_key: &[u8; AES_KEY_LEN],
    rest_header: &[u8],
    body: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(mac_key);
    h.update(SLOT_AAD);
    h.update(rest_header);
    h.update(body);
    *h.finalize().as_bytes()
}

/// XOR `buf` in-place with a BLAKE3 XOF keystream keyed by `key` using a stack chunk buffer.
pub(crate) fn xor_keystream(buf: &mut [u8], key: &[u8; AES_KEY_LEN]) {
    let mut xof = blake3::Hasher::new_keyed(key).finalize_xof();
    let mut chunk = [0_u8; 512];
    for dst in buf.chunks_mut(chunk.len()) {
        let mask = &mut chunk[..dst.len()];
        xof.fill(mask);
        for (b, m) in dst.iter_mut().zip(mask.iter()) {
            *b ^= *m;
        }
    }
}

/// Generate a full `SPHINX_HEADER_BYTES` blinding mask for one hop.
pub(crate) fn header_mask_bytes(hdr_mask_key: &[u8; AES_KEY_LEN]) -> [u8; SPHINX_HEADER_BYTES] {
    let mut mask = [0_u8; SPHINX_HEADER_BYTES];
    let mut xof = blake3::Hasher::new_keyed(hdr_mask_key).finalize_xof();
    xof.fill(&mut mask);
    mask
}

/// Precompute deterministic Sphinx filler bytes shifted into the header tail by hops `0..n-1`.
pub(crate) fn compute_final_filler(hop_keys: &[HopKeys]) -> Vec<u8> {
    let mut filler = Vec::with_capacity(hop_keys.len().saturating_sub(1) * SPHINX_SLOT_BYTES);
    for (k, keys) in hop_keys
        .iter()
        .take(hop_keys.len().saturating_sub(1))
        .enumerate()
    {
        filler.resize((k + 1) * SPHINX_SLOT_BYTES, 0);
        let mask = header_mask_bytes(&keys.hdr_mask);
        let start = SPHINX_HEADER_BYTES - filler.len();
        for (f, m) in filler.iter_mut().zip(&mask[start..]) {
            *f ^= *m;
        }
    }
    filler
}

pub(crate) type OnionBodyLayers = (Vec<zeroize::Zeroizing<[u8; AES_KEY_LEN]>>, Vec<Vec<u8>>);

/// Build per-hop onion-encrypted bodies (index `0` is outermost ingress body) and their AES keys.
pub(crate) fn build_onion_bodies(
    hops: usize,
    payload: &[u8],
    surb: Option<&SurbEnvelope>,
) -> Result<OnionBodyLayers, PqcKemError> {
    let surb_bytes = match surb {
        Some(s) => serde_json::to_vec(s).map_err(|e| PqcKemError::Json(e.to_string()))?,
        None => Vec::new(),
    };
    let inner_cap = SPHINX_BODY_BYTES - AES_NONCE_LEN - AES_TAG_LEN;
    if 4 + payload.len() + surb_bytes.len() > inner_cap {
        return Err(PqcKemError::InvalidSphinx("payload + SURB exceeds body"));
    }
    let mut keys: Vec<zeroize::Zeroizing<[u8; AES_KEY_LEN]>> = (0..hops)
        .map(|_| zeroize::Zeroizing::new([0_u8; AES_KEY_LEN]))
        .collect();
    for k in &mut keys {
        getrandom::fill(&mut **k).map_err(|e| PqcKemError::Entropy(e.to_string()))?;
    }
    let mut plain = zeroize::Zeroizing::new(vec![0_u8; inner_cap]);
    getrandom::fill(&mut plain).map_err(|e| PqcKemError::Entropy(e.to_string()))?;
    let p_len = u16::try_from(payload.len()).map_err(|_| PqcKemError::FieldTooLarge)?;
    let s_len = u16::try_from(surb_bytes.len()).map_err(|_| PqcKemError::FieldTooLarge)?;
    plain[..2].copy_from_slice(&p_len.to_be_bytes());
    plain[2..2 + payload.len()].copy_from_slice(payload);
    let s_off = 2 + payload.len();
    plain[s_off..s_off + 2].copy_from_slice(&s_len.to_be_bytes());
    plain[s_off + 2..s_off + 2 + surb_bytes.len()].copy_from_slice(&surb_bytes);

    let mut bodies = vec![Vec::new(); hops];
    bodies[hops - 1] = encrypt_with_aad(&keys[hops - 1], &plain, BODY_AAD)?;
    for idx in (0..hops - 1).rev() {
        let mut layered = bodies[idx + 1].clone();
        xor_keystream(&mut layered, &keys[idx]);
        bodies[idx] = layered;
    }
    Ok((keys, bodies))
}
