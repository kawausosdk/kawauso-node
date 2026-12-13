//! Single-hop peeling for fixed-size (`8192`-byte) post-quantum Sphinx packets.

use x_wing::DecapsulationKey;
use zeroize::Zeroizing;

use crate::aes::{AES_KEY_LEN, decrypt_with_aad};
use crate::error::PqcKemError;
use crate::sphinx::{
    BODY_AAD, MAX_NEXT_HOP_BYTES, SLOT_META_BYTES, SPHINX_HEADER_BYTES, SPHINX_PACKET_BYTES,
    SPHINX_SLOT_BYTES, SphinxPacket, SphinxUnwrap,
};
use crate::sphinx_crypto::{derive_hop_keys, header_slot_aad, xor_keystream};
use crate::surb::SurbEnvelope;
use crate::xwing::{XWING_CT_LEN, decapsulate};

/// Peel one X-Wing hop layer from an `8192`-byte [`SphinxPacket`], preserving constant wire size.
///
/// # Errors
/// Returns [`PqcKemError`] on packet size mismatch, KEM/AEAD failure, or corrupt metadata.
pub fn unwrap_sphinx_layer(
    hop_dk: &DecapsulationKey,
    packet: &SphinxPacket,
) -> Result<SphinxUnwrap, PqcKemError> {
    unwrap_sphinx_layer_with_tag(hop_dk, packet).map(|(u, _)| u)
}

/// Peel one X-Wing hop layer and return both the [`SphinxUnwrap`] result and the per-hop
/// `BLAKE3` replay-detection tag derived from the X-Wing shared secret.
///
/// # Errors
/// Returns [`PqcKemError`] on packet size mismatch, KEM/AEAD/MAC failure, or corrupt metadata.
pub fn unwrap_sphinx_layer_with_tag(
    hop_dk: &DecapsulationKey,
    packet: &SphinxPacket,
) -> Result<(SphinxUnwrap, [u8; 32]), PqcKemError> {
    if packet.bytes.len() != SPHINX_PACKET_BYTES {
        return Err(PqcKemError::InvalidSphinx("packet must be 8192 bytes"));
    }
    let slot0 = &packet.bytes[..SPHINX_SLOT_BYTES];
    let rest_header = &packet.bytes[SPHINX_SLOT_BYTES..SPHINX_HEADER_BYTES];
    let body = &packet.bytes[SPHINX_HEADER_BYTES..];

    let ss = decapsulate(hop_dk, &slot0[..XWING_CT_LEN])?;
    let hop_keys = derive_hop_keys(&ss);
    let aad = header_slot_aad(&hop_keys.mac_key, rest_header, body);
    let meta = decrypt_with_aad(&hop_keys.slot_aead, &slot0[XWING_CT_LEN..], &aad)?;
    if meta.len() != SLOT_META_BYTES {
        return Err(PqcKemError::InvalidSphinx("invalid hop metadata size"));
    }
    let is_final = meta[0];
    let next_len = usize::from(u16::from_be_bytes([meta[1], meta[2]]));
    if next_len > MAX_NEXT_HOP_BYTES {
        return Err(PqcKemError::InvalidSphinx("corrupt next_hop length"));
    }
    let mut body_key = Zeroizing::new([0_u8; AES_KEY_LEN]);
    body_key.copy_from_slice(&meta[100..132]);
    let replay_tag = hop_keys.replay_tag;

    if is_final == 1 {
        let plain = decrypt_with_aad(&body_key, body, BODY_AAD)?;
        let p_len = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
        if 4 + p_len > plain.len() {
            return Err(PqcKemError::InvalidSphinx("corrupt payload length"));
        }
        let payload = plain[2..2 + p_len].to_vec();
        let s_off = 2 + p_len;
        let s_len = usize::from(u16::from_be_bytes([plain[s_off], plain[s_off + 1]]));
        if s_off + 2 + s_len > plain.len() {
            return Err(PqcKemError::InvalidSphinx("corrupt SURB length"));
        }
        let surb = if s_len == 0 {
            None
        } else {
            let s: SurbEnvelope = serde_json::from_slice(&plain[s_off + 2..s_off + 2 + s_len])
                .map_err(|e| PqcKemError::Json(e.to_string()))?;
            Some(s)
        };
        return Ok((SphinxUnwrap::Final { payload, surb }, replay_tag));
    }

    let next_hop_onion = std::str::from_utf8(&meta[3..3 + next_len])
        .map_err(|_| PqcKemError::InvalidSphinx("non-UTF8 next_hop_onion"))?
        .to_owned();
    let mut next_bytes = vec![0_u8; SPHINX_PACKET_BYTES];
    next_bytes[..SPHINX_SLOT_BYTES * 2].copy_from_slice(rest_header);
    // Peel one layered BLAKE3 XOF header blinding mask across all 3 slots (including trailing zeros).
    xor_keystream(&mut next_bytes[..SPHINX_HEADER_BYTES], &hop_keys.hdr_mask);
    next_bytes[SPHINX_HEADER_BYTES..].copy_from_slice(body);
    xor_keystream(&mut next_bytes[SPHINX_HEADER_BYTES..], &body_key);
    Ok((
        SphinxUnwrap::Forward {
            next_hop_onion,
            packet: SphinxPacket { bytes: next_bytes },
        },
        replay_tag,
    ))
}
