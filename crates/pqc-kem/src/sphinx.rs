//! Fixed-size (`8192`-byte) post-quantum X-Wing Sphinx-style onion relay packet builder.

use serde::{Deserialize, Serialize};
use x_wing::EncapsulationKey;

use zeroize::Zeroizing;

use crate::aes::encrypt_with_aad;
use crate::error::PqcKemError;
use crate::sphinx_crypto::{
    build_onion_bodies, compute_final_filler, derive_hop_keys, header_mask_bytes, header_slot_aad,
};
use crate::surb::SurbEnvelope;
use crate::xwing::{XWING_CT_LEN, encapsulate};

/// Maximum onion hops per Sphinx packet.
pub const SPHINX_MAX_HOPS: usize = 3;
/// Per-hop routing slot size (`1120B` X-Wing CT + `12B` nonce + `132B` meta + `16B` tag).
pub const SPHINX_SLOT_BYTES: usize = 1280;
/// Fixed header size (`3 * 1280 = 3840` bytes).
pub const SPHINX_HEADER_BYTES: usize = SPHINX_MAX_HOPS * SPHINX_SLOT_BYTES;
/// Fixed encrypted body size (`4352` bytes).
pub const SPHINX_BODY_BYTES: usize = 4352;
/// Constant wire packet size at every hop (`8192` bytes).
pub const SPHINX_PACKET_BYTES: usize = SPHINX_HEADER_BYTES + SPHINX_BODY_BYTES;

pub(crate) const SLOT_META_BYTES: usize = 132;
pub(crate) const MAX_NEXT_HOP_BYTES: usize = 97;
pub(crate) const SLOT_AAD: &[u8] = b"kawauso.sphinx.slot.v1";
pub(crate) const BODY_AAD: &[u8] = b"kawauso.sphinx.body.v1";

/// One hop along a Sphinx relay route.
#[derive(Debug, Clone)]
pub struct SphinxHop {
    pub next_hop_onion: String,
    pub xwing_ek: EncapsulationKey,
}

/// Fixed-size (`8192`-byte) encrypted Sphinx packet processed uniformly at every hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SphinxPacket {
    pub bytes: Vec<u8>,
}

/// Result of peeling one hop from a [`SphinxPacket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SphinxUnwrap {
    Forward {
        next_hop_onion: String,
        packet: SphinxPacket,
    },
    Final {
        payload: Vec<u8>,
        surb: Option<SurbEnvelope>,
    },
}

/// Build an exact `8192`-byte post-quantum Sphinx packet across `1..=3` hops.
///
/// # Errors
/// Returns [`PqcKemError`] if route length, hop URI, or payload size exceeds fixed cell bounds.
pub fn build_sphinx_packet(
    route: &[SphinxHop],
    payload: &[u8],
    surb: Option<&SurbEnvelope>,
) -> Result<SphinxPacket, PqcKemError> {
    if route.is_empty() || route.len() > SPHINX_MAX_HOPS {
        return Err(PqcKemError::InvalidSphinx("route must have 1..=3 hops"));
    }
    let (keys, bodies) = build_onion_bodies(route.len(), payload, surb)?;

    let mut cts = Vec::with_capacity(route.len());
    let mut hop_keys = Vec::with_capacity(route.len());
    for hop in route {
        let (ct, ss) = encapsulate(&hop.xwing_ek);
        hop_keys.push(derive_hop_keys(&ss));
        cts.push(ct);
    }

    let mut packet = vec![0_u8; SPHINX_PACKET_BYTES];
    let (header, body_out) = packet.split_at_mut(SPHINX_HEADER_BYTES);
    getrandom::fill(header).map_err(|e| PqcKemError::Entropy(e.to_string()))?;
    let filler = compute_final_filler(&hop_keys);
    let filler_start = SPHINX_HEADER_BYTES - filler.len();
    header[filler_start..].copy_from_slice(&filler);

    for idx in (0..route.len()).rev() {
        let is_final = u8::from(idx + 1 == route.len());
        let next_bytes = if is_final == 1 {
            &[][..]
        } else {
            route[idx].next_hop_onion.as_bytes()
        };
        if next_bytes.len() > MAX_NEXT_HOP_BYTES {
            return Err(PqcKemError::InvalidSphinx("next_hop_onion exceeds 97B"));
        }
        let mut meta = Zeroizing::new([0_u8; SLOT_META_BYTES]);
        meta[0] = is_final;
        let n_len = u16::try_from(next_bytes.len()).map_err(|_| PqcKemError::FieldTooLarge)?;
        meta[1..3].copy_from_slice(&n_len.to_be_bytes());
        meta[3..3 + next_bytes.len()].copy_from_slice(next_bytes);
        meta[100..132].copy_from_slice(&*keys[idx]);

        let aad = header_slot_aad(
            &hop_keys[idx].mac_key,
            &header[SPHINX_SLOT_BYTES..],
            &bodies[idx],
        );
        let sealed_meta = encrypt_with_aad(&hop_keys[idx].slot_aead, &*meta, &aad)?;
        header[..XWING_CT_LEN].copy_from_slice(&cts[idx]);
        header[XWING_CT_LEN..SPHINX_SLOT_BYTES].copy_from_slice(&sealed_meta);

        if idx > 0 {
            let prev_mask = header_mask_bytes(&hop_keys[idx - 1].hdr_mask);
            header.copy_within(..SPHINX_SLOT_BYTES * 2, SPHINX_SLOT_BYTES);
            for (b, m) in header[SPHINX_SLOT_BYTES..]
                .iter_mut()
                .zip(&prev_mask[..SPHINX_SLOT_BYTES * 2])
            {
                *b ^= *m;
            }
        }
    }

    body_out.copy_from_slice(&bodies[0]);
    Ok(SphinxPacket { bytes: packet })
}
