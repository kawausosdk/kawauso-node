//! Pure Monero view-key + subaddress `0..=32` output matcher and `RingCT` commitment verifier.

use std::collections::HashSet;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::watch_scanner_xmr_parse::{MAX_TX_PUBKEYS, push_varint};
pub use crate::watch_scanner_xmr_parse::{
    ParsedXmrOutput, XmrTxOutput, decode_xmr_address, parse_xmr_decoded_tx,
    parse_xmr_tx_extra_pubkeys,
};

const SUBADDR_DOMAIN: &[u8] = b"SubAddr\0";
const MAX_SUBADDR_MINOR: u32 = 32;

/// Canonical Monero `RingCT` Pedersen generator `H` compressed Edwards point bytes.
pub const MONERO_H_BYTES: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0xad, 0x79, 0x92, 0xc3, 0x9a, 0xbc, 0x93, 0x0c, 0x99, 0x84, 0x10,
    0xe1, 0x59, 0x99, 0x0d, 0x73, 0xd6, 0x51, 0x0b, 0x15, 0xd6, 0x81, 0x22, 0xf9, 0x3e, 0x7f, 0x93,
];

/// Compiled Monero watch secret view scalar bytes and target spend pubkey set.
pub type XmrWatchTargets = (Zeroizing<[u8; 32]>, HashSet<[u8; 32]>);

/// Build the set of target spend pubkeys (direct address + subaddresses `1..=32` if primary).
pub fn build_xmr_watch_targets(address: &str, view_key_hex: &str) -> Option<XmrWatchTargets> {
    let (net, spend_bytes, _) = decode_xmr_address(address)?;
    let is_primary = matches!(net, 0x12 | 0x18 | 0x35);
    let is_subaddr = matches!(net, 0x2a | 0x24 | 0x3f);
    if !is_primary && !is_subaddr {
        return None;
    }
    let spend_pt = CompressedEdwardsY(spend_bytes).decompress()?;
    if spend_pt.is_identity() || !spend_pt.is_torsion_free() {
        return None;
    }
    let mut vk_bytes = Zeroizing::new([0_u8; 32]);
    hex::decode_to_slice(view_key_hex.trim(), vk_bytes.as_mut()).ok()?;
    let view_scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(*vk_bytes))?;
    if view_scalar == Scalar::ZERO {
        return None;
    }
    let mut targets = HashSet::with_capacity(if is_primary { 33 } else { 1 });
    targets.insert(spend_bytes);
    if is_primary {
        let canonical_a = Zeroizing::new(view_scalar.to_bytes());
        for minor in 1..=MAX_SUBADDR_MINOR {
            let mut h = Keccak256::new();
            h.update(SUBADDR_DOMAIN);
            h.update(canonical_a.as_slice());
            h.update(0_u32.to_le_bytes());
            h.update(minor.to_le_bytes());
            let m = Scalar::from_bytes_mod_order(h.finalize().into());
            let sub = spend_pt + EdwardsPoint::mul_base(&m);
            if !sub.is_identity() {
                targets.insert(sub.compress().to_bytes());
            }
        }
    }
    Some((vk_bytes, targets))
}

/// Match Monero tx outputs against `targets`, verifying `RingCT` Pedersen commitments `outPk[i]`.
pub fn scan_xmr_tx_outputs<S: std::hash::BuildHasher>(
    tx_pubkeys: &[[u8; 32]],
    outputs: &[ParsedXmrOutput],
    view_secret: &[u8; 32],
    targets: &HashSet<[u8; 32], S>,
) -> Option<u64> {
    let h_point = CompressedEdwardsY(MONERO_H_BYTES).decompress()?;
    let a = Scalar::from_bytes_mod_order(*view_secret);
    let derivations: Vec<[u8; 32]> = tx_pubkeys
        .iter()
        .take(MAX_TX_PUBKEYS)
        .filter_map(|r| CompressedEdwardsY(*r).decompress())
        .map(|rp| (rp * a).mul_by_cofactor().compress().to_bytes())
        .collect();
    let (mut total, mut varint_buf) = (0_u64, Vec::with_capacity(10));
    for (idx, out) in outputs.iter().enumerate() {
        let Some(p_pt) = CompressedEdwardsY(out.output_pubkey).decompress() else {
            continue;
        };
        varint_buf.clear();
        push_varint(u64::try_from(idx).unwrap_or(0), &mut varint_buf);
        for deriv in &derivations {
            let hs = Scalar::from_bytes_mod_order(keccak256_two(deriv, &varint_buf));
            let cand = (p_pt - EdwardsPoint::mul_base(&hs)).compress();
            if targets.contains(cand.as_bytes()) {
                if let Some(amt) = verified_output_amount(out, &hs, &h_point) {
                    total = total.saturating_add(amt);
                }
                break;
            }
        }
    }
    (total > 0).then_some(total)
}

fn verified_output_amount(
    out: &ParsedXmrOutput,
    hs: &Scalar,
    h_point: &EdwardsPoint,
) -> Option<u64> {
    if out.plaintext_amount > 0 {
        return Some(out.plaintext_amount);
    }
    let enc = out.enc_amount?;
    let out_pk_bytes = out.out_pk?;
    let amt = decode_rct_amount(enc, hs.as_bytes());
    if amt == 0 {
        return None;
    }
    let y = Scalar::from_bytes_mod_order(keccak256_two(b"commitment_mask", hs.as_bytes()));
    let expected_c = EdwardsPoint::mul_base(&y) + Scalar::from(amt) * h_point;
    (expected_c.compress().to_bytes() == out_pk_bytes).then_some(amt)
}

fn keccak256_two(prefix: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(prefix);
    h.update(data);
    h.finalize().into()
}

fn decode_rct_amount(enc: [u8; 8], hs_bytes: &[u8; 32]) -> u64 {
    let mask = keccak256_two(b"amount", hs_bytes);
    let mut plain = [0_u8; 8];
    for i in 0..8 {
        plain[i] = enc[i] ^ mask[i];
    }
    u64::from_le_bytes(plain)
}
