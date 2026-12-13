//! Per-denomination voucher mint keyset registry, oblivious hash-to-curve, and DLEQ transcripts.

use std::collections::HashMap;

use curve25519_dalek::{
    constants::{ED25519_BASEPOINT_POINT, ED25519_BASEPOINT_TABLE},
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use sha2::{Digest, Sha256};

use crate::{BlindWorkVoucher, RewardError};

const H2C_DOMAIN: &[u8] = b"kawauso.nut00.h2c.v2\0";
const DLEQ_DOMAIN: &[u8] = b"kawauso.nut12.dleq.v2\0";

/// Registry binding `(keyset_id, amount_units)` pairs to distinct per-denomination mint pubkeys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoucherKeysetRegistry {
    keys: HashMap<(String, u64), [u8; 32]>,
}

impl VoucherKeysetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, keyset_id: impl Into<String>, amount_units: u64, pk: [u8; 32]) {
        self.keys.insert((keyset_id.into(), amount_units), pk);
    }

    #[must_use]
    pub fn with_key(mut self, keyset_id: impl Into<String>, amount: u64, pk: [u8; 32]) -> Self {
        self.register(keyset_id, amount, pk);
        self
    }

    pub fn lookup(&self, keyset_id: &str, amount_units: u64) -> Option<[u8; 32]> {
        self.keys
            .get(&(keyset_id.to_owned(), amount_units))
            .copied()
    }
}

/// Oblivious try-and-increment hash-to-curve onto the prime-order Ed25519 subgroup
/// (unknown discrete log relative to `G`, cofactor-cleared, non-identity).
///
/// # Errors
/// Returns [`RewardError::InvalidOrSpentVoucher`] only if all `u32` counters fail to decompress.
pub fn hash_to_curve(secret: &[u8]) -> Result<EdwardsPoint, RewardError> {
    for counter in 0_u32..u32::MAX {
        let mut d = Sha256::new();
        d.update(H2C_DOMAIN);
        d.update(secret);
        d.update(counter.to_be_bytes());
        let bytes: [u8; 32] = d.finalize().into();
        if let Some(pt) = CompressedEdwardsY(bytes).decompress() {
            let prime = pt.mul_by_cofactor();
            if !prime.is_identity() && prime.is_torsion_free() {
                return Ok(prime);
            }
        }
    }
    Err(RewardError::InvalidOrSpentVoucher)
}

/// Compute Fiat-Shamir DLEQ challenge scalar committing to `G`, `Y`, `A`, `C`, `R1`, `R2`,
/// `keyset_id`, `amount_units`, and `expires_at_unix`.
#[expect(
    clippy::too_many_arguments,
    reason = "full Fiat-Shamir DLEQ transcript"
)]
pub(crate) fn dleq_challenge(
    y_pt: &EdwardsPoint,
    a_compressed: &[u8; 32],
    c_pt: &EdwardsPoint,
    r1: &EdwardsPoint,
    r2: &EdwardsPoint,
    keyset_id: &str,
    amount_units: u64,
    expires_at_unix: u64,
) -> Scalar {
    let mut h = Sha256::new();
    h.update(DLEQ_DOMAIN);
    h.update(ED25519_BASEPOINT_POINT.compress().as_bytes());
    h.update(y_pt.compress().as_bytes());
    h.update(a_compressed);
    h.update(c_pt.compress().as_bytes());
    h.update(r1.compress().as_bytes());
    h.update(r2.compress().as_bytes());
    let ks_len = u32::try_from(keyset_id.len()).unwrap_or(u32::MAX);
    h.update(ks_len.to_be_bytes());
    h.update(keyset_id.as_bytes());
    h.update(amount_units.to_be_bytes());
    h.update(expires_at_unix.to_be_bytes());
    Scalar::from_bytes_mod_order(h.finalize().into())
}

/// Mint a NUT-12 blind work voucher with a valid DLEQ proof bound to `(keyset_id, amount_units, expires_at_unix)`.
///
/// # Errors
/// Returns [`RewardError::InvalidOrSpentVoucher`] on invalid parameters or curve failure.
pub fn mint_signed_voucher(
    mint_secret: &Scalar,
    nonce_k: &Scalar,
    keyset_id: impl Into<String>,
    amount_units: u64,
    secret_x: impl Into<String>,
    expires_at_unix: u64,
) -> Result<BlindWorkVoucher, RewardError> {
    let (keyset_id, secret_x) = (keyset_id.into(), secret_x.into());
    if amount_units == 0 || keyset_id.trim().is_empty() || secret_x.trim().is_empty() {
        return Err(RewardError::InvalidOrSpentVoucher);
    }
    let a_pub = (mint_secret * ED25519_BASEPOINT_TABLE)
        .compress()
        .to_bytes();
    let y_pt = hash_to_curve(secret_x.as_bytes())?;
    let c_pt = mint_secret * y_pt;
    let (r1, r2) = (nonce_k * ED25519_BASEPOINT_TABLE, nonce_k * y_pt);
    let chall_e = dleq_challenge(
        &y_pt,
        &a_pub,
        &c_pt,
        &r1,
        &r2,
        &keyset_id,
        amount_units,
        expires_at_unix,
    );
    let resp_s = nonce_k + chall_e * mint_secret;
    Ok(BlindWorkVoucher {
        keyset_id,
        amount_units,
        expires_at_unix,
        secret_x,
        signature_c_hex: hex::encode(c_pt.compress().as_bytes()),
        dleq_e_hex: hex::encode(chall_e.to_bytes()),
        dleq_s_hex: hex::encode(resp_s.to_bytes()),
    })
}
