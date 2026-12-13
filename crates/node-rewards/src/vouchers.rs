//! Blind Chaumian e-cash vouchers (NUT-00/12/22) with oblivious H2C and atomic RAM nullifiers.

use std::time::Duration;

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use serde::{Deserialize, Serialize};

use crate::RewardError;
use crate::nullifiers::NullifierCache;
pub use crate::privacy_pool_fee::{PrivacyPoolFeeBinding, bind_privacy_pool_relay_fee};
use crate::voucher_registry::dleq_challenge;
pub use crate::voucher_registry::{VoucherKeysetRegistry, hash_to_curve, mint_signed_voucher};

/// Maximum voucher lifetime (`25` minutes), strictly shorter than [`VOUCHER_NULLIFIER_TTL`].
pub const MAX_VOUCHER_TTL_SECS: u64 = 1_500;
/// RAM nullifier retention TTL (`30` minutes) preventing post-expiry replay.
pub const VOUCHER_NULLIFIER_TTL: Duration = Duration::from_secs(1_800);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindWorkVoucher {
    pub keyset_id: String,
    pub amount_units: u64,
    pub expires_at_unix: u64,
    pub secret_x: String,
    pub signature_c_hex: String,
    pub dleq_e_hex: String,
    pub dleq_s_hex: String,
}

/// Verify per-denomination NUT-12 DLEQ proof, bounded expiry, and atomically redeem in RAM.
///
/// # Errors
/// Returns [`RewardError::InvalidOrSpentVoucher`] on invalid proof, expiry, torsion, or replay.
pub fn verify_and_redeem_voucher(
    voucher: &BlindWorkVoucher,
    registry: &VoucherKeysetRegistry,
    now_unix: u64,
    spent_nullifiers: &NullifierCache,
) -> Result<(), RewardError> {
    if voucher.amount_units == 0
        || voucher.secret_x.trim().is_empty()
        || voucher.keyset_id.trim().is_empty()
        || voucher.expires_at_unix <= now_unix
        || voucher.expires_at_unix > now_unix.saturating_add(MAX_VOUCHER_TTL_SECS)
    {
        return Err(RewardError::InvalidOrSpentVoucher);
    }
    let mint_pubkey = registry
        .lookup(&voucher.keyset_id, voucher.amount_units)
        .ok_or(RewardError::InvalidOrSpentVoucher)?;
    let a_pt = decode_prime_point(&mint_pubkey)?;
    let c_pt = decode_point_hex(&voucher.signature_c_hex)?;
    let e_sc = decode_canonical_scalar(&voucher.dleq_e_hex)?;
    let s_sc = decode_canonical_scalar(&voucher.dleq_s_hex)?;
    let y_pt = hash_to_curve(voucher.secret_x.as_bytes())?;
    let r1 = (&s_sc * ED25519_BASEPOINT_TABLE) - (e_sc * a_pt);
    let r2 = (s_sc * y_pt) - (e_sc * c_pt);
    let expected = dleq_challenge(
        &y_pt,
        &mint_pubkey,
        &c_pt,
        &r1,
        &r2,
        &voucher.keyset_id,
        voucher.amount_units,
        voucher.expires_at_unix,
    );
    if expected != e_sc {
        return Err(RewardError::InvalidOrSpentVoucher);
    }
    let nullifier = voucher_nullifier(voucher);
    if !spent_nullifiers.try_insert_unique(nullifier, VOUCHER_NULLIFIER_TTL) {
        return Err(RewardError::InvalidOrSpentVoucher);
    }
    Ok(())
}

fn voucher_nullifier(v: &BlindWorkVoucher) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"kawauso.nut12.nullifier.v2\0");
    h.update(v.keyset_id.as_bytes());
    h.update(&[0]);
    h.update(&v.amount_units.to_be_bytes());
    h.update(v.secret_x.as_bytes());
    hex::encode(h.finalize().as_bytes())
}

fn decode_prime_point(arr: &[u8; 32]) -> Result<EdwardsPoint, RewardError> {
    let pt = CompressedEdwardsY(*arr)
        .decompress()
        .ok_or(RewardError::InvalidOrSpentVoucher)?;
    if pt.is_identity() || !pt.is_torsion_free() {
        return Err(RewardError::InvalidOrSpentVoucher);
    }
    Ok(pt)
}

fn decode_point_hex(h: &str) -> Result<EdwardsPoint, RewardError> {
    let mut arr = [0_u8; 32];
    hex::decode_to_slice(h, &mut arr).map_err(|_| RewardError::InvalidOrSpentVoucher)?;
    decode_prime_point(&arr)
}

fn decode_canonical_scalar(h: &str) -> Result<Scalar, RewardError> {
    let mut arr = [0_u8; 32];
    hex::decode_to_slice(h, &mut arr).map_err(|_| RewardError::InvalidOrSpentVoucher)?;
    Option::<Scalar>::from(Scalar::from_canonical_bytes(arr))
        .ok_or(RewardError::InvalidOrSpentVoucher)
}
