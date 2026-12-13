//! HOPR-style probabilistic winning tickets for high-frequency micro-work with atomic RAM nullifiers.

use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use trng::MixedRng;

use crate::RewardError;
use crate::nullifiers::NullifierCache;
use crate::ticket_codec::{
    canonical_ticket_bytes, check_ticket_bounds, evaluate_ticket_draw, ticket_nullifier,
};

pub const TICKET_PPM_SCALE: u32 = 1_000_000;
/// Maximum ticket lifetime (`50` minutes), strictly shorter than [`TICKET_NULLIFIER_TTL`].
pub const MAX_TICKET_TTL_SECS: u64 = 3_000;
/// RAM nullifier retention TTL (`60` minutes) preventing post-expiry replay.
pub const TICKET_NULLIFIER_TTL: Duration = Duration::from_secs(3_600);
const MAX_EPOCH_SKEW_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbabilisticTicket {
    pub ticket_id: String,
    pub epoch_unix: u64,
    pub expires_at_unix: u64,
    pub drand_round: u64,
    pub recipient_operator_id: String,
    pub face_value_units: u64,
    pub win_prob_ppm: u32,
    pub challenge_nonce_hex: String,
    pub issuer_sig_ed25519_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketOutcome {
    pub is_winner: bool,
    pub nullifier_hex: String,
    pub payout_units: u64,
    pub expected_value_units: u64,
}

/// Issue a signed HOPR-style probabilistic work ticket bound to a `drand_round` and expiry.
///
/// # Errors
/// Returns [`RewardError::InvalidOrSpentTicket`] if probability, value, expiry, or round is invalid.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit ticket issuance parameters"
)]
pub fn issue_probabilistic_ticket(
    rng: &mut MixedRng,
    issuer_secret: &[u8; 32],
    recipient_operator_id: &str,
    face_value_units: u64,
    win_prob_ppm: u32,
    epoch_unix: u64,
    expires_at_unix: u64,
    drand_round: u64,
) -> Result<ProbabilisticTicket, RewardError> {
    check_ticket_bounds(
        recipient_operator_id,
        face_value_units,
        win_prob_ppm,
        drand_round,
    )?;
    if expires_at_unix <= epoch_unix
        || expires_at_unix > epoch_unix.saturating_add(MAX_TICKET_TTL_SECS)
    {
        return Err(RewardError::InvalidOrSpentTicket);
    }
    let (mut id_raw, mut nonce_raw) = ([0_u8; 16], [0_u8; 32]);
    rng.fill_bytes(&mut id_raw);
    rng.fill_bytes(&mut nonce_raw);
    let mut ticket = ProbabilisticTicket {
        ticket_id: format!("tkt_{}", hex::encode(id_raw)),
        epoch_unix,
        expires_at_unix,
        drand_round,
        recipient_operator_id: recipient_operator_id.to_owned(),
        face_value_units,
        win_prob_ppm,
        challenge_nonce_hex: hex::encode(nonce_raw),
        issuer_sig_ed25519_hex: String::new(),
    };
    let sig = SigningKey::from_bytes(issuer_secret).sign(&canonical_ticket_bytes(&ticket));
    ticket.issuer_sig_ed25519_hex = hex::encode(sig.to_bytes());
    Ok(ticket)
}

/// Verify strict Ed25519 signature, bounded expiry, atomic RAM nullifier, and `BLAKE3` draw
/// using server-verified `drand_randomness` for `ticket.drand_round`.
///
/// # Errors
/// Returns [`RewardError::InvalidOrSpentTicket`] on bad signature, expiry, bounds, or replay.
pub fn verify_and_redeem_ticket(
    ticket: &ProbabilisticTicket,
    issuer_pubkey: &[u8; 32],
    drand_randomness: &[u8],
    now_unix: u64,
    spent_nullifiers: &NullifierCache,
) -> Result<TicketOutcome, RewardError> {
    check_ticket_bounds(
        &ticket.recipient_operator_id,
        ticket.face_value_units,
        ticket.win_prob_ppm,
        ticket.drand_round,
    )?;
    if drand_randomness.len() < 32
        || ticket.expires_at_unix <= now_unix
        || ticket.expires_at_unix > now_unix.saturating_add(MAX_TICKET_TTL_SECS)
        || ticket.epoch_unix > now_unix.saturating_add(MAX_EPOCH_SKEW_SECS)
        || ticket.expires_at_unix <= ticket.epoch_unix
    {
        return Err(RewardError::InvalidOrSpentTicket);
    }
    let vk =
        VerifyingKey::from_bytes(issuer_pubkey).map_err(|_| RewardError::InvalidOrSpentTicket)?;
    let sig_arr: [u8; 64] = hex::decode(&ticket.issuer_sig_ed25519_hex)
        .map_err(|_| RewardError::InvalidOrSpentTicket)?
        .try_into()
        .map_err(|_| RewardError::InvalidOrSpentTicket)?;
    vk.verify_strict(
        &canonical_ticket_bytes(ticket),
        &Signature::from_bytes(&sig_arr),
    )
    .map_err(|_| RewardError::InvalidOrSpentTicket)?;

    let nullifier_hex = ticket_nullifier(ticket);
    if !spent_nullifiers.try_insert_unique(nullifier_hex.clone(), TICKET_NULLIFIER_TTL) {
        return Err(RewardError::InvalidOrSpentTicket);
    }
    evaluate_ticket_draw(ticket, &sig_arr, drand_randomness, nullifier_hex)
}
