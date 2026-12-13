//! Canonical encoding, bounds validation, and nullifier derivation for probabilistic tickets.

use crate::RewardError;
use crate::tickets::{ProbabilisticTicket, TICKET_PPM_SCALE, TicketOutcome};

pub(crate) fn check_ticket_bounds(
    recipient: &str,
    value: u64,
    ppm: u32,
    drand_round: u64,
) -> Result<(), RewardError> {
    if recipient.trim().is_empty()
        || value == 0
        || ppm == 0
        || ppm > TICKET_PPM_SCALE
        || drand_round == 0
    {
        return Err(RewardError::InvalidOrSpentTicket);
    }
    Ok(())
}

fn push_len(buf: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

pub(crate) fn canonical_ticket_bytes(t: &ProbabilisticTicket) -> Vec<u8> {
    const PREFIX: &[u8] = b"kawauso.hopr_ticket.v2\0";
    let cap = PREFIX.len()
        + (4 + t.ticket_id.len())
        + (4 + t.recipient_operator_id.len())
        + 8 * 4
        + 4
        + (4 + t.challenge_nonce_hex.len());
    let mut b = Vec::with_capacity(cap);
    b.extend_from_slice(PREFIX);
    push_len(&mut b, &t.ticket_id);
    push_len(&mut b, &t.recipient_operator_id);
    b.extend_from_slice(&t.epoch_unix.to_be_bytes());
    b.extend_from_slice(&t.expires_at_unix.to_be_bytes());
    b.extend_from_slice(&t.drand_round.to_be_bytes());
    b.extend_from_slice(&t.face_value_units.to_be_bytes());
    b.extend_from_slice(&t.win_prob_ppm.to_be_bytes());
    push_len(&mut b, &t.challenge_nonce_hex);
    b
}

pub(crate) fn ticket_nullifier(t: &ProbabilisticTicket) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"kawauso.hopr_ticket.nullifier.v2\0");
    h.update(t.ticket_id.as_bytes());
    h.update(b"|");
    h.update(t.challenge_nonce_hex.as_bytes());
    hex::encode(h.finalize().as_bytes())
}

pub(crate) fn evaluate_ticket_draw(
    ticket: &ProbabilisticTicket,
    sig_arr: &[u8; 64],
    drand_randomness: &[u8],
    nullifier_hex: String,
) -> Result<TicketOutcome, RewardError> {
    let mut draw = blake3::Hasher::new();
    draw.update(b"kawauso.hopr_ticket.draw.v2\0");
    draw.update(sig_arr);
    draw.update(&ticket.drand_round.to_be_bytes());
    draw.update(drand_randomness);
    let sample: [u8; 8] = draw.finalize().as_bytes()[..8]
        .try_into()
        .map_err(|_| RewardError::InvalidOrSpentTicket)?;
    let (ppm, scale) = (
        u128::from(ticket.win_prob_ppm),
        u128::from(TICKET_PPM_SCALE),
    );
    let threshold = u64::try_from(u128::from(u64::MAX) * ppm / scale).unwrap_or(u64::MAX);
    let is_winner =
        ticket.win_prob_ppm == TICKET_PPM_SCALE || u64::from_be_bytes(sample) <= threshold;
    let expected_value_units =
        u64::try_from(u128::from(ticket.face_value_units) * ppm / scale).unwrap_or(0);
    Ok(TicketOutcome {
        is_winner,
        nullifier_hex,
        payout_units: if is_winner {
            ticket.face_value_units
        } else {
            0
        },
        expected_value_units,
    })
}
