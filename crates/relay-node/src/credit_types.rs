//! Work-credit request/summary types and BLAKE3 transcript binding helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use node_rewards::{BlindWorkVoucher, ProbabilisticTicket};
use serde::{Deserialize, Serialize};

use crate::RelayNodeError;

const TRANSCRIPT_DOMAIN: &[u8] = b"kawauso.credit_transcript.v1\0";
const BOUND_VOUCHER_PREFIX: &str = "bind:";

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn check_voucher_transcript(
    secret_x: &str,
    transcript_hex: Option<&str>,
) -> Result<(), RelayNodeError> {
    if let Some(rest) = secret_x.strip_prefix(BOUND_VOUCHER_PREFIX) {
        let expected = transcript_hex.ok_or(RelayNodeError::VoucherOrTicketRejected)?;
        if rest.split(':').next().unwrap_or("") != expected {
            return Err(RelayNodeError::VoucherOrTicketRejected);
        }
    }
    Ok(())
}

/// Cryptographic work credit attached to a `/v1/relay/task` or `/v1/asp/chunk` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "credit_kind", rename_all = "snake_case")]
pub enum WorkCredit {
    BlindVoucher { voucher: BlindWorkVoucher },
    ProbabilisticTicket { ticket: ProbabilisticTicket },
}

/// Summary returned when a work credit is verified & redeemed in RAM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemedCreditSummary {
    pub kind: String,
    pub is_winner: bool,
    pub payout_units: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_digest_hex: Option<String>,
}

/// Compute a domain-separated `BLAKE3` transcript digest binding a work credit to request payload.
#[must_use]
pub fn credit_transcript_digest(context_domain: &str, payload: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TRANSCRIPT_DOMAIN);
    h.update(context_domain.as_bytes());
    h.update(&[0]);
    h.update(payload);
    *h.finalize().as_bytes()
}

/// Format a transcript-bound NUT-12 voucher secret (`bind:<64-hex-transcript>:<nonce>`).
#[must_use]
pub fn bind_voucher_secret_to_transcript(transcript: &[u8; 32], nonce_hex: &str) -> String {
    format!(
        "{BOUND_VOUCHER_PREFIX}{}:{nonce_hex}",
        hex::encode(transcript)
    )
}
