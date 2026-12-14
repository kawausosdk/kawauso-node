//! Cryptographic work-credit verification (NUT-12 vouchers & server-verified drand HOPR tickets).

use std::time::Instant;

use node_rewards::{
    TICKET_PPM_SCALE, TicketOutcome, is_canonical_operator_id, verify_and_redeem_ticket,
    verify_and_redeem_voucher,
};

pub use crate::credit_types::{
    RedeemedCreditSummary, WorkCredit, bind_voucher_secret_to_transcript, credit_transcript_digest,
};
use crate::credit_types::{check_voucher_transcript, now_unix_secs};
use crate::{RelayNodeError, RelayNodeState};

impl RelayNodeState {
    pub(crate) fn expected_operator_id(&self) -> Option<String> {
        self.local_descriptor
            .as_ref()
            .map(p2p_discovery::SignedPeerDescriptor::operator_id)
            .or_else(|| self.local_operator_id.clone())
            .filter(|id| is_canonical_operator_id(id))
    }

    /// Cryptographically verify and atomically redeem an attached work voucher or ticket in RAM.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::VoucherOrTicketRejected`] on invalid proof, expiry, or replay.
    pub fn verify_credit(
        &self,
        credit: &WorkCredit,
    ) -> Result<RedeemedCreditSummary, RelayNodeError> {
        self.verify_credit_at_with_transcript(credit, now_unix_secs(), None)
    }

    /// Verify and redeem a work credit bound to `(context_domain, payload)` at current time.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::VoucherOrTicketRejected`] on invalid proof or transcript mismatch.
    pub fn verify_credit_for_transcript(
        &self,
        credit: &WorkCredit,
        context_domain: &str,
        payload: &[u8],
    ) -> Result<RedeemedCreditSummary, RelayNodeError> {
        let digest = credit_transcript_digest(context_domain, payload);
        self.verify_credit_at_with_transcript(credit, now_unix_secs(), Some(&digest))
    }

    /// Verify and redeem a work credit at an explicit Unix timestamp `now_unix`.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::VoucherOrTicketRejected`] on invalid proof, expiry, or replay.
    pub fn verify_credit_at(
        &self,
        credit: &WorkCredit,
        now_unix: u64,
    ) -> Result<RedeemedCreditSummary, RelayNodeError> {
        self.verify_credit_at_with_transcript(credit, now_unix, None)
    }

    /// Verify and redeem a work credit at `now_unix`, enforcing optional transcript binding.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::VoucherOrTicketRejected`] on invalid proof, missing operator ID,
    /// sub-minimum expected value, transcript mismatch, missing drand beacon, or replay.
    pub fn verify_credit_at_with_transcript(
        &self,
        credit: &WorkCredit,
        now_unix: u64,
        transcript: Option<&[u8; 32]>,
    ) -> Result<RedeemedCreditSummary, RelayNodeError> {
        let transcript_hex = transcript.map(hex::encode);
        match credit {
            WorkCredit::BlindVoucher { voucher } => {
                check_voucher_transcript(&voucher.secret_x, transcript_hex.as_deref())?;
                let keysets = self
                    .voucher_keysets
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                verify_and_redeem_voucher(voucher, &keysets, now_unix, &self.spent_vouchers)
                    .map_err(|_| RelayNodeError::VoucherOrTicketRejected)?;
                Ok(RedeemedCreditSummary {
                    kind: "nut12_blind_voucher".into(),
                    is_winner: true,
                    payout_units: voucher.amount_units,
                    transcript_digest_hex: transcript_hex,
                })
            }
            WorkCredit::ProbabilisticTicket { ticket } => {
                self.redeem_ticket_inner(ticket, now_unix, transcript_hex)
            }
        }
    }

    fn redeem_ticket_inner(
        &self,
        ticket: &node_rewards::ProbabilisticTicket,
        now_unix: u64,
        transcript_digest_hex: Option<String>,
    ) -> Result<RedeemedCreditSummary, RelayNodeError> {
        let issuer_pk = self
            .ticket_issuer_pubkey
            .ok_or(RelayNodeError::VoucherOrTicketRejected)?;
        let expected_op = self
            .expected_operator_id()
            .ok_or(RelayNodeError::VoucherOrTicketRejected)?;
        if ticket.recipient_operator_id != expected_op {
            return Err(RelayNodeError::VoucherOrTicketRejected);
        }
        let expected_val = u128::from(ticket.face_value_units) * u128::from(ticket.win_prob_ppm)
            / u128::from(TICKET_PPM_SCALE);
        if expected_val < u128::from(self.min_ticket_expected_units.max(1)) {
            return Err(RelayNodeError::VoucherOrTicketRejected);
        }
        let rand_bytes = self
            .lookup_verified_drand_round(ticket.drand_round)
            .ok_or(RelayNodeError::VoucherOrTicketRejected)?;
        let out: TicketOutcome = verify_and_redeem_ticket(
            ticket,
            &issuer_pk,
            &rand_bytes,
            now_unix,
            &self.spent_tickets,
        )
        .map_err(|_| RelayNodeError::VoucherOrTicketRejected)?;
        Ok(RedeemedCreditSummary {
            kind: "hopr_probabilistic_ticket".into(),
            is_winner: out.is_winner,
            payout_units: out.payout_units,
            transcript_digest_hex,
        })
    }

    fn lookup_verified_drand_round(&self, round: u64) -> Option<[u8; 32]> {
        let entry = self.drand_beacons.get(&round)?;
        let (randomness, exp) = *entry.value();
        (Instant::now() < exp).then_some(randomness)
    }
}
