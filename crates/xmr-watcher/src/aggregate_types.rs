//! Types and tier-aggregation helpers for `XmrPoller` transfer evaluation.

use std::collections::BTreeSet;

use types::WebhookEventType;

use crate::{PaymentStage, TransferEntry};

#[derive(Debug, Clone, Default)]
pub(crate) struct SubaddrPollState {
    pub(crate) stage: PaymentStage,
    pub(crate) seen_txids: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct MilestoneDispatch {
    pub(crate) stage: PaymentStage,
    pub(crate) event_type: WebhookEventType,
    pub(crate) amount_piconero: u64,
    pub(crate) confirmations: u64,
    pub(crate) tx_hash: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PollEvaluation {
    pub(crate) effective_stage: PaymentStage,
    pub(crate) current_txids: BTreeSet<String>,
    pub(crate) reorg_detected: bool,
    pub(crate) milestones: Vec<MilestoneDispatch>,
}

pub(crate) struct TierTotals {
    pub(crate) sum: u64,
    pub(crate) min_conf: u64,
    pub(crate) tx_hash: String,
    top_amount: u64,
    count: usize,
}

impl TierTotals {
    pub(crate) fn from_entries<'a>(
        entries: impl Iterator<Item = &'a TransferEntry>,
        min_conf: u64,
    ) -> Self {
        let mut out = Self {
            sum: 0,
            min_conf: u64::MAX,
            tx_hash: String::new(),
            top_amount: 0,
            count: 0,
        };
        for e in entries.filter(|e| e.confirmations >= min_conf) {
            out.sum = out.sum.saturating_add(e.amount);
            out.min_conf = out.min_conf.min(e.confirmations);
            out.count += 1;
            if out.tx_hash.is_empty()
                || e.amount > out.top_amount
                || (e.amount == out.top_amount && e.txid < out.tx_hash)
            {
                out.tx_hash.clone_from(&e.txid);
                out.top_amount = e.amount;
            }
        }
        if out.count == 0 {
            out.min_conf = 0;
        }
        out
    }

    pub(crate) fn satisfies(&self, expected: u64) -> bool {
        self.count > 0 && self.sum >= expected
    }

    pub(crate) fn into_milestone(
        self,
        stage: PaymentStage,
        event_type: WebhookEventType,
    ) -> MilestoneDispatch {
        MilestoneDispatch {
            stage,
            event_type,
            amount_piconero: self.sum,
            confirmations: self.min_conf,
            tx_hash: self.tx_hash,
        }
    }
}
