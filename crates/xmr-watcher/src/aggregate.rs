//! Per-subaddress valid transfer aggregation, milestone calculation, and reorg detection.

use std::collections::{BTreeMap, BTreeSet};

use types::WebhookEventType;

use crate::aggregate_types::{MilestoneDispatch, PollEvaluation, SubaddrPollState, TierTotals};
use crate::{PaymentStage, TransferEntry, WatchedSubaddress};

pub(crate) fn evaluate_subaddress(
    account_index: u32,
    sub: &WatchedSubaddress,
    pool: &[TransferEntry],
    incoming: &[TransferEntry],
    prev: &SubaddrPollState,
) -> PollEvaluation {
    let mut valid: BTreeMap<&str, &TransferEntry> = BTreeMap::new();
    for entry in pool.iter().chain(incoming.iter()) {
        if is_valid_entry(entry, account_index, sub.subaddress_index) {
            valid
                .entry(entry.txid.as_str())
                .and_modify(|cur| {
                    if entry.confirmations >= cur.confirmations {
                        *cur = entry;
                    }
                })
                .or_insert(entry);
        }
    }

    let current_txids: BTreeSet<String> = valid.keys().map(|k| (*k).to_owned()).collect();
    let det = TierTotals::from_entries(valid.values().copied(), 0);
    let conf = TierTotals::from_entries(valid.values().copied(), 1);
    let spend = TierTotals::from_entries(valid.values().copied(), 10);

    let meets_det = det.satisfies(sub.expected_piconero);
    let meets_conf = conf.satisfies(sub.expected_piconero);
    let meets_spend = spend.satisfies(sub.expected_piconero);
    let supported = stage_from_flags(meets_det, meets_conf, meets_spend);

    let retained = retained_stage(&valid, &prev.seen_txids, sub.expected_piconero);
    let missing_prev = !prev.seen_txids.is_subset(&current_txids);
    let reorg_detected = prev.stage > PaymentStage::None
        && (supported < prev.stage || (missing_prev && retained < prev.stage));
    let effective_stage = if reorg_detected {
        prev.stage.min(retained)
    } else {
        prev.stage
    };

    let mut milestones: Vec<MilestoneDispatch> = Vec::new();
    if !meets_conf && meets_det && effective_stage < PaymentStage::Detected {
        milestones
            .push(det.into_milestone(PaymentStage::Detected, WebhookEventType::PaymentDetected));
    }
    if meets_conf && effective_stage < PaymentStage::Confirmed {
        milestones
            .push(conf.into_milestone(PaymentStage::Confirmed, WebhookEventType::PaymentConfirmed));
    }
    if meets_spend && effective_stage < PaymentStage::Spendable {
        milestones.push(
            spend.into_milestone(PaymentStage::Spendable, WebhookEventType::PaymentSpendable),
        );
    }

    PollEvaluation {
        effective_stage,
        current_txids,
        reorg_detected,
        milestones,
    }
}

fn is_valid_entry(e: &TransferEntry, account_index: u32, subaddress_index: u32) -> bool {
    e.subaddr_index.major == account_index
        && e.subaddr_index.minor == subaddress_index
        && e.unlock_time == 0
        && !e.double_spend_seen
        && e.amount > 0
        && !e.txid.is_empty()
}

fn retained_stage(
    valid: &BTreeMap<&str, &TransferEntry>,
    prev_txids: &BTreeSet<String>,
    expected: u64,
) -> PaymentStage {
    let check = |min_conf| {
        TierTotals::from_entries(
            valid
                .iter()
                .filter(|(id, _)| prev_txids.contains(**id))
                .map(|(_, e)| *e),
            min_conf,
        )
        .satisfies(expected)
    };
    stage_from_flags(check(0), check(1), check(10))
}

const fn stage_from_flags(det: bool, conf: bool, spend: bool) -> PaymentStage {
    if spend {
        PaymentStage::Spendable
    } else if conf {
        PaymentStage::Confirmed
    } else if det {
        PaymentStage::Detected
    } else {
        PaymentStage::None
    }
}
