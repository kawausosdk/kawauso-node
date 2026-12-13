//! Byzantine-tolerant quorum verdict evaluation across disjoint worker detection attestations.

use std::collections::BTreeMap;

use dashmap::DashMap;

use crate::PaymentStage;
use crate::remote_quorum_types::MAX_HEIGHT_SKEW_BLOCKS;
use crate::worker_detect_types::{
    MIN_WORKER_QUORUM, SPENDABLE_CONFIRMATIONS, WatchTicket, WorkerDetectionAttestation,
    WorkerQuorumVerdict,
};

#[derive(Clone, Copy)]
struct Sample(u64, u64, u64); // (confirmations, piconero, block_height)

struct Cluster(u64, u64, u64, usize); // (confirmations, piconero, block_height, agreeing)

fn second_highest(iter: impl Iterator<Item = u64>) -> u64 {
    let (mut first, mut second) = (0_u64, 0_u64);
    for v in iter {
        if v >= first {
            second = first;
            first = v;
        } else if v > second {
            second = v;
        }
    }
    second
}

fn best_confirmed_cluster(confirmed: &mut [Sample]) -> (Option<Cluster>, bool) {
    confirmed.sort_unstable_by_key(|s| s.2);
    let (mut best, mut tie_conflict, mut left) = (None::<Cluster>, false, 0_usize);
    for right in 0..confirmed.len() {
        while confirmed[right].2.saturating_sub(confirmed[left].2) > MAX_HEIGHT_SKEW_BLOCKS {
            left += 1;
        }
        let w = &confirmed[left..=right];
        if w.len() < MIN_WORKER_QUORUM {
            continue;
        }
        let cand = Cluster(
            second_highest(w.iter().map(|s| s.0)),
            second_highest(w.iter().map(|s| s.1)),
            w[0].2,
            w.len(),
        );
        match best.as_ref() {
            None => best = Some(cand),
            Some(b) if cand.3 > b.3 => {
                best = Some(cand);
                tie_conflict = false;
            }
            Some(b) if cand.3 == b.3 => {
                if cand.2.saturating_sub(b.2) > MAX_HEIGHT_SKEW_BLOCKS {
                    tie_conflict = true;
                } else if (cand.0, cand.1) < (b.0, b.1) {
                    best = Some(cand);
                }
            }
            Some(_) => {}
        }
    }
    (best, tie_conflict)
}

fn evaluate_tx_group(group: &mut [Sample]) -> Option<Cluster> {
    if group.len() < MIN_WORKER_QUORUM {
        return None;
    }
    let mut confirmed_len = 0_usize;
    for i in 0..group.len() {
        if group[i].0 > 0 {
            group.swap(confirmed_len, i);
            confirmed_len += 1;
        }
    }
    let (best, tie_conflict) = best_confirmed_cluster(&mut group[..confirmed_len]);
    if tie_conflict {
        return None;
    }
    best.or_else(|| {
        (group.len() > confirmed_len).then(|| {
            Cluster(0, second_highest(group.iter().map(|s| s.1)), 0, group.len())
        })
    })
}

fn stage_for(confirmations: u64, min_confirmations: u64) -> PaymentStage {
    if confirmations >= min_confirmations.max(SPENDABLE_CONFIRMATIONS) {
        PaymentStage::Spendable
    } else if confirmations >= min_confirmations {
        PaymentStage::Confirmed
    } else {
        PaymentStage::Detected
    }
}

pub(crate) fn evaluate_attestations(
    ticket: &WatchTicket,
    attestations: &DashMap<String, WorkerDetectionAttestation>,
) -> WorkerQuorumVerdict {
    let mut by_tx: BTreeMap<String, Vec<Sample>> = BTreeMap::new();
    for entry in attestations {
        let a = entry.value();
        if a.piconero >= ticket.expected_piconero {
            let s = Sample(a.confirmations, a.piconero, a.block_height);
            if let Some(bucket) = by_tx.get_mut(&a.tx_hash) {
                bucket.push(s);
            } else {
                by_tx.insert(a.tx_hash.clone(), vec![s]);
            }
        }
    }
    let mut best = WorkerQuorumVerdict {
        ticket_id: ticket.ticket_id.clone(),
        stage: PaymentStage::None,
        tx_hash: None,
        confirmations: 0,
        piconero: 0,
        block_height: 0,
        agreeing_operators: by_tx.values().map(Vec::len).max().unwrap_or(0),
    };
    for (tx_hash, mut group) in by_tx {
        let Some(Cluster(confs, pico, height, agreeing)) = evaluate_tx_group(&mut group) else {
            continue;
        };
        let stage = stage_for(confs, ticket.min_confirmations);
        let better = stage > best.stage
            || (stage == best.stage
                && (best.tx_hash.is_none() || agreeing > best.agreeing_operators));
        if better {
            best = WorkerQuorumVerdict {
                ticket_id: ticket.ticket_id.clone(),
                stage,
                tx_hash: Some(tx_hash),
                confirmations: confs,
                piconero: pico,
                block_height: height,
                agreeing_operators: agreeing,
            };
        }
    }
    best
}
