//! Observation extraction and Byzantine-tolerant cluster consensus for remote Monero daemons.

use crate::XmrWatcherError;
use crate::remote_quorum_types::{
    DaemonGetTxsResponse, DaemonTxObservation, MAX_HEIGHT_SKEW_BLOCKS, TxQuorumStatus,
};

pub(crate) fn extract_observation(
    resp: &DaemonGetTxsResponse,
    expected_tx_hash: &str,
) -> Option<DaemonTxObservation> {
    if resp.status != "OK" {
        return None;
    }
    let tx = resp.txs.iter().find(|t| t.tx_hash == expected_tx_hash)?;
    if tx.double_spend_seen {
        return Some(DaemonTxObservation {
            confirmations: 0,
            block_height: 0,
            in_pool: tx.in_pool,
            double_spend_seen: true,
        });
    }
    if tx.in_pool {
        return (tx.block_height == 0 && tx.confirmations.unwrap_or(0) == 0).then_some(
            DaemonTxObservation {
                confirmations: 0,
                block_height: 0,
                in_pool: true,
                double_spend_seen: false,
            },
        );
    }
    if tx.block_height == 0 || resp.top_block_height.is_some_and(|top| top < tx.block_height) {
        return None;
    }
    let top = resp.top_block_height?;
    let derived = top.checked_sub(tx.block_height)?.checked_add(1)?;
    let confirmations = tx.confirmations.map_or(derived, |c| c.min(derived));
    (confirmations > 0).then_some(DaemonTxObservation {
        confirmations,
        block_height: tx.block_height,
        in_pool: false,
        double_spend_seen: false,
    })
}

fn kth_highest_conf(window: &[DaemonTxObservation], k: usize) -> u64 {
    let mut confs: Vec<u64> = window.iter().map(|o| o.confirmations).collect();
    confs.sort_unstable_by(|a, b| b.cmp(a));
    confs.get(k.saturating_sub(1)).copied().unwrap_or(0)
}

fn best_confirmed_cluster(
    confirmed: &mut [DaemonTxObservation],
    min_quorum: usize,
) -> Result<Option<(usize, u64, u64)>, XmrWatcherError> {
    confirmed.sort_unstable_by_key(|o| o.block_height);
    let (mut best, mut tie_conflict, mut left) = (None::<(usize, u64, u64)>, false, 0_usize);
    for right in 0..confirmed.len() {
        while confirmed[right]
            .block_height
            .saturating_sub(confirmed[left].block_height)
            > MAX_HEIGHT_SKEW_BLOCKS
        {
            left += 1;
        }
        let w = &confirmed[left..=right];
        if w.len() < min_quorum {
            continue;
        }
        let cand = (w.len(), kth_highest_conf(w, min_quorum), w[0].block_height);
        match best {
            None => best = Some(cand),
            Some((b_len, _, _)) if cand.0 > b_len => {
                best = Some(cand);
                tie_conflict = false;
            }
            Some((b_len, b_c, b_h)) if cand.0 == b_len => {
                if cand.2.saturating_sub(b_h) > MAX_HEIGHT_SKEW_BLOCKS {
                    tie_conflict = true;
                } else if cand.1 < b_c {
                    best = Some(cand);
                }
            }
            Some(_) => {}
        }
    }
    if tie_conflict {
        return Err(XmrWatcherError::QuorumDisagreement(
            "conflicting equal-size height clusters",
        ));
    }
    Ok(best)
}

pub(crate) fn compute_quorum_consensus(
    tx_hash: &str,
    obs: &[DaemonTxObservation],
    min_quorum: usize,
) -> Result<TxQuorumStatus, XmrWatcherError> {
    if obs.iter().any(|o| o.double_spend_seen) {
        return Err(XmrWatcherError::QuorumDisagreement(
            "double spend seen by daemon",
        ));
    }
    if obs.len() < min_quorum {
        return Err(XmrWatcherError::QuorumUnavailable(
            "insufficient daemon quorum responses",
        ));
    }
    let pool_count = obs.iter().filter(|o| o.in_pool).count();
    let mut confirmed: Vec<DaemonTxObservation> =
        obs.iter().copied().filter(|o| !o.in_pool).collect();
    let best_conf = best_confirmed_cluster(&mut confirmed, min_quorum)?;
    match (pool_count >= min_quorum, best_conf) {
        (true, Some((c_len, _, _))) if pool_count == c_len => Err(
            XmrWatcherError::QuorumDisagreement("daemons evenly split on in_pool state"),
        ),
        (true, Some((c_len, _, _))) if pool_count > c_len => Ok(TxQuorumStatus {
            tx_hash: tx_hash.to_owned(),
            confirmations: 0,
            block_height: 0,
            in_pool: true,
            quorum_size: pool_count,
        }),
        (true, None) => Ok(TxQuorumStatus {
            tx_hash: tx_hash.to_owned(),
            confirmations: 0,
            block_height: 0,
            in_pool: true,
            quorum_size: pool_count,
        }),
        (_, Some((quorum_size, confirmations, block_height))) => Ok(TxQuorumStatus {
            tx_hash: tx_hash.to_owned(),
            confirmations,
            block_height,
            in_pool: false,
            quorum_size,
        }),
        (false, None) => Err(XmrWatcherError::QuorumDisagreement(
            "no consistent daemon cluster reached quorum",
        )),
    }
}
