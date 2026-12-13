//! Webhook event serialization, BLAKE3 `event_id` hashing, and state pruning for `XmrPoller`.

use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::{DashMap, DashSet};
use types::{PaymentWebhookEvent, SettlementRail};
use webhook_hmac::{WebhookDispatcher, WebhookSecret};

use crate::aggregate_types::{MilestoneDispatch, SubaddrPollState};
use crate::{PaymentStage, WatchedSubaddress, XmrWatcherError, format_piconero_xmr};

pub(crate) const MAX_STATE_ENTRIES: usize = 10_000;

/// Build and dispatch an HMAC-signed payment milestone webhook with a 64-hex BLAKE3 `event_id`.
pub(crate) async fn dispatch_milestone(
    dispatcher: &WebhookDispatcher,
    secret: &WebhookSecret,
    sub: &WatchedSubaddress,
    m: &MilestoneDispatch,
) -> Result<(), XmrWatcherError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let preimage = format!("{}:{}:{:?}", sub.swap_id, m.tx_hash, m.event_type);
    let event_id = blake3::hash(preimage.as_bytes()).to_hex().to_string();
    let event = PaymentWebhookEvent {
        event_id,
        event_type: m.event_type,
        swap_id: sub.swap_id.clone(),
        settlement_rail: SettlementRail::NativeXmr,
        asset: "XMR".into(),
        amount: format_piconero_xmr(m.amount_piconero),
        confirmations: u32::try_from(m.confirmations).unwrap_or(u32::MAX),
        tx_hash: m.tx_hash.clone(),
        occurred_at_unix: now,
    };
    let payload = serde_json::to_vec(&event)?;
    let _ = dispatcher
        .dispatch(&sub.target_url, secret.as_bytes(), now, payload)
        .await?;
    Ok(())
}

pub(crate) fn prune_poller_maps(
    watched: &DashMap<u32, (WatchedSubaddress, Instant)>,
    states: &DashMap<String, (SubaddrPollState, Instant)>,
    ttl: Duration,
) {
    watched.retain(|_, (_, added)| added.elapsed() < ttl);
    states.retain(|_, (_, updated)| updated.elapsed() < ttl);
    if states.len() > MAX_STATE_ENTRIES {
        let terminal: Vec<String> = states
            .iter()
            .filter(|r| r.value().0.stage == PaymentStage::Spendable)
            .map(|r| r.key().clone())
            .collect();
        for k in terminal {
            states.remove(&k);
        }
    }
}

pub(crate) fn validate_and_register(
    used: &DashSet<u32>,
    watched: &DashMap<u32, (WatchedSubaddress, Instant)>,
    sub: WatchedSubaddress,
) -> Result<(), XmrWatcherError> {
    if sub.subaddress_index == 0 {
        return Err(XmrWatcherError::InvalidWatch(
            "subaddress_index 0 is forbidden",
        ));
    }
    if sub.expected_piconero == 0 {
        return Err(XmrWatcherError::InvalidWatch(
            "expected_piconero must be > 0",
        ));
    }
    if !used.insert(sub.subaddress_index) {
        return Err(XmrWatcherError::InvalidWatch(
            "subaddress_index already watched or used",
        ));
    }
    watched.insert(sub.subaddress_index, (sub, Instant::now()));
    Ok(())
}

pub(crate) fn save_poll_state(
    states: &DashMap<String, (SubaddrPollState, Instant)>,
    swap_id: &str,
    stage: PaymentStage,
    txids: &BTreeSet<String>,
) {
    states.insert(
        swap_id.to_owned(),
        (
            SubaddrPollState {
                stage,
                seen_txids: txids.clone(),
            },
            Instant::now(),
        ),
    );
}
