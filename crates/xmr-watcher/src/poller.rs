//! Monero `3s` transfer poller emitting `PaymentDetected`, `PaymentConfirmed`, `PaymentSpendable`.

use std::time::{Duration, Instant};

use dashmap::{DashMap, DashSet};
use tokio::{sync::watch, time::interval};
use tracing::warn;
use types::WebhookEventType;
use webhook_hmac::{WebhookDispatcher, WebhookSecret};

use crate::{
    MoneroWalletRpc, PaymentStage, WatchedSubaddress, XmrWatcherError,
    aggregate::evaluate_subaddress,
    aggregate_types::SubaddrPollState,
    poller_dispatch::{
        dispatch_milestone, prune_poller_maps, save_poll_state, validate_and_register,
    },
};

const DEFAULT_WATCH_TTL: Duration = Duration::from_secs(86_400);

/// Stateful view-only XMR transfer poller dispatching HMAC-signed webhooks.
#[derive(Debug)]
pub struct XmrPoller {
    rpc: MoneroWalletRpc,
    dispatcher: WebhookDispatcher,
    secret: WebhookSecret,
    account_index: u32,
    poll_interval: Duration,
    watch_ttl: Duration,
    watched: DashMap<u32, (WatchedSubaddress, Instant)>,
    used_subaddresses: DashSet<u32>,
    states: DashMap<String, (SubaddrPollState, Instant)>,
}

impl XmrPoller {
    pub fn new(
        rpc: MoneroWalletRpc,
        dispatcher: WebhookDispatcher,
        secret: WebhookSecret,
        account_index: u32,
        poll_interval: Duration,
    ) -> Self {
        Self {
            rpc,
            dispatcher,
            secret,
            account_index,
            poll_interval,
            watch_ttl: DEFAULT_WATCH_TTL,
            watched: DashMap::new(),
            used_subaddresses: DashSet::new(),
            states: DashMap::new(),
        }
    }

    /// Register a subaddress to watch; rejects index `0`, zero amount, or reused indices.
    ///
    /// # Errors
    /// Returns [`XmrWatcherError::InvalidWatch`] on invalid or duplicate subaddress registration.
    pub fn watch(&self, sub: WatchedSubaddress) -> Result<(), XmrWatcherError> {
        validate_and_register(&self.used_subaddresses, &self.watched, sub)
    }

    pub fn stage_for(&self, swap_id: &str) -> PaymentStage {
        self.states
            .get(swap_id)
            .map_or(PaymentStage::None, |r| r.0.stage)
    }

    pub fn active_watch_count(&self) -> usize {
        self.watched.len()
    }

    /// Poll `monero-wallet-rpc` once; isolates per-swap webhook failures without aborting peers.
    ///
    /// # Errors
    /// Returns [`XmrWatcherError`] only on fatal `monero-wallet-rpc` transport/protocol errors.
    pub async fn poll_once(&self) -> Result<Vec<WebhookEventType>, XmrWatcherError> {
        prune_poller_maps(&self.watched, &self.states, self.watch_ttl);
        let watched: Vec<_> = self.watched.iter().map(|r| r.value().0.clone()).collect();
        if watched.is_empty() {
            return Ok(Vec::new());
        }
        let indices: Vec<u32> = watched.iter().map(|s| s.subaddress_index).collect();
        let transfers = self.rpc.get_transfers(self.account_index, &indices).await?;
        let mut emitted = Vec::new();
        for sub in watched {
            let prev = self
                .states
                .get(&sub.swap_id)
                .map(|r| r.value().0.clone())
                .unwrap_or_default();
            let eval = evaluate_subaddress(
                self.account_index,
                &sub,
                &transfers.pool_transfers,
                &transfers.in_transfers,
                &prev,
            );
            if eval.reorg_detected {
                warn!(swap_id = %sub.swap_id, prev = ?prev.stage, next = ?eval.effective_stage, "xmr reorg detected; downgrading stage");
            }
            save_poll_state(
                &self.states,
                &sub.swap_id,
                eval.effective_stage,
                &eval.current_txids,
            );
            for milestone in eval.milestones {
                if let Err(err) =
                    dispatch_milestone(&self.dispatcher, &self.secret, &sub, &milestone).await
                {
                    warn!(swap_id = %sub.swap_id, event = ?milestone.event_type, %err, "webhook dispatch failed; isolating swap");
                    break;
                }
                save_poll_state(
                    &self.states,
                    &sub.swap_id,
                    milestone.stage,
                    &eval.current_txids,
                );
                emitted.push(milestone.event_type);
                if milestone.stage == PaymentStage::Spendable {
                    self.watched.remove(&sub.subaddress_index);
                }
            }
        }
        Ok(emitted)
    }

    pub async fn run_until(&self, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = interval(self.poll_interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => if let Err(err) = self.poll_once().await { warn!(%err, "xmr poll failed"); },
                _ = shutdown.changed() => if *shutdown.borrow() { break; },
            }
        }
    }
}
