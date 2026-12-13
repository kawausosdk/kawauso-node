//! Background Tokio sweeper task purging expired `TtlStore` entries cleanly.

use std::{hash::Hash, time::Duration};

use tokio::{sync::watch, task::JoinHandle, time::MissedTickBehavior};

use crate::store::TtlStore;

/// Default interval between background sweep passes (15 seconds).
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// Graceful shutdown handle for a running `TtlStore` background sweeper task.
#[derive(Debug)]
pub struct SweeperHandle {
    stop_tx: watch::Sender<bool>,
    join: JoinHandle<()>,
}

impl SweeperHandle {
    /// Signal the sweeper task to stop without waiting for task completion.
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Signal the sweeper task to stop and await graceful termination.
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.join.await;
    }
}

/// Spawn a background Tokio task that sweeps expired entries every `interval`.
/// Locks are never held across `.await` points because `purge_expired` is synchronous.
pub fn spawn_sweeper<K, V>(store: TtlStore<K, V>, interval: Duration) -> SweeperHandle
where
    K: Eq + Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let sweep_every = if interval.is_zero() {
        Duration::from_millis(1)
    } else {
        interval
    };

    let join = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(sweep_every);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;

        loop {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let purged = store.purge_expired();
                    if purged > 0 {
                        tracing::debug!(purged, "ttl-store sweeper purged expired entries");
                    }
                }
            }
        }
    });

    SweeperHandle { stop_tx, join }
}
