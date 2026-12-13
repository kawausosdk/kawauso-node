//! RAM-only `hot_float` registry tracking pre-split unlocked XMR subaddresses (zero spend keys).

use dashmap::DashMap;

pub use crate::hot_float_types::{FloatSlot, MAX_SEEN_TXS};
use crate::hot_float_types::{SeenTxMap, evict_seen_txs_if_full};
use crate::{TransferEntry, XmrWatcherError};

/// Strictly RAM-only pool of pre-split unlocked subaddresses keyed by `(account, subaddress)`.
#[derive(Debug, Default)]
pub struct HotFloatPool {
    slots: DashMap<(u32, u32), FloatSlot>,
    seen_txs: SeenTxMap,
}

impl HotFloatPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_slot(&self, slot: FloatSlot) {
        self.slots
            .insert((slot.account_index, slot.subaddress_index), slot);
    }

    /// Update unlocked balances from view-only `get_transfers` entries (`confirmations >= 10`,
    /// `unlock_time == 0`, `!double_spend_seen`), deduplicated per `(account, subaddr, txid)`.
    pub fn sync_from_transfers(&self, account_index: u32, transfers: &[TransferEntry], now: u64) {
        for e in transfers {
            if e.subaddr_index.major != account_index
                || e.confirmations < 10
                || e.unlock_time != 0
                || e.double_spend_seen
                || e.amount == 0
                || e.txid.is_empty()
            {
                continue;
            }
            let key = (account_index, e.subaddr_index.minor);
            let tx_key = (account_index, e.subaddr_index.minor, e.txid.clone());
            if self.seen_txs.contains_key(&tx_key) {
                if let Some(mut s) = self.slots.get_mut(&key) {
                    s.last_synced_unix = now;
                }
                continue;
            }
            evict_seen_txs_if_full(&self.seen_txs);
            self.seen_txs.insert(tx_key, (e.amount, now));
            self.slots
                .entry(key)
                .and_modify(|s| {
                    s.unlocked_piconero = s.unlocked_piconero.saturating_add(e.amount);
                    s.last_synced_unix = now;
                })
                .or_insert_with(|| FloatSlot {
                    account_index,
                    subaddress_index: e.subaddr_index.minor,
                    address: e.address.clone(),
                    unlocked_piconero: e.amount,
                    reserved_for_swap: None,
                    last_synced_unix: now,
                });
        }
    }

    /// Atomically reserve the smallest unreserved slot with `unlocked_piconero >= min_piconero`.
    ///
    /// # Errors
    /// Returns [`XmrWatcherError::NoAvailableHotFloat`] when no eligible slot is free.
    pub fn reserve_for_swap(
        &self,
        swap_id: &str,
        min_piconero: u64,
    ) -> Result<FloatSlot, XmrWatcherError> {
        let mut candidates: Vec<(u64, u32, u32)> = self
            .slots
            .iter()
            .filter(|r| r.reserved_for_swap.is_none() && r.unlocked_piconero >= min_piconero)
            .map(|r| (r.unlocked_piconero, r.account_index, r.subaddress_index))
            .collect();
        candidates.sort_unstable();
        for (_, acct, idx) in candidates {
            if let Some(mut slot) = self.slots.get_mut(&(acct, idx))
                && slot.reserved_for_swap.is_none()
                && slot.unlocked_piconero >= min_piconero
            {
                slot.reserved_for_swap = Some(swap_id.to_owned());
                return Ok(slot.clone());
            }
        }
        Err(XmrWatcherError::NoAvailableHotFloat)
    }

    /// Release a reserved slot identified by `(account_index, subaddress_index)`.
    ///
    /// # Errors
    /// Returns [`XmrWatcherError::HotFloatMismatch`] if not reserved by `swap_id`.
    pub fn release_slot(&self, acct: u32, idx: u32, swap_id: &str) -> Result<(), XmrWatcherError> {
        let mut entry = self
            .slots
            .get_mut(&(acct, idx))
            .ok_or(XmrWatcherError::HotFloatMismatch)?;
        if entry.reserved_for_swap.as_deref() != Some(swap_id) {
            return Err(XmrWatcherError::HotFloatMismatch);
        }
        entry.reserved_for_swap = None;
        Ok(())
    }

    /// Release a reserved slot by `subaddress_index` and `swap_id` across accounts.
    ///
    /// # Errors
    /// Returns [`XmrWatcherError::HotFloatMismatch`] if no matching reserved slot exists.
    pub fn release(&self, subaddress_index: u32, swap_id: &str) -> Result<(), XmrWatcherError> {
        if self.release_slot(0, subaddress_index, swap_id).is_ok() {
            return Ok(());
        }
        let target = self.slots.iter().find_map(|r| {
            (r.subaddress_index == subaddress_index
                && r.reserved_for_swap.as_deref() == Some(swap_id))
            .then_some(*r.key())
        });
        let (acct, idx) = target.ok_or(XmrWatcherError::HotFloatMismatch)?;
        self.release_slot(acct, idx, swap_id)
    }

    pub fn total_available_piconero(&self) -> u64 {
        self.slots
            .iter()
            .filter(|r| r.reserved_for_swap.is_none())
            .map(|r| r.unlocked_piconero)
            .fold(0_u64, u64::saturating_add)
    }

    pub fn seen_tx_count(&self) -> usize {
        self.seen_txs.len()
    }
}
