//! Types and bounded-RAM eviction helpers for `HotFloatPool`.

use dashmap::DashMap;

/// Hard ceiling on deduplicated transaction entries retained in RAM.
pub const MAX_SEEN_TXS: usize = 10_000;

pub(crate) type SeenTxKey = (u32, u32, String);
pub(crate) type SeenTxMap = DashMap<SeenTxKey, (u64, u64)>;

/// Unlocked subaddress slot available for instant `Stream` auto-buy bots (view-only metadata).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloatSlot {
    pub account_index: u32,
    pub subaddress_index: u32,
    pub address: String,
    pub unlocked_piconero: u64,
    pub reserved_for_swap: Option<String>,
    pub last_synced_unix: u64,
}

pub(crate) fn evict_seen_txs_if_full(seen: &SeenTxMap) {
    if seen.len() < MAX_SEEN_TXS {
        return;
    }
    let mut entries: Vec<(u64, SeenTxKey)> = seen
        .iter()
        .map(|r| (r.value().1, r.key().clone()))
        .collect();
    entries.sort_unstable_by_key(|(ts, _)| *ts);
    for (_, key) in entries.into_iter().take(MAX_SEEN_TXS / 4) {
        seen.remove(&key);
    }
}
