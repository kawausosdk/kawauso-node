//! TTL-preserving RAM-to-RAM snapshot export and import for [`TtlStore`].

use std::hash::Hash;
use std::time::{Duration, Instant};

use crate::store::TtlStore;

impl<K: Eq + Hash, V> TtlStore<K, V> {
    /// Export up to `limit` unexpired entries with their remaining TTL in seconds (`>= 1`).
    pub fn export_valid_entries_bounded(&self, limit: usize) -> Vec<(K, V, u64)>
    where
        K: Clone,
        V: Clone,
    {
        if limit == 0 {
            return Vec::new();
        }
        let now = Instant::now();
        let mut out = Vec::with_capacity(limit.min(self.len()));
        for entry in &self.inner.map {
            let val = entry.value();
            if val.is_expired(now) {
                continue;
            }
            let remaining_secs = val.expires_at.saturating_duration_since(now).as_secs().max(1);
            out.push((entry.key().clone(), val.value.clone(), remaining_secs));
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    /// Export all currently unexpired entries along with their remaining TTL in seconds (`>= 1`).
    pub fn export_valid_entries(&self) -> Vec<(K, V, u64)>
    where
        K: Clone,
        V: Clone,
    {
        self.export_valid_entries_bounded(usize::MAX)
    }

    /// Import entries with TTLs clamped to `max_ttl`, respecting `max_entries` and never clobbering
    /// existing unexpired keys. Returns the number of newly inserted entries.
    pub fn import_entries(
        &self,
        entries: impl IntoIterator<Item = (K, V, u64)>,
        max_entries: usize,
        max_ttl: Duration,
    ) -> usize {
        let cap = max_entries.min(self.max_entries());
        let max_ttl_secs = max_ttl.as_secs();
        if max_ttl_secs == 0 {
            return 0;
        }
        let mut imported = 0_usize;
        let mut purged = false;
        for (key, value, ttl_secs) in entries {
            if ttl_secs == 0 {
                continue;
            }
            if self.len() >= cap {
                if !purged {
                    let _ = self.purge_expired();
                    purged = true;
                }
                if self.len() >= cap {
                    break;
                }
            }
            let clamped = ttl_secs.min(max_ttl_secs);
            if self.insert_if_absent_with_ttl(key, value, Duration::from_secs(clamped)) {
                imported += 1;
            }
        }
        imported
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::TtlStore;

    #[test]
    fn export_skips_expired_and_import_preserves_remaining_ttl() {
        let src = TtlStore::new();
        src.insert_with_ttl("expired".to_owned(), 1_u32, Duration::ZERO);
        src.insert_with_ttl("live-short".to_owned(), 2_u32, Duration::from_millis(500));
        src.insert_with_ttl("live-long".to_owned(), 3_u32, Duration::from_secs(120));

        let exported = src.export_valid_entries();
        assert_eq!(exported.len(), 2);
        assert!(exported.iter().all(|(k, _, ttl)| k != "expired" && *ttl >= 1));

        let dst = TtlStore::new();
        // Pre-populate "live-long" with fresher value to verify no clobbering.
        dst.insert_with_ttl("live-long".to_owned(), 999_u32, Duration::from_secs(300));

        let inserted = dst.import_entries(exported, 10, Duration::from_secs(300));
        assert_eq!(inserted, 1);
        assert_eq!(dst.get_if_valid(&"live-short".to_owned()), Some(2));
        assert_eq!(dst.get_if_valid(&"live-long".to_owned()), Some(999));
        assert_eq!(dst.get_if_valid(&"expired".to_owned()), None);

        // Verify imported remaining TTL is preserved (sub-second rounded up to 1s) and bounded export works.
        assert_eq!(dst.export_valid_entries_bounded(1).len(), 1);
        let re_exported = dst.export_valid_entries();
        let short_ttl = re_exported.iter().find(|(k, _, _)| k == "live-short").map(|(_, _, ttl)| *ttl);
        assert_eq!(short_ttl, Some(1));
    }

    #[test]
    fn import_respects_max_entries_clamps_ttl_and_skips_zero_ttl() {
        let dst = TtlStore::with_max_entries(10);
        let entries = vec![
            ("zero".to_owned(), 0_u8, 0),
            ("a".to_owned(), 1_u8, 999_999),
            ("b".to_owned(), 2_u8, 60),
            ("c".to_owned(), 3_u8, 60),
        ];
        let inserted = dst.import_entries(entries, 2, Duration::from_secs(30));
        assert_eq!(inserted, 2);
        assert_eq!(dst.len(), 2);
        assert_eq!(dst.get_if_valid(&"zero".to_owned()), None);
        assert_eq!(dst.get_if_valid(&"a".to_owned()), Some(1));
        assert_eq!(dst.get_if_valid(&"b".to_owned()), Some(2));
        assert_eq!(dst.get_if_valid(&"c".to_owned()), None);
        let re_exported = dst.export_valid_entries();
        assert!(re_exported.iter().all(|(_, _, ttl)| *ttl <= 30));
    }
}
