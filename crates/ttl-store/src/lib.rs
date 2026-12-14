//! Strictly RAM-only TTL store (`DashMap`) and 15-second background Tokio sweeper.

mod entry;
mod snapshot;
pub mod store;
pub mod sweeper;

pub use store::{
    DEFAULT_MAX_ENTRIES, InsertIfAbsentOutcome, NONCE_TTL, QUOTE_TTL, RELAY_BUFFER_TTL, TtlStore,
};
pub use sweeper::{DEFAULT_SWEEP_INTERVAL, SweeperHandle, spawn_sweeper};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        DEFAULT_SWEEP_INTERVAL, NONCE_TTL, QUOTE_TTL, RELAY_BUFFER_TTL, TtlStore, spawn_sweeper,
    };

    #[test]
    fn spec_ttl_constants_match() {
        assert_eq!(NONCE_TTL, Duration::from_secs(60));
        assert_eq!(QUOTE_TTL, Duration::from_secs(300));
        assert_eq!(RELAY_BUFFER_TTL, Duration::from_secs(1800));
        assert_eq!(DEFAULT_SWEEP_INTERVAL, Duration::from_secs(15));
    }

    #[test]
    fn take_if_valid_is_single_use_and_respects_expiry() {
        let store = TtlStore::new();
        store.insert_with_ttl(
            "nonce-1".to_owned(),
            "pk-1".to_owned(),
            Duration::from_secs(10),
        );
        assert_eq!(
            store.get_if_valid(&"nonce-1".to_owned()),
            Some("pk-1".to_owned())
        );
        assert_eq!(
            store.take_if_valid(&"nonce-1".to_owned()),
            Some("pk-1".to_owned())
        );
        assert_eq!(store.take_if_valid(&"nonce-1".to_owned()), None);
        assert!(store.is_empty());

        store.insert_with_ttl(
            "expired".to_owned(),
            "expired-val".to_owned(),
            Duration::ZERO,
        );
        assert_eq!(store.get_if_valid(&"expired".to_owned()), None);
        assert_eq!(store.take_if_valid(&"expired".to_owned()), None);
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn take_if_valid_atomic_under_concurrency() {
        let store = TtlStore::new();
        store.insert_with_ttl("race-nonce".to_owned(), 99_u32, Duration::from_secs(30));

        let s1 = store.clone();
        let s2 = store.clone();
        let (r1, r2) = tokio::join!(
            tokio::spawn(async move { s1.take_if_valid(&"race-nonce".to_owned()) }),
            tokio::spawn(async move { s2.take_if_valid(&"race-nonce".to_owned()) }),
        );
        let wins =
            usize::from(r1.ok().flatten().is_some()) + usize::from(r2.ok().flatten().is_some());
        assert_eq!(wins, 1);
    }

    #[tokio::test]
    async fn sweeper_purges_expired_entries_and_shuts_down_cleanly() {
        let store = TtlStore::new();
        store.insert_with_ttl("short".to_owned(), 1_u8, Duration::from_millis(15));
        store.insert_with_ttl("long".to_owned(), 2_u8, Duration::from_secs(30));

        let handle = spawn_sweeper(store.clone(), Duration::from_millis(10));
        tokio::time::sleep(Duration::from_millis(75)).await;

        assert_eq!(store.get_if_valid(&"short".to_owned()), None);
        assert_eq!(store.get_if_valid(&"long".to_owned()), Some(2));
        assert_eq!(store.len(), 1);
        handle.shutdown().await;
    }
}
