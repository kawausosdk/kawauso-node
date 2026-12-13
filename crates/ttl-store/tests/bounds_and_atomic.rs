//! Tests for `TtlStore` capacity bounds and atomic `insert_if_absent_with_ttl`.

use std::time::Duration;

use ttl_store::{DEFAULT_MAX_ENTRIES, TtlStore};

#[test]
fn default_max_entries_is_50_000_and_enforces_hard_cap() {
    let default_store: TtlStore<String, u32> = TtlStore::new();
    assert_eq!(default_store.max_entries(), DEFAULT_MAX_ENTRIES);
    assert_eq!(default_store.max_entries(), 50_000);

    let bounded: TtlStore<String, u32> = TtlStore::with_max_entries(2);
    assert!(bounded.try_insert_with_ttl("a".into(), 1_u32, Duration::from_secs(30)));
    assert!(bounded.try_insert_with_ttl("b".into(), 2_u32, Duration::from_secs(30)));
    // Full with unexpired entries -> new key rejected fail-closed.
    assert!(!bounded.try_insert_with_ttl("c".into(), 3_u32, Duration::from_secs(30)));
    bounded.insert_with_ttl("d".into(), 4_u32, Duration::from_secs(30));
    assert_eq!(bounded.len(), 2);
    assert_eq!(bounded.get_if_valid(&"c".into()), None);
    assert_eq!(bounded.get_if_valid(&"d".into()), None);
    // Overwriting an existing key succeeds without growing capacity.
    assert!(bounded.try_insert_with_ttl("a".into(), 10_u32, Duration::from_secs(30)));
    assert_eq!(bounded.get_if_valid(&"a".into()), Some(10));
}

#[test]
fn full_store_purges_expired_entries_before_rejecting() {
    let bounded: TtlStore<String, u32> = TtlStore::with_max_entries(2);
    assert!(bounded.try_insert_with_ttl("exp".into(), 1_u32, Duration::ZERO));
    assert!(bounded.try_insert_with_ttl("live".into(), 2_u32, Duration::from_secs(30)));
    // Inserting a third key purges "exp" and succeeds.
    assert!(bounded.try_insert_with_ttl("fresh".into(), 3_u32, Duration::from_secs(30)));
    assert_eq!(bounded.len(), 2);
    assert_eq!(bounded.get_if_valid(&"live".into()), Some(2));
    assert_eq!(bounded.get_if_valid(&"fresh".into()), Some(3));
}

#[test]
fn insert_if_absent_replaces_expired_and_rejects_live_duplicates() {
    let store: TtlStore<String, u64> = TtlStore::with_max_entries(4);
    assert!(store.insert_if_absent_with_ttl("nullifier-1".into(), 1_u64, Duration::from_secs(30)));
    assert!(!store.insert_if_absent_with_ttl("nullifier-1".into(), 2_u64, Duration::from_secs(30)));
    assert_eq!(store.get_if_valid(&"nullifier-1".into()), Some(1));

    assert!(store.insert_if_absent_with_ttl("expired-n".into(), 1_u64, Duration::ZERO));
    assert!(store.insert_if_absent_with_ttl("expired-n".into(), 99_u64, Duration::from_secs(30)));
    assert_eq!(store.get_if_valid(&"expired-n".into()), Some(99));
}

#[tokio::test]
async fn insert_if_absent_is_atomic_under_concurrency_and_respects_cap() {
    let store: TtlStore<String, u64> = TtlStore::with_max_entries(3);
    let mut handles = Vec::new();
    for i in 0_u64..16 {
        let s = store.clone();
        handles.push(tokio::spawn(async move {
            s.insert_if_absent_with_ttl("race-nullifier".into(), i, Duration::from_secs(30))
        }));
    }
    let mut wins = 0_usize;
    for h in handles {
        if h.await.unwrap_or(false) {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);

    let cap_store = TtlStore::with_max_entries(3);
    let mut cap_handles = Vec::new();
    for i in 0_u64..20 {
        let s = cap_store.clone();
        cap_handles.push(tokio::spawn(async move {
            s.insert_if_absent_with_ttl(format!("k-{i}"), i, Duration::from_secs(30))
        }));
    }
    let mut inserted = 0_usize;
    for h in cap_handles {
        if h.await.unwrap_or(false) {
            inserted += 1;
        }
    }
    assert_eq!(inserted, 3);
    assert_eq!(cap_store.len(), 3);
}
