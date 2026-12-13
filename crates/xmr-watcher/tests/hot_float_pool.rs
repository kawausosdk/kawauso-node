//! Unit tests for `hot_float` subaddress tracking (view-only) and piconero formatting.

use xmr_watcher::{
    FloatSlot, HotFloatPool, SubaddrIndex, TransferEntry, XmrWatcherError, format_piconero_xmr,
};

#[test]
fn formats_piconero_and_enforces_10_conf_unlocked_hot_float() -> Result<(), XmrWatcherError> {
    assert_eq!(format_piconero_xmr(1_250_000_000_000), "1.250000000000");
    let pool = HotFloatPool::new();
    pool.sync_from_transfers(
        0,
        &[
            TransferEntry {
                txid: "t0".into(),
                amount: 500,
                confirmations: 9,
                subaddr_index: SubaddrIndex { major: 0, minor: 1 },
                address: "84a".into(),
                ..TransferEntry::default()
            },
            TransferEntry {
                txid: "t1".into(),
                amount: 1_000,
                confirmations: 10,
                subaddr_index: SubaddrIndex { major: 0, minor: 2 },
                address: "84b".into(),
                ..TransferEntry::default()
            },
        ],
        1_700_000_000,
    );
    assert_eq!(pool.total_available_piconero(), 1_000);
    pool.upsert_slot(FloatSlot {
        account_index: 0,
        subaddress_index: 3,
        address: "84c".into(),
        unlocked_piconero: 5_000,
        reserved_for_swap: None,
        last_synced_unix: 1_700_000_000,
    });
    let reserved = pool.reserve_for_swap("swp-fast", 800)?;
    assert_eq!(reserved.subaddress_index, 2);
    assert_eq!(pool.total_available_piconero(), 5_000);
    assert!(matches!(
        pool.reserve_for_swap("swp-too-big", 10_000),
        Err(XmrWatcherError::NoAvailableHotFloat)
    ));
    pool.release(2, "swp-fast")?;
    assert_eq!(pool.total_available_piconero(), 6_000);
    Ok(())
}

#[test]
fn deduplicates_repeated_polls_and_rejects_timelocked_or_double_spent() {
    let pool = HotFloatPool::new();
    let batch = vec![
        TransferEntry {
            txid: "tx-valid-1".into(),
            amount: 2_000,
            confirmations: 12,
            unlock_time: 0,
            double_spend_seen: false,
            subaddr_index: SubaddrIndex { major: 0, minor: 5 },
            address: "84slot5".into(),
            timestamp: 1_700_000_000,
        },
        TransferEntry {
            txid: "tx-timelocked".into(),
            amount: 9_000,
            confirmations: 25,
            unlock_time: 999_999_999,
            double_spend_seen: false,
            subaddr_index: SubaddrIndex { major: 0, minor: 5 },
            address: "84slot5".into(),
            timestamp: 1_700_000_000,
        },
        TransferEntry {
            txid: "tx-double-spend".into(),
            amount: 8_000,
            confirmations: 25,
            unlock_time: 0,
            double_spend_seen: true,
            subaddr_index: SubaddrIndex { major: 0, minor: 5 },
            address: "84slot5".into(),
            timestamp: 1_700_000_000,
        },
        TransferEntry {
            txid: "tx-wrong-major".into(),
            amount: 7_000,
            confirmations: 25,
            unlock_time: 0,
            double_spend_seen: false,
            subaddr_index: SubaddrIndex { major: 1, minor: 5 },
            address: "84other".into(),
            timestamp: 1_700_000_000,
        },
    ];

    pool.sync_from_transfers(0, &batch, 1_700_000_001);
    pool.sync_from_transfers(0, &batch, 1_700_000_004);
    pool.sync_from_transfers(0, &batch, 1_700_000_007);
    assert_eq!(pool.total_available_piconero(), 2_000);

    let second = vec![TransferEntry {
        txid: "tx-valid-2".into(),
        amount: 3_000,
        confirmations: 10,
        unlock_time: 0,
        double_spend_seen: false,
        subaddr_index: SubaddrIndex { major: 0, minor: 5 },
        address: "84slot5".into(),
        timestamp: 1_700_000_010,
    }];
    pool.sync_from_transfers(0, &second, 1_700_000_010);
    pool.sync_from_transfers(0, &second, 1_700_000_013);
    assert_eq!(pool.total_available_piconero(), 5_000);
}
