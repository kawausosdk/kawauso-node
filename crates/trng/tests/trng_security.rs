//! Security regression tests for drand SHA-256 randomness, max-round bounds, `MAX_TRANCHES`, and `Debug`.

use sha2::{Digest, Sha256};
use trng::{
    DrandBeacon, MAX_TRANCHES, MixedRng, QUICKNET_CHAIN_HASH, QUICKNET_GENESIS_TIME,
    QUICKNET_PERIOD_SECS, QUICKNET_PUBLIC_KEY, TrngError, expected_quicknet_round, split_tranches,
    split_tranches_tiered,
};

fn beacon_for_round(round: u64) -> DrandBeacon {
    let mut sig = vec![0_u8; 48];
    sig[0] = 0x80;
    sig[47] = 0x11;
    let randomness: [u8; 32] = Sha256::digest(&sig).into();
    DrandBeacon {
        chain_hash: QUICKNET_CHAIN_HASH,
        round,
        signature: sig,
        public_key: QUICKNET_PUBLIC_KEY.to_vec(),
        randomness,
    }
}

#[test]
fn drand_rejects_mismatched_randomness_and_future_rounds() -> Result<(), TrngError> {
    let valid = beacon_for_round(100);
    valid.validate_with_max_round(1, Some(110), None)?;

    let mut forged = valid.clone();
    forged.randomness[0] ^= 0xff;
    assert!(matches!(
        forged.validate(1, None),
        Err(TrngError::BeaconVerification(_))
    ));

    let locked = beacon_for_round(u64::MAX);
    assert_eq!(
        locked.validate_with_max_round(1, Some(110), None),
        Err(TrngError::RoundTooHigh {
            actual: u64::MAX,
            max_allowed: 110,
        })
    );

    assert_eq!(expected_quicknet_round(QUICKNET_GENESIS_TIME), 1);
    assert_eq!(
        expected_quicknet_round(QUICKNET_GENESIS_TIME + QUICKNET_PERIOD_SECS * 100),
        101
    );
    Ok(())
}

#[test]
fn tranche_splitters_enforce_max_tranches_on_extreme_amounts() -> Result<(), TrngError> {
    let mut rng = MixedRng::from_seed([0xaa; 32], b"dos-cap");
    let dbg = format!("{rng:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("170, 170"));

    let std_plan = split_tranches(&mut rng, u64::MAX)?;
    assert_eq!(std_plan.tranches.len(), MAX_TRANCHES);
    assert_eq!(
        std_plan
            .tranches
            .iter()
            .map(|t| t.amount_cents)
            .sum::<u64>(),
        u64::MAX
    );

    let tiered_plan = split_tranches_tiered(&mut rng, u64::MAX)?;
    assert_eq!(tiered_plan.tranches.len(), MAX_TRANCHES);
    assert_eq!(
        tiered_plan
            .tranches
            .iter()
            .map(|t| t.amount_cents)
            .sum::<u64>(),
        u64::MAX
    );
    Ok(())
}
