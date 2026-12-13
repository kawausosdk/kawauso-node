//! Integration tests for `trng` drand pinning, system mixer, and tranche sampling.

use sha2::{Digest, Sha256};
use trng::{
    DAY_DWELL_SECS, DrandBeacon, DrandVerifier, MIN_DWELL_SECS, MixedRng, QUICKNET_CHAIN_HASH,
    QUICKNET_CHAIN_HASH_HEX, QUICKNET_PUBLIC_KEY, QUICKNET_PUBLIC_KEY_HEX, STANDARD_BUCKETS_CENTS,
    TrngError, sample_dwell_secs, split_tranches, uniform_inclusive, uniform_u64,
    validate_compressed_g1, validate_compressed_g2,
};

struct RejectHook;
impl DrandVerifier for RejectHook {
    fn verify_beacon(&self, _: &DrandBeacon) -> Result<(), TrngError> {
        Err(TrngError::BeaconVerification("hook rejected"))
    }
}

fn valid_beacon() -> DrandBeacon {
    let mut sig = vec![0_u8; 48];
    sig[0] = 0x80;
    let randomness: [u8; 32] = Sha256::digest(&sig).into();
    DrandBeacon {
        chain_hash: QUICKNET_CHAIN_HASH,
        round: 42,
        signature: sig,
        public_key: QUICKNET_PUBLIC_KEY.to_vec(),
        randomness,
    }
}

#[test]
fn drand_validation_enforces_chain_pk_round_g1_g2_and_hook() -> Result<(), TrngError> {
    assert_eq!(hex::encode(QUICKNET_CHAIN_HASH), QUICKNET_CHAIN_HASH_HEX);
    assert_eq!(hex::encode(QUICKNET_PUBLIC_KEY), QUICKNET_PUBLIC_KEY_HEX);
    let beacon = valid_beacon();
    beacon.validate(42, None)?;
    let mut unpinned = beacon.clone();
    unpinned.public_key[95] ^= 0x01;
    assert!(matches!(
        unpinned.validate(1, None),
        Err(TrngError::BeaconVerification(_))
    ));
    assert_eq!(
        beacon.validate(43, None),
        Err(TrngError::InvalidRound {
            actual: 42,
            min_required: 43
        })
    );
    assert_eq!(
        beacon.validate(1, Some(&RejectHook)),
        Err(TrngError::BeaconVerification("hook rejected"))
    );
    let mut bad_g1 = beacon.clone();
    bad_g1.signature[0] = 0xc0;
    assert_eq!(
        bad_g1.validate(1, None),
        Err(TrngError::InvalidGroupElement("G1"))
    );
    let mut bad_g2 = beacon.clone();
    bad_g2.public_key[48] = 0x1b;
    assert_eq!(
        bad_g2.validate(1, None),
        Err(TrngError::InvalidGroupElement("G2"))
    );
    let mut bad_chain = beacon;
    bad_chain.chain_hash[0] ^= 0xff;
    assert_eq!(
        bad_chain.validate(1, None),
        Err(TrngError::InvalidChainHash)
    );
    assert!(validate_compressed_g1(&[0x80; 47]).is_err());
    assert!(validate_compressed_g2(&[0x80; 95]).is_err());
    Ok(())
}

#[test]
fn system_mixer_and_unbiased_sampler_work_end_to_end() -> Result<(), TrngError> {
    let beacon = valid_beacon();
    let mut rng = MixedRng::from_system(Some(&beacon), 1, None, b"test-domain")?;
    assert!(rng.used_drand());
    assert_eq!(uniform_u64(&mut rng, 0), Err(TrngError::ZeroRange));
    assert_eq!(uniform_u64(&mut rng, 1)?, 0);
    let mut counts = [0_u64; 5];
    for _ in 0..2_500 {
        let idx = usize::try_from(uniform_u64(&mut rng, 5)?).unwrap_or(0);
        counts[idx] += 1;
        let val = uniform_inclusive(&mut rng, 10, 20)?;
        assert!((10..=20).contains(&val));
    }
    assert!(counts.iter().all(|&c| (350..=650).contains(&c)));
    Ok(())
}

#[test]
fn tranche_split_and_wide_dwell_jitter_invariants() -> Result<(), TrngError> {
    let mut rng = MixedRng::from_seed([0x5a; 32], b"tranche-test");
    assert_eq!(split_tranches(&mut rng, 0), Err(TrngError::InvalidAmount));
    let plan = split_tranches(&mut rng, 134_250)?;
    assert_eq!(plan.remainder_cents, 1_750);
    let sum: u64 = plan.tranches.iter().map(|t| t.amount_cents).sum();
    assert_eq!(sum, 134_250);
    assert_eq!(plan.tranches.iter().filter(|t| t.is_remainder).count(), 1);
    assert!(
        plan.tranches
            .windows(2)
            .any(|w| w[0].dwell_secs != w[1].dwell_secs)
    );
    for (i, t) in plan.tranches.iter().enumerate() {
        assert_eq!(t.index, i);
        assert!(t.dwell_secs >= MIN_DWELL_SECS);
        if !t.is_remainder {
            assert!(STANDARD_BUCKETS_CENTS.contains(&t.amount_cents));
        }
    }
    let mut saw_above_24h = false;
    for _ in 0..500 {
        let dwell = sample_dwell_secs(&mut rng);
        assert!(dwell >= MIN_DWELL_SECS);
        if dwell > DAY_DWELL_SECS {
            saw_above_24h = true;
        }
    }
    assert!(saw_above_24h);
    Ok(())
}
