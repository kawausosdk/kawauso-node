//! Cryptographic vector and round-trip tests for `stealth` (XMR, ERC-5564, ZEC).

use std::error::Error;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{NonZeroScalar, ProjectivePoint};
use stealth::{
    StealthError, ZcashAddressKind, derive_erc5564_stealth, derive_erc5564_with_ephemeral,
    derive_monero_subaddress, eth_address_from_privkey, recover_stealth_privkey,
    select_zcash_diversified_receiver, validate_zcash_shielded_address,
    verify_monero_subaddress_checksum,
};

fn encode_bech32(hrp: &str, data_5bit: &[u8], const_val: u32) -> String {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut vals: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    vals.push(0); vals.extend(hrp.bytes().map(|b| b & 0x1f));
    vals.extend_from_slice(data_5bit); vals.extend_from_slice(&[0_u8; 6]);
    let mut chk: u32 = 1;
    for &v in &vals {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() { if (top >> i) & 1 != 0 { chk ^= g; } }
    }
    let polymod = chk ^ const_val;
    let mut out = format!("{hrp}1");
    for &d in data_5bit { out.push(char::from(CHARSET[usize::from(d)])); }
    for i in 0..6 {
        let idx = usize::try_from((polymod >> (5 * (5 - i))) & 31).unwrap_or(0);
        out.push(char::from(CHARSET[idx]));
    }
    out
}

fn sample_ua(tag: u8) -> String {
    let mut payload = [tag & 0x1f; 80];
    payload[0] = (tag.wrapping_add(1)) & 0x1f;
    encode_bech32("u", &payload, 0x2bc8_30a3)
}
fn sample_sapling(tag: u8) -> String {
    let mut data = [tag & 0x1f; 69];
    data[68] &= 0x1e;
    encode_bech32("zs", &data, 1)
}

#[test]
fn monero_subaddress_derivation_and_checksum() -> Result<(), Box<dyn Error>> {
    let spend_priv = Scalar::from_bytes_mod_order([0x11_u8; 32]);
    let pub_spend_hex = hex::encode(EdwardsPoint::mul_base(&spend_priv).compress().as_bytes());
    let priv_view_hex = hex::encode(Scalar::from_bytes_mod_order([0x22_u8; 32]).to_bytes());

    let sub1 = derive_monero_subaddress(&pub_spend_hex, &priv_view_hex, 0, 1)?;
    let sub2 = derive_monero_subaddress(&pub_spend_hex, &priv_view_hex, 0, 2)?;
    let acct1 = derive_monero_subaddress(&pub_spend_hex, &priv_view_hex, 1, 0)?;

    assert_eq!(sub1.address.len(), 95);
    assert!(sub1.address.starts_with('8'));
    assert_ne!(sub1.address, sub2.address);
    assert_ne!(sub1.address, acct1.address);
    verify_monero_subaddress_checksum(&sub1.address)?;
    verify_monero_subaddress_checksum(&sub2.address)?;
    verify_monero_subaddress_checksum(&acct1.address)?;

    let mut tampered = sub1.address.into_bytes();
    tampered[94] = if tampered[94] == b'1' { b'2' } else { b'1' };
    let tampered_str = String::from_utf8(tampered)?;
    assert_eq!(verify_monero_subaddress_checksum(&tampered_str), Err(StealthError::InvalidMoneroAddress));

    assert_eq!(derive_monero_subaddress(&pub_spend_hex, &priv_view_hex, 0, 0), Err(StealthError::InvalidIndex));
    assert_eq!(derive_monero_subaddress(&"00".repeat(32), &priv_view_hex, 0, 1), Err(StealthError::InvalidPublicKey));
    assert_eq!(derive_monero_subaddress(&pub_spend_hex, &"00".repeat(32), 0, 1), Err(StealthError::InvalidScalar));
    assert_eq!(derive_monero_subaddress("deadbeef", &priv_view_hex, 0, 1), Err(StealthError::InvalidHex));
    Ok(())
}

#[test]
fn erc5564_full_cryptographic_roundtrip() -> Result<(), Box<dyn Error>> {
    let spend_priv = [0x33_u8; 32];
    let view_priv = [0x44_u8; 32];
    let s_scalar = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(spend_priv.into())).ok_or("bad s")?;
    let v_scalar = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(view_priv.into())).ok_or("bad v")?;
    let spend_pub = (ProjectivePoint::GENERATOR * *s_scalar).to_affine().to_encoded_point(true);
    let view_pub = (ProjectivePoint::GENERATOR * *v_scalar).to_affine().to_encoded_point(true);
    let meta = format!("st:eth:0x{}{}", hex::encode(spend_pub.as_bytes()), hex::encode(view_pub.as_bytes()));

    let res1 = derive_erc5564_stealth(&meta)?;
    let res2 = derive_erc5564_stealth(&meta)?;
    assert_ne!(res1.stealth_address, res2.stealth_address);
    assert_ne!(res1.ephemeral_pubkey_hex, res2.ephemeral_pubkey_hex);
    assert_eq!(res1.stealth_address.len(), 42);
    assert!(res1.stealth_address.starts_with("0x"));

    let recovered = recover_stealth_privkey(
        &hex::encode(spend_priv), &hex::encode(view_priv), &res1.ephemeral_pubkey_hex, res1.view_tag,
    )?;
    assert_eq!(eth_address_from_privkey(&recovered)?, res1.stealth_address);

    let det = derive_erc5564_with_ephemeral(&meta, &[0x55_u8; 32])?;
    let det_rec = recover_stealth_privkey(
        &hex::encode(spend_priv), &hex::encode(view_priv), &det.ephemeral_pubkey_hex, det.view_tag,
    )?;
    assert_eq!(eth_address_from_privkey(&det_rec)?, det.stealth_address);

    let bad_tag = res1.view_tag.wrapping_add(1);
    assert_eq!(
        recover_stealth_privkey(&hex::encode(spend_priv), &hex::encode(view_priv), &res1.ephemeral_pubkey_hex, bad_tag),
        Err(StealthError::ViewTagMismatch)
    );
    assert_eq!(derive_erc5564_stealth("st:btc:0x1234"), Err(StealthError::InvalidMetaAddress));
    Ok(())
}

#[test]
fn zcash_ua_sapling_validation_and_rotation() -> Result<(), Box<dyn Error>> {
    let pool = vec![sample_ua(0), sample_ua(1), sample_ua(2), sample_sapling(3)];
    assert_eq!(validate_zcash_shielded_address(&pool[0])?, ZcashAddressKind::Unified);
    assert_eq!(validate_zcash_shielded_address(&pool[3])?, ZcashAddressKind::Sapling);

    assert_eq!(validate_zcash_shielded_address("t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs"), Err(StealthError::TransparentZcashRejected));
    assert_eq!(validate_zcash_shielded_address("t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd"), Err(StealthError::TransparentZcashRejected));
    assert_eq!(validate_zcash_shielded_address("tex1qexampletransparentaddress"), Err(StealthError::TransparentZcashRejected));
    assert_eq!(validate_zcash_shielded_address("textest1qexampletransparentaddress"), Err(StealthError::TransparentZcashRejected));
    assert_eq!(validate_zcash_shielded_address(&pool[0].to_ascii_uppercase())?, ZcashAddressKind::Unified);
    assert_eq!(validate_zcash_shielded_address("u1invalid"), Err(StealthError::InvalidZcashAddress));

    let nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let sel1 = select_zcash_diversified_receiver(&pool, nonce)?;
    let sel2 = select_zcash_diversified_receiver(&pool, nonce)?;
    assert_eq!(sel1, sel2);
    for i in 0_u8..32 {
        let n = hex::encode([i; 16]);
        let sel = select_zcash_diversified_receiver(&pool, &n)?;
        assert!(sel.selected_index >= 1, "index 0 must never be reused");
        assert_ne!(sel.address, pool[0]);
    }

    let mut poisoned = pool.clone();
    poisoned.push("t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs".to_owned());
    assert_eq!(select_zcash_diversified_receiver(&poisoned, nonce), Err(StealthError::TransparentZcashRejected));
    let dup = vec![pool[0].clone(), pool[0].to_ascii_uppercase()];
    assert_eq!(select_zcash_diversified_receiver(&dup, nonce), Err(StealthError::InvalidReceiverPool));
    assert_eq!(select_zcash_diversified_receiver(&pool[..1], nonce), Err(StealthError::InvalidReceiverPool));
    assert_eq!(select_zcash_diversified_receiver(&pool, "abcd"), Err(StealthError::InvalidCheckoutNonce));
    Ok(())
}
