//! Cryptographic tests for Bitcoin BIP-352 Silent Payments (`sp1...` / `tsp1...`).

use std::error::Error;

use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{NonZeroScalar, ProjectivePoint, PublicKey};
use sha2::{Digest, Sha256};
use stealth::{
    StealthError, derive_silent_payment_output, derive_silent_payment_with_ephemeral,
    parse_silent_payment_address, recover_silent_payment_privkey,
};

fn encode_bech32m_addr(hrp: &str, version: u8, payload: &[u8]) -> String {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut vals: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    vals.push(0);
    vals.extend(hrp.bytes().map(|b| b & 0x1f));
    let mut data5 = vec![version];
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for &b in payload {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 { bits -= 5; data5.push(u8::try_from((acc >> bits) & 0x1f).unwrap_or(0)); }
    }
    if bits > 0 { data5.push(u8::try_from((acc << (5 - bits)) & 0x1f).unwrap_or(0)); }
    vals.extend_from_slice(&data5);
    vals.extend_from_slice(&[0_u8; 6]);
    let mut chk = 1_u32;
    for &v in &vals {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() { if (top >> i) & 1 != 0 { chk ^= g; } }
    }
    let polymod = chk ^ 0x2bc8_30a3;
    let mut out = format!("{hrp}1");
    for &d in &data5 { out.push(char::from(CHARSET[usize::from(d)])); }
    for i in 0..6 {
        out.push(char::from(CHARSET[usize::try_from((polymod >> (5 * (5 - i))) & 0x1f).unwrap_or(0)]));
    }
    out
}

fn make_sp_address(hrp: &str, ver: u8, scan: &[u8; 32], spend: &[u8; 32]) -> Result<String, Box<dyn Error>> {
    let b_scan = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*scan).into())).ok_or("bad scan")?;
    let b_spend = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*spend).into())).ok_or("bad spend")?;
    let mut payload = Vec::with_capacity(66);
    payload.extend_from_slice((ProjectivePoint::GENERATOR * *b_scan).to_affine().to_encoded_point(true).as_bytes());
    payload.extend_from_slice((ProjectivePoint::GENERATOR * *b_spend).to_affine().to_encoded_point(true).as_bytes());
    Ok(encode_bech32m_addr(hrp, ver, &payload))
}

#[test]
fn mainnet_and_testnet_derivation_and_spend_key_recovery() -> Result<(), Box<dyn Error>> {
    let (scan_priv, spend_priv, eph_priv) = ([0x11_u8; 32], [0x22_u8; 32], [0x33_u8; 32]);
    let sp_main = make_sp_address("sp", 0, &scan_priv, &spend_priv)?;
    let sp_test = make_sp_address("tsp", 0, &scan_priv, &spend_priv)?;
    assert!(!parse_silent_payment_address(&sp_main)?.0);
    assert!(parse_silent_payment_address(&sp_test.to_ascii_uppercase())?.0);

    let res_m = derive_silent_payment_with_ephemeral(&sp_main, &eph_priv, 0)?;
    let res_t = derive_silent_payment_with_ephemeral(&sp_test, &eph_priv, 0)?;
    assert!(res_m.taproot_address.starts_with("bc1p") && res_m.taproot_address.len() == 62);
    assert!(res_t.taproot_address.starts_with("tb1p") && res_t.taproot_address.len() == 62);
    assert_eq!(res_m.output_pubkey_hex, res_t.output_pubkey_hex);
    assert_eq!(res_m.ephemeral_pubkey_hex.len(), 66);
    assert_eq!(res_m.output_pubkey_hex.len(), 64);

    let mut xonly = [0_u8; 32];
    hex::decode_to_slice(&res_m.output_pubkey_hex, &mut xonly)?;
    let rec = recover_silent_payment_privkey(&scan_priv, &spend_priv, &res_m.ephemeral_pubkey_hex, &xonly, 0)?;
    let rec_s = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(rec.into())).ok_or("bad rec")?;
    let pt = (ProjectivePoint::GENERATOR * *rec_s).to_affine().to_encoded_point(true);
    assert_eq!(pt.as_bytes()[0], 0x02);
    assert_eq!(hex::encode(&pt.as_bytes()[1..33]), res_m.output_pubkey_hex);
    Ok(())
}

#[test]
fn recover_privkey_handles_both_even_and_odd_y_parity() -> Result<(), Box<dyn Error>> {
    let (scan_priv, spend_priv, eph_priv) = ([0x19_u8; 32], [0x2a_u8; 32], [0x3b_u8; 32]);
    let sp = make_sp_address("sp", 0, &scan_priv, &spend_priv)?;
    let b_scan = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(scan_priv.into())).ok_or("bad scan")?;
    let b_spend = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(spend_priv.into())).ok_or("bad spend")?;
    let tag: [u8; 32] = Sha256::digest(b"BIP0352/SharedSecret").into();
    let (mut seen_even, mut seen_odd) = (false, false);

    for k in 0_u32..32 {
        let res = derive_silent_payment_with_ephemeral(&sp, &eph_priv, k)?;
        let eph_pub = PublicKey::from_sec1_bytes(&hex::decode(&res.ephemeral_pubkey_hex)?)?;
        let ecdh = (eph_pub.to_projective() * *b_scan).to_affine().to_encoded_point(true);
        let mut h = Sha256::new();
        h.update(tag); h.update(tag); h.update(ecdh.as_bytes()); h.update(k.to_be_bytes());
        let t_k: [u8; 32] = h.finalize().into();
        let t_s = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(t_k.into())).ok_or("bad t")?;
        let raw_pt = (ProjectivePoint::GENERATOR * (*b_spend + *t_s)).to_affine().to_encoded_point(true);
        if raw_pt.as_bytes()[0] == 0x02 { seen_even = true; } else { seen_odd = true; }

        let mut xonly = [0_u8; 32];
        hex::decode_to_slice(&res.output_pubkey_hex, &mut xonly)?;
        let rec = recover_silent_payment_privkey(&scan_priv, &spend_priv, &res.ephemeral_pubkey_hex, &xonly, k)?;
        let rec_s = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(rec.into())).ok_or("bad rec")?;
        let rec_pt = (ProjectivePoint::GENERATOR * *rec_s).to_affine().to_encoded_point(true);
        assert_eq!(rec_pt.as_bytes()[0], 0x02, "BIP-340 recovered key must produce even-Y point");
        assert_eq!(hex::encode(&rec_pt.as_bytes()[1..33]), res.output_pubkey_hex);
        if seen_even && seen_odd { break; }
    }
    assert!(seen_even && seen_odd, "test must cover both even-Y and odd-Y derived P_k");
    assert_eq!(
        recover_silent_payment_privkey(&scan_priv, &spend_priv, &derive_silent_payment_with_ephemeral(&sp, &eph_priv, 0)?.ephemeral_pubkey_hex, &[0xff_u8; 32], 0),
        Err(StealthError::InvalidPublicKey)
    );
    Ok(())
}

#[test]
fn deterministic_vs_csprng_and_index_uniqueness() -> Result<(), Box<dyn Error>> {
    let sp = make_sp_address("sp", 0, &[0x44_u8; 32], &[0x55_u8; 32])?;
    let eph = [0x66_u8; 32];
    let det_a = derive_silent_payment_with_ephemeral(&sp, &eph, 0)?;
    assert_eq!(det_a, derive_silent_payment_with_ephemeral(&sp, &eph, 0)?);
    assert_ne!(det_a.taproot_address, derive_silent_payment_with_ephemeral(&sp, &eph, 1)?.taproot_address);
    let (rand_a, rand_b) = (derive_silent_payment_output(&sp)?, derive_silent_payment_output(&sp)?);
    assert_ne!(rand_a.taproot_address, rand_b.taproot_address);
    assert_ne!(rand_a.ephemeral_pubkey_hex, rand_b.ephemeral_pubkey_hex);
    Ok(())
}

#[test]
fn rejects_invalid_checksum_version_hrp_bounds_and_whitespace() -> Result<(), Box<dyn Error>> {
    let sp = make_sp_address("sp", 0, &[0x77_u8; 32], &[0x88_u8; 32])?;
    let mut bad_chk = sp.clone();
    let last = if bad_chk.ends_with('q') { 'p' } else { 'q' };
    bad_chk.pop(); bad_chk.push(last);
    assert_eq!(parse_silent_payment_address(&bad_chk), Err(StealthError::InvalidSilentPaymentAddress));
    assert_eq!(parse_silent_payment_address(&make_sp_address("sp", 1, &[0x77_u8; 32], &[0x88_u8; 32])?), Err(StealthError::InvalidSilentPaymentAddress));
    assert_eq!(parse_silent_payment_address(&make_sp_address("bc", 0, &[0x77_u8; 32], &[0x88_u8; 32])?), Err(StealthError::InvalidSilentPaymentAddress));
    assert_eq!(parse_silent_payment_address(&encode_bech32m_addr("sp", 0, &[0x00_u8; 66])), Err(StealthError::InvalidSilentPaymentAddress));
    assert_eq!(parse_silent_payment_address(&format!("SP{}", &sp[2..])), Err(StealthError::InvalidSilentPaymentAddress));
    assert_eq!(parse_silent_payment_address(&format!(" {sp}")), Err(StealthError::InvalidSilentPaymentAddress));
    assert_eq!(parse_silent_payment_address(&format!("{sp}\n")), Err(StealthError::InvalidSilentPaymentAddress));
    assert_eq!(parse_silent_payment_address(&format!("sp1{}", "q".repeat(260))), Err(StealthError::InvalidSilentPaymentAddress));
    Ok(())
}
