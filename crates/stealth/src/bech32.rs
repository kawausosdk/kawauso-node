//! BIP-173 Bech32 and BIP-350 Bech32m checksum validation, decoding, and encoding.

use crate::StealthError;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
pub(crate) const BECH32_CONST: u32 = 1;
pub(crate) const BECH32M_CONST: u32 = 0x2bc8_30a3;

const fn build_rev_table() -> [i8; 128] {
    let mut table = [-1_i8; 128];
    let mut i = 0;
    while i < 32 {
        let lower = BECH32_CHARSET[i] as usize;
        #[expect(clippy::cast_possible_truncation, reason = "i < 32 fits in i8")]
        let val = i as i8;
        table[lower] = val;
        if lower >= b'a' as usize && lower <= b'z' as usize { table[lower - 32] = val; }
        i += 1;
    }
    table
}

const BECH32_REV: [i8; 128] = build_rev_table();

#[inline]
fn polymod_step(chk: u32, v: u8) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let top = chk >> 25;
    let mut out = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
    for (i, &g) in GEN.iter().enumerate() {
        if (top >> i) & 1 != 0 { out ^= g; }
    }
    out
}

#[inline]
fn hrp_polymod(hrp: &str) -> u32 {
    let mut chk = 1_u32;
    for b in hrp.bytes() { chk = polymod_step(chk, b.to_ascii_lowercase() >> 5); }
    chk = polymod_step(chk, 0);
    for b in hrp.bytes() { chk = polymod_step(chk, b.to_ascii_lowercase() & 0x1f); }
    chk
}

#[inline]
fn decode_bech32_char(b: u8) -> Option<u8> {
    (b < 128).then(|| u8::try_from(BECH32_REV[usize::from(b)]).ok()).flatten()
}

fn decode_5to8_and_checksum(
    chk: &mut u32,
    data: &[u8],
    mut out: Option<&mut Vec<u8>>,
) -> Option<usize> {
    if data.len() < 6 { return None; }
    let payload_end = data.len() - 6;
    let (mut acc, mut bits, mut count) = (0_u32, 0_u32, 0_usize);
    for &b in &data[..payload_end] {
        let v = decode_bech32_char(b)?;
        *chk = polymod_step(*chk, v);
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            let byte = u8::try_from((acc >> bits) & 0xff).ok()?;
            if let Some(buf) = out.as_deref_mut() { buf.push(byte); }
            count += 1;
        }
    }
    if bits >= 5 || (bits > 0 && (acc & ((1_u32 << bits) - 1)) != 0) { return None; }
    for &b in &data[payload_end..] { *chk = polymod_step(*chk, decode_bech32_char(b)?); }
    Some(count)
}

/// Verify Bech32/Bech32m checksum and 5-to-8-bit zero-padding with zero heap allocations.
pub(crate) fn verify_bech32_checksum(
    hrp: &str,
    data: &str,
    expected: u32,
) -> Result<usize, StealthError> {
    let mut chk = hrp_polymod(hrp);
    let len = decode_5to8_and_checksum(&mut chk, data.as_bytes(), None)
        .ok_or(StealthError::InvalidZcashAddress)?;
    (chk == expected).then_some(len).ok_or(StealthError::InvalidZcashAddress)
}

/// Decode a BIP-350 Bech32m string with a leading 5-bit version (e.g. `sp1...`, `tsp1...`).
pub(crate) fn decode_bech32m(raw: &str) -> Result<(String, u8, Vec<u8>), StealthError> {
    if raw.len() > 256 || raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(StealthError::InvalidSilentPaymentAddress);
    }
    if raw.bytes().any(|b| b.is_ascii_lowercase()) && raw.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(StealthError::InvalidSilentPaymentAddress);
    }
    let sep = raw.rfind('1').ok_or(StealthError::InvalidSilentPaymentAddress)?;
    if sep == 0 || raw.len() - sep - 1 < 7 || !raw[..sep].bytes().all(|b| (33..=126).contains(&b)) {
        return Err(StealthError::InvalidSilentPaymentAddress);
    }
    let data = &raw.as_bytes()[sep + 1..];
    let version = decode_bech32_char(data[0]).ok_or(StealthError::InvalidSilentPaymentAddress)?;
    if version > 16 { return Err(StealthError::InvalidSilentPaymentAddress); }
    let hrp = raw[..sep].to_ascii_lowercase();
    let mut chk = polymod_step(hrp_polymod(&hrp), version);
    let mut payload = Vec::with_capacity(((data.len() - 7) * 5) / 8);
    decode_5to8_and_checksum(&mut chk, &data[1..], Some(&mut payload))
        .ok_or(StealthError::InvalidSilentPaymentAddress)?;
    (chk == BECH32M_CONST)
        .then_some((hrp, version, payload))
        .ok_or(StealthError::InvalidSilentPaymentAddress)
}

/// Encode a BIP-350 Bech32m address with a 5-bit witness/address version and 8-bit payload.
pub(crate) fn encode_bech32m(
    hrp: &str,
    witness_version: u8,
    data: &[u8],
) -> Result<String, StealthError> {
    if hrp.is_empty() || !hrp.bytes().all(|b| (33..=126).contains(&b)) || witness_version > 16 {
        return Err(StealthError::InvalidSilentPaymentAddress);
    }
    let mut chk = polymod_step(hrp_polymod(hrp), witness_version);
    let mut out = String::with_capacity(hrp.len() + 8 + (data.len() * 8).div_ceil(5));
    for b in hrp.bytes() { out.push(char::from(b.to_ascii_lowercase())); }
    out.push('1');
    out.push(char::from(BECH32_CHARSET[usize::from(witness_version)]));
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let v = u8::try_from((acc >> bits) & 0x1f).unwrap_or(0);
            chk = polymod_step(chk, v);
            out.push(char::from(BECH32_CHARSET[usize::from(v)]));
        }
    }
    if bits > 0 {
        let v = u8::try_from((acc << (5 - bits)) & 0x1f).unwrap_or(0);
        chk = polymod_step(chk, v);
        out.push(char::from(BECH32_CHARSET[usize::from(v)]));
    }
    for _ in 0..6 { chk = polymod_step(chk, 0); }
    let polymod = chk ^ BECH32M_CONST;
    for i in 0..6 {
        out.push(char::from(BECH32_CHARSET[usize::try_from((polymod >> (5 * (5 - i))) & 0x1f).unwrap_or(0)]));
    }
    Ok(out)
}
