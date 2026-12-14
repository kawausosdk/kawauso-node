//! Zero-allocation BIP-173 Bech32 and BIP-350 Bech32m checksum & 5-to-8-bit padding validator.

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
        if lower >= b'a' as usize && lower <= b'z' as usize {
            table[lower - 32] = val;
        }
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
        if (top >> i) & 1 != 0 {
            out ^= g;
        }
    }
    out
}

#[inline]
fn decode_bech32_char(b: u8) -> Result<u8, StealthError> {
    if b >= 128 {
        return Err(StealthError::InvalidZcashAddress);
    }
    let v = BECH32_REV[usize::from(b)];
    u8::try_from(v).map_err(|_| StealthError::InvalidZcashAddress)
}

/// Verify Bech32/Bech32m checksum and 5-to-8-bit zero-padding with zero heap allocations.
///
/// Returns the exact decoded 8-bit payload byte length (excluding the 6-char checksum).
pub(crate) fn verify_bech32_checksum(
    hrp: &str,
    data: &str,
    expected: u32,
) -> Result<usize, StealthError> {
    if data.len() < 6 {
        return Err(StealthError::InvalidZcashAddress);
    }
    let mut chk: u32 = 1;
    for b in hrp.bytes() {
        chk = polymod_step(chk, b >> 5);
    }
    chk = polymod_step(chk, 0);
    for b in hrp.bytes() {
        chk = polymod_step(chk, b & 0x1f);
    }

    let payload_len = data.len() - 6;
    let bytes = data.as_bytes();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut decoded_bytes: usize = 0;

    for &b in &bytes[..payload_len] {
        let v = decode_bech32_char(b)?;
        chk = polymod_step(chk, v);
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            decoded_bytes += 1;
        }
    }
    if bits >= 5 || (bits > 0 && (acc & ((1_u32 << bits) - 1)) != 0) {
        return Err(StealthError::InvalidZcashAddress);
    }
    for &b in &bytes[payload_len..] {
        let v = decode_bech32_char(b)?;
        chk = polymod_step(chk, v);
    }
    if chk != expected {
        return Err(StealthError::InvalidZcashAddress);
    }
    Ok(decoded_bytes)
}
