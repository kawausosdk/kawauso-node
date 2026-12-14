//! Monero Base58 block encoding/decoding and Keccak-256 4-byte checksum verification.

use sha3::{Digest, Keccak256};

use crate::StealthError;

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const FULL_BLOCK_BYTES: usize = 8;
const FULL_BLOCK_CHARS: usize = 11;
const LAST_BLOCK_BYTES: usize = 5;
const LAST_BLOCK_CHARS: usize = 7;

pub(crate) const XMR_PAYLOAD_LEN: usize = 69;
pub(crate) const XMR_ADDRESS_LEN: usize = 95;

pub(crate) fn encode_monero_base58(data: &[u8; XMR_PAYLOAD_LEN]) -> String {
    let mut out = [b'1'; XMR_ADDRESS_LEN];
    for idx in 0..8 {
        let in_off = idx * FULL_BLOCK_BYTES;
        let out_off = idx * FULL_BLOCK_CHARS;
        encode_block(
            &data[in_off..in_off + FULL_BLOCK_BYTES],
            &mut out[out_off..out_off + FULL_BLOCK_CHARS],
        );
    }
    encode_block(
        &data[64..64 + LAST_BLOCK_BYTES],
        &mut out[88..88 + LAST_BLOCK_CHARS],
    );
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn decode_monero_base58(address: &str) -> Result<[u8; XMR_PAYLOAD_LEN], StealthError> {
    let bytes = address.as_bytes();
    if bytes.len() != XMR_ADDRESS_LEN {
        return Err(StealthError::InvalidMoneroAddress);
    }
    let mut out = [0_u8; XMR_PAYLOAD_LEN];
    for idx in 0..8 {
        let in_off = idx * FULL_BLOCK_CHARS;
        let out_off = idx * FULL_BLOCK_BYTES;
        decode_block(
            &bytes[in_off..in_off + FULL_BLOCK_CHARS],
            &mut out[out_off..out_off + FULL_BLOCK_BYTES],
        )?;
    }
    decode_block(&bytes[88..95], &mut out[64..69])?;
    Ok(out)
}

pub(crate) fn keccak256_checksum_4(data: &[u8]) -> [u8; 4] {
    let digest: [u8; 32] = Keccak256::digest(data).into();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn encode_block(block: &[u8], out: &mut [u8]) {
    let mut num = 0_u64;
    for &b in block {
        num = (num << 8) | u64::from(b);
    }
    for slot in out.iter_mut().rev() {
        let rem = usize::try_from(num % 58).unwrap_or(0);
        *slot = BASE58_ALPHABET[rem];
        num /= 58;
    }
}

fn decode_block(chars: &[u8], out: &mut [u8]) -> Result<(), StealthError> {
    let mut num = 0_u128;
    for &c in chars {
        let digit = BASE58_ALPHABET
            .iter()
            .position(|&x| x == c)
            .ok_or(StealthError::InvalidMoneroAddress)?;
        num = num
            .checked_mul(58)
            .and_then(|v| v.checked_add(digit as u128))
            .ok_or(StealthError::InvalidMoneroAddress)?;
    }
    let limit = 1_u128 << (out.len() * 8);
    if num >= limit {
        return Err(StealthError::InvalidMoneroAddress);
    }
    let be = num.to_be_bytes();
    out.copy_from_slice(&be[16 - out.len()..16]);
    Ok(())
}
