//! Monero Base58 address decoding and `tx.extra` / decoded transaction JSON parsing.

use serde_json::Value;
use sha3::{Digest, Keccak256};

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
pub(crate) const MAX_TX_PUBKEYS: usize = 64;

/// Parsed Monero transaction output with stealth key, `RingCT` fields, and plaintext amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedXmrOutput {
    pub output_pubkey: [u8; 32],
    pub enc_amount: Option<[u8; 8]>,
    pub out_pk: Option<[u8; 32]>,
    pub plaintext_amount: u64,
}

/// Alias for [`ParsedXmrOutput`].
pub type XmrTxOutput = ParsedXmrOutput;
/// Decoded Monero transaction `(tx_pubkeys, outputs)`.
pub type DecodedXmrTx = (Vec<[u8; 32]>, Vec<ParsedXmrOutput>);

fn decode_b58_block(chars: &[u8], out: &mut [u8]) -> Option<()> {
    let mut num = 0_u128;
    for &c in chars {
        let digit = B58.iter().position(|&x| x == c)?;
        num = num.checked_mul(58)?.checked_add(digit as u128)?;
    }
    if num >= (1_u128 << (out.len() * 8)) { return None; }
    let be = num.to_be_bytes();
    out.copy_from_slice(&be[16 - out.len()..16]);
    Some(())
}

/// Decode a 95-char Monero primary or subaddress, verifying its 4-byte Keccak-256 checksum.
pub fn decode_xmr_address(address: &str) -> Option<(u8, [u8; 32], [u8; 32])> {
    let b = address.trim().as_bytes();
    if b.len() != 95 { return None; }
    let mut raw = [0_u8; 69];
    for idx in 0..8 {
        decode_b58_block(&b[idx * 11..idx * 11 + 11], &mut raw[idx * 8..idx * 8 + 8])?;
    }
    decode_b58_block(&b[88..95], &mut raw[64..69])?;
    let cksum: [u8; 32] = Keccak256::digest(&raw[..65]).into();
    if raw[65..69] != cksum[..4] { return None; }
    let (mut spend, mut view) = ([0_u8; 32], [0_u8; 32]);
    spend.copy_from_slice(&raw[1..33]);
    view.copy_from_slice(&raw[33..65]);
    Some((raw[0], spend, view))
}

pub(crate) fn push_varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(n & 0x7f).unwrap_or(0);
        n >>= 7;
        if n != 0 { byte |= 0x80; }
        out.push(byte);
        if n == 0 { break; }
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let (mut val, mut shift) = (0_u64, 0_u32);
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 { return usize::try_from(val).ok(); }
        shift += 7;
    }
    None
}

fn parse_hex_fixed<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let s = raw.trim();
    if s.len() != N * 2 { return None; }
    let mut out = [0_u8; N];
    hex::decode_to_slice(s, &mut out).ok().map(|()| out)
}

/// Extract tx public keys (`0x01` primary and `0x04` additional) from Monero `tx.extra` bytes.
pub fn parse_xmr_tx_extra_pubkeys(extra: &[u8]) -> Vec<[u8; 32]> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < extra.len() {
        match extra[i] {
            0x00 => i += 1,
            0x01 if i + 33 <= extra.len() => {
                let mut k = [0_u8; 32];
                k.copy_from_slice(&extra[i + 1..i + 33]);
                if out.len() < MAX_TX_PUBKEYS { out.push(k); } else if let Some(last) = out.last_mut() { *last = k; }
                i += 33;
            }
            0x02 | 0x03 => {
                i += 1;
                let Some(len) = read_varint(extra, &mut i) else { break };
                let Some(next) = i.checked_add(len).filter(|&n| n <= extra.len()) else { break };
                i = next;
            }
            0x04 => {
                i += 1;
                let Some(count) = read_varint(extra, &mut i) else { break };
                let Some(bytes) = count.checked_mul(32) else { break };
                let Some(end) = i.checked_add(bytes).filter(|&e| e <= extra.len()) else { break };
                let take = count.min(MAX_TX_PUBKEYS.saturating_sub(out.len()));
                for idx in 0..take {
                    let mut k = [0_u8; 32];
                    k.copy_from_slice(&extra[i + idx * 32..i + (idx + 1) * 32]);
                    out.push(k);
                }
                i = end;
            }
            _ => break,
        }
    }
    out
}

/// Parse decoded Monero `as_json` transaction string into `(tx_pubkeys, outputs)`.
pub fn parse_xmr_decoded_tx(as_json: &str) -> Option<DecodedXmrTx> {
    let v: Value = serde_json::from_str(as_json).ok()?;
    let extra: Vec<u8> = v.get("extra")?.as_array()?
        .iter().filter_map(|n| u8::try_from(n.as_u64()?).ok()).collect();
    let pubkeys = parse_xmr_tx_extra_pubkeys(&extra);
    if pubkeys.is_empty() { return None; }
    let rct = v.get("rct_signatures");
    let ecdh = rct.and_then(|r| r.get("ecdhInfo")).and_then(Value::as_array);
    let out_pks = rct.and_then(|r| r.get("outPk")).and_then(Value::as_array);
    let mut outputs = Vec::new();
    for (i, vo) in v.get("vout")?.as_array()?.iter().enumerate() {
        let key_hex = vo.get("target")
            .and_then(|t| t.get("tagged_key").and_then(|tk| tk.get("key")).or_else(|| t.get("key")))
            .and_then(Value::as_str)?;
        let output_pubkey = parse_hex_fixed::<32>(key_hex)?;
        let enc_amount = ecdh.and_then(|arr| arr.get(i))
            .and_then(|e| e.get("amount")).and_then(Value::as_str).and_then(parse_hex_fixed::<8>);
        let out_pk = out_pks.and_then(|arr| arr.get(i))
            .and_then(|e| e.as_str().or_else(|| e.get("mask").and_then(Value::as_str)))
            .and_then(parse_hex_fixed::<32>);
        let plaintext_amount = vo.get("amount").and_then(Value::as_u64).unwrap_or(0);
        outputs.push(ParsedXmrOutput { output_pubkey, enc_amount, out_pk, plaintext_amount });
    }
    Some((pubkeys, outputs))
}
