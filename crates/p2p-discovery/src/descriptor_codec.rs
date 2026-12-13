//! Canonical length-prefixed encoding for [`SignedPeerDescriptor`].

use crate::descriptor::SignedPeerDescriptor;
use crate::integrity::TeeKind;

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_opt_str(out: &mut Vec<u8>, val: Option<&str>) {
    match val {
        Some(s) => {
            out.push(1);
            push_len_prefixed(out, s.as_bytes());
        }
        None => out.push(0),
    }
}

fn encoded_len(d: &SignedPeerDescriptor) -> usize {
    let opt_str_len = |s: Option<&str>| s.map_or(1, |v| 5 + v.len());
    let att_len = d.integrity.as_ref().map_or(1, |att| {
        let tee_len = att.tee.as_ref().map_or(1, |t| {
            2 + 12 + t.measurement_hex.len() + t.quote_b64.len() + t.report_data_hex.len()
        });
        1 + 4 + att.release_version.len() + 32 + 3 + tee_len
    });
    20 + (4 + d.network_realm.trim().len())
        + (4 + d.onion_address.len())
        + 4
        + 8
        + opt_str_len(d.xmr_subaddress.as_deref())
        + if d.minor_index.is_some() { 5 } else { 1 }
        + opt_str_len(d.erc5564_stealth_meta_key.as_deref())
        + att_len
}

/// Canonical length-prefixed descriptor bytes bound to `network_realm` and all fields.
pub fn canonical_descriptor_bytes(d: &SignedPeerDescriptor) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(d));
    out.extend_from_slice(b"kawauso.p2p_peer.v2\0");
    push_len_prefixed(&mut out, d.network_realm.trim().as_bytes());
    push_len_prefixed(&mut out, d.onion_address.as_bytes());
    out.extend_from_slice(&[
        u8::from(d.roles.quote),
        u8::from(d.roles.rpc_asp),
        u8::from(d.roles.tor_hop),
        u8::from(d.roles.zk_relay),
    ]);
    out.extend_from_slice(&d.epoch_unix.to_be_bytes());
    push_opt_str(&mut out, d.xmr_subaddress.as_deref());
    match d.minor_index {
        Some(idx) => {
            out.push(1);
            out.extend_from_slice(&idx.to_be_bytes());
        }
        None => out.push(0),
    }
    push_opt_str(&mut out, d.erc5564_stealth_meta_key.as_deref());
    match &d.integrity {
        Some(att) => {
            out.push(1);
            push_len_prefixed(&mut out, att.release_version.as_bytes());
            out.extend_from_slice(&att.binary_sha256);
            out.extend_from_slice(&[
                u8::from(att.landlock_active),
                u8::from(att.seccomp_active),
                u8::from(att.ram_only),
            ]);
            match &att.tee {
                Some(tee) => {
                    out.push(1);
                    out.push(match tee.kind {
                        TeeKind::None => 0,
                        TeeKind::AmdSevSnp => 1,
                        TeeKind::IntelTdx => 2,
                    });
                    push_len_prefixed(&mut out, tee.measurement_hex.as_bytes());
                    push_len_prefixed(&mut out, tee.quote_b64.as_bytes());
                    push_len_prefixed(&mut out, tee.report_data_hex.as_bytes());
                }
                None => out.push(0),
            }
        }
        None => out.push(0),
    }
    out
}
