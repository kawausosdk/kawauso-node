//! Global IP address classification for webhook SSRF protection (RFC 6890 complete).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Return `true` only if `ip` is globally routable under RFC 6890.
///
/// Rejects loopback, RFC 1918, CGNAT, link-local, benchmarking, reserved, ULA,
/// deprecated site-local (`fec0::/10`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`),
/// IPv4-mapped/compatible/translated (`::ffff:0:0:0/96`), 6to4 (`2002::/16`),
/// Teredo (`2001::/32`), discard (`100::/64`), ORCHID, documentation, and multicast.
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_benchmark = a == 198 && (b == 18 || b == 19);
    let is_reserved = a >= 240 || a == 0;
    let is_ietf = a == 192 && b == 0 && c == 0;
    let is_6to4_relay = a == 192 && b == 88 && c == 99;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_cgnat
        || is_benchmark
        || is_reserved
        || is_ietf
        || is_6to4_relay)
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let is_v4_embed = s[0] == 0
        && s[1] == 0
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && (s[5] == 0xffff || s[5] == 0);
    let is_v4_translated =
        s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0;
    let is_nat64_wk =
        s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_nat64_local = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001;
    let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
    let is_teredo = s[0] == 0x2001 && s[1] == 0;
    let is_benchmark = s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0;
    let is_orchid = s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020);
    let is_doc = s[0] == 0x2001 && s[1] == 0x0db8;
    let is_6to4 = s[0] == 0x2002;
    let is_ula = (s[0] & 0xfe00) == 0xfc00;
    let is_link_local = (s[0] & 0xffc0) == 0xfe80;
    let is_site_local = (s[0] & 0xffc0) == 0xfec0;
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_v4_embed
        || is_v4_translated
        || is_nat64_wk
        || is_nat64_local
        || is_discard
        || is_teredo
        || is_benchmark
        || is_orchid
        || is_doc
        || is_6to4
        || is_ula
        || is_link_local
        || is_site_local)
}

pub(crate) fn parse_host_ip(host: &str) -> Option<IpAddr> {
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    stripped.parse::<IpAddr>().ok()
}
