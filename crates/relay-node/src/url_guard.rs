//! SSRF host & full RFC 6890 non-global IP validation for Tor-routed relay target URLs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use p2p_discovery::is_valid_onion_v3_host;
use reqwest::Url;

use crate::RelayNodeError;

/// Validate that `raw` is a public `https://` URL or a valid Tor v3 `http://*.onion` URL
/// (rejecting all RFC 6890 non-global IPv4/IPv6 ranges, localhost, and URL userinfo).
///
/// # Errors
/// Returns [`RelayNodeError::InvalidTargetUrl`] for disallowed schemes, hosts, or non-global IPs.
pub(crate) fn validate_tor_target_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<Url, RelayNodeError> {
    let url =
        Url::parse(raw.trim()).map_err(|e| RelayNodeError::InvalidTargetUrl(e.to_string()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RelayNodeError::InvalidTargetUrl(
            "URL userinfo forbidden".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| RelayNodeError::InvalidTargetUrl("missing host".to_owned()))?;
    match url.scheme() {
        "https" => {
            if is_forbidden_host(host) {
                return Err(RelayNodeError::InvalidTargetUrl(
                    "non-global or local target host forbidden".to_owned(),
                ));
            }
            Ok(url)
        }
        "http" if is_valid_onion_v3_host(host) => Ok(url),
        "http" if allow_loopback_http && (host == "127.0.0.1" || host == "[::1]") => Ok(url),
        _ => Err(RelayNodeError::InvalidTargetUrl(
            "only public https:// or Tor v3 http://*.onion URLs permitted over Tor".to_owned(),
        )),
    }
}

pub(crate) fn is_forbidden_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    let last_label = lower.rsplit('.').next().unwrap_or("");
    if lower.is_empty() || matches!(last_label, "localhost" | "local" | "internal") {
        return true;
    }
    let unbracketed = lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&lower);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return is_non_global_ip(ip);
    }
    false
}

const fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_global_v4(v4),
        IpAddr::V6(v6) => is_non_global_v6(v6),
    }
}

const fn is_non_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0 // 0.0.0.0/8 "this network"
        || (a == 100 && (b & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || a >= 240 // 240.0.0.0/4 reserved
}

const fn is_non_global_v6(ip: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, _, _] = ip.segments();
    let prefix_zero_96 = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    let v4_mapped = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff;
    let v4_translated = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0;
    let nat64_well_known = s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    let nat64_local = s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001;
    let discard_only = s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0;
    let teredo = s0 == 0x2001 && s1 == 0x0000;
    let benchmarking = s0 == 0x2001 && s1 == 0x0002 && s2 == 0x0000;
    let documentation = s0 == 0x2001 && s1 == 0x0db8;
    let six_to_four = s0 == 0x2002;
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || prefix_zero_96 // ::/96 IPv4-compatible / loopback / unspecified
        || v4_mapped // ::ffff:0:0/96 IPv4-mapped
        || v4_translated // ::ffff:0:0:0/96 IPv4-translated
        || nat64_well_known // 64:ff9b::/96 NAT64
        || nat64_local // 64:ff9b:1::/48 local NAT64
        || discard_only // 100::/64 discard-only
        || teredo // 2001::/32 Teredo
        || benchmarking // 2001:2::/48 benchmarking
        || documentation // 2001:db8::/32 documentation
        || six_to_four // 2002::/16 6to4
        || (s0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (s0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s0 & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
}
