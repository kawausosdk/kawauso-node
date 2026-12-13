//! SSRF-hardened webhook target URL validation and DNS resolution checks.

use std::net::SocketAddr;

use reqwest::Url;

use crate::WebhookError;
use crate::ip_guard::{is_globally_routable_ip, parse_host_ip};

/// Validate `target_url` under strict production policy (HTTPS only, globally routable IPs only).
///
/// # Errors
/// Returns `WebhookError::InvalidTargetUrl` if the URL, scheme, credentials, or host is disallowed.
pub fn validate_target_url(target_url: &str) -> Result<Url, WebhookError> {
    validate_target_url_with_policy(target_url, false)
}

/// Validate `target_url`, optionally permitting loopback `http://`/`https://` targets for local tests.
///
/// # Errors
/// Returns `WebhookError::InvalidTargetUrl` if the URL violates SSRF safety rules.
pub fn validate_target_url_with_policy(
    target_url: &str,
    allow_loopback: bool,
) -> Result<Url, WebhookError> {
    let url =
        Url::parse(target_url).map_err(|err| WebhookError::InvalidTargetUrl(err.to_string()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(WebhookError::InvalidTargetUrl(
            "credentials disallowed".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| WebhookError::InvalidTargetUrl("missing host".into()))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_loopback && is_loopback_hostname(host) => {}
        _ => {
            return Err(WebhookError::InvalidTargetUrl(
                "only https:// allowed".into(),
            ));
        }
    }
    if let Some(ip) = parse_host_ip(host) {
        if !(is_globally_routable_ip(ip) || (allow_loopback && ip.is_loopback())) {
            return Err(WebhookError::InvalidTargetUrl(format!(
                "non-global IP `{ip}`"
            )));
        }
    } else if !allow_loopback && is_forbidden_hostname(host) {
        return Err(WebhookError::InvalidTargetUrl(format!(
            "forbidden host `{host}`"
        )));
    }
    Ok(url)
}

/// Validate URL and resolve DNS before connecting, rejecting any non-global resolved IP.
///
/// # Errors
/// Returns `WebhookError::InvalidTargetUrl` if URL validation, DNS lookup, or IP checks fail.
pub async fn resolve_and_validate_target(
    target_url: &str,
    allow_loopback: bool,
) -> Result<(Url, Vec<SocketAddr>), WebhookError> {
    let url = validate_target_url_with_policy(target_url, allow_loopback)?;
    let host = url
        .host_str()
        .ok_or_else(|| WebhookError::InvalidTargetUrl("missing host".into()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| WebhookError::InvalidTargetUrl("missing port".into()))?;
    if let Some(ip) = parse_host_ip(host) {
        return Ok((url, vec![SocketAddr::new(ip, port)]));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| WebhookError::InvalidTargetUrl(format!("DNS resolution failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(WebhookError::InvalidTargetUrl(
            "DNS returned no addresses".into(),
        ));
    }
    for addr in &addrs {
        let ip = addr.ip();
        if !(is_globally_routable_ip(ip) || (allow_loopback && ip.is_loopback())) {
            return Err(WebhookError::InvalidTargetUrl(format!(
                "resolved non-global IP `{ip}` is forbidden"
            )));
        }
    }
    Ok((url, addrs))
}

fn is_loopback_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || parse_host_ip(host).is_some_and(|ip| ip.is_loopback())
}

fn is_forbidden_hostname(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.rsplit('.').next().is_some_and(|tld| {
            tld.eq_ignore_ascii_case("localhost")
                || tld.eq_ignore_ascii_case("local")
                || tld.eq_ignore_ascii_case("internal")
        })
}
