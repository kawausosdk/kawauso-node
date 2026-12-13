//! Bounded RAM cache of DNS-pinned `reqwest::Client` instances with PQ TLS 1.3 & embedded roots.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::{Client, Proxy};

use crate::WebhookError;
use crate::ip_guard::parse_host_ip;
use crate::url_guard::{resolve_and_validate_target, validate_target_url_with_policy};

const MAX_PINNED_CLIENTS: usize = 64;

type PinnedEntry = (String, Vec<SocketAddr>, Client);

#[derive(Debug, Clone, Default)]
pub(crate) struct PinnedClientPool {
    entries: Arc<Mutex<Vec<PinnedEntry>>>,
}

impl PinnedClientPool {
    pub(crate) fn get_or_build(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        timeout: Duration,
    ) -> Result<Client, WebhookError> {
        if let Ok(cache) = self.entries.lock()
            && let Some((_, _, cached)) = cache.iter().find(|(h, a, _)| h == host && a == addrs)
        {
            return Ok(cached.clone());
        }
        let tls_cfg = tls::build_outbound_client_config()
            .map_err(|err| WebhookError::ClientBuild(err.to_string()))?;
        let client = Client::builder()
            .timeout(timeout)
            .redirect(Policy::none())
            .tls_backend_preconfigured(tls_cfg)
            .resolve_to_addrs(host, addrs)
            .build()
            .map_err(|err| WebhookError::ClientBuild(err.to_string()))?;
        if let Ok(mut cache) = self.entries.lock() {
            if cache.len() >= MAX_PINNED_CLIENTS {
                cache.remove(0);
            }
            cache.push((host.to_owned(), addrs.to_vec(), client.clone()));
        }
        Ok(client)
    }
}

pub(crate) fn build_hardened_client(
    timeout: Duration,
    tor_proxy_url: Option<&str>,
) -> Result<Client, WebhookError> {
    let tls_cfg = tls::build_outbound_client_config()
        .map_err(|err| WebhookError::ClientBuild(err.to_string()))?;
    let mut builder = Client::builder()
        .timeout(timeout)
        .redirect(Policy::none())
        .tls_backend_preconfigured(tls_cfg);
    if let Some(proxy_url) = tor_proxy_url {
        validate_socks5h_proxy(proxy_url)?;
        let proxy =
            Proxy::all(proxy_url).map_err(|err| WebhookError::ClientBuild(err.to_string()))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|err| WebhookError::ClientBuild(err.to_string()))
}

pub(crate) fn validate_socks5h_proxy(proxy_url: &str) -> Result<(), WebhookError> {
    let parsed = reqwest::Url::parse(proxy_url)
        .map_err(|err| WebhookError::ClientBuild(format!("invalid Tor proxy URL: {err}")))?;
    if parsed.scheme() != "socks5h" || parsed.host_str().is_none() || parsed.port().is_none() {
        return Err(WebhookError::ClientBuild(
            "Tor proxy URL must use socks5h://host:port".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn resolve_client_for_target(
    base_client: &Client,
    pinned: &PinnedClientPool,
    target_url: &str,
    allow_loopback: bool,
    use_tor_proxy: bool,
    timeout: Duration,
) -> Result<(reqwest::Url, Client), WebhookError> {
    if use_tor_proxy {
        let url = validate_target_url_with_policy(target_url, allow_loopback)?;
        return Ok((url, base_client.clone()));
    }
    let (url, mut addrs) = resolve_and_validate_target(target_url, allow_loopback).await?;
    addrs.sort_unstable();
    let host = url.host_str().unwrap_or("");
    let client = if parse_host_ip(host).is_some() {
        base_client.clone()
    } else {
        pinned.get_or_build(host, &addrs, timeout)?
    };
    Ok((url, client))
}
