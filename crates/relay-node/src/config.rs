//! Fail-closed environment configuration loader for `relay-node`.

use node_rewards::is_canonical_operator_id;
use p2p_discovery::{SignedPeerDescriptor, validate_seed_onion_url, verify_descriptor};
use pqc_kem::{decapsulation_key_from_bytes, generate_key_pair};
use reqwest::Url;
use serde::Deserialize;

use crate::announce::{AnnounceConfig, announce_config_from_env};
use crate::{RelayNodeError, RelayNodeState};

/// Background gossip, drand, and dynamic worker announce config hydrated from env vars.
#[derive(Debug, Clone, Default)]
pub struct RelayRuntimeConfig {
    pub gossip_seeds: Vec<String>,
    pub drand_url: Option<String>,
    pub announce: Option<AnnounceConfig>,
}

#[derive(Deserialize)]
struct EnvVoucherKeyset {
    keyset_id: String,
    amount_units: u64,
    pubkey_hex: String,
}

#[derive(Deserialize)]
struct EnvDrandBeacon {
    round: u64,
    randomness_hex: String,
}

/// Strictly parse and validate the explicit Tor `socks5h://` proxy port.
/// Fails closed if the scheme is not `socks5h://`, port is missing, `0`, or clearnet HTTPS (`443`).
///
/// # Errors
/// Returns [`RelayNodeError::InvalidTorProxyScheme`] on any missing or disallowed port.
pub fn parse_tor_socks_port(raw_proxy: &str) -> Result<u16, RelayNodeError> {
    let trimmed = raw_proxy.trim();
    if !trimmed.starts_with("socks5h://") {
        return Err(RelayNodeError::InvalidTorProxyScheme(trimmed.to_owned()));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| RelayNodeError::InvalidTorProxyScheme(format!("{trimmed}: {e}")))?;
    if parsed.host_str().is_none() {
        return Err(RelayNodeError::InvalidTorProxyScheme(trimmed.to_owned()));
    }
    let port = parsed.port().ok_or_else(|| {
        RelayNodeError::InvalidTorProxyScheme("explicit Tor socks5h:// port required".into())
    })?;
    if port == 0 || port == sandbox::profile::HTTPS_PORT {
        return Err(RelayNodeError::InvalidTorProxyScheme(format!(
            "forbidden Tor proxy port {port}"
        )));
    }
    Ok(port)
}

fn decode_hex_32(raw: &str, msg: &'static str) -> Result<[u8; 32], RelayNodeError> {
    hex::decode(raw.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(RelayNodeError::InvalidTaskPayload(msg))
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// Hydrate voucher keysets, ticket issuer pubkey, Sphinx keypair, local descriptor/operator ID,
/// chunk allowlist, drand beacons, and gossip seed URLs from environment variables (fail-closed).
///
/// # Errors
/// Returns [`RelayNodeError`] on any malformed JSON, invalid hex, bad descriptor, or bad seed URL.
pub fn hydrate_state_from_env(
    mut state: RelayNodeState,
) -> Result<(RelayNodeState, RelayRuntimeConfig), RelayNodeError> {
    if let Some(raw) = env_non_empty("KAWAUSO_VOUCHER_KEYSETS_JSON") {
        let entries: Vec<EnvVoucherKeyset> = serde_json::from_str(&raw).map_err(|_| {
            RelayNodeError::InvalidTaskPayload("invalid KAWAUSO_VOUCHER_KEYSETS_JSON")
        })?;
        for e in entries {
            let pk = decode_hex_32(&e.pubkey_hex, "invalid voucher keyset pubkey_hex")?;
            state = state.with_voucher_mint_key(e.keyset_id, e.amount_units, pk);
        }
    }
    if let Some(hex_pk) = env_non_empty("KAWAUSO_TICKET_ISSUER_PUBKEY_HEX") {
        let pk = decode_hex_32(&hex_pk, "invalid KAWAUSO_TICKET_ISSUER_PUBKEY_HEX")?;
        state = state.with_ticket_issuer_pubkey(pk);
    }
    if let Some(raw_min) = env_non_empty("KAWAUSO_MIN_TICKET_EXPECTED_UNITS") {
        let min_u = raw_min.parse::<u64>().ok().filter(|&v| v > 0).ok_or(
            RelayNodeError::InvalidTaskPayload("invalid KAWAUSO_MIN_TICKET_EXPECTED_UNITS"),
        )?;
        state = state.with_min_ticket_expected_units(min_u);
    }
    let sphinx_dk = if let Some(seed_hex) = env_non_empty("KAWAUSO_SPHINX_KEY_SEED_HEX") {
        let seed = decode_hex_32(&seed_hex, "invalid KAWAUSO_SPHINX_KEY_SEED_HEX")?;
        decapsulation_key_from_bytes(&seed).map_err(|e| RelayNodeError::Sphinx(e.to_string()))?
    } else {
        generate_key_pair().0
    };
    state = state.with_sphinx_decapsulation_key(sphinx_dk);
    state = crate::watch_auth::hydrate_watch_env(state)?;
    if let Some(raw_desc) = env_non_empty("KAWAUSO_LOCAL_DESCRIPTOR_JSON") {
        let desc: SignedPeerDescriptor = serde_json::from_str(&raw_desc).map_err(|_| {
            RelayNodeError::InvalidTaskPayload("invalid KAWAUSO_LOCAL_DESCRIPTOR_JSON")
        })?;
        verify_descriptor(&desc).map_err(|_| {
            RelayNodeError::InvalidTaskPayload("local descriptor verification failed")
        })?;
        state = state.with_local_descriptor(desc);
    }
    if let Some(op_id) = env_non_empty("KAWAUSO_OPERATOR_ID") {
        if !is_canonical_operator_id(&op_id) {
            return Err(RelayNodeError::InvalidTaskPayload(
                "non-canonical KAWAUSO_OPERATOR_ID",
            ));
        }
        state = state.with_operator_id(op_id);
    }
    if let Some(roots) = env_non_empty("KAWAUSO_ALLOWED_CHUNK_ROOTS") {
        state = state.with_allowed_chunk_roots(roots.split(',').map(str::to_owned));
    }
    if let Some(raw_beacons) = env_non_empty("KAWAUSO_DRAND_BEACONS_JSON") {
        let beacons: Vec<EnvDrandBeacon> = serde_json::from_str(&raw_beacons).map_err(|_| {
            RelayNodeError::InvalidTaskPayload("invalid KAWAUSO_DRAND_BEACONS_JSON")
        })?;
        for b in beacons {
            let r = decode_hex_32(&b.randomness_hex, "invalid drand randomness_hex")?;
            state.register_verified_drand_round(b.round, r);
        }
    }
    let mut cfg = RelayRuntimeConfig::default();
    if let Some(seeds) = env_non_empty("KAWAUSO_GOSSIP_SEEDS") {
        for raw_seed in seeds.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let _ = validate_seed_onion_url(raw_seed).map_err(|_| {
                RelayNodeError::InvalidTargetUrl(format!("invalid gossip seed: {raw_seed}"))
            })?;
            cfg.gossip_seeds.push(raw_seed.to_owned());
        }
    }
    if let Some(drand_url) = env_non_empty("KAWAUSO_DRAND_URL") {
        let _ = state.worker.validate_target_url(&drand_url)?;
        cfg.drand_url = Some(drand_url);
    }
    cfg.announce = announce_config_from_env(&state.worker)?;
    Ok((state, cfg))
}
