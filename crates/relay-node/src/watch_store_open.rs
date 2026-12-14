//! X-Wing decapsulation, AEAD open, and field validation for sealed watch-ticket payloads.

use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pqc_kem::{DecapsulationKey, XWING_CT_LEN, decapsulate, decrypt_with_aad};
use serde::Deserialize;
use xmr_watcher::MAX_WATCH_TICKET_TTL_SECS;
use zeroize::{Zeroize, Zeroizing};

use crate::RelayNodeError;

/// AAD domain binding X-Wing watch-ticket envelopes (must match `api::incoming::envelope`).
pub const WATCH_TICKET_AAD: &[u8] = b"kawauso.watch_ticket.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecryptedTicketPayload {
    v: u8,
    ticket_id: String,
    network_realm: String,
    rail: String,
    address: String,
    #[serde(default)]
    view_key: Option<String>,
    required_confirmations: u32,
    expires_at_unix: u64,
}

impl Drop for DecryptedTicketPayload {
    fn drop(&mut self) {
        self.address.zeroize();
        if let Some(vk) = self.view_key.as_mut() {
            vk.zeroize();
        }
    }
}

/// Active decrypted watch ticket held strictly in RAM; zeroizes address and view key on drop.
pub struct ActiveWatch {
    pub ticket_id: String,
    pub network_realm: String,
    pub rail: String,
    pub(crate) address: Zeroizing<String>,
    pub(crate) view_key: Option<Zeroizing<String>>,
    pub required_confirmations: u32,
    pub expires_at_unix: u64,
    pub(crate) expires_at: Instant,
}

impl fmt::Debug for ActiveWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveWatch")
            .field("ticket_id", &self.ticket_id)
            .field("network_realm", &self.network_realm)
            .field("rail", &self.rail)
            .field("address", &"<redacted>")
            .field("view_key", &self.view_key.as_ref().map(|_| "<redacted>"))
            .field("required_confirmations", &self.required_confirmations)
            .finish_non_exhaustive()
    }
}

impl Drop for ActiveWatch {
    fn drop(&mut self) {
        self.address.zeroize();
        if let Some(vk) = self.view_key.as_mut() {
            vk.zeroize();
        }
    }
}

pub(crate) fn is_valid_ticket_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn open_and_validate_ticket(
    dk: &DecapsulationKey,
    ticket_id: &str,
    envelope: &str,
) -> Result<ActiveWatch, RelayNodeError> {
    if !is_valid_ticket_id(ticket_id) {
        return Err(RelayNodeError::WatchTicket("invalid ticket_id".to_owned()));
    }
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(envelope.trim())
            .map_err(|_| RelayNodeError::WatchTicket("invalid envelope encoding".to_owned()))?,
    );
    if raw.len() <= XWING_CT_LEN {
        return Err(RelayNodeError::WatchTicket("invalid envelope".to_owned()));
    }
    let (ct, sealed) = raw.split_at(XWING_CT_LEN);
    let ss = decapsulate(dk, ct)
        .map_err(|_| RelayNodeError::WatchTicket("envelope decapsulation failed".to_owned()))?;
    let plain = decrypt_with_aad(&ss, sealed, WATCH_TICKET_AAD)
        .map_err(|_| RelayNodeError::WatchTicket("envelope authentication failed".to_owned()))?;
    let mut p: DecryptedTicketPayload = serde_json::from_slice(&plain)
        .map_err(|_| RelayNodeError::WatchTicket("invalid ticket payload".to_owned()))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let ttl_secs = p.expires_at_unix.saturating_sub(now);
    let valid = p.v == 1
        && p.ticket_id == ticket_id
        && !p.network_realm.trim().is_empty()
        && !p.rail.trim().is_empty()
        && !p.address.trim().is_empty()
        && p.required_confirmations >= 1
        && (1..=MAX_WATCH_TICKET_TTL_SECS).contains(&ttl_secs);
    if !valid {
        return Err(RelayNodeError::WatchTicket(
            "invalid decrypted ticket fields".to_owned(),
        ));
    }
    let expires_at = Instant::now()
        .checked_add(Duration::from_secs(ttl_secs))
        .unwrap_or_else(Instant::now);
    Ok(ActiveWatch {
        ticket_id: std::mem::take(&mut p.ticket_id),
        network_realm: std::mem::take(&mut p.network_realm),
        rail: std::mem::take(&mut p.rail),
        address: Zeroizing::new(std::mem::take(&mut p.address)),
        view_key: p.view_key.take().map(Zeroizing::new),
        required_confirmations: p.required_confirmations,
        expires_at_unix: p.expires_at_unix,
        expires_at,
    })
}
