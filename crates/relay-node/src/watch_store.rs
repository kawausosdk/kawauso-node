//! Bounded RAM-only active watch-ticket store with duplicate-overwrite protection.

use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use pqc_kem::DecapsulationKey;
use xmr_watcher::MAX_WATCH_TICKETS;

use crate::RelayNodeError;
use crate::watch_store_open::open_and_validate_ticket;
pub use crate::watch_store_open::{ActiveWatch, WATCH_TICKET_AAD};

/// Bounded RAM-only `DashMap` holding active decapsulated watch tickets.
#[derive(Debug, Clone)]
pub struct RelayWatchStore {
    entries: Arc<DashMap<String, ActiveWatch>>,
    max_entries: usize,
}

impl Default for RelayWatchStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayWatchStore {
    pub fn new() -> Self {
        Self::with_max_entries(MAX_WATCH_TICKETS)
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
            max_entries: max_entries.clamp(1, MAX_WATCH_TICKETS),
        }
    }

    /// Decapsulate, validate, and insert a sealed watch ticket in RAM (rejects duplicate IDs).
    ///
    /// # Errors
    /// Rejects malformed/tampered envelopes, duplicates (`409`), expired tickets, or full store.
    pub fn insert_sealed(
        &self,
        dk: &DecapsulationKey,
        ticket_id: &str,
        envelope: &str,
    ) -> Result<(), RelayNodeError> {
        let entry = open_and_validate_ticket(dk, ticket_id, envelope)?;
        self.insert_opened(entry)
    }

    /// Insert an already-opened [`ActiveWatch`] atomically without overwriting active entries.
    ///
    /// # Errors
    /// Returns [`RelayNodeError::WatchTicketDuplicate`] on active duplicate or [`RelayNodeError::WatchStoreFull`].
    pub fn insert_opened(&self, entry: ActiveWatch) -> Result<(), RelayNodeError> {
        let now = Instant::now();
        if !self.entries.contains_key(&entry.ticket_id) && self.entries.len() >= self.max_entries {
            let _ = self.purge_expired();
            if self.entries.len() >= self.max_entries {
                return Err(RelayNodeError::WatchStoreFull);
            }
        }
        match self.entries.entry(entry.ticket_id.clone()) {
            Entry::Occupied(mut occ) => {
                if now < occ.get().expires_at {
                    return Err(RelayNodeError::WatchTicketDuplicate);
                }
                *occ.get_mut() = entry;
            }
            Entry::Vacant(vac) => {
                vac.insert(entry);
            }
        }
        Ok(())
    }

    /// Remove a ticket from RAM, dropping and zeroizing its address and view key.
    pub fn remove(&self, ticket_id: &str) -> bool {
        self.entries.remove(ticket_id).is_some()
    }

    /// Purge all expired tickets from RAM (zeroizing each dropped entry).
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let before = self.entries.len();
        self.entries.retain(|_, v| now < v.expires_at);
        before.saturating_sub(self.entries.len())
    }

    pub fn contains(&self, ticket_id: &str) -> bool {
        self.entries
            .get(ticket_id)
            .is_some_and(|e| Instant::now() < e.expires_at)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return a bounded copy of all non-expired active watches without holding shard guards across `.await`.
    pub fn snapshot_active(&self) -> Vec<ActiveWatch> {
        let now = Instant::now();
        let mut out = Vec::with_capacity(self.entries.len().min(self.max_entries));
        for entry in self.entries.iter() {
            if now < entry.value().expires_at {
                out.push(entry.value().snapshot_clone());
                if out.len() >= self.max_entries {
                    break;
                }
            }
        }
        out
    }
}

impl ActiveWatch {
    /// Watched destination address held strictly in RAM.
    pub fn address(&self) -> &str {
        self.address.as_str()
    }

    /// Optional private view key held strictly in RAM.
    pub fn view_key(&self) -> Option<&str> {
        self.view_key.as_deref().map(String::as_str)
    }

    pub(crate) fn snapshot_clone(&self) -> Self {
        Self {
            ticket_id: self.ticket_id.clone(),
            network_realm: self.network_realm.clone(),
            rail: self.rail.clone(),
            address: self.address.clone(),
            view_key: self.view_key.clone(),
            required_confirmations: self.required_confirmations,
            expires_at_unix: self.expires_at_unix,
            expires_at: self.expires_at,
        }
    }
}
