//! Wire DTO types for `monero-wallet-rpc` JSON-RPC 2.0 responses.

use std::time::Duration;

use serde::Deserialize;

/// Default `monero-wallet-rpc` poll interval (`3s`).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct SubaddrIndex {
    pub major: u32,
    pub minor: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CreatedAddress {
    pub address: String,
    pub address_index: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct TransferEntry {
    pub txid: String,
    pub amount: u64,
    pub confirmations: u64,
    pub double_spend_seen: bool,
    pub subaddr_index: SubaddrIndex,
    pub address: String,
    pub timestamp: u64,
    pub unlock_time: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct GetTransfersResponse {
    #[serde(rename = "in")]
    pub in_transfers: Vec<TransferEntry>,
    #[serde(rename = "pool")]
    pub pool_transfers: Vec<TransferEntry>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct JsonRpcEnvelope<T> {
    pub(crate) result: Option<T>,
    pub(crate) error: Option<JsonRpcErr>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct JsonRpcErr {
    pub(crate) code: i64,
    pub(crate) message: String,
}
