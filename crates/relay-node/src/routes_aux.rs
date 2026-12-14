//! Gossip and ASP chunk HTTP handlers for uniform community swarm nodes.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use p2p_discovery::{
    GossipEnvelope, KAWAUSO_GOSSIP_TOPIC, KAWAUSO_NETWORK_REALM, verify_gossip_topic,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::rate_limit::RouteBucket;
use crate::{
    AspStateChunk, RedeemedCreditSummary, RelayNodeError, RelayNodeState, RelayTask, WorkCredit,
};

pub(crate) type VerifiedTask = (RelayTask, Option<RedeemedCreditSummary>, Vec<WorkCredit>);

pub(crate) fn verify_credited_task(
    state: &RelayNodeState,
    task: RelayTask,
    credit: &WorkCredit,
    hops: Vec<WorkCredit>,
) -> Result<VerifiedTask, Response> {
    let payload = serde_json::to_vec(&task).unwrap_or_default();
    match state.verify_credit_for_transcript(credit, "relay_task", &payload) {
        Ok(summary) => Ok((task, Some(summary), hops)),
        Err(err) => {
            state.telemetry.record_rejected();
            Err(err.to_http_response())
        }
    }
}

/// Maximum previously-unknown peers accepted per gossip HTTP request (Sybil flood cap).
pub const MAX_NEW_PEERS_PER_GOSSIP: usize = 16;

/// Request envelope for `POST /v1/asp/chunk` requiring an attached `WorkCredit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AspChunkSubmission {
    WithCredit {
        chunk: AspStateChunk,
        credit: WorkCredit,
    },
    Bare(AspStateChunk),
}

pub(crate) async fn handle_gossip(
    State(state): State<RelayNodeState>,
    Json(incoming): Json<GossipEnvelope>,
) -> impl IntoResponse {
    if !state.rate_limiter.try_take(RouteBucket::Gossip) {
        return RelayNodeError::RateLimited.to_http_response();
    }
    if verify_gossip_topic(&incoming.topic, KAWAUSO_NETWORK_REALM).is_ok() {
        let mut new_peers = 0_usize;
        for desc in incoming.descriptors.into_iter().take(64) {
            let is_known = state.peer_directory.contains_peer(&desc.onion_address);
            if !is_known && new_peers >= MAX_NEW_PEERS_PER_GOSSIP {
                continue;
            }
            if state.peer_directory.ingest(&desc).is_ok() && !is_known {
                new_peers += 1;
            }
        }
    }
    state.telemetry.record_gossip();
    let mut peers = state.peer_directory.query_verified_disjoint_operators(64);
    if let Some(local) = &state.local_descriptor
        && local.integrity.is_some()
        && !peers.iter().any(|p| p.onion_address == local.onion_address)
    {
        peers.push(local.clone());
    }
    (
        StatusCode::OK,
        Json(GossipEnvelope {
            topic: KAWAUSO_GOSSIP_TOPIC.into(),
            descriptors: peers,
        }),
    )
        .into_response()
}

pub(crate) async fn handle_put_chunk(
    State(state): State<RelayNodeState>,
    Json(submission): Json<AspChunkSubmission>,
) -> impl IntoResponse {
    if !state.rate_limiter.try_take(RouteBucket::Chunk) {
        return RelayNodeError::RateLimited.to_http_response();
    }
    let chunk = match submission {
        AspChunkSubmission::WithCredit { chunk, credit } => {
            let payload = serde_json::to_vec(&chunk).unwrap_or_default();
            if let Err(err) = state.verify_credit_for_transcript(&credit, "asp_chunk", &payload) {
                return err.to_http_response();
            }
            chunk
        }
        AspChunkSubmission::Bare(_) => {
            return RelayNodeError::VoucherOrTicketRejected.to_http_response();
        }
    };
    let Ok(raw) = hex::decode(chunk.data_hex.trim()) else {
        return RelayNodeError::InvalidTaskPayload("invalid hex data_hex").to_http_response();
    };
    match state.chunk_store.put_verified(
        &chunk.tree_root,
        chunk.chunk_index,
        &chunk.expected_hash,
        raw,
    ) {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({
                "stored": true,
                "tree_root": chunk.tree_root,
                "chunk_index": chunk.chunk_index,
                "hash_verified": true,
            })),
        )
            .into_response(),
        Err(err) => err.to_http_response(),
    }
}
