//! Coordinator-authenticated `POST /v1/watch/ticket` and `DELETE /v1/watch/ticket/{ticket_id}`.

use std::fmt;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Deserialize;
use serde_json::json;

use crate::rate_limit::RouteBucket;
use crate::watch_auth::verify_coordinator_request;
use crate::watch_store_open::{is_valid_ticket_id, open_and_validate_ticket};
use crate::{RelayNodeError, RelayNodeState};

/// Maximum body size accepted for a sealed watch-ticket delivery (`16 KiB`).
pub const MAX_WATCH_TICKET_BODY_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedWatchTicketRequest {
    ticket_id: String,
    envelope: String,
}

impl fmt::Debug for SealedWatchTicketRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedWatchTicketRequest")
            .field("ticket_id", &self.ticket_id)
            .field("envelope", &"<redacted>")
            .finish()
    }
}

pub(crate) async fn handle_watch_ticket(
    State(state): State<RelayNodeState>,
    headers: HeaderMap,
    raw: Bytes,
) -> impl IntoResponse {
    if !state.rate_limiter.try_take(RouteBucket::Watch) {
        state.telemetry.record_rejected();
        return RelayNodeError::RateLimited.to_http_response();
    }
    if raw.len() > MAX_WATCH_TICKET_BODY_BYTES {
        state.telemetry.record_rejected();
        return RelayNodeError::WatchTicket("watch ticket body too large".to_owned())
            .to_http_response();
    }
    let Ok(req) = serde_json::from_slice::<SealedWatchTicketRequest>(&raw) else {
        state.telemetry.record_rejected();
        return RelayNodeError::WatchTicket("invalid watch ticket request".to_owned())
            .to_http_response();
    };
    if !is_valid_ticket_id(&req.ticket_id) {
        state.telemetry.record_rejected();
        return RelayNodeError::WatchTicket("invalid ticket_id".to_owned()).to_http_response();
    }
    if let Err(err) = verify_coordinator_request(
        state.watch_coordinator_pk,
        &state.watch_auth_replay,
        &headers,
        "POST",
        &req.ticket_id,
        &raw,
    ) {
        state.telemetry.record_rejected();
        return err.to_http_response();
    }
    let Some(dk) = state
        .watch_dk
        .as_ref()
        .or(state.sphinx_dk.as_ref())
        .map(Arc::clone)
    else {
        state.telemetry.record_rejected();
        return RelayNodeError::WatchKeyUnavailable.to_http_response();
    };
    let ticket_id = req.ticket_id;
    let envelope = req.envelope;
    let opened =
        tokio::task::spawn_blocking(move || open_and_validate_ticket(&dk, &ticket_id, &envelope))
            .await;
    let entry = match opened {
        Ok(Ok(e)) => e,
        Ok(Err(err)) => {
            state.telemetry.record_rejected();
            return err.to_http_response();
        }
        Err(_) => {
            state.telemetry.record_rejected();
            return RelayNodeError::WatchTicket("decapsulation worker failed".to_owned())
                .to_http_response();
        }
    };
    match state.watch_store.insert_opened(entry) {
        Ok(()) => (StatusCode::OK, Json(json!({ "accepted": true }))).into_response(),
        Err(err) => {
            state.telemetry.record_rejected();
            err.to_http_response()
        }
    }
}

pub(crate) async fn handle_delete_watch_ticket(
    State(state): State<RelayNodeState>,
    headers: HeaderMap,
    Path(ticket_id): Path<String>,
) -> impl IntoResponse {
    if !state.rate_limiter.try_take(RouteBucket::Watch) {
        state.telemetry.record_rejected();
        return RelayNodeError::RateLimited.to_http_response();
    }
    if !is_valid_ticket_id(&ticket_id) {
        return RelayNodeError::WatchTicket("invalid ticket_id".to_owned()).to_http_response();
    }
    if let Err(err) = verify_coordinator_request(
        state.watch_coordinator_pk,
        &state.watch_auth_replay,
        &headers,
        "DELETE",
        &ticket_id,
        b"",
    ) {
        state.telemetry.record_rejected();
        return err.to_http_response();
    }
    let deleted = state.watch_store.remove(&ticket_id);
    (StatusCode::OK, Json(json!({ "deleted": deleted }))).into_response()
}
