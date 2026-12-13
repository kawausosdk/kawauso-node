//! Axum HTTP router and core handlers (`/healthz`, `/v1/relay/task`) for uniform swarm nodes.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::middleware::{MAX_CONCURRENT_REQUESTS, apply_security_and_limits};
use crate::rate_limit::RouteBucket;
pub use crate::routes_aux::AspChunkSubmission;
use crate::routes_aux::{handle_gossip, handle_put_chunk, verify_credited_task};
use crate::routes_watch::{handle_delete_watch_ticket, handle_watch_ticket};
use crate::{
    RelayNodeError, RelayNodeState, RelayTask, WorkCredit, attestation_handler::handle_attestation,
    executor::execute_task_with_state_and_credits,
};

/// Maximum HTTP request body size accepted by relay-node endpoints (`64 KiB`).
pub const MAX_RELAY_BODY_BYTES: usize = 64 * 1024;

/// Request envelope accepting a task paired with cryptographic work credit (or bare task in test mode).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RelayTaskSubmission {
    WithHopCredits {
        task: RelayTask,
        credit: WorkCredit,
        next_hop_credits: Vec<WorkCredit>,
    },
    WithCredit {
        task: RelayTask,
        credit: WorkCredit,
    },
    Bare(RelayTask),
}

/// Build the full uniform community swarm HTTP router from [`RelayNodeState`].
pub fn relay_router_with_state(state: RelayNodeState) -> Router {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/node/attestation", get(handle_attestation))
        .route("/v1/relay/task", post(handle_task))
        .route("/v1/p2p/gossip", post(handle_gossip))
        .route("/v1/asp/chunk", post(handle_put_chunk))
        .route("/v1/watch/ticket", post(handle_watch_ticket))
        .route(
            "/v1/watch/ticket/{ticket_id}",
            delete(handle_delete_watch_ticket),
        )
        .layer(DefaultBodyLimit::max(MAX_RELAY_BODY_BYTES))
        .layer(middleware::from_fn(move |req, next| {
            apply_security_and_limits(Arc::clone(&sem), req, next)
        }))
        .with_state(state)
}

async fn healthz(State(state): State<RelayNodeState>) -> Json<Value> {
    let snap = state.telemetry.snapshot();
    Json(json!({
        "status": "ok",
        "uniform_all_roles": true,
        "zero_gas_float": true,
        "tor_enforced": true,
        "proxy_scheme": "socks5h",
        "zero_custody": true,
        "zero_disk_persistence": true,
        "proxy_configured": !state.worker.proxy_url().is_empty(),
        "tasks_completed": snap.tasks_completed,
        "tasks_active": snap.tasks_active,
        "tasks_rejected": snap.tasks_rejected,
        "earned_piconero": snap.earned_piconero,
        "gossip_syncs": snap.gossip_syncs,
        "attestations_served": snap.attestations_served,
        "uptime_secs": snap.uptime_secs,
        "mood": snap.mood.as_str(),
        "sandbox_active": cfg!(target_os = "linux"),
    }))
}

async fn handle_task(
    State(state): State<RelayNodeState>,
    Json(submission): Json<RelayTaskSubmission>,
) -> impl IntoResponse {
    if !state.rate_limiter.try_take(RouteBucket::Task) {
        state.telemetry.record_rejected();
        return RelayNodeError::RateLimited.to_http_response();
    }
    let verified = match submission {
        RelayTaskSubmission::Bare(task) if state.allow_unauthenticated_bare_tasks => {
            Ok((task, None, Vec::new()))
        }
        RelayTaskSubmission::Bare(_) => {
            state.telemetry.record_rejected();
            Err(RelayNodeError::VoucherOrTicketRejected.to_http_response())
        }
        RelayTaskSubmission::WithCredit { task, credit } => {
            verify_credited_task(&state, task, &credit, Vec::new())
        }
        RelayTaskSubmission::WithHopCredits {
            task,
            credit,
            next_hop_credits,
        } => verify_credited_task(&state, task, &credit, next_hop_credits),
    };
    let (task, credit_summary, hop_credits) = match verified {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    state.telemetry.begin_task();
    let earned = credit_summary
        .as_ref()
        .map_or(0, |c| if c.is_winner { c.payout_units } else { 0 });
    match execute_task_with_state_and_credits(&state, task, &hop_credits).await {
        Ok(outcome) => {
            state.telemetry.finish_task(true, earned);
            match credit_summary {
                Some(credit) => (
                    StatusCode::OK,
                    Json(json!({ "outcome": outcome, "credit": credit })),
                )
                    .into_response(),
                None => (StatusCode::OK, Json(json!(outcome))).into_response(),
            }
        }
        Err(err) => {
            state.telemetry.finish_task(false, 0);
            err.to_http_response()
        }
    }
}
