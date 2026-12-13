//! Uniform single-hop task execution over Tor `socks5h://` (quotes, ASP chunks, `UserOps`, Sphinx).

use reqwest::Url;
use serde_json::{Value, json};

use crate::{
    RelayNodeError, RelayNodeState, RelayTask, RelayTaskOutcome, TorWorker, WorkCredit,
    chunk_exec::execute_chunk_fetch, sphinx_hop::execute_sphinx_hop,
    userop::validate_paymaster_funded_user_op,
};

/// Maximum upstream response body size accepted over Tor (`1 MiB`).
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 1024 * 1024;

pub(crate) async fn execute_task(
    worker: &TorWorker,
    task: RelayTask,
) -> Result<RelayTaskOutcome, RelayNodeError> {
    let state = RelayNodeState::new(worker.clone())?;
    execute_task_with_state(&state, task).await
}

pub(crate) async fn execute_task_with_state(
    state: &RelayNodeState,
    task: RelayTask,
) -> Result<RelayTaskOutcome, RelayNodeError> {
    execute_task_with_state_and_credits(state, task, &[]).await
}

pub(crate) async fn execute_task_with_state_and_credits(
    state: &RelayNodeState,
    task: RelayTask,
    hop_credits: &[WorkCredit],
) -> Result<RelayTaskOutcome, RelayNodeError> {
    match task {
        RelayTask::BlindQuoteForward {
            target_url,
            quote_request_json,
        } => {
            let url = state.worker.validate_target_url(&target_url)?;
            post_json_tor(
                &state.worker,
                "blind_quote_forward",
                url,
                &quote_request_json,
            )
            .await
        }
        RelayTask::AspMerkleRootRead {
            rpc_url,
            pool_address,
            block_tag,
        } => {
            if pool_address.trim().is_empty() {
                return Err(RelayNodeError::InvalidTaskPayload("empty pool_address"));
            }
            let url = state.worker.validate_target_url(&rpc_url)?;
            let body = json!({
                "jsonrpc": "2.0", "id": 1, "method": "eth_call",
                "params": [{ "to": pool_address, "data": "0x2eb4a7ab" }, block_tag.unwrap_or_else(|| "latest".to_owned())]
            });
            post_json_tor(&state.worker, "asp_merkle_root_read", url, &body).await
        }
        RelayTask::ZkProofUserOpRelay {
            bundler_url,
            entry_point,
            user_op_json,
        } => {
            if entry_point.trim().is_empty() {
                return Err(RelayNodeError::InvalidTaskPayload("empty entry_point"));
            }
            validate_paymaster_funded_user_op(&user_op_json)?;
            let url = state.worker.validate_target_url(&bundler_url)?;
            let body = json!({
                "jsonrpc": "2.0", "id": 1, "method": "eth_sendUserOperation",
                "params": [user_op_json, entry_point]
            });
            post_json_tor(&state.worker, "zk_proof_user_op_relay", url, &body).await
        }
        RelayTask::AspStateChunkFetch {
            tree_root,
            chunk_index,
            expected_hash,
            fallback_rpc_url,
        } => {
            execute_chunk_fetch(
                state,
                &tree_root,
                chunk_index,
                &expected_hash,
                fallback_rpc_url,
            )
            .await
        }
        RelayTask::SphinxRelay { packet_hex } => {
            execute_sphinx_hop(state, &packet_hex, hop_credits).await
        }
    }
}

pub(crate) async fn post_json_tor(
    worker: &TorWorker,
    kind: &str,
    url: Url,
    body: &Value,
) -> Result<RelayTaskOutcome, RelayNodeError> {
    let mut resp = worker.client().post(url).json(body).send().await?;
    let status = resp.status();
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err(RelayNodeError::ResponseTooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        return Err(RelayNodeError::UpstreamStatus {
            status: status.as_u16(),
            body: String::from_utf8_lossy(&buf).into_owned(),
        });
    }
    let payload: Value = serde_json::from_slice(&buf)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&buf).into_owned()));
    Ok(RelayTaskOutcome {
        task_kind: kind.to_owned(),
        status_code: status.as_u16(),
        payload,
        via_tor: true,
    })
}
