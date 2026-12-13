//! Content-addressed ASP Merkle state chunk fetch over RAM cache or Tor fallback.

use serde_json::{Value, json};

use crate::{
    AspChunkStore, RelayNodeError, RelayNodeState, RelayTaskOutcome, executor::post_json_tor,
};

pub(crate) async fn execute_chunk_fetch(
    state: &RelayNodeState,
    tree_root: &str,
    chunk_index: u32,
    expected_hash: &str,
    fallback_rpc_url: Option<String>,
) -> Result<RelayTaskOutcome, RelayNodeError> {
    if let Ok(bytes) = state
        .chunk_store
        .get_verified(tree_root, chunk_index, expected_hash)
    {
        return Ok(RelayTaskOutcome {
            task_kind: "asp_state_chunk_fetch".into(),
            status_code: 200,
            payload: json!({
                "tree_root": tree_root,
                "chunk_index": chunk_index,
                "hash_verified": true,
                "cache_hit": true,
                "data_hex": hex::encode(bytes),
            }),
            via_tor: true,
        });
    }
    let Some(rpc_url) = fallback_rpc_url else {
        return Err(RelayNodeError::ChunkNotFound);
    };
    let url = state.worker.validate_target_url(&rpc_url)?;
    let req = json!({
        "tree_root": tree_root,
        "chunk_index": chunk_index,
        "expected_hash": expected_hash
    });
    let fetched = post_json_tor(&state.worker, "asp_state_chunk_fetch", url, &req).await?;
    let data_hex = fetched
        .payload
        .get("data_hex")
        .and_then(Value::as_str)
        .ok_or(RelayNodeError::InvalidTaskPayload("missing data_hex"))?;
    let raw = hex::decode(data_hex).map_err(|_| RelayNodeError::ChunkHashMismatch)?;
    if AspChunkStore::hash_chunk(tree_root, chunk_index, &raw)
        != expected_hash.trim().to_ascii_lowercase()
    {
        return Err(RelayNodeError::ChunkHashMismatch);
    }
    state
        .chunk_store
        .put_verified(tree_root, chunk_index, expected_hash, raw)?;
    Ok(RelayTaskOutcome {
        task_kind: "asp_state_chunk_fetch".into(),
        status_code: 200,
        payload: json!({
            "tree_root": tree_root,
            "chunk_index": chunk_index,
            "hash_verified": true,
            "cache_hit": false,
            "data_hex": data_hex,
        }),
        via_tor: true,
    })
}
