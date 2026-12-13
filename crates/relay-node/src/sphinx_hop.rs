//! Fixed-size (`8192`-byte) Sphinx hop peeling, RAM replay rejection, Tor forwarding, and SURBs.

use std::time::Duration;

use p2p_discovery::validate_onion_v3_hostname;
use pqc_kem::{SphinxPacket, SphinxUnwrap, seal_surb_reply, unwrap_sphinx_layer_with_tag};
use serde_json::{Value, json};

use crate::{
    RelayNodeError, RelayNodeState, RelayTask, RelayTaskOutcome, WorkCredit,
    executor::{execute_task_with_state_and_credits, post_json_tor},
};

const SPHINX_REPLAY_TTL: Duration = Duration::from_secs(3_600);

/// Build the strict Tor v3 next-hop `/v1/relay/task` URL from a bare `.onion` hostname.
/// Rejects any scheme, port, path, query, fragment, or invalid v3 checksum (prevents HTTPS SSRF).
pub(crate) fn strict_next_hop_task_url(
    state: &RelayNodeState,
    next_hop_onion: &str,
) -> Result<reqwest::Url, RelayNodeError> {
    validate_onion_v3_hostname(next_hop_onion).map_err(|_| {
        RelayNodeError::InvalidTargetUrl(
            "Sphinx next_hop_onion must be a bare lowercase Tor v3 .onion hostname".into(),
        )
    })?;
    let target = format!("http://{next_hop_onion}/v1/relay/task");
    state.worker.validate_target_url(&target)
}

pub(crate) fn build_forward_body(packet_hex: &str, hop_credits: &[WorkCredit]) -> Value {
    let task = json!({ "kind": "sphinx_relay", "packet_hex": packet_hex });
    if let Some((next_credit, rest)) = hop_credits.split_first() {
        if rest.is_empty() {
            json!({ "task": task, "credit": next_credit })
        } else {
            json!({ "task": task, "credit": next_credit, "next_hop_credits": rest })
        }
    } else {
        task
    }
}

pub(crate) async fn execute_sphinx_hop(
    state: &RelayNodeState,
    packet_hex: &str,
    hop_credits: &[WorkCredit],
) -> Result<RelayTaskOutcome, RelayNodeError> {
    let dk = state.sphinx_dk.as_ref().ok_or_else(|| {
        RelayNodeError::Sphinx("node Sphinx decapsulation key not configured".into())
    })?;
    let raw = hex::decode(packet_hex.trim())
        .map_err(|e| RelayNodeError::Sphinx(format!("invalid hex: {e}")))?;
    let (unwrapped, replay_tag) = unwrap_sphinx_layer_with_tag(dk, &SphinxPacket { bytes: raw })
        .map_err(|e| RelayNodeError::Sphinx(e.to_string()))?;
    if !state
        .sphinx_replay_tags
        .try_insert_unique(hex::encode(replay_tag), SPHINX_REPLAY_TTL)
    {
        return Err(RelayNodeError::Sphinx("replayed Sphinx packet".into()));
    }
    match unwrapped {
        SphinxUnwrap::Forward {
            next_hop_onion,
            packet,
        } => {
            let url = strict_next_hop_task_url(state, &next_hop_onion)?;
            let fwd = build_forward_body(&hex::encode(packet.bytes), hop_credits);
            post_json_tor(&state.worker, "sphinx_relay", url, &fwd).await
        }
        SphinxUnwrap::Final { payload, surb } => {
            let inner: RelayTask = serde_json::from_slice(&payload)
                .map_err(|e| RelayNodeError::Sphinx(format!("invalid inner task JSON: {e}")))?;
            let outcome = Box::pin(execute_task_with_state_and_credits(
                state,
                inner,
                hop_credits,
            ))
            .await?;
            let resp_payload = match surb {
                Some(env) => {
                    let bytes = serde_json::to_vec(&outcome)
                        .map_err(|e| RelayNodeError::Sphinx(e.to_string()))?;
                    let sealed = seal_surb_reply(&env, &bytes)
                        .map_err(|e| RelayNodeError::Sphinx(e.to_string()))?;
                    json!({
                        "surb_route_tag_hex": hex::encode(sealed.route_tag),
                        "surb_reply_hex": hex::encode(sealed.bytes),
                    })
                }
                None => json!(outcome),
            };
            Ok(RelayTaskOutcome {
                task_kind: "sphinx_relay".into(),
                status_code: outcome.status_code,
                payload: resp_payload,
                via_tor: true,
            })
        }
    }
}
