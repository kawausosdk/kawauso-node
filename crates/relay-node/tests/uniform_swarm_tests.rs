//! Tests for ASP Merkle state chunking, Sphinx/SURB replay rejection, and server-verified drand tickets.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use node_rewards::{ProbabilisticTicket, TICKET_PPM_SCALE, issue_probabilistic_ticket};
use pqc_kem::{
    SPHINX_PACKET_BYTES, SURB_REPLY_BYTES, SphinxHop, SurbEnvelope, SurbReply, build_sphinx_packet,
    generate_key_pair, open_surb_reply,
};
use relay_node::{
    AspChunkStore, AspChunkSubmission, AspStateChunk, RelayNodeState, RelayTask,
    RelayTaskSubmission, TorWorker, WorkCredit, relay_router_with_state,
};
use serde::Serialize;
use serde_json::Value;
use tower::ServiceExt;
use trng::MixedRng;

async fn post_json<T: Serialize>(
    app: &Router,
    uri: &str,
    payload: &T,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(payload)?))?;
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, serde_json::from_slice(&bytes)?))
}

fn sphinx_sub(packet_hex: String, ticket: ProbabilisticTicket) -> RelayTaskSubmission {
    RelayTaskSubmission::WithCredit {
        task: RelayTask::SphinxRelay { packet_hex },
        credit: WorkCredit::ProbabilisticTicket { ticket },
    }
}

#[tokio::test]
async fn asp_chunks_sphinx_surb_replay_and_server_drand_ticket_work()
-> Result<(), Box<dyn std::error::Error>> {
    let (socks_addr, _) = common::spawn_local_socks5_and_target().await?;
    let worker = TorWorker::new(
        Some(&format!("socks5h://{socks_addr}")),
        Duration::from_secs(5),
    )?
    .with_loopback_test_mode(true);
    let (hop_decap, hop_encap) = generate_key_pair();
    let issuer_sec = [0x42_u8; 32];
    let issuer_pub = SigningKey::from_bytes(&issuer_sec)
        .verifying_key()
        .to_bytes();
    let app = relay_router_with_state(
        RelayNodeState::new(worker)?
            .with_sphinx_decapsulation_key(hop_decap)
            .with_ticket_issuer_pubkey(issuer_pub)
            .with_operator_id("op_node_1")
            .with_verified_drand_round(42, [0xaa_u8; 32]),
    );

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut rng = MixedRng::from_seed([0x21; 32], b"relay-ticket");
    let mut tkt = |r: u64| {
        issue_probabilistic_ticket(
            &mut rng,
            &issuer_sec,
            "op_node_1",
            25_000,
            TICKET_PPM_SCALE,
            now,
            now + 600,
            r,
        )
    };
    let chunk = b"asp-merkle-subtree-piece-0".to_vec();
    let hash = AspChunkStore::hash_chunk("0xroot123", 0, &chunk);
    let put_req = AspStateChunk {
        tree_root: "0xroot123".into(),
        chunk_index: 0,
        expected_hash: hash.clone(),
        data_hex: hex::encode(&chunk),
    };
    let (st, _) = post_json(&app, "/v1/asp/chunk", &put_req).await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let put_sub = AspChunkSubmission::WithCredit {
        chunk: put_req,
        credit: WorkCredit::ProbabilisticTicket { ticket: tkt(42)? },
    };
    let (st, _) = post_json(&app, "/v1/asp/chunk", &put_sub).await?;
    assert_eq!(st, StatusCode::OK);

    let inner = RelayTask::AspStateChunkFetch {
        tree_root: "0xroot123".into(),
        chunk_index: 0,
        expected_hash: hash,
        fallback_rpc_url: None,
    };
    let surb = SurbEnvelope::generate("http://entryaaaa11111111.onion:8081")?;
    let hop = SphinxHop {
        next_hop_onion: String::new(),
        xwing_ek: hop_encap,
    };
    let pkt = build_sphinx_packet(&[hop], &serde_json::to_vec(&inner)?, Some(&surb))?;
    assert_eq!(pkt.bytes.len(), SPHINX_PACKET_BYTES);
    let pkt_hex = hex::encode(&pkt.bytes);

    let bad_sub = sphinx_sub(pkt_hex.clone(), tkt(999)?);
    let (bad_st, _) = post_json(&app, "/v1/relay/task", &bad_sub).await?;
    assert_eq!(bad_st, StatusCode::UNAUTHORIZED);
    let sub1 = sphinx_sub(pkt_hex.clone(), tkt(42)?);
    let (status, body) = post_json(&app, "/v1/relay/task", &sub1).await?;
    assert_eq!(status, StatusCode::OK);
    let reply_bytes = hex::decode(
        body["outcome"]["payload"]["surb_reply_hex"]
            .as_str()
            .ok_or("missing surb_reply_hex")?,
    )?;
    assert_eq!(reply_bytes.len(), SURB_REPLY_BYTES);
    let reply = SurbReply {
        route_tag: surb.route_tag,
        bytes: reply_bytes,
    };
    let inner_out: Value = serde_json::from_slice(&open_surb_reply(&surb, &reply)?)?;
    assert_eq!(inner_out["payload"]["hash_verified"], true);
    let (rep_st, _) = post_json(&app, "/v1/relay/task", &sub1).await?;
    assert_eq!(rep_st, StatusCode::UNAUTHORIZED);
    let sub2 = sphinx_sub(pkt_hex, tkt(42)?);
    let (sr_st, _) = post_json(&app, "/v1/relay/task", &sub2).await?;
    assert_eq!(sr_st, StatusCode::BAD_REQUEST);
    Ok(())
}
