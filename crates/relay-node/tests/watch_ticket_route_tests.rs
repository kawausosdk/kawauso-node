//! Integration tests for `relay-node` coordinator-authenticated watch-ticket routes.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use pqc_kem::{EncapsulationKey, XWING_CT_LEN, encapsulate, encrypt_with_aad, generate_key_pair};
use relay_node::{
    DEFAULT_TOR_TASK_TIMEOUT, HEADER_WATCH_SIG, HEADER_WATCH_TS, RelayNodeState, RelayWatchStore,
    TorWorker, WATCH_TICKET_AAD, relay_router_with_state, watch_coord_digest,
};
use serde_json::json;
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn now_unix() -> TestResult<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn seal_ticket(ek: &EncapsulationKey, ticket_id: &str) -> TestResult<String> {
    let plain = serde_json::to_vec(&json!({
        "v": 1,
        "ticket_id": ticket_id,
        "network_realm": "kawauso-mainnet-v1",
        "rail": "XMR",
        "address": "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge",
        "view_key": "0f3fe25d0c6d4c94dde0c0bcc214b233e9c72927f813728b0f01f28f9d5e1201",
        "required_confirmations": 10,
        "expires_at_unix": now_unix()? + 3600
    }))?;
    let (ct, ss) = encapsulate(ek);
    let sealed = encrypt_with_aad(&ss, &plain, WATCH_TICKET_AAD)?;
    let mut raw = Vec::with_capacity(XWING_CT_LEN + sealed.len());
    raw.extend_from_slice(&ct);
    raw.extend_from_slice(&sealed);
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

async fn send(router: &Router, req: Request<Body>) -> TestResult<StatusCode> {
    Ok(router.clone().oneshot(req).await?.status())
}

fn signed_post(sk: &SigningKey, id: &str, env: &str, ts: u64) -> TestResult<Request<Body>> {
    let body = json!({ "ticket_id": id, "envelope": env }).to_string();
    let sig = hex::encode(
        sk.sign(&watch_coord_digest("POST", id, body.as_bytes(), ts))
            .to_bytes(),
    );
    Ok(Request::builder()
        .method("POST")
        .uri("/v1/watch/ticket")
        .header("content-type", "application/json")
        .header(HEADER_WATCH_TS, ts.to_string())
        .header(HEADER_WATCH_SIG, sig)
        .body(Body::from(body))?)
}

fn signed_del(sk: &SigningKey, id: &str, ts: u64) -> TestResult<Request<Body>> {
    let sig = hex::encode(
        sk.sign(&watch_coord_digest("DELETE", id, b"", ts))
            .to_bytes(),
    );
    Ok(Request::builder()
        .method("DELETE")
        .uri(format!("/v1/watch/ticket/{id}"))
        .header(HEADER_WATCH_TS, ts.to_string())
        .header(HEADER_WATCH_SIG, sig)
        .body(Body::empty())?)
}

#[tokio::test]
async fn watch_ticket_auth_duplicate_capacity_tamper_and_delete() -> TestResult {
    let sk = SigningKey::from_bytes(&[42_u8; 32]);
    let (dk, ek) = generate_key_pair();
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), DEFAULT_TOR_TASK_TIMEOUT)?;
    let state = RelayNodeState::new(worker)?
        .with_watch_decapsulation_key(dk)
        .with_watch_coordinator_pubkey(sk.verifying_key().to_bytes())
        .with_watch_store(RelayWatchStore::with_max_entries(1));
    let r = relay_router_with_state(state.clone());
    let ts = now_unix()?;

    let env1 = seal_ticket(&ek, "tkt_1")?;
    let body1 = json!({ "ticket_id": "tkt_1", "envelope": env1 }).to_string();
    let unauth_post = Request::builder()
        .method("POST")
        .uri("/v1/watch/ticket")
        .header("content-type", "application/json")
        .body(Body::from(body1))?;
    assert_eq!(send(&r, unauth_post).await?, StatusCode::UNAUTHORIZED);
    let del = Request::builder()
        .method("DELETE")
        .uri("/v1/watch/ticket/tkt_1")
        .body(Body::empty())?;
    assert_eq!(send(&r, del).await?, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&r, signed_post(&sk, "tkt_1", &env1, ts - 120)?).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&r, signed_post(&sk, "tkt_1", &env1, ts)?).await?,
        StatusCode::OK
    );
    assert!(state.watch_store.contains("tkt_1"));
    assert_eq!(send(&r, signed_post(&sk, "tkt_1", &env1, ts)?).await?, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&r, signed_post(&sk, "tkt_1", &env1, ts + 1)?).await?, StatusCode::CONFLICT);
    let env2 = seal_ticket(&ek, "tkt_2")?;
    assert_eq!(
        send(&r, signed_post(&sk, "tkt_2", &env2, ts)?).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let mut bad = seal_ticket(&ek, "tkt_3")?;
    bad.replace_range(0..4, "AAAA");
    assert_eq!(
        send(&r, signed_post(&sk, "tkt_3", &bad, ts)?).await?,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&r, signed_del(&sk, "tkt_1", ts)?).await?,
        StatusCode::OK
    );
    assert!(state.watch_store.is_empty());
    Ok(())
}

#[tokio::test]
async fn watch_ticket_falls_back_to_sphinx_dk_and_fails_closed_when_both_missing() -> TestResult {
    let sk = SigningKey::from_bytes(&[43_u8; 32]);
    let (sphinx_dk, ek) = generate_key_pair();
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), DEFAULT_TOR_TASK_TIMEOUT)?;
    let state_with_sphinx = RelayNodeState::new(worker.clone())?
        .with_sphinx_decapsulation_key(sphinx_dk)
        .with_watch_coordinator_pubkey(sk.verifying_key().to_bytes());
    let r_ok = relay_router_with_state(state_with_sphinx.clone());
    let env_ok = seal_ticket(&ek, "tkt_sphinx_fb")?;
    assert_eq!(send(&r_ok, signed_post(&sk, "tkt_sphinx_fb", &env_ok, now_unix()?)?).await?, StatusCode::OK);
    assert!(state_with_sphinx.watch_store.contains("tkt_sphinx_fb"));
    let state_nokey = RelayNodeState::new(worker)?
        .with_watch_coordinator_pubkey(sk.verifying_key().to_bytes());
    let r_fail = relay_router_with_state(state_nokey);
    let env_fail = seal_ticket(&ek, "tkt_nokey")?;
    assert_eq!(send(&r_fail, signed_post(&sk, "tkt_nokey", &env_fail, now_unix()?)?).await?, StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}
