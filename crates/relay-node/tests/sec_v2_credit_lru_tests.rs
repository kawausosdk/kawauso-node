//! Pre-Production Security Audit v2 regression tests for `relay-node` credits and chunk LRU.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
use ed25519_dalek::SigningKey;
use node_rewards::{TICKET_PPM_SCALE, issue_probabilistic_ticket, mint_signed_voucher};
use relay_node::{
    AspChunkStore, RelayNodeState, TorWorker, WorkCredit, bind_voucher_secret_to_transcript,
    credit_transcript_digest,
};
use trng::MixedRng;

#[test]
fn tickets_require_operator_min_expected_and_transcript_binding_and_chunk_lru()
-> Result<(), Box<dyn std::error::Error>> {
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), Duration::from_secs(5))?;
    let issuer_sec = [0x61_u8; 32];
    let issuer_pub = SigningKey::from_bytes(&issuer_sec)
        .verifying_key()
        .to_bytes();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut rng = MixedRng::from_seed([0x62; 32], b"sec-v2-credit");

    // Ticket without local_descriptor or operator_id MUST fail closed.
    let no_op_state = RelayNodeState::new(worker.clone())?
        .with_ticket_issuer_pubkey(issuer_pub)
        .with_verified_drand_round(7, [0xbb; 32]);
    let good_tkt = issue_probabilistic_ticket(
        &mut rng,
        &issuer_sec,
        "op_1",
        10_000,
        TICKET_PPM_SCALE,
        now,
        now + 600,
        7,
    )?;
    assert!(
        no_op_state
            .verify_credit_at(
                &WorkCredit::ProbabilisticTicket {
                    ticket: good_tkt.clone(),
                },
                now,
            )
            .is_err()
    );

    // Zero-expected-value ticket (face_value=1, win_prob_ppm=1) MUST fail closed.
    let state = no_op_state.with_operator_id("op_1");
    let zero_ev =
        issue_probabilistic_ticket(&mut rng, &issuer_sec, "op_1", 1, 1, now, now + 600, 7)?;
    assert!(
        state
            .verify_credit_at(&WorkCredit::ProbabilisticTicket { ticket: zero_ev }, now)
            .is_err()
    );
    state.verify_credit_at(&WorkCredit::ProbabilisticTicket { ticket: good_tkt }, now)?;

    // Transcript-bound NUT-12 voucher rejects mismatched payload and accepts matching payload.
    let mint_sec = Scalar::from_bytes_mod_order([0x71; 32]);
    let mint_pub = (&mint_sec * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let nonce_k = Scalar::from_bytes_mod_order([0x72; 32]);
    let digest = credit_transcript_digest("relay_task", b"payload-A");
    let bound_secret = bind_voucher_secret_to_transcript(&digest, "deadbeef");
    let voucher = mint_signed_voucher(&mint_sec, &nonce_k, "ks_v2", 500, bound_secret, now + 600)?;
    let v_state = RelayNodeState::new(worker)?.with_voucher_mint_key("ks_v2", 500, mint_pub);
    let credit = WorkCredit::BlindVoucher { voucher };
    assert!(
        v_state
            .verify_credit_for_transcript(&credit, "relay_task", b"payload-B")
            .is_err()
    );
    assert!(
        v_state
            .verify_credit_for_transcript(&credit, "relay_task", b"payload-A")
            .is_ok()
    );

    // AspChunkStore LRU eviction keeps recently-read chunk and evicts least-recently-used.
    let store = AspChunkStore::with_capacity(2);
    let (h0, h1, h2) = (
        AspChunkStore::hash_chunk("0xr", 0, b"c0"),
        AspChunkStore::hash_chunk("0xr", 1, b"c1"),
        AspChunkStore::hash_chunk("0xr", 2, b"c2"),
    );
    store.put_verified("0xr", 0, &h0, b"c0".to_vec())?;
    store.put_verified("0xr", 1, &h1, b"c1".to_vec())?;
    let _ = store.get_verified("0xr", 0, &h0)?;
    store.put_verified("0xr", 2, &h2, b"c2".to_vec())?;
    assert!(store.get_verified("0xr", 0, &h0).is_ok());
    assert!(store.get_verified("0xr", 1, &h1).is_err());
    assert!(store.get_verified("0xr", 2, &h2).is_ok());
    Ok(())
}
