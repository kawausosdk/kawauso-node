//! Integration tests for `GET /v1/node/attestation?nonce=<hex>`, TEE binding, and rate limiting.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use p2p_discovery::{
    ApprovedBinaryAllowlist, KAWAUSO_NETWORK_REALM, SEV_SNP_REPORT_LEN, TeeAttestation, TeeKind,
    TeeSignatureVerifier, expected_tee_report_data,
};
use pqc_auth::HybridKeypair;
use relay_node::{
    NodeAttestationIdentity, NodeAttestationResponse, RelayNodeError, RelayNodeState,
    RelayRateLimiter, TorWorker, relay_router_with_state,
    verify_node_attestation_for_realm_with_verifier, verify_node_attestation_response,
    verify_node_attestation_with_verifier,
};
use tower::ServiceExt;

struct AcceptTee;
impl TeeSignatureVerifier for AcceptTee {
    fn verify_tee_signature(&self, _kind: TeeKind, _quote_bytes: &[u8]) -> bool {
        true
    }
}

fn build_sev_snp_quote_b64(rd: &[u8; 32], measurement: &[u8; 48]) -> String {
    let mut raw = vec![0_u8; SEV_SNP_REPORT_LEN];
    raw[0..4].copy_from_slice(&2_u32.to_le_bytes());
    raw[0x50..0x70].copy_from_slice(rd);
    raw[0x90..0xC0].copy_from_slice(measurement);
    raw[0x2A0..0x2E8].fill(0x11);
    raw[0x2E8..0x330].fill(0x22);
    STANDARD.encode(raw)
}

#[tokio::test]
async fn live_attestation_challenge_verifies_binds_tee_and_rate_limits()
-> Result<(), Box<dyn std::error::Error>> {
    let worker = TorWorker::new(Some("socks5h://127.0.0.1:9050"), Duration::from_secs(5))?;
    let kp = HybridKeypair::from_seeds(&[0x19; 32], &[0x28; 32]);
    let pk = kp.public_key();
    let (approved_bin, measurement) = ([0x42_u8; 32], [0xab_u8; 48]);
    let rd = expected_tee_report_data(&pk.ed25519, &pk.mldsa65, &approved_bin);
    let identity = NodeAttestationIdentity::new_ephemeral()?
        .with_keypair(kp)
        .with_binary_sha256(approved_bin)
        .with_sandbox_flags(true, true, true)
        .with_tee(TeeAttestation {
            kind: TeeKind::AmdSevSnp,
            measurement_hex: hex::encode(measurement),
            quote_b64: build_sev_snp_quote_b64(&rd, &measurement),
            report_data_hex: hex::encode(rd),
        });
    let state = RelayNodeState::with_identity(worker, identity)
        .with_rate_limiter(RelayRateLimiter::with_attestation_limit(2.0, 0.0));
    let app = relay_router_with_state(state);

    let nonce = hex::encode([0x7f_u8; 32]);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/node/attestation?nonce={nonce}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(resp.headers().get("set-cookie").is_none());

    let payload: NodeAttestationResponse =
        serde_json::from_slice(&resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(payload.network_realm, KAWAUSO_NETWORK_REALM);
    let allow = ApprovedBinaryAllowlist::new([approved_bin])
        .with_approved_tee_measurements([hex::encode(measurement).as_str()])?
        .with_require_tee(true);
    // Without a hardware TeeSignatureVerifier, require_tee MUST fail closed.
    assert!(matches!(
        verify_node_attestation_response(&payload, &nonce, &allow),
        Err(RelayNodeError::AttestationFailed(_))
    ));
    let v: Option<&dyn TeeSignatureVerifier> = Some(&AcceptTee);
    verify_node_attestation_with_verifier(&payload, &nonce, &allow, v)?;
    assert!(
        verify_node_attestation_for_realm_with_verifier(
            &payload,
            &nonce,
            &allow,
            "other-realm-v1",
            v
        )
        .is_err()
    );

    let mut bad_ver = payload.clone();
    bad_ver.release_version = "9.9.9-evil".into();
    assert!(verify_node_attestation_with_verifier(&bad_ver, &nonce, &allow, v).is_err());
    let mut stripped = payload.clone();
    stripped.tee = None;
    assert!(verify_node_attestation_with_verifier(&stripped, &nonce, &allow, v).is_err());
    let mut no_sb = payload.clone();
    no_sb.seccomp_active = false;
    assert!(verify_node_attestation_with_verifier(&no_sb, &nonce, &allow, v).is_err());
    let mut bad_sig = payload;
    bad_sig.signature_hybrid.replace_range(0..2, "ff");
    assert!(verify_node_attestation_with_verifier(&bad_sig, &nonce, &allow, v).is_err());

    let bad = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/node/attestation?nonce=1234")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let throttled = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/node/attestation?nonce={nonce}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        throttled
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    Ok(())
}
