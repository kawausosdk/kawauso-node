//! Axum handler for `GET /v1/node/attestation?nonce=<hex>` with rate limiting & `no-store`.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header::CACHE_CONTROL};
use axum::response::{IntoResponse, Response};
use p2p_discovery::{
    ApprovedBinaryAllowlist, TeeAttestation, TeeSignatureVerifier,
    verify_report_data_binding_with_verifier,
};
use serde_json::json;
use tokio::sync::Semaphore;

use crate::attestation::AttestationQuery;
use crate::rate_limit::RouteBucket;
use crate::{NodeAttestationIdentity, RelayNodeError, RelayNodeState};

static ATTESTATION_SIGN_SEMAPHORE: Semaphore = Semaphore::const_new(4);

pub(crate) fn verify_tee_section(
    ed_pk: &[u8; 32],
    ml_pk: &[u8],
    bin: &[u8; 32],
    tee: Option<&TeeAttestation>,
    allowlist: &ApprovedBinaryAllowlist,
    verifier: Option<&dyn TeeSignatureVerifier>,
) -> Result<(), RelayNodeError> {
    match tee {
        Some(t) => {
            let v = verifier.ok_or(RelayNodeError::AttestationFailed(
                "TEE signature verifier required",
            ))?;
            let m = verify_report_data_binding_with_verifier(ed_pk, ml_pk, bin, t, v)
                .map_err(|_| RelayNodeError::AttestationFailed("TEE quote verification failed"))?;
            if (allowlist.requires_tee() || allowlist.has_tee_measurement_allowlist())
                && !allowlist.contains_tee_measurement(&m)
            {
                return Err(RelayNodeError::AttestationFailed(
                    "TEE measurement not allowlisted",
                ));
            }
        }
        None if allowlist.requires_tee() => {
            return Err(RelayNodeError::AttestationFailed(
                "TEE attestation required",
            ));
        }
        None => {}
    }
    Ok(())
}

impl RelayNodeState {
    #[must_use]
    pub fn with_attestation_identity(mut self, id: NodeAttestationIdentity) -> Self {
        self.attestation = Arc::new(id);
        self
    }
}

pub(crate) async fn handle_attestation(
    State(state): State<RelayNodeState>,
    Query(query): Query<AttestationQuery>,
) -> Response {
    let mut r = if !state.rate_limiter.try_take(RouteBucket::Attestation) {
        state.telemetry.record_rejected();
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": RelayNodeError::RateLimited.to_string()})),
        )
            .into_response()
    } else if let Ok(_permit) = ATTESTATION_SIGN_SEMAPHORE.try_acquire() {
        let attestation = Arc::clone(&state.attestation);
        let nonce = query.nonce;
        match tokio::task::spawn_blocking(move || attestation.sign_challenge(&nonce)).await {
            Ok(Ok(p)) => {
                state.telemetry.record_attestation();
                (StatusCode::OK, Json(p)).into_response()
            }
            Ok(Err(e)) => {
                state.telemetry.record_rejected();
                (StatusCode::BAD_REQUEST, Json(json!({"error": e.to_string()}))).into_response()
            }
            Err(_) => {
                state.telemetry.record_rejected();
                (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "signing task failed"}))).into_response()
            }
        }
    } else {
        state.telemetry.record_rejected();
        (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "attestation signer busy"}))).into_response()
    };
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}
