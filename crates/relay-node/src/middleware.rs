//! HTTP security headers, per-request timeout, and concurrency cap middleware for relay-node.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::Request;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::sync::Semaphore;

/// Maximum in-flight HTTP requests accepted concurrently per relay-node instance.
pub const MAX_CONCURRENT_REQUESTS: usize = 128;
/// Maximum wall-clock execution duration for a single HTTP request handler.
pub const REQUEST_HANDLER_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) async fn apply_security_and_limits(
    concurrency: Arc<Semaphore>,
    req: Request,
    next: Next,
) -> Response {
    let Ok(_permit) = concurrency.try_acquire_owned() else {
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "relay concurrency cap reached" })),
        )
            .into_response();
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        apply_security_headers(resp.headers_mut());
        return resp;
    };

    let mut resp = match tokio::time::timeout(REQUEST_HANDLER_TIMEOUT, next.run(req)).await {
        Ok(r) => r,
        Err(_) => (
            StatusCode::REQUEST_TIMEOUT,
            Json(json!({ "error": "request timed out" })),
        )
            .into_response(),
    };
    apply_security_headers(resp.headers_mut());
    resp
}

pub(crate) fn apply_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}
