//! Authenticated HTTP transport helpers for `MoneroWalletRpc`: Digest auth, zeroize, 4 MiB cap.

use std::fmt;

use reqwest::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::{Client, Response, StatusCode};
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::XmrWatcherError;
use crate::digest_auth::build_digest_header;

/// Maximum permitted JSON-RPC response body size (`4 MiB`).
pub const MAX_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PREALLOC_BYTES: usize = 64 * 1024;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct RpcBasicAuth {
    pub(crate) username: String,
    pub(crate) password: Option<String>,
}

impl fmt::Debug for RpcBasicAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcBasicAuth")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

pub(crate) async fn post_json_rpc(
    http: &Client,
    endpoint: &str,
    request_uri: &str,
    auth: Option<&RpcBasicAuth>,
    body: &Value,
) -> Result<Vec<u8>, XmrWatcherError> {
    let mut req = http.post(endpoint).json(body);
    if let Some(creds) = auth {
        req = req.basic_auth(&creds.username, creds.password.as_deref());
    }
    let mut resp = req.send().await?;
    if resp.status() == StatusCode::UNAUTHORIZED
        && let Some(creds) = auth
        && let Some(challenge) = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.trim_start().to_ascii_lowercase().starts_with("digest "))
    {
        let digest_hdr = build_digest_header(
            challenge,
            &creds.username,
            creds.password.as_deref().unwrap_or(""),
            "POST",
            request_uri,
        )?;
        resp = http
            .post(endpoint)
            .header(AUTHORIZATION, digest_hdr)
            .json(body)
            .send()
            .await?;
    }
    if !resp.status().is_success() {
        return Err(XmrWatcherError::HttpStatus(resp.status().as_u16()));
    }
    read_capped_body(resp).await
}

pub(crate) async fn read_capped_body(mut resp: Response) -> Result<Vec<u8>, XmrWatcherError> {
    let initial_cap = if let Some(len) = resp.content_length() {
        if len > MAX_RPC_RESPONSE_BYTES as u64 {
            return Err(XmrWatcherError::ResponseTooLarge {
                max_bytes: MAX_RPC_RESPONSE_BYTES,
            });
        }
        usize::try_from(len)
            .unwrap_or(MAX_PREALLOC_BYTES)
            .min(MAX_PREALLOC_BYTES)
    } else {
        0
    };
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > MAX_RPC_RESPONSE_BYTES {
            return Err(XmrWatcherError::ResponseTooLarge {
                max_bytes: MAX_RPC_RESPONSE_BYTES,
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
