//! Webhook HMAC-SHA256 signing, constant-time verification, and retry dispatcher.

mod client_pool;
pub mod dispatcher;
pub mod ip_guard;
pub mod relay_signer;
pub mod signer;
pub mod url_guard;

use core::fmt;

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use dispatcher::{
    DEFAULT_BACKOFFS, DEFAULT_WEBHOOK_TIMEOUT, DeliveryReport, HEADER_SIGNATURE, HEADER_TIMESTAMP,
    WebhookDispatcher,
};
pub use ip_guard::is_globally_routable_ip;
pub use relay_signer::{
    DEFAULT_TIMESTAMP_TOLERANCE_SECS, sign_relay_request, verify_relay_request,
};
pub use signer::{
    format_signature_header, parse_signature_header, sign_webhook, verify_webhook_header,
    verify_webhook_signature,
};
pub use url_guard::{
    resolve_and_validate_target, validate_target_url, validate_target_url_with_policy,
};

/// Recommended minimum length (32 bytes / 256 bits) for production webhook HMAC secrets.
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 32;
const MIN_COMPAT_SECRET_BYTES: usize = 16;

/// Secret key wrapper for webhook HMAC-SHA256 signing, zeroized on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WebhookSecret {
    bytes: Vec<u8>,
}

impl WebhookSecret {
    /// Wrap raw secret bytes; rejects empty or weak (`< 16` byte) secrets.
    ///
    /// # Errors
    /// Returns [`WebhookError::EmptySecret`] when empty, or [`WebhookError::SecretTooShort`]
    /// when shorter than 16 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, WebhookError> {
        Self::with_min_len(bytes, MIN_COMPAT_SECRET_BYTES)
    }

    /// Wrap raw secret bytes under strict production policy (`>= 32` bytes).
    ///
    /// # Errors
    /// Returns [`WebhookError::EmptySecret`] when empty, or [`WebhookError::SecretTooShort`]
    /// when shorter than [`MIN_WEBHOOK_SECRET_BYTES`].
    pub fn new_strict(bytes: Vec<u8>) -> Result<Self, WebhookError> {
        Self::with_min_len(bytes, MIN_WEBHOOK_SECRET_BYTES)
    }

    fn with_min_len(bytes: Vec<u8>, min: usize) -> Result<Self, WebhookError> {
        if bytes.is_empty() {
            return Err(WebhookError::EmptySecret);
        }
        if bytes.len() < min {
            return Err(WebhookError::SecretTooShort {
                min,
                actual: bytes.len(),
            });
        }
        Ok(Self { bytes })
    }

    /// Borrow the underlying secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSecret")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Errors returned by webhook HMAC signing, verification, URL validation, and dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WebhookError {
    /// Webhook secret was empty.
    #[error("webhook secret must not be empty")]
    EmptySecret,
    /// Webhook secret did not meet the minimum entropy byte length.
    #[error("webhook secret too short: got {actual} bytes, minimum {min} required")]
    SecretTooShort { min: usize, actual: usize },
    /// Hex signature decoding failed.
    #[error("invalid hex signature: {0}")]
    InvalidHex(String),
    /// `X-PrivacyPay-Signature` header was malformed.
    #[error("malformed X-PrivacyPay-Signature header")]
    MalformedSignatureHeader,
    /// Constant-time HMAC-SHA256 verification failed.
    #[error("webhook HMAC-SHA256 verification failed")]
    SignatureMismatch,
    /// Webhook timestamp fell outside the allowed replay tolerance window.
    #[error("webhook timestamp outside allowed replay window")]
    TimestampOutOfRange,
    /// Target URL was invalid or used an unpermitted non-local HTTP/non-HTTPS scheme.
    #[error("invalid webhook target URL: {0}")]
    InvalidTargetUrl(String),
    /// Failed to build HTTP client.
    #[error("HTTP client construction error: {0}")]
    ClientBuild(String),
    /// All delivery attempts failed or returned non-success HTTP status codes.
    #[error("webhook delivery failed after {attempts} attempt(s): {last_error}")]
    DeliveryExhausted { attempts: usize, last_error: String },
}
