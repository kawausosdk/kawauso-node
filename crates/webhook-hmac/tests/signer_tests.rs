//! Tests for constant-time webhook HMAC and target-bound relay HMAC verification.

use webhook_hmac::{
    DEFAULT_TIMESTAMP_TOLERANCE_SECS, WebhookError, WebhookSecret, format_signature_header,
    sign_relay_request, sign_webhook, verify_relay_request, verify_webhook_header,
    verify_webhook_signature,
};

#[test]
fn hmac_sign_and_constant_time_verify() -> Result<(), WebhookError> {
    assert!(matches!(
        WebhookSecret::new(Vec::new()),
        Err(WebhookError::EmptySecret)
    ));
    assert!(matches!(
        WebhookSecret::new(b"short".to_vec()),
        Err(WebhookError::SecretTooShort { min: 16, actual: 5 })
    ));
    assert!(matches!(
        WebhookSecret::new_strict(b"only_24_bytes_secret_key".to_vec()),
        Err(WebhookError::SecretTooShort {
            min: 32,
            actual: 24
        })
    ));
    let secret = WebhookSecret::new_strict(b"whsec_test_key_with_32_plus_bytes!".to_vec())?;
    assert!(!format!("{secret:?}").contains("whsec_test_key"));
    let ts = 1_700_000_123_u64;
    let body = br#"{"event":"payment_spendable"}"#;
    let sig = sign_webhook(secret.as_bytes(), ts, body)?;
    let header = format_signature_header(ts, &sig);

    verify_webhook_signature(secret.as_bytes(), ts, body, &sig)?;
    verify_webhook_header(secret.as_bytes(), ts, &header, body)?;
    assert_eq!(
        verify_webhook_signature(secret.as_bytes(), ts, b"tampered", &sig),
        Err(WebhookError::SignatureMismatch)
    );
    assert_eq!(
        verify_webhook_header(secret.as_bytes(), ts + 1, &header, body),
        Err(WebhookError::MalformedSignatureHeader)
    );
    Ok(())
}

#[test]
fn relay_hmac_binds_target_url_and_timestamp_window() -> Result<(), WebhookError> {
    let secret = b"whsec_relay_secret_32_bytes_min!";
    let now = 1_700_000_500_u64;
    let url = "https://merchant.example/webhook";
    let body = br#"{"event_id":"evt_1"}"#;
    let sig = sign_relay_request(secret, now, url, body)?;

    verify_relay_request(secret, now, now + 120, url, body, &sig)?;
    assert_eq!(
        verify_relay_request(
            secret,
            now,
            now,
            "https://other-merchant.example/webhook",
            body,
            &sig,
        ),
        Err(WebhookError::SignatureMismatch)
    );
    assert_eq!(
        verify_relay_request(
            secret,
            now,
            now + DEFAULT_TIMESTAMP_TOLERANCE_SECS + 1,
            url,
            body,
            &sig,
        ),
        Err(WebhookError::TimestampOutOfRange)
    );
    Ok(())
}
