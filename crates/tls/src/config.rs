use std::sync::Arc;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig, version::TLS13};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("failed to configure TLS: {0}")]
    Config(#[from] rustls::Error),
    #[error("embedded Mozilla root certificate store is empty")]
    EmptyRootStore,
}

/// Build a TLS 1.3-only `rustls::ServerConfig` using `aws_lc_rs::default_provider()`,
/// enabling post-quantum `X25519MLKEM768` key exchange by default.
///
/// # Errors
/// Returns [`TlsError::Config`] if protocol setup, certificate, or private key is invalid.
pub fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = Arc::new(default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

/// Build an outbound TLS 1.3-only `rustls::ClientConfig` backed by compiled-in Mozilla root
/// certificates (`webpki-root-certs`) and post-quantum `X25519MLKEM768` key exchange.
///
/// Works inside Landlock sandboxes without filesystem access to `/etc/ssl/certs`.
///
/// # Errors
/// Returns [`TlsError`] if the embedded root store cannot be populated or TLS setup fails.
pub fn build_outbound_client_config() -> Result<ClientConfig, TlsError> {
    let mut roots = RootCertStore::empty();
    let (added, _) =
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    if added == 0 {
        return Err(TlsError::EmptyRootStore);
    }
    let provider = Arc::new(default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}
