pub mod config;

pub use config::{TlsError, build_outbound_client_config, build_server_config};

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;
    use rustls::crypto::aws_lc_rs::default_provider;

    use crate::{TlsError, build_outbound_client_config};

    #[test]
    fn default_provider_includes_pq_x25519mlkem768_kx_group() {
        let provider = default_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == NamedGroup::X25519MLKEM768),
            "expected X25519MLKEM768 PQ key exchange group"
        );
    }

    #[test]
    fn outbound_client_config_builds_tls13_with_embedded_roots() -> Result<(), TlsError> {
        let cfg = build_outbound_client_config()?;
        assert!(cfg.alpn_protocols.is_empty());
        Ok(())
    }
}
