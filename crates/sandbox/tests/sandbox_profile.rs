//! Unit tests for `SandboxProfile` dynamic Tor ports, DNS access, and socket policy flags.

use sandbox::profile::{parse_proxy_port, parse_proxy_ports};
use sandbox::{SandboxError, SandboxProfile};

#[test]
fn relay_node_never_allows_clearnet_443() -> Result<(), SandboxError> {
    let profile = SandboxProfile::RelayNode {
        bind_port: 8081,
        tor_socks_port: 9050,
    };
    assert!(profile.is_tor_only());
    assert!(profile.allows_server_sockets());
    assert!(!profile.allows_dns_files());
    let (bind, connect) = profile.tcp_ports()?;
    assert_eq!(bind, vec![8081]);
    assert_eq!(connect, vec![9050]);
    assert!(!connect.contains(&443));

    let err = SandboxProfile::RelayNode {
        bind_port: 8081,
        tor_socks_port: 443,
    }
    .tcp_ports();
    assert!(matches!(err, Err(SandboxError::Landlock(_))));
    Ok(())
}

#[test]
fn api_profiles_support_dynamic_tor_port_and_dns_policy() -> Result<(), SandboxError> {
    let tor_api = SandboxProfile::ApiWithTor {
        bind_port: 8443,
        allow_https: false,
        tor_socks_port: 9150,
    };
    assert!(tor_api.is_tor_only());
    assert!(tor_api.allows_server_sockets());
    assert!(!tor_api.allows_dns_files());
    let (bind, connect) = tor_api.tcp_ports()?;
    assert_eq!(bind, vec![8443]);
    assert_eq!(connect, vec![9150]);

    let clearnet_api = SandboxProfile::Api {
        bind_port: 8080,
        allow_https: true,
        extra_connect_port: None,
    };
    assert!(!clearnet_api.is_tor_only());
    assert!(clearnet_api.allows_dns_files());
    let (_, c_override) = clearnet_api.tcp_ports_with_tor_port(Some(9150))?;
    assert_eq!(c_override, vec![443, 9150]);

    let bad_tor_api = SandboxProfile::ApiWithTor {
        bind_port: 8443,
        allow_https: false,
        tor_socks_port: 443,
    };
    assert!(matches!(
        bad_tor_api.tcp_ports(),
        Err(SandboxError::Landlock(_))
    ));
    Ok(())
}

#[test]
fn xmr_watcher_disallows_server_sockets_and_dns_files() -> Result<(), SandboxError> {
    let watcher = SandboxProfile::XmrWatcher {
        rpc_port: 18083,
        webhook_port: 443,
    };
    assert!(watcher.is_tor_only());
    assert!(!watcher.allows_server_sockets());
    assert!(!watcher.allows_dns_files());
    let (w_bind, w_connect) = watcher.tcp_ports()?;
    assert!(w_bind.is_empty());
    assert_eq!(w_connect, vec![18083, 443]);

    let (_, dedup) = SandboxProfile::XmrWatcher {
        rpc_port: 18083,
        webhook_port: 18083,
    }
    .tcp_ports()?;
    assert_eq!(dedup, vec![18083]);
    Ok(())
}

#[test]
fn parse_proxy_port_extracts_ipv4_ipv6_and_authenticated_ports() {
    assert_eq!(parse_proxy_port("socks5h://127.0.0.1:9150"), Some(9150));
    assert_eq!(parse_proxy_port("socks5h://[::1]:9050/"), Some(9050));
    assert_eq!(parse_proxy_port("socks5h://user:pass@tor:9055"), Some(9055));
    assert_eq!(parse_proxy_port("socks5h://127.0.0.1:0"), None);
    assert_eq!(parse_proxy_port(""), None);
}

#[test]
fn multi_tor_proxy_ports_parse_and_wire_into_landlock_api_profile() -> Result<(), SandboxError> {
    let ports = parse_proxy_ports(
        " socks5h://tor-1:9050 , socks5h://tor-2:9051 , socks5h://[::1]:9052 , socks5h://tor-1:9050 ",
    );
    assert_eq!(ports, vec![9050, 9051, 9052]);

    let tor_only = SandboxProfile::Api {
        bind_port: 8080,
        allow_https: false,
        extra_connect_port: Some(18083),
    };
    let (bind, connect) = tor_only.tcp_ports_with_tor_ports(&ports)?;
    assert_eq!(bind, vec![8080]);
    assert_eq!(connect, vec![9050, 9051, 9052, 18083]);

    let bad = tor_only.tcp_ports_with_tor_ports(&[9050, 443]);
    assert!(matches!(bad, Err(SandboxError::Landlock(_))));
    let bad_extra = SandboxProfile::Api {
        bind_port: 8080,
        allow_https: false,
        extra_connect_port: Some(443),
    }
    .tcp_ports_with_tor_ports(&[9050]);
    assert!(matches!(bad_extra, Err(SandboxError::Landlock(_))));
    Ok(())
}

#[test]
fn seccomp_socket_rules_pin_af_inet_and_af_inet6_only() {
    let tor_pairs = sandbox::allowed_socket_domain_type_pairs(true);
    let clearnet_pairs = sandbox::allowed_socket_domain_type_pairs(false);
    assert_eq!(tor_pairs.len(), 8);
    assert_eq!(clearnet_pairs.len(), 16);
    for &(domain, sock_type) in &tor_pairs {
        assert!(sandbox::ALLOWED_SOCKET_DOMAINS.contains(&domain));
        assert_eq!(sock_type & 0xff, 1, "tor_only must only allow SOCK_STREAM");
    }
    for &(domain, sock_type) in &clearnet_pairs {
        assert!(sandbox::ALLOWED_SOCKET_DOMAINS.contains(&domain));
        assert!(matches!(sock_type & 0xff, 1 | 2));
    }
    // Forbidden address families: AF_UNIX(1), AF_NETLINK(16), AF_PACKET(17), AF_VSOCK(40)
    for forbidden in [1_u64, 16, 17, 40] {
        assert!(!clearnet_pairs.iter().any(|(d, _)| *d == forbidden));
        assert!(!tor_pairs.iter().any(|(d, _)| *d == forbidden));
    }
}
