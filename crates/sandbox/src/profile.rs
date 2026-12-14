use crate::error::SandboxError;

/// Default HTTP API bind port for the legacy `enforce_sandbox()` profile.
pub const DEFAULT_API_BIND_PORT: u16 = 8080;
/// Default local Tor SOCKS5 proxy port.
pub const DEFAULT_TOR_SOCKS_PORT: u16 = 9050;
/// Clearnet HTTPS port (explicitly forbidden on `RelayNode`).
pub const HTTPS_PORT: u16 = 443;

/// Per-binary kernel sandbox network profile controlling Landlock TCP port rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxProfile {
    /// API profile: binds `bind_port`, connects to Tor SOCKS5 (`TOR_SOCKS5_PROXIES`/`TOR_SOCKS5_PROXY` or `9050`),
    /// an optional local RPC port (`extra_connect_port`), and optionally clearnet HTTPS (`443`).
    Api { bind_port: u16, allow_https: bool, extra_connect_port: Option<u16> },
    /// API profile with an explicit Tor SOCKS5 proxy port.
    ApiWithTor { bind_port: u16, allow_https: bool, tor_socks_port: u16 },
    /// Tor-only community relay node: binds `bind_port` and connects ONLY to `tor_socks_port`.
    RelayNode { bind_port: u16, tor_socks_port: u16 },
    /// View-only Monero watcher: binds no ports; connects only to `rpc_port` and `webhook_port`.
    XmrWatcher { rpc_port: u16, webhook_port: u16 },
}

impl Default for SandboxProfile {
    fn default() -> Self {
        Self::Api { bind_port: DEFAULT_API_BIND_PORT, allow_https: true, extra_connect_port: None }
    }
}

impl SandboxProfile {
    /// Whether this profile prohibits clearnet UDP sockets (`SOCK_DGRAM`).
    pub const fn is_tor_only(self) -> bool {
        match self {
            Self::Api { allow_https, .. } | Self::ApiWithTor { allow_https, .. } => !allow_https,
            Self::RelayNode { .. } | Self::XmrWatcher { .. } => true,
        }
    }

    /// Whether this profile requires server socket syscalls (`bind`/`listen`/`accept`/`accept4`).
    pub const fn allows_server_sockets(self) -> bool { !matches!(self, Self::XmrWatcher { .. }) }

    /// Whether clearnet DNS config files (`/etc/resolv.conf`, `/etc/hosts`) may be read.
    pub const fn allows_dns_files(self) -> bool { !self.is_tor_only() }

    /// Resolve validated `(bind_tcp_ports, connect_tcp_ports)` for Landlock V4/V5.
    ///
    /// # Errors
    /// Returns [`SandboxError::Landlock`] if the profile violates port invariants.
    pub fn tcp_ports(self) -> Result<(Vec<u16>, Vec<u16>), SandboxError> {
        let env = |k| std::env::var(k).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let raw = env("TOR_SOCKS5_PROXIES").or_else(|| env("TOR_SOCKS5_PROXY")).or_else(|| env("KAWAUSO_TOR_PROXY"));
        let ports = raw.as_deref().map_or_else(Vec::new, parse_proxy_ports);
        self.tcp_ports_with_tor_ports(&ports)
    }

    /// Resolve validated `(bind_tcp_ports, connect_tcp_ports)` with an explicit Tor port override.
    ///
    /// # Errors
    /// Returns [`SandboxError::Landlock`] if the profile violates port invariants.
    pub fn tcp_ports_with_tor_port(
        self,
        tor_override: Option<u16>,
    ) -> Result<(Vec<u16>, Vec<u16>), SandboxError> {
        let ports: Vec<u16> = tor_override.into_iter().collect();
        self.tcp_ports_with_tor_ports(&ports)
    }

    /// Resolve validated `(bind_tcp_ports, connect_tcp_ports)` allowing all listed Tor SOCKS5 ports.
    ///
    /// # Errors
    /// Returns [`SandboxError::Landlock`] if any port violates profile invariants.
    pub fn tcp_ports_with_tor_ports(
        self,
        tor_ports: &[u16],
    ) -> Result<(Vec<u16>, Vec<u16>), SandboxError> {
        match self {
            Self::Api { bind_port, allow_https, extra_connect_port } => {
                let effective = if tor_ports.is_empty() { &[DEFAULT_TOR_SOCKS_PORT][..] } else { tor_ports };
                api_ports(bind_port, allow_https, effective, extra_connect_port)
            }
            Self::ApiWithTor { bind_port, allow_https, tor_socks_port } => {
                api_ports(bind_port, allow_https, &[tor_socks_port], None)
            }
            Self::RelayNode { bind_port, tor_socks_port } => {
                if tor_socks_port == 0 || tor_socks_port == HTTPS_PORT {
                    return Err(SandboxError::Landlock("relay forbids port 0 or 443".into()));
                }
                Ok((non_zero_port(bind_port), vec![tor_socks_port]))
            }
            Self::XmrWatcher { rpc_port, webhook_port } => {
                if rpc_port == 0 {
                    return Err(SandboxError::Landlock("watcher requires rpc_port".into()));
                }
                let mut connect = vec![rpc_port];
                if webhook_port != 0 && webhook_port != rpc_port {
                    connect.push(webhook_port);
                }
                Ok((Vec::new(), connect))
            }
        }
    }
}

/// Extract a non-zero TCP port from a proxy URL (`socks5h://127.0.0.1:9150`, `socks5h://[::1]:9050`).
pub fn parse_proxy_port(raw: &str) -> Option<u16> {
    let s = raw.trim();
    let authority = s.split_once("://").map_or(s, |(_, r)| r).split('/').next()?;
    let hp = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let p = hp
        .strip_prefix('[')
        .and_then(|r| r.split_once("]:").map(|(_, port)| port))
        .or_else(|| hp.rsplit_once(':').map(|(_, port)| port))?;
    p.parse::<u16>().ok().filter(|&port| port > 0)
}

/// Extract all unique non-zero TCP ports from a comma-separated Tor proxy list.
pub fn parse_proxy_ports(raw: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(port) = parse_proxy_port(entry)
            && !ports.contains(&port)
        {
            ports.push(port);
        }
    }
    ports
}

fn api_ports(
    b: u16, https: bool, tor_ports: &[u16], extra_port: Option<u16>,
) -> Result<(Vec<u16>, Vec<u16>), SandboxError> {
    let mut connect = if https { vec![HTTPS_PORT] } else { Vec::new() };
    for &p in tor_ports.iter().chain(extra_port.iter()) {
        if p == 0 || (!https && p == HTTPS_PORT) {
            return Err(SandboxError::Landlock(
                "api requires non-zero connect ports and forbids 443 in Tor-only mode".into(),
            ));
        }
        if !connect.contains(&p) { connect.push(p); }
    }
    Ok((non_zero_port(b), connect))
}

fn non_zero_port(port: u16) -> Vec<u16> { if port == 0 { Vec::new() } else { vec![port] } }
