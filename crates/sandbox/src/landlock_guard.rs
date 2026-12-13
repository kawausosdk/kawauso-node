use crate::error::SandboxError;
use crate::profile::SandboxProfile;

/// Apply Landlock rules (`ABI::V4` minimum, opportunistic `ABI::V5`) for the default API profile.
///
/// # Errors
/// Returns [`SandboxError`] if kernel enforcement fails or the platform is unsupported.
pub fn apply_landlock() -> Result<(), SandboxError> {
    apply_landlock_with_profile(SandboxProfile::default())
}

/// Apply Landlock rules (`ABI::V4` minimum, opportunistic `ABI::V5`) parameterized by `profile`.
///
/// Fails closed unless the kernel enforces at least `ABI::V4` (`RulesetStatus::FullyEnforced`).
/// Clearnet `Api` profiles permit read-only `/etc/resolv.conf` and `/etc/hosts` for DNS resolution.
///
/// # Errors
/// Returns [`SandboxError`] if the profile is invalid, kernel enforcement is not full,
/// or the host platform is unsupported.
#[cfg(target_os = "linux")]
pub fn apply_landlock_with_profile(profile: SandboxProfile) -> Result<(), SandboxError> {
    let (bind_ports, connect_ports) = profile.tcp_ports()?;
    apply_landlock_ports(profile, &bind_ports, &connect_ports)
}

/// Apply Landlock rules using an explicit Tor SOCKS5 proxy port override.
///
/// # Errors
/// Returns [`SandboxError`] if ports are invalid, enforcement fails, or host is non-Linux.
#[cfg(target_os = "linux")]
pub fn apply_landlock_with_tor_port(
    profile: SandboxProfile,
    tor_socks_port: u16,
) -> Result<(), SandboxError> {
    let (bind_ports, connect_ports) = profile.tcp_ports_with_tor_port(Some(tor_socks_port))?;
    apply_landlock_ports(profile, &bind_ports, &connect_ports)
}

#[cfg(target_os = "linux")]
fn apply_landlock_ports(
    profile: SandboxProfile,
    bind_ports: &[u16],
    connect_ports: &[u16],
) -> Result<(), SandboxError> {
    use landlock::ABI;

    if try_enforce_abi(ABI::V5, profile, bind_ports, connect_ports).is_ok() {
        tracing::info!(?profile, "landlock ABI::V5 fully enforced");
        return Ok(());
    }
    try_enforce_abi(ABI::V4, profile, bind_ports, connect_ports)?;
    tracing::info!(?profile, "landlock ABI::V4 fully enforced");
    Ok(())
}

#[cfg(target_os = "linux")]
fn try_enforce_abi(
    abi: landlock::ABI,
    profile: SandboxProfile,
    bind_ports: &[u16],
    connect_ports: &[u16],
) -> Result<(), SandboxError> {
    use landlock::{
        Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
        Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    };

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| SandboxError::Landlock(e.to_string()))?
        .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)
        .map_err(|e| SandboxError::Landlock(e.to_string()))?
        .create()
        .map_err(|e| SandboxError::Landlock(e.to_string()))?;

    if let Ok(fd) = PathFd::new("/etc/ssl/certs/ca-certificates.crt") {
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, AccessFs::ReadFile))
            .map_err(|e| SandboxError::Landlock(e.to_string()))?;
    }
    if profile.allows_dns_files() {
        for path in ["/etc/resolv.conf", "/etc/hosts"] {
            if let Ok(fd) = PathFd::new(path) {
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, AccessFs::ReadFile))
                    .map_err(|e| SandboxError::Landlock(e.to_string()))?;
            }
        }
    }

    for &port in bind_ports {
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::BindTcp))
            .map_err(|e| SandboxError::Landlock(e.to_string()))?;
    }
    for &port in connect_ports {
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(|e| SandboxError::Landlock(e.to_string()))?;
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| SandboxError::Landlock(e.to_string()))?;

    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(SandboxError::Landlock(format!(
            "landlock {abi:?} ruleset not fully enforced: {:?}",
            status.ruleset
        )));
    }
    Ok(())
}

/// Apply Landlock rules parameterized by `profile`.
///
/// # Errors
/// Returns [`SandboxError::Landlock`] on invalid profile or
/// [`SandboxError::UnsupportedPlatform`] on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn apply_landlock_with_profile(profile: SandboxProfile) -> Result<(), SandboxError> {
    let _ = profile.tcp_ports()?;
    Err(SandboxError::UnsupportedPlatform)
}

/// Apply Landlock rules using an explicit Tor SOCKS5 proxy port override.
///
/// # Errors
/// Returns [`SandboxError::Landlock`] on invalid profile or
/// [`SandboxError::UnsupportedPlatform`] on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn apply_landlock_with_tor_port(
    profile: SandboxProfile,
    tor_socks_port: u16,
) -> Result<(), SandboxError> {
    let _ = profile.tcp_ports_with_tor_port(Some(tor_socks_port))?;
    Err(SandboxError::UnsupportedPlatform)
}
