use crate::error::SandboxError;
use crate::profile::SandboxProfile;

/// Apply profile-parameterized seccomp-bpf syscall filter across all threads (TSYNC).
///
/// Installs a companion `ENOSYS` filter for `SYS_clone3` so glibc falls back to `clone`,
/// then enforces a strict `KillProcess` allowlist with argument-level filters.
///
/// # Errors
/// Returns [`SandboxError`] if BPF compilation/installation fails or host is non-Linux.
#[cfg(target_os = "linux")]
pub fn apply_seccomp(profile: SandboxProfile) -> Result<(), SandboxError> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompFilter, TargetArch, apply_filter_all_threads,
    };
    use std::collections::BTreeMap;

    use crate::seccomp_rules::{
        base_allowed_syscalls, clone_no_namespace_rules, ioctl_rules, no_prot_exec_rules,
        open_rdonly_rules, prctl_rules, socket_rules, socketpair_unix_rules,
    };

    #[cfg(target_arch = "x86_64")]
    let arch = TargetArch::x86_64;
    #[cfg(target_arch = "aarch64")]
    let arch = TargetArch::aarch64;

    // 1. Companion filter: return ENOSYS for SYS_clone3 so glibc falls back cleanly to clone.
    let mut clone3_map = BTreeMap::new();
    clone3_map.insert(libc::SYS_clone3, vec![]);
    let clone3_filter = SeccompFilter::new(
        clone3_map,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    let clone3_prog: BpfProgram = clone3_filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| SandboxError::Seccomp(e.to_string()))?;

    // 2. Main allowlist with KillProcess default and argument-filtered syscalls.
    let mut rules = BTreeMap::new();
    for &nr in base_allowed_syscalls() {
        rules.insert(nr, vec![]);
    }
    rules.insert(libc::SYS_newfstatat, vec![]);
    rules.insert(libc::SYS_statx, vec![]);
    #[cfg(target_arch = "x86_64")]
    {
        rules.insert(libc::SYS_epoll_wait, vec![]);
        rules.insert(libc::SYS_poll, vec![]);
        rules.insert(libc::SYS_stat, vec![]);
        rules.insert(libc::SYS_lstat, vec![]);
    }
    if profile.allows_server_sockets() {
        rules.insert(libc::SYS_bind, vec![]);
        rules.insert(libc::SYS_listen, vec![]);
        rules.insert(libc::SYS_accept, vec![]);
        rules.insert(libc::SYS_accept4, vec![]);
    }
    // Pass SYS_clone3 through the main allowlist so the companion ENOSYS filter triggers glibc
    // fallback to SYS_clone, which is filtered below to block namespace creation bits.
    rules.insert(libc::SYS_clone3, vec![]);
    rules.insert(libc::SYS_clone, clone_no_namespace_rules()?);
    rules.insert(libc::SYS_socket, socket_rules(profile.is_tor_only())?);
    rules.insert(libc::SYS_socketpair, socketpair_unix_rules()?);
    rules.insert(libc::SYS_mmap, no_prot_exec_rules()?);
    rules.insert(libc::SYS_mprotect, no_prot_exec_rules()?);
    rules.insert(libc::SYS_ioctl, ioctl_rules()?);
    rules.insert(libc::SYS_prctl, prctl_rules()?);
    rules.insert(libc::SYS_openat, open_rdonly_rules(2)?);
    #[cfg(target_arch = "x86_64")]
    rules.insert(libc::SYS_open, open_rdonly_rules(1)?);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    let prog: BpfProgram = filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| SandboxError::Seccomp(e.to_string()))?;

    apply_filter_all_threads(&clone3_prog).map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    apply_filter_all_threads(&prog).map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    Ok(())
}

/// Apply seccomp-bpf syscall allowlist for `profile`.
///
/// # Errors
/// Returns [`SandboxError::UnsupportedPlatform`] on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn apply_seccomp(_profile: SandboxProfile) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform)
}
