//! Argument-level `seccompiler` rule builders and base allowlist for Linux `seccomp-bpf`.

#[cfg(target_os = "linux")]
use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};

#[cfg(target_os = "linux")]
use crate::error::SandboxError;

/// Linux `AF_INET` (2) and `AF_INET6` (10) — the only `socket()` address families permitted.
pub const ALLOWED_SOCKET_DOMAINS: [u64; 2] = [2, 10];

/// Linux `socket(domain, type)` argument pairs permitted by seccomp-bpf.
///
/// Pins `arg 0` (`domain`) strictly to `AF_INET` (2) and `AF_INET6` (10), blocking
/// `AF_UNIX`, `AF_NETLINK`, `AF_PACKET`, and `AF_VSOCK`.
#[must_use]
pub fn allowed_socket_domain_type_pairs(tor_only: bool) -> Vec<(u64, u64)> {
    #[cfg(target_os = "linux")]
    let (domains, stream, dgram, flags) = (
        [libc::AF_INET as u64, libc::AF_INET6 as u64],
        libc::SOCK_STREAM,
        libc::SOCK_DGRAM,
        [
            0_i32,
            libc::SOCK_NONBLOCK,
            libc::SOCK_CLOEXEC,
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        ],
    );
    #[cfg(not(target_os = "linux"))]
    let (domains, stream, dgram, flags) = (
        ALLOWED_SOCKET_DOMAINS,
        1_i32,
        2_i32,
        [0_i32, 0o4000, 0o2_000_000, 0o4000 | 0o2_000_000],
    );
    let mut pairs = Vec::with_capacity(if tor_only { 8 } else { 16 });
    for domain in domains {
        for f in flags {
            pairs.push((domain, u64::from(u32::from_ne_bytes((stream | f).to_ne_bytes()))));
            if !tor_only {
                pairs.push((domain, u64::from(u32::from_ne_bytes((dgram | f).to_ne_bytes()))));
            }
        }
    }
    pairs
}

#[cfg(target_os = "linux")]
pub(crate) const fn base_allowed_syscalls() -> &'static [i64] {
    &[
        libc::SYS_read, libc::SYS_write, libc::SYS_close, libc::SYS_fstat,
        libc::SYS_munmap, libc::SYS_mremap, libc::SYS_brk, libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask, libc::SYS_rt_sigreturn, libc::SYS_pread64, libc::SYS_pwrite64,
        libc::SYS_readv, libc::SYS_writev, libc::SYS_sched_yield, libc::SYS_madvise,
        libc::SYS_dup, libc::SYS_nanosleep, libc::SYS_clock_nanosleep, libc::SYS_getpid,
        libc::SYS_gettid, libc::SYS_tgkill, libc::SYS_connect, libc::SYS_sendto,
        libc::SYS_recvfrom, libc::SYS_sendmsg, libc::SYS_recvmsg, libc::SYS_shutdown,
        libc::SYS_getsockname, libc::SYS_getpeername, libc::SYS_setsockopt, libc::SYS_getsockopt,
        libc::SYS_clone, libc::SYS_clone3, libc::SYS_set_robust_list, libc::SYS_rseq,
        libc::SYS_exit, libc::SYS_exit_group, libc::SYS_fcntl, libc::SYS_futex,
        libc::SYS_epoll_ctl, libc::SYS_epoll_pwait, libc::SYS_epoll_create1, libc::SYS_ppoll,
        libc::SYS_eventfd2, libc::SYS_pipe2, libc::SYS_getrandom, libc::SYS_clock_gettime,
        libc::SYS_sigaltstack, libc::SYS_set_tid_address, libc::SYS_sched_getaffinity,
    ]
}

#[cfg(target_os = "linux")]
pub(crate) fn socket_rules(tor_only: bool) -> Result<Vec<SeccompRule>, SandboxError> {
    let pairs = allowed_socket_domain_type_pairs(tor_only);
    let mut rules = Vec::with_capacity(pairs.len());
    for (domain, sock_type) in pairs {
        let rule = SeccompRule::new(vec![
            eq_dword_cond(0, domain)?,
            eq_dword_cond(1, sock_type)?,
        ])
        .map_err(|e| SandboxError::Seccomp(e.to_string()))?;
        rules.push(rule);
    }
    Ok(rules)
}

#[cfg(target_os = "linux")]
pub(crate) fn no_prot_exec_rules() -> Result<Vec<SeccompRule>, SandboxError> {
    let cond = SeccompCondition::new(
        2,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
        0,
    )
    .map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    let rule = SeccompRule::new(vec![cond]).map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    Ok(vec![rule])
}

#[cfg(target_os = "linux")]
fn ioctl_u64<T: TryInto<u64>>(val: T) -> u64 {
    val.try_into().unwrap_or(0)
}

#[cfg(target_os = "linux")]
pub(crate) fn ioctl_rules() -> Result<Vec<SeccompRule>, SandboxError> {
    Ok(vec![
        eq_dword_rule(1, ioctl_u64(libc::FIONBIO))?,
        eq_dword_rule(1, ioctl_u64(libc::FIOCLEX))?,
    ])
}

#[cfg(target_os = "linux")]
pub(crate) fn prctl_rules() -> Result<Vec<SeccompRule>, SandboxError> {
    Ok(vec![eq_dword_rule(0, libc::PR_SET_NAME as u64)?])
}

#[cfg(target_os = "linux")]
pub(crate) fn open_rdonly_rules(flags_arg_idx: u8) -> Result<Vec<SeccompRule>, SandboxError> {
    let mask = (libc::O_ACCMODE | libc::O_CREAT | libc::O_TRUNC) as u64;
    let cond = SeccompCondition::new(
        flags_arg_idx,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(mask),
        libc::O_RDONLY as u64,
    )
    .map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    let rule = SeccompRule::new(vec![cond]).map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    Ok(vec![rule])
}

#[cfg(target_os = "linux")]
pub(crate) fn socketpair_unix_rules() -> Result<Vec<SeccompRule>, SandboxError> {
    Ok(vec![eq_dword_rule(0, libc::AF_UNIX as u64)?])
}

#[cfg(target_os = "linux")]
fn eq_dword_cond(arg_index: u8, expected: u64) -> Result<SeccompCondition, SandboxError> {
    SeccompCondition::new(arg_index, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, expected)
        .map_err(|e| SandboxError::Seccomp(e.to_string()))
}

#[cfg(target_os = "linux")]
fn eq_dword_rule(arg_index: u8, expected: u64) -> Result<SeccompRule, SandboxError> {
    SeccompRule::new(vec![eq_dword_cond(arg_index, expected)?])
        .map_err(|e| SandboxError::Seccomp(e.to_string()))
}
