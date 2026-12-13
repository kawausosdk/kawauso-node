//! Argument-level `seccompiler` rule builders and base allowlist for Linux `seccomp-bpf`.

#[cfg(target_os = "linux")]
use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};

#[cfg(target_os = "linux")]
use crate::error::SandboxError;

#[cfg(target_os = "linux")]
pub(crate) const fn base_allowed_syscalls() -> &'static [i64] {
    &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_brk,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_sched_yield,
        libc::SYS_madvise,
        libc::SYS_dup,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_tgkill,
        libc::SYS_connect,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_shutdown,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_fcntl,
        libc::SYS_futex,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_create1,
        libc::SYS_ppoll,
        libc::SYS_eventfd2,
        libc::SYS_pipe2,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_sigaltstack,
        libc::SYS_set_tid_address,
        libc::SYS_sched_getaffinity,
    ]
}

#[cfg(target_os = "linux")]
pub(crate) fn socket_rules(tor_only: bool) -> Result<Vec<SeccompRule>, SandboxError> {
    let flags = [
        0_i32,
        libc::SOCK_NONBLOCK,
        libc::SOCK_CLOEXEC,
        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
    ];
    let mut rules = Vec::with_capacity(if tor_only { 4 } else { 8 });
    for f in flags {
        rules.push(eq_dword_rule(1, (libc::SOCK_STREAM | f) as u64)?);
        if !tor_only {
            rules.push(eq_dword_rule(1, (libc::SOCK_DGRAM | f) as u64)?);
        }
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
pub(crate) fn ioctl_rules() -> Result<Vec<SeccompRule>, SandboxError> {
    Ok(vec![
        eq_dword_rule(1, libc::FIONBIO as u64)?,
        eq_dword_rule(1, libc::FIOCLEX as u64)?,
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
fn eq_dword_rule(arg_index: u8, expected: u64) -> Result<SeccompRule, SandboxError> {
    let cond = SeccompCondition::new(
        arg_index,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        expected,
    )
    .map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    SeccompRule::new(vec![cond]).map_err(|e| SandboxError::Seccomp(e.to_string()))
}
