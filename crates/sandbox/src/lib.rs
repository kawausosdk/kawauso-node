pub mod error;
pub mod landlock_guard;
pub mod profile;
pub mod seccomp_guard;
mod seccomp_policy;
mod seccomp_rules;

pub use error::SandboxError;
pub use profile::SandboxProfile;
pub use seccomp_policy::{
    ALLOWED_SOCKET_DOMAINS, FORBIDDEN_CLONE_NS_FLAGS, allowed_socket_domain_type_pairs,
    allowed_socket_triples,
};

/// Enforce kernel-level sandboxing (Landlock `ABI::V4`/`V5` + seccomp-bpf) with the default profile.
///
/// On non-Linux hosts, fails closed unless `KAWAUSO_ALLOW_UNSANDBOXED_DEV=1` is set.
///
/// # Errors
/// Returns `SandboxError` if kernel enforcement fails or the platform is unsupported.
pub fn enforce_sandbox() -> Result<(), SandboxError> {
    enforce_sandbox_with_profile(SandboxProfile::default())
}

/// Backwards-compatible alias for [`enforce_sandbox_with_profile`].
///
/// # Errors
/// Returns `SandboxError` if the profile is invalid, kernel enforcement fails,
/// or the platform is unsupported.
pub fn apply_sandbox(profile: SandboxProfile) -> Result<(), SandboxError> {
    enforce_sandbox_with_profile(profile)
}

/// Enforce kernel-level sandboxing (Landlock `ABI::V4`/`V5` + seccomp-bpf TSYNC) for `profile`.
///
/// Must be called from a single-threaded `fn main()` before constructing a Tokio runtime
/// so all subsequent worker threads inherit Landlock and seccomp restrictions.
///
/// # Errors
/// Returns `SandboxError` if the profile is invalid, kernel enforcement fails,
/// or the platform is unsupported (unless `KAWAUSO_ALLOW_UNSANDBOXED_DEV=1` on non-Linux).
pub fn enforce_sandbox_with_profile(profile: SandboxProfile) -> Result<(), SandboxError> {
    #[cfg(target_os = "linux")]
    {
        landlock_guard::apply_landlock_with_profile(profile)?;
        seccomp_guard::apply_seccomp(profile)?;
        tracing::info!(
            ?profile,
            "kernel sandbox enforced (Landlock V4/V5 + seccomp-bpf TSYNC)"
        );
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = profile.tcp_ports()?;
        if std::env::var("KAWAUSO_ALLOW_UNSANDBOXED_DEV").as_deref() == Ok("1") {
            tracing::warn!(
                ?profile,
                "running unsandboxed in dev mode (KAWAUSO_ALLOW_UNSANDBOXED_DEV=1)"
            );
            Ok(())
        } else {
            Err(SandboxError::UnsupportedPlatform)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_fails_closed_without_dev_flag() {
        let prev = std::env::var("KAWAUSO_ALLOW_UNSANDBOXED_DEV").ok();
        unsafe {
            std::env::remove_var("KAWAUSO_ALLOW_UNSANDBOXED_DEV");
        }
        assert!(matches!(
            enforce_sandbox(),
            Err(SandboxError::UnsupportedPlatform)
        ));
        assert!(matches!(
            enforce_sandbox_with_profile(SandboxProfile::RelayNode {
                bind_port: 8081,
                tor_socks_port: 443,
            }),
            Err(SandboxError::Landlock(_))
        ));
        unsafe {
            std::env::set_var("KAWAUSO_ALLOW_UNSANDBOXED_DEV", "1");
        }
        assert!(enforce_sandbox().is_ok());
        assert!(
            apply_sandbox(SandboxProfile::XmrWatcher {
                rpc_port: 18083,
                webhook_port: 443,
            })
            .is_ok()
        );
        unsafe {
            match prev {
                Some(v) => std::env::set_var("KAWAUSO_ALLOW_UNSANDBOXED_DEV", v),
                None => std::env::remove_var("KAWAUSO_ALLOW_UNSANDBOXED_DEV"),
            }
        }
    }
}
