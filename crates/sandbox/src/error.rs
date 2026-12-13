use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("landlock enforcement failed: {0}")]
    Landlock(String),

    #[error("seccomp enforcement failed: {0}")]
    Seccomp(String),

    #[error("kernel sandboxing requires Linux (set KAWAUSO_ALLOW_UNSANDBOXED_DEV=1 for local dev)")]
    UnsupportedPlatform,
}
