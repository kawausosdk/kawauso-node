//! Standalone view-only Monero watcher daemon (`3s` `monero-wallet-rpc` poller).

use std::time::Duration;

use sandbox::SandboxProfile;
use tokio::sync::watch;
use tracing::{error, info};
use webhook_hmac::{WebhookDispatcher, WebhookSecret};
use xmr_watcher::{MoneroWalletRpc, WatcherConfig, XmrPoller, XmrWatcherError};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .json()
        .init();

    if let Err(err) = boot() {
        error!(%err, "xmr-watcher exited with error");
        std::process::exit(1);
    }
}

fn boot() -> Result<(), XmrWatcherError> {
    let cfg = WatcherConfig::from_env()?;

    // Enforce Landlock V4/V5 + seccomp-bpf TSYNC BEFORE spawning Tokio worker threads.
    sandbox::enforce_sandbox_with_profile(SandboxProfile::XmrWatcher {
        rpc_port: cfg.rpc_port,
        webhook_port: cfg.webhook_port,
    })?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run(cfg))
}

async fn run(cfg: WatcherConfig) -> Result<(), XmrWatcherError> {
    let mut rpc = MoneroWalletRpc::new(&cfg.rpc_url, Duration::from_secs(5))?;
    if let Some(ref user) = cfg.rpc_user {
        rpc = rpc.with_basic_auth(user.clone(), cfg.rpc_pass.clone())?;
    }
    let dispatcher = WebhookDispatcher::new()?;
    let secret = WebhookSecret::new_strict(cfg.webhook_secret.clone())?;
    let poller = XmrPoller::new(
        rpc,
        dispatcher,
        secret,
        cfg.account_index,
        cfg.poll_interval,
    );
    let (tx, rx) = watch::channel(false);
    info!(
        rpc_endpoint = %cfg.sanitized_rpc_endpoint(),
        rpc_port = cfg.rpc_port,
        webhook_port = cfg.webhook_port,
        account_index = cfg.account_index,
        secs = cfg.poll_interval.as_secs(),
        "starting view-only xmr-watcher"
    );
    let handle = tokio::spawn(async move { poller.run_until(rx).await });
    shutdown_signal().await;
    let _ = tx.send(true);
    let _ = handle.await;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
