//! Fail-closed Tor-only blind Deep Pool swarm worker binary with live Kawauso Tamagotchi TUI.
//!
//! Uses a synchronous `fn main()` so configuration, binary hashing, key loading, and TCP
//! binding occur BEFORE kernel sandboxing (`Landlock` V5 + `seccomp-bpf`), and sandboxing is
//! strictly enforced while single-threaded BEFORE constructing the Tokio multi-threaded runtime.

use std::time::Duration;

use p2p_discovery::gossip_sync_over_tor;
use relay_node::{
    DEFAULT_TOR_TASK_TIMEOUT, HardenedListener, NodeAttestationIdentity, RelayNodeError,
    RelayNodeState, TamagotchiViewConfig, TorWorker, cli_help_text, current_binary_sha256,
    hydrate_state_from_env, parse_cli_args, parse_tor_socks_port, relay_router_with_state,
    resolve_scanner_coordinator_url, run_demo_tui, should_enable_tui, spawn_tamagotchi_loop,
    spawn_watch_scanner, spawn_worker_announcer,
};
use tracing_subscriber::EnvFilter;

fn main() -> Result<(), RelayNodeError> {
    let cli = parse_cli_args(std::env::args())?;
    if cli.show_help {
        print!("{}", cli_help_text());
        return Ok(());
    }
    if cli.demo_tui {
        run_demo_tui(cli.payout_xmr);
        return Ok(());
    }

    let enable_tui = should_enable_tui(cli.no_tui);
    if !enable_tui {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(EnvFilter::from_default_env())
            .init();
    }

    let bind_addr = cli
        .bind_addr
        .or_else(|| std::env::var("RELAY_BIND_ADDR").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8081".to_owned());
    let worker = match cli.tor_proxy.as_deref() {
        Some(proxy) => TorWorker::new(Some(proxy), DEFAULT_TOR_TASK_TIMEOUT)?,
        None => TorWorker::from_env()?,
    };
    let tor_socks_port = parse_tor_socks_port(worker.proxy_url())?;
    let binary_sha256 = current_binary_sha256()?;
    let std_listener = std::net::TcpListener::bind(&bind_addr)?;
    std_listener.set_nonblocking(true)?;

    let kernel_sandbox_active = cfg!(target_os = "linux");
    let attestation = NodeAttestationIdentity::new_ephemeral()?
        .with_binary_sha256(binary_sha256)
        .with_sandbox_flags(kernel_sandbox_active, kernel_sandbox_active, true);
    let base_state = RelayNodeState::with_identity(worker, attestation);
    let (state, mut runtime_cfg) = hydrate_state_from_env(base_state)?;
    if let Some(ref mut a) = runtime_cfg.announce && cli.payout_xmr.is_some() {
        a.payout_xmr.clone_from(&cli.payout_xmr);
    }
    let tui_cfg = TamagotchiViewConfig::from_env(
        bind_addr.clone(),
        tor_socks_port,
        kernel_sandbox_active,
        cli.payout_xmr,
    );

    let bound_port = std_listener.local_addr()?.port();
    // Enforce Landlock + seccomp while STILL single-threaded (forbids clearnet port 443).
    sandbox::enforce_sandbox_with_profile(sandbox::SandboxProfile::RelayNode {
        bind_port: bound_port,
        tor_socks_port,
    })?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let _sweeper = state.spawn_sweepers();
        if !runtime_cfg.gossip_seeds.is_empty() {
            let gossip_state = state.clone();
            let seeds = runtime_cfg.gossip_seeds;
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                loop {
                    ticker.tick().await;
                    let local: Vec<_> = gossip_state.local_descriptor.iter().cloned().collect();
                    if gossip_sync_over_tor(
                        &gossip_state.peer_directory,
                        &seeds,
                        &local,
                        gossip_state.worker.proxy_url(),
                    )
                    .await
                    .is_ok()
                    {
                        gossip_state.telemetry.record_gossip();
                    }
                }
            });
        }
        let scanner_coord = resolve_scanner_coordinator_url(runtime_cfg.announce.as_ref());
        if let Some(announce_cfg) = runtime_cfg.announce {
            let _announcer = spawn_worker_announcer(state.clone(), announce_cfg);
        }
        if let Some(coordinator_url) = scanner_coord {
            let _scanner = spawn_watch_scanner(state.clone(), coordinator_url);
        }
        if enable_tui {
            spawn_tamagotchi_loop(state.clone(), tui_cfg);
        }
        let listener = HardenedListener::new(tokio::net::TcpListener::from_std(std_listener)?);
        if !enable_tui {
            tracing::info!(
                %bind_addr,
                tor_socks_port,
                has_drand_url = runtime_cfg.drand_url.is_some(),
                "kawauso relay-node listening (pre-Tokio sandbox + Tor socks5h:// + hardened HTTP)"
            );
        }
        axum::serve(listener, relay_router_with_state(state))
            .with_graceful_shutdown(shutdown_signal())
            .await?;
        Ok(())
    })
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
