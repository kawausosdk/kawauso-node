//! Runtime loop and interactive demo driver for the Kawauso Tamagotchi TUI.

use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use crate::RelayNodeState;
pub use crate::tamagotchi_render::{
    TamagotchiViewConfig, format_uptime, format_usd_est, format_xmr_compact,
    render_tamagotchi_frame,
};
use crate::tamagotchi_render::DEFAULT_XMR_USD_CENTS;
use crate::telemetry::{PetMood, TelemetrySnapshot};

/// Returns `true` when interactive Tamagotchi TUI should render on stdout.
#[must_use]
pub fn should_enable_tui(no_tui_flag: bool) -> bool {
    if no_tui_flag {
        return false;
    }
    let disabled = std::env::var("KAWAUSO_NO_TUI")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    !disabled && io::stdout().is_terminal()
}

struct CursorGuard;
impl Drop for CursorGuard {
    fn drop(&mut self) {
        let _ = io::stdout().write_all(b"\x1b[?25h\x1b[0m\n");
        let _ = io::stdout().flush();
    }
}

/// Spawn the live Tamagotchi TUI loop (redraws every 320ms while node is running).
pub fn spawn_tamagotchi_loop(state: RelayNodeState, cfg: TamagotchiViewConfig) {
    tokio::spawn(async move {
        let _cursor = CursorGuard;
        let _ = io::stdout().write_all(b"\x1b[?25l\x1b[2J");
        let mut tick: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_millis(320));
        loop {
            interval.tick().await;
            let snap = state.telemetry.snapshot();
            let peers = state
                .peer_directory
                .query_verified_disjoint_operators(64)
                .len();
            let buf = render_tamagotchi_frame(snap, peers, &cfg, tick);
            let mut stdout = io::stdout().lock();
            if stdout.write_all(b"\x1b[H").is_err()
                || stdout.write_all(buf.as_bytes()).is_err()
                || stdout.flush().is_err()
            {
                break;
            }
            tick = tick.wrapping_add(1);
        }
    });
}

/// Interactive preview cycling through all Kawauso Tamagotchi moods with simulated earnings.
pub fn run_demo_tui(payout_xmr: Option<String>) {
    let _cursor = CursorGuard;
    let _ = io::stdout().write_all(b"\x1b[?25l\x1b[2J");
    let cfg = TamagotchiViewConfig {
        bind_addr: "127.0.0.1:8081".to_owned(),
        tor_socks_port: 9050,
        sandbox_active: cfg!(target_os = "linux"),
        payout_xmr,
        xmr_usd_cents: DEFAULT_XMR_USD_CENTS,
    };
    let moods = [
        PetMood::Chilling,
        PetMood::Routing,
        PetMood::Earned,
        PetMood::Syncing,
        PetMood::Attesting,
        PetMood::Alert,
    ];
    for tick in 0_u64..72 {
        let phase = usize::try_from((tick / 6) % 6).unwrap_or(0);
        let mood = moods[phase];
        let snap = TelemetrySnapshot {
            tasks_completed: tick / 2,
            tasks_active: u64::from(mood == PetMood::Routing),
            tasks_rejected: u64::from(tick >= 30),
            earned_piconero: (tick / 3) * 18_500_000_000,
            gossip_syncs: tick / 5 + 1,
            attestations_served: tick / 4 + 1,
            uptime_secs: tick * 3,
            mood,
        };
        let buf = render_tamagotchi_frame(snap, 14, &cfg, tick);
        let mut stdout = io::stdout().lock();
        if stdout.write_all(b"\x1b[H").is_err()
            || stdout.write_all(buf.as_bytes()).is_err()
            || stdout.flush().is_err()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}
