//! Pure frame renderer and formatting helpers for the Kawauso Tamagotchi TUI.

use std::fmt::Write as _;

use crate::tamagotchi_art::frame_for;
use crate::telemetry::TelemetrySnapshot;

const RST: &str = "\x1b[0m";
const BLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const CYN: &str = "\x1b[38;5;81m";
const LIM: &str = "\x1b[38;5;154m";
const GLD: &str = "\x1b[38;5;221m";
const WHT: &str = "\x1b[97m";
pub(crate) const DEFAULT_XMR_USD_CENTS: u64 = 21_000;

/// Display metadata passed once when launching the live Tamagotchi TUI.
#[derive(Debug, Clone)]
pub struct TamagotchiViewConfig {
    pub bind_addr: String,
    pub tor_socks_port: u16,
    pub sandbox_active: bool,
    pub payout_xmr: Option<String>,
    pub xmr_usd_cents: u64,
}

impl TamagotchiViewConfig {
    #[must_use]
    pub fn from_env(
        bind_addr: String,
        tor_socks_port: u16,
        sandbox_active: bool,
        cli_payout: Option<String>,
    ) -> Self {
        let payout_xmr = cli_payout.or_else(|| {
            std::env::var("KAWAUSO_PAYOUT_XMR")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        });
        let xmr_usd_cents = std::env::var("KAWAUSO_XMR_USD_RATE")
            .ok()
            .and_then(|s| parse_usd_cents(&s))
            .unwrap_or(DEFAULT_XMR_USD_CENTS);
        Self { bind_addr, tor_socks_port, sandbox_active, payout_xmr, xmr_usd_cents }
    }
}

fn parse_usd_cents(raw: &str) -> Option<u64> {
    let mut parts = raw.trim().split('.');
    let dollars = parts.next()?.parse::<u64>().ok()?;
    let frac = match parts.next() {
        None => 0_u64,
        Some(f) if f.len() == 1 => f.parse::<u64>().ok()?.saturating_mul(10),
        Some(f) => f.get(..2)?.parse::<u64>().ok()?,
    };
    if parts.next().is_some() || dollars == 0 && frac == 0 {
        return None;
    }
    dollars.checked_mul(100)?.checked_add(frac)
}

/// Format piconero (`10^12` per XMR) as compact 6-decimal XMR string (`0.000000 XMR`).
#[must_use]
pub fn format_xmr_compact(piconero: u64) -> String {
    let micro = piconero / 1_000_000;
    format!("{}.{:06} XMR", micro / 1_000_000, micro % 1_000_000)
}

/// Format estimated USD value from `piconero` and `xmr_usd_cents` (integer math, zero float drift).
#[must_use]
pub fn format_usd_est(piconero: u64, xmr_usd_cents: u64) -> String {
    let cents = u128::from(piconero).saturating_mul(u128::from(xmr_usd_cents)) / 1_000_000_000_000;
    format!("~${}.{:02}", cents / 100, cents % 100)
}

/// Format uptime seconds cleanly as `HHh MMm SSs`.
#[must_use]
pub fn format_uptime(secs: u64) -> String {
    format!("{:02}h {:02}m {:02}s", secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn mask_payout(addr: Option<&str>) -> String {
    match addr {
        Some(a) if a.len() >= 14 => format!("{}...{}", &a[..6], &a[a.len() - 6..]),
        Some(a) => a.to_owned(),
        None => "Not set (--payout 8...)".to_owned(),
    }
}

/// Render a single complete Tamagotchi frame into a string buffer (pure function, unit-testable).
#[must_use]
pub fn render_tamagotchi_frame(
    snap: TelemetrySnapshot,
    peers: usize,
    cfg: &TamagotchiViewConfig,
    tick: u64,
) -> String {
    let frame = frame_for(snap.mood, tick);
    let earned = format!(
        "{} ({})",
        format_xmr_compact(snap.earned_piconero),
        format_usd_est(snap.earned_piconero, cfg.xmr_usd_cents)
    );
    let tasks = format!(
        "{} ({} active, {} blocked)",
        snap.tasks_completed, snap.tasks_active, snap.tasks_rejected
    );
    let swarm = format!(
        "{peers} peers · {} attest · {} sync",
        snap.attestations_served, snap.gossip_syncs
    );
    let sb = if cfg.sandbox_active { "LANDLOCK" } else { "TOR-ONLY" };
    let up = format_uptime(snap.uptime_secs);
    let payout = mask_payout(cfg.payout_xmr.as_deref());
    let mut o = String::with_capacity(1400);
    let _ = writeln!(o, "{CYN}{BLD}  ╭──────────── KAWAUSO NODE PET v1 ────────────╮{RST}");
    let _ = writeln!(
        o,
        "{CYN}  │{RST} {LIM}● TOR:{:<5}{RST} {DIM}·{RST} {WHT}{sb:<8}{RST} {DIM}·{RST} Up {WHT}{up:<11}{RST} {CYN}│{RST}",
        cfg.tor_socks_port
    );
    let _ = writeln!(o, "{CYN}  │{RST}  ┌────────────────────────────────────────┐  {CYN}│{RST}");
    for line in frame.lines {
        let _ = writeln!(o, "{CYN}  │{RST}  │ {}{line:<38}{RST} │  {CYN}│{RST}", frame.accent_ansi);
    }
    let _ = writeln!(o, "{CYN}  │{RST}  └────────────────────────────────────────┘  {CYN}│{RST}");
    let _ = writeln!(
        o,
        "{CYN}  │{RST}  {}{BLD}{:<41}{RST}  {CYN}│{RST}",
        frame.accent_ansi, frame.status
    );
    let _ = writeln!(o, "{CYN}  ├─────────────────────────────────────────────┤{RST}");
    let _ = writeln!(o, "{CYN}  │{RST} {GLD}Earned:{RST} {BLD}{WHT}{earned:<35}{RST} {CYN}│{RST}");
    let _ = writeln!(o, "{CYN}  │{RST} {LIM}Tasks:{RST}  {WHT}{tasks:<35}{RST} {CYN}│{RST}");
    let _ = writeln!(o, "{CYN}  │{RST} {CYN}Swarm:{RST}  {WHT}{swarm:<35}{RST} {CYN}│{RST}");
    let _ = writeln!(o, "{CYN}  │{RST} {DIM}Payout:{RST} {WHT}{payout:<35}{RST} {CYN}│{RST}");
    let _ = writeln!(o, "{CYN}  │{RST}            {DIM}( ○ )    ( ● )    ( ○ ){RST}            {CYN}│{RST}");
    let _ = writeln!(o, "{CYN}{BLD}  ╰─────────────────────────────────────────────╯{RST}");
    let _ = writeln!(o, "  {DIM}Health: http://{}/healthz · Ctrl+C to stop{RST}", cfg.bind_addr);
    o
}
