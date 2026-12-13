//! Zero-dependency CLI argument parser for easy one-command `relay-node` launches.

use crate::RelayNodeError;

/// Parsed CLI options for the `relay-node` binary.
#[derive(Debug, Clone, Default)]
pub struct NodeCliOptions {
    pub bind_addr: Option<String>,
    pub tor_proxy: Option<String>,
    pub payout_xmr: Option<String>,
    pub no_tui: bool,
    pub demo_tui: bool,
    pub show_help: bool,
}

/// Parse CLI flags (`--payout`, `--bind`, `--tor`, `--no-tui`, `--demo-tui`, `--help`).
///
/// # Errors
/// Returns [`RelayNodeError::InvalidTaskPayload`] if an unknown flag or missing value is passed.
pub fn parse_cli_args<I: IntoIterator<Item = String>>(
    args: I,
) -> Result<NodeCliOptions, RelayNodeError> {
    let mut opts = NodeCliOptions::default();
    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => opts.show_help = true,
            "--no-tui" => opts.no_tui = true,
            "--demo-tui" => opts.demo_tui = true,
            "--payout" => {
                opts.payout_xmr = Some(next_val(&mut iter, "missing value for --payout")?);
            }
            "--bind" => {
                opts.bind_addr = Some(next_val(&mut iter, "missing value for --bind")?);
            }
            "--tor" => {
                opts.tor_proxy = Some(next_val(&mut iter, "missing value for --tor")?);
            }
            _ => return Err(RelayNodeError::InvalidTaskPayload("unknown CLI flag")),
        }
    }
    Ok(opts)
}

fn next_val(
    iter: &mut impl Iterator<Item = String>,
    msg: &'static str,
) -> Result<String, RelayNodeError> {
    iter.next()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or(RelayNodeError::InvalidTaskPayload(msg))
}

/// Concise operator help text printed on `--help`.
#[must_use]
pub const fn cli_help_text() -> &'static str {
    "Kawauso Community Privacy Node (zero custody, Tor-only, RAM-only)\n\
     \n\
     USAGE:\n\
       relay-node [OPTIONS]\n\
     \n\
     OPTIONS:\n\
       --payout <XMR_ADDR>   Monero subaddress for community swarm payouts (or KAWAUSO_PAYOUT_XMR)\n\
       --tor <SOCKS5H_URL>   Tor proxy URL, e.g. socks5h://127.0.0.1:9050 (or TOR_SOCKS5_PROXY)\n\
       --bind <HOST:PORT>    Local listen address (default: 127.0.0.1:8081)\n\
       --no-tui              Disable live Tamagotchi TUI (emit JSON logs for systemd/headless)\n\
       --demo-tui            Preview the animated Kawauso Tamagotchi pet right in your terminal\n\
       -h, --help            Show this help message\n"
}
