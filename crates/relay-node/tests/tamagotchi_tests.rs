//! Unit tests for the Kawauso Tamagotchi TUI, atomic node telemetry, and CLI options.

use relay_node::{
    NodeTelemetry, PetMood, TamagotchiViewConfig, format_uptime, format_usd_est,
    format_xmr_compact, parse_cli_args, render_tamagotchi_frame,
};

#[test]
fn telemetry_tracks_tasks_earnings_and_mood_transitions() {
    let tel = NodeTelemetry::new();
    let initial = tel.snapshot();
    assert_eq!(initial.mood, PetMood::Chilling);
    assert_eq!(initial.tasks_completed, 0);
    assert_eq!(initial.earned_piconero, 0);

    tel.begin_task();
    let active = tel.snapshot();
    assert_eq!(active.mood, PetMood::Routing);
    assert_eq!(active.tasks_active, 1);

    tel.finish_task(true, 125_000_000_000);
    let earned = tel.snapshot();
    assert_eq!(earned.mood, PetMood::Earned);
    assert_eq!(earned.tasks_active, 0);
    assert_eq!(earned.tasks_completed, 1);
    assert_eq!(earned.earned_piconero, 125_000_000_000);

    tel.record_gossip();
    assert_eq!(tel.snapshot().mood, PetMood::Syncing);
    assert_eq!(tel.snapshot().gossip_syncs, 1);

    tel.record_attestation();
    assert_eq!(tel.snapshot().mood, PetMood::Attesting);
    assert_eq!(tel.snapshot().attestations_served, 1);

    tel.record_rejected();
    assert_eq!(tel.snapshot().mood, PetMood::Alert);
    assert_eq!(tel.snapshot().tasks_rejected, 1);
}

#[test]
fn tamagotchi_renders_all_moods_earnings_and_masks_payout_address() {
    let cfg = TamagotchiViewConfig {
        bind_addr: "127.0.0.1:8081".to_owned(),
        tor_socks_port: 9050,
        sandbox_active: true,
        payout_xmr: Some("84a9b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3".to_owned()),
        xmr_usd_cents: 21_000,
    };
    let tel = NodeTelemetry::new();
    tel.begin_task();
    tel.finish_task(true, 500_000_000_000);
    let snap = tel.snapshot();

    let f0 = render_tamagotchi_frame(snap, 14, &cfg, 0);
    let f1 = render_tamagotchi_frame(snap, 14, &cfg, 1);
    assert_ne!(f0, f1, "consecutive ticks must animate otter frame");
    assert!(f0.contains("KAWAUSO NODE PET v1"));
    assert!(f0.contains("0.500000 XMR"));
    assert!(f0.contains("~$105.00"));
    assert!(f0.contains("14 peers"));
    assert!(f0.contains("84a9b1...d1e2f3"));
    assert!(!f0.contains("84a9b1c2d3e4f5a6b7c8"));
}

#[test]
fn formatting_and_cli_parsing_work_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(format_xmr_compact(1_234_567_000_000), "1.234567 XMR");
    assert_eq!(format_usd_est(1_000_000_000_000, 21_000), "~$210.00");
    assert_eq!(format_uptime(3661), "01h 01m 01s");

    let opts = parse_cli_args([
        "relay-node".to_owned(),
        "--payout".to_owned(),
        "84testaddr".to_owned(),
        "--tor".to_owned(),
        "socks5h://127.0.0.1:9050".to_owned(),
        "--bind".to_owned(),
        "127.0.0.1:9999".to_owned(),
        "--no-tui".to_owned(),
    ])?;
    assert_eq!(opts.payout_xmr.as_deref(), Some("84testaddr"));
    assert_eq!(opts.tor_proxy.as_deref(), Some("socks5h://127.0.0.1:9050"));
    assert_eq!(opts.bind_addr.as_deref(), Some("127.0.0.1:9999"));
    assert!(opts.no_tui);
    assert!(!opts.demo_tui);

    assert!(parse_cli_args(["relay-node".to_owned(), "--unknown".to_owned()]).is_err());
    Ok(())
}
