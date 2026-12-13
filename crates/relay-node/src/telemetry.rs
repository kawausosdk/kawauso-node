//! Lock-free atomic runtime telemetry and Tamagotchi mood tracker for community swarm nodes.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Live animation mood for the Kawauso Tamagotchi node pet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PetMood { Chilling = 0, Routing = 1, Earned = 2, Syncing = 3, Attesting = 4, Alert = 5 }

impl PetMood {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Routing, 2 => Self::Earned, 3 => Self::Syncing,
            4 => Self::Attesting, 5 => Self::Alert, _ => Self::Chilling,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chilling => "chilling", Self::Routing => "routing", Self::Earned => "earned",
            Self::Syncing => "syncing", Self::Attesting => "attesting", Self::Alert => "alert",
        }
    }
}

/// Snapshot of live node earnings, task counts, and pet activity for TUI and `/healthz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub tasks_completed: u64,
    pub tasks_active: u64,
    pub tasks_rejected: u64,
    pub earned_piconero: u64,
    pub gossip_syncs: u64,
    pub attestations_served: u64,
    pub uptime_secs: u64,
    pub mood: PetMood,
}

#[derive(Debug)]
struct Inner {
    completed: AtomicU64,
    active: AtomicU64,
    rejected: AtomicU64,
    earned: AtomicU64,
    gossip: AtomicU64,
    attested: AtomicU64,
    mood: AtomicU8,
    last_event: AtomicU64,
    started_at: Instant,
}

/// Shared lock-free telemetry counters attached to [`crate::RelayNodeState`].
#[derive(Debug, Clone)]
pub struct NodeTelemetry(Arc<Inner>);

impl Default for NodeTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeTelemetry {
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(Inner {
            completed: AtomicU64::new(0),
            active: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            earned: AtomicU64::new(0),
            gossip: AtomicU64::new(0),
            attested: AtomicU64::new(0),
            mood: AtomicU8::new(0),
            last_event: AtomicU64::new(0),
            started_at: Instant::now(),
        }))
    }

    pub fn begin_task(&self) {
        self.0.active.fetch_add(1, Relaxed);
        self.set_mood(PetMood::Routing);
    }

    pub fn finish_task(&self, ok: bool, earned_piconero: u64) {
        let mut cur = self.0.active.load(Relaxed);
        while cur > 0 {
            match self.0.active.compare_exchange_weak(cur, cur - 1, Relaxed, Relaxed) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        if !ok {
            self.record_rejected();
            return;
        }
        self.0.completed.fetch_add(1, Relaxed);
        if earned_piconero > 0 {
            self.0.earned.fetch_add(earned_piconero, Relaxed);
            self.set_mood(PetMood::Earned);
        } else {
            self.set_mood(PetMood::Routing);
        }
    }

    pub fn record_rejected(&self) {
        self.0.rejected.fetch_add(1, Relaxed);
        self.set_mood(PetMood::Alert);
    }

    pub fn record_gossip(&self) {
        self.0.gossip.fetch_add(1, Relaxed);
        self.set_mood(PetMood::Syncing);
    }

    pub fn record_attestation(&self) {
        self.0.attested.fetch_add(1, Relaxed);
        self.set_mood(PetMood::Attesting);
    }

    fn set_mood(&self, m: PetMood) {
        self.0.mood.store(m as u8, Relaxed);
        self.0.last_event.store(now_unix(), Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> TelemetrySnapshot {
        let active = self.0.active.load(Relaxed);
        let raw = PetMood::from_u8(self.0.mood.load(Relaxed));
        let fresh = now_unix().saturating_sub(self.0.last_event.load(Relaxed)) <= 6;
        let mood = if active > 0 { PetMood::Routing } else if fresh { raw } else { PetMood::Chilling };
        TelemetrySnapshot {
            tasks_completed: self.0.completed.load(Relaxed),
            tasks_active: active,
            tasks_rejected: self.0.rejected.load(Relaxed),
            earned_piconero: self.0.earned.load(Relaxed),
            gossip_syncs: self.0.gossip.load(Relaxed),
            attestations_served: self.0.attested.load(Relaxed),
            uptime_secs: self.0.started_at.elapsed().as_secs(),
            mood,
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}
