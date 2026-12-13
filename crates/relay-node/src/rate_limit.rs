//! Lightweight RAM-only per-route token-bucket rate limiter (prevents CPU & memory `DoS`).

use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Rate-limited relay-node HTTP endpoint classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteBucket {
    Attestation,
    Task,
    Gossip,
    Chunk,
    Watch,
}

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last_refill: Instant::now(),
        }
    }

    fn try_take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = elapsed
            .mul_add(self.refill_per_sec, self.tokens)
            .min(self.capacity);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct Buckets {
    attestation: TokenBucket,
    task: TokenBucket,
    gossip: TokenBucket,
    chunk: TokenBucket,
    watch: TokenBucket,
}

/// Concurrent in-memory per-route rate limiter (never holds locks across `.await`).
#[derive(Debug, Clone)]
pub struct RelayRateLimiter {
    inner: Arc<Mutex<Buckets>>,
}

impl Default for RelayRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayRateLimiter {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Buckets {
                attestation: TokenBucket::new(10.0, 2.0),
                task: TokenBucket::new(60.0, 20.0),
                gossip: TokenBucket::new(20.0, 5.0),
                chunk: TokenBucket::new(30.0, 10.0),
                watch: TokenBucket::new(60.0, 20.0),
            })),
        }
    }

    /// Construct a limiter with custom burst/refill for `/v1/node/attestation` (useful in tests).
    #[must_use]
    pub fn with_attestation_limit(burst: f64, refill_per_sec: f64) -> Self {
        let limiter = Self::new();
        if let Ok(mut guard) = limiter.inner.lock() {
            guard.attestation = TokenBucket::new(burst.max(1.0), refill_per_sec.max(0.0));
        }
        limiter
    }

    /// Attempt to consume one token for `route`. Fails closed if the mutex is poisoned.
    pub fn try_take(&self, route: RouteBucket) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        match route {
            RouteBucket::Attestation => guard.attestation.try_take(),
            RouteBucket::Task => guard.task.try_take(),
            RouteBucket::Gossip => guard.gossip.try_take(),
            RouteBucket::Chunk => guard.chunk.try_take(),
            RouteBucket::Watch => guard.watch.try_take(),
        }
    }
}
