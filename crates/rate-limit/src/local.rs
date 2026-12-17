use dashmap::DashMap;
use policy::LocalRateLimitSpec;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Micro-tokens per whole token for sub-millisecond refill precision.
const TOKEN_SCALE: u128 = 1_000_000;

/// Result of a local token-bucket rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed { remaining: u64 },
    Denied { retry_after_ms: u64 },
}

impl RateLimitDecision {
    /// Returns `true` if the request was allowed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// Aggregated counters for [`LocalRateLimiter`].
///
/// Never includes per-key or raw API key labels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LocalRateLimitMetrics {
    pub allowed: u64,
    pub denied: u64,
    pub evicted: u64,
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: u128,
    last_refill_ms: u64,
    last_seen_ms: u64,
}

impl TokenBucket {
    fn new(spec: &LocalRateLimitSpec, now_ms: u64) -> Self {
        let capacity = (spec.burst as u128).saturating_mul(TOKEN_SCALE);
        Self {
            tokens: capacity,
            last_refill_ms: now_ms,
            last_seen_ms: now_ms,
        }
    }

    fn refilled_tokens(&self, spec: &LocalRateLimitSpec, now_ms: u64) -> u128 {
        let capacity = (spec.burst as u128).saturating_mul(TOKEN_SCALE);
        if now_ms <= self.last_refill_ms {
            return self.tokens.min(capacity);
        }
        let elapsed_ms = (now_ms - self.last_refill_ms) as u128;
        let rate_per_ms = (spec.requests_per_sec as u128).saturating_mul(TOKEN_SCALE / 1_000);
        let added = elapsed_ms.saturating_mul(rate_per_ms);
        self.tokens.saturating_add(added).min(capacity)
    }

    fn refill(&mut self, spec: &LocalRateLimitSpec, now_ms: u64) {
        self.tokens = self.refilled_tokens(spec, now_ms);
        if now_ms > self.last_refill_ms {
            self.last_refill_ms = now_ms;
        }
    }

    fn is_idle_full(&self, spec: &LocalRateLimitSpec, now_ms: u64) -> bool {
        let capacity = (spec.burst as u128).saturating_mul(TOKEN_SCALE);
        capacity > 0 && self.refilled_tokens(spec, now_ms) >= capacity
    }

    fn try_consume(&mut self, spec: &LocalRateLimitSpec, now_ms: u64) -> RateLimitDecision {
        self.refill(spec, now_ms);
        self.last_seen_ms = self.last_seen_ms.max(now_ms);

        if self.tokens >= TOKEN_SCALE {
            self.tokens -= TOKEN_SCALE;
            let remaining = (self.tokens / TOKEN_SCALE) as u64;
            RateLimitDecision::Allowed { remaining }
        } else {
            let retry_after_ms = if spec.requests_per_sec == 0 {
                u64::MAX
            } else {
                let deficit = TOKEN_SCALE - self.tokens;
                let rate_per_ms = (spec.requests_per_sec as u128) * (TOKEN_SCALE / 1_000);
                deficit.div_ceil(rate_per_ms).max(1) as u64
            };
            RateLimitDecision::Denied { retry_after_ms }
        }
    }
}

/// Per-node in-memory token-bucket rate limiter keyed by `(scope_name, key_string)`.
pub struct LocalRateLimiter {
    buckets: DashMap<(String, String), TokenBucket>,
    scope_locks: DashMap<String, Arc<Mutex<()>>>,
    allowed: AtomicU64,
    denied: AtomicU64,
    evicted: AtomicU64,
}

impl Default for LocalRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
            scope_locks: DashMap::new(),
            allowed: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
        }
    }

    /// Checks and consumes 1 token for `(scope, key)` at `now_ms`.
    pub fn check_and_consume(
        &self,
        scope: &str,
        key: &str,
        spec: &LocalRateLimitSpec,
        now_ms: u64,
    ) -> RateLimitDecision {
        let composite_key = (scope.to_string(), key.to_string());

        // Fast path: existing bucket.
        if let Some(mut bucket) = self.buckets.get_mut(&composite_key) {
            let decision = bucket.try_consume(spec, now_ms);
            self.record_decision(decision);
            return decision;
        }

        if spec.max_entries == 0 {
            let decision = RateLimitDecision::Denied {
                retry_after_ms: fallback_retry_after_ms(spec),
            };
            self.record_decision(decision);
            return decision;
        }

        // Slow path: serialize new-key insertions per scope to enforce `max_entries` strictly.
        let lock = self
            .scope_locks
            .entry(scope.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

        // Double-check in case another thread inserted this key while we waited.
        if let Some(mut bucket) = self.buckets.get_mut(&composite_key) {
            let decision = bucket.try_consume(spec, now_ms);
            self.record_decision(decision);
            return decision;
        }

        let mut scope_count = 0usize;
        let mut oldest_idle: Option<((String, String), u64)> = None;

        for entry in self.buckets.iter() {
            if entry.key().0 == scope {
                scope_count += 1;
                if entry.value().is_idle_full(spec, now_ms) {
                    let seen = entry.value().last_seen_ms;
                    if oldest_idle.as_ref().is_none_or(|(_, t)| seen < *t) {
                        oldest_idle = Some((entry.key().clone(), seen));
                    }
                }
            }
        }

        if scope_count >= spec.max_entries {
            if let Some((victim_key, _)) = oldest_idle {
                if self.buckets.remove(&victim_key).is_some() {
                    self.evicted.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                // All buckets in this scope are actively throttled/depleted;
                // deny rather than evicting an active penalty.
                let decision = RateLimitDecision::Denied {
                    retry_after_ms: fallback_retry_after_ms(spec),
                };
                self.record_decision(decision);
                return decision;
            }
        }

        let mut bucket = TokenBucket::new(spec, now_ms);
        let decision = bucket.try_consume(spec, now_ms);
        self.buckets.insert(composite_key, bucket);
        self.record_decision(decision);
        decision
    }

    /// Returns the number of tracked buckets for `scope`.
    pub fn scope_len(&self, scope: &str) -> usize {
        self.buckets.iter().filter(|e| e.key().0 == scope).count()
    }

    /// Returns aggregated metrics (no raw keys).
    pub fn metrics(&self) -> LocalRateLimitMetrics {
        LocalRateLimitMetrics {
            allowed: self.allowed.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            evicted: self.evicted.load(Ordering::Relaxed),
        }
    }

    fn record_decision(&self, decision: RateLimitDecision) {
        match decision {
            RateLimitDecision::Allowed { .. } => {
                self.allowed.fetch_add(1, Ordering::Relaxed);
            }
            RateLimitDecision::Denied { .. } => {
                self.denied.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn fallback_retry_after_ms(spec: &LocalRateLimitSpec) -> u64 {
    if spec.requests_per_sec == 0 {
        u64::MAX
    } else {
        (1_000 / spec.requests_per_sec).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::RateLimitKeyBy;

    fn make_spec(rps: u64, burst: u64, max_entries: usize) -> LocalRateLimitSpec {
        LocalRateLimitSpec {
            requests_per_sec: rps,
            burst,
            key_by: RateLimitKeyBy::SourceIp,
            max_entries,
        }
    }

    #[test]
    fn token_bucket_burst_and_refill() {
        let limiter = LocalRateLimiter::new();
        let spec = make_spec(10, 3, 100); // 10 req/s => 1 token per 100ms, burst 3

        assert_eq!(
            limiter.check_and_consume("api", "10.0.0.1", &spec, 1_000),
            RateLimitDecision::Allowed { remaining: 2 }
        );
        assert_eq!(
            limiter.check_and_consume("api", "10.0.0.1", &spec, 1_000),
            RateLimitDecision::Allowed { remaining: 1 }
        );
        assert_eq!(
            limiter.check_and_consume("api", "10.0.0.1", &spec, 1_000),
            RateLimitDecision::Allowed { remaining: 0 }
        );

        // 4th request at t=1000ms must be denied with ~100ms retry-after.
        assert_eq!(
            limiter.check_and_consume("api", "10.0.0.1", &spec, 1_000),
            RateLimitDecision::Denied {
                retry_after_ms: 100
            }
        );

        // After 50ms, still only 0.5 tokens -> denied with 50ms retry-after.
        assert_eq!(
            limiter.check_and_consume("api", "10.0.0.1", &spec, 1_050),
            RateLimitDecision::Denied { retry_after_ms: 50 }
        );

        // After another 50ms (t=1100ms), 1 full token has refilled.
        assert_eq!(
            limiter.check_and_consume("api", "10.0.0.1", &spec, 1_100),
            RateLimitDecision::Allowed { remaining: 0 }
        );

        let metrics = limiter.metrics();
        assert_eq!(metrics.allowed, 4);
        assert_eq!(metrics.denied, 2);
        assert_eq!(metrics.evicted, 0);
    }

    #[test]
    fn bounded_cardinality_evicts_oldest_idle_without_resetting_active_throttles() {
        let limiter = LocalRateLimiter::new();
        // 10 req/s, burst 2 (full refill takes 200ms), max_entries = 2
        let spec = make_spec(10, 2, 2);

        // Key A exhausts its burst at t=1000 (actively throttled).
        assert!(limiter
            .check_and_consume("edge", "key-a", &spec, 1_000)
            .is_allowed());
        assert!(limiter
            .check_and_consume("edge", "key-a", &spec, 1_000)
            .is_allowed());
        assert!(!limiter
            .check_and_consume("edge", "key-a", &spec, 1_000)
            .is_allowed());

        // Key B exhausts its burst at t=1000 (actively throttled).
        assert!(limiter
            .check_and_consume("edge", "key-b", &spec, 1_000)
            .is_allowed());
        assert!(limiter
            .check_and_consume("edge", "key-b", &spec, 1_000)
            .is_allowed());

        // At t=1050, both key-a and key-b are still depleted (only 0.5 tokens refilled).
        // New key-c must be denied rather than evicting key-a or key-b.
        assert_eq!(
            limiter.check_and_consume("edge", "key-c", &spec, 1_050),
            RateLimitDecision::Denied {
                retry_after_ms: 100
            }
        );
        assert_eq!(limiter.scope_len("edge"), 2);
        assert_eq!(limiter.metrics().evicted, 0);

        // Verify key-a's active throttle was NOT reset (still denied at t=1050).
        assert!(!limiter
            .check_and_consume("edge", "key-a", &spec, 1_050)
            .is_allowed());

        // Now advance to t=1300 (300ms later -> both key-a and key-b have refilled to full burst=2).
        // Touch key-b at t=1300 so key-a is the oldest idle/full bucket.
        assert!(limiter
            .check_and_consume("edge", "key-b", &spec, 1_300)
            .is_allowed());
        // Wait until t=1400 so key-b is full again too, with key-a last_seen=1050 < key-b last_seen=1300.
        assert!(limiter
            .check_and_consume("edge", "key-c", &spec, 1_400)
            .is_allowed());
        assert_eq!(limiter.scope_len("edge"), 2);
        assert_eq!(limiter.metrics().evicted, 1);
    }
}
