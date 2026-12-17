# `rate-limit`

Two-stage rate limiting engine: fast local in-memory token buckets plus Raft-leased global quota budgets.

## Modules

- `local.rs`: `LocalRateLimiter` using `dashmap::DashMap<(String, String), TokenBucket>` with micro-token fixed-point refill precision. Enforces `max_entries` per scope by evicting the oldest idle/full bucket first and denying new keys when all tracked buckets are actively throttled (preventing eviction-based penalty resets). Never logs or stores raw API keys in metrics.
- `global.rs`: `GlobalQuotaManager` using lock-free `AtomicU64` / `AtomicI64` / `AtomicBool` fast paths for per-request quota checks, `needs_replenishment` low-watermark triggers, `apply_grant` with stale-epoch and duplicate-`GrantId` rejection, and `FailClosed` vs `FailOpenBounded` emergency allowance handling.
- `lib.rs`: Unified `RateLimiter` combining local (short-circuiting) and global stages, plus `RateLimitMetrics`.
- `error.rs`: `RateLimitError`.

## Testing

```bash
cargo test -p rate-limit
```
