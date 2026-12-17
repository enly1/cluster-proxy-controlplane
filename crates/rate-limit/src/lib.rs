pub mod error;
pub mod global;
pub mod local;

pub use error::RateLimitError;
pub use global::{GlobalDecision, GlobalQuotaManager, QuotaGrant, RateLimitMetrics};
pub use local::{LocalRateLimitMetrics, LocalRateLimiter, RateLimitDecision};

use chrono::{DateTime, Utc};
use policy::{GlobalRateLimitSpec, LocalRateLimitSpec};

/// Combined decision from evaluating local and global rate-limit stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CombinedRateLimitDecision {
    Allowed {
        local: Option<RateLimitDecision>,
        global: Option<GlobalDecision>,
    },
    DeniedLocal(RateLimitDecision),
    DeniedGlobal(GlobalDecision),
}

impl CombinedRateLimitDecision {
    /// Returns `true` if the request passed both configured stages.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// Unified rate limiter combining per-node local token buckets and cluster-wide leased global quotas.
pub struct RateLimiter {
    local: LocalRateLimiter,
    global: GlobalQuotaManager,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            local: LocalRateLimiter::new(),
            global: GlobalQuotaManager::new(),
        }
    }

    pub fn local(&self) -> &LocalRateLimiter {
        &self.local
    }

    pub fn global(&self) -> &GlobalQuotaManager {
        &self.global
    }

    /// Evaluates the local stage (if configured) and then the global stage (if configured).
    ///
    /// If the local stage denies the request, the global stage is not consulted or consumed.
    pub fn check_request(
        &self,
        local_limit: Option<(&str, &str, &LocalRateLimitSpec)>,
        global_limit: Option<(&str, &GlobalRateLimitSpec)>,
        now: DateTime<Utc>,
    ) -> CombinedRateLimitDecision {
        let local_decision = if let Some((scope, key, spec)) = local_limit {
            let now_ms = now.timestamp_millis().max(0) as u64;
            let decision = self.local.check_and_consume(scope, key, spec, now_ms);
            if !decision.is_allowed() {
                return CombinedRateLimitDecision::DeniedLocal(decision);
            }
            Some(decision)
        } else {
            None
        };

        let global_decision = if let Some((scope, spec)) = global_limit {
            let decision = self.global.check_and_consume(scope, spec, now);
            if !decision.is_allowed() {
                return CombinedRateLimitDecision::DeniedGlobal(decision);
            }
            Some(decision)
        } else {
            None
        };

        CombinedRateLimitDecision::Allowed {
            local: local_decision,
            global: global_decision,
        }
    }

    /// Returns a combined metrics snapshot across local and global stages.
    pub fn metrics(&self) -> RateLimitMetrics {
        let local = self.local.metrics();
        let mut combined = self.global.metrics();
        combined.local_allowed = local.allowed;
        combined.local_denied = local.denied;
        combined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use common::{FencingEpoch, GrantId};
    use policy::{GlobalFailureMode, RateLimitKeyBy};

    #[test]
    fn unified_limiter_short_circuits_local_and_aggregates_metrics() {
        let limiter = RateLimiter::new();
        let local_spec = LocalRateLimitSpec {
            requests_per_sec: 10,
            burst: 1,
            key_by: RateLimitKeyBy::SourceIp,
            max_entries: 16,
        };
        let global_spec = GlobalRateLimitSpec {
            requests_per_sec: 100,
            lease_size: 10,
            lease_ttl_secs: 30,
            low_watermark: 2,
            failure_mode: GlobalFailureMode::FailClosed,
        };

        let now = Utc::now();
        limiter.global().apply_grant(
            "g-scope",
            GrantId::new(),
            FencingEpoch(1),
            5,
            now + Duration::seconds(30),
        );

        // 1st request: passes both local and global.
        let d1 = limiter.check_request(
            Some(("l-scope", "1.2.3.4", &local_spec)),
            Some(("g-scope", &global_spec)),
            now,
        );
        assert!(d1.is_allowed());
        assert_eq!(limiter.global().remaining("g-scope"), 4);

        // 2nd request at same timestamp: denied locally, so global remaining stays 4.
        let d2 = limiter.check_request(
            Some(("l-scope", "1.2.3.4", &local_spec)),
            Some(("g-scope", &global_spec)),
            now,
        );
        assert!(matches!(d2, CombinedRateLimitDecision::DeniedLocal(_)));
        assert_eq!(limiter.global().remaining("g-scope"), 4);

        let m = limiter.metrics();
        assert_eq!(m.local_allowed, 1);
        assert_eq!(m.local_denied, 1);
        assert_eq!(m.global_allowed, 1);
        assert_eq!(m.global_denied, 0);
        assert_eq!(m.lease_renewals, 1);
    }
}
