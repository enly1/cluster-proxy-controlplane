use chrono::{DateTime, Utc};
use common::{FencingEpoch, GrantId};
use dashmap::DashMap;
use policy::{GlobalFailureMode, GlobalRateLimitSpec};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const MAX_SEEN_GRANTS_PER_SCOPE: usize = 1024;
const EMERGENCY_INIT_BIT: u64 = 1 << 63;
const EMERGENCY_VALUE_MASK: u64 = EMERGENCY_INIT_BIT - 1;

/// A leased global quota budget issued by the Raft leader for a `global_scope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaGrant {
    pub grant_id: GrantId,
    pub fencing_epoch: FencingEpoch,
    pub amount: u64,
    pub expires_at: DateTime<Utc>,
}

/// Decision returned by [`GlobalQuotaManager::check_and_consume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalDecision {
    Allowed,
    AllowedDegraded,
    DeniedExhausted,
    DeniedExpired,
}

impl GlobalDecision {
    /// Returns `true` if the request was allowed (normally or in degraded mode).
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed | Self::AllowedDegraded)
    }
}

/// Combined rate-limiting metrics snapshot across local and global stages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RateLimitMetrics {
    pub local_allowed: u64,
    pub local_denied: u64,
    pub global_allowed: u64,
    pub global_denied: u64,
    pub global_degraded_allowed: u64,
    pub lease_renewals: u64,
    pub stranded_grants: u64,
}

#[derive(Debug, Default)]
struct GrantMeta {
    initialized: bool,
    current_grant_id: Option<GrantId>,
    current_epoch: Option<FencingEpoch>,
    seen_set: HashSet<GrantId>,
    seen_order: VecDeque<GrantId>,
}

impl GrantMeta {
    fn record_grant(&mut self, grant_id: GrantId, epoch: FencingEpoch) {
        self.initialized = true;
        self.current_grant_id = Some(grant_id);
        self.current_epoch = Some(epoch);
        if self.seen_set.insert(grant_id) {
            self.seen_order.push_back(grant_id);
            if self.seen_order.len() > MAX_SEEN_GRANTS_PER_SCOPE {
                if let Some(oldest) = self.seen_order.pop_front() {
                    self.seen_set.remove(&oldest);
                }
            }
        }
    }
}

#[derive(Debug)]
struct ScopeQuotaState {
    has_grant: AtomicBool,
    remaining: AtomicU64,
    expires_at_ms: AtomicI64,
    /// Bit 63 = initialized flag; bits 0..63 = remaining emergency allowance.
    emergency_state: AtomicU64,
    meta: Mutex<GrantMeta>,
}

impl Default for ScopeQuotaState {
    fn default() -> Self {
        Self {
            has_grant: AtomicBool::new(false),
            remaining: AtomicU64::new(0),
            expires_at_ms: AtomicI64::new(i64::MIN),
            emergency_state: AtomicU64::new(0),
            meta: Mutex::new(GrantMeta::default()),
        }
    }
}

impl ScopeQuotaState {
    fn try_consume_emergency(&self, emergency_allowance: u64) -> bool {
        let cap = emergency_allowance.min(EMERGENCY_VALUE_MASK);
        self.emergency_state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                let current = if (state & EMERGENCY_INIT_BIT) == 0 {
                    cap
                } else {
                    state & EMERGENCY_VALUE_MASK
                };
                if current == 0 {
                    None
                } else {
                    Some(EMERGENCY_INIT_BIT | (current - 1))
                }
            })
            .is_ok()
    }
}

/// Manages leased `QuotaGrant` budgets per `global_scope` using lock-free `AtomicU64` fast paths.
pub struct GlobalQuotaManager {
    scopes: DashMap<String, Arc<ScopeQuotaState>>,
    global_allowed: AtomicU64,
    global_denied: AtomicU64,
    global_degraded_allowed: AtomicU64,
    lease_renewals: AtomicU64,
    stranded_grants: AtomicU64,
}

impl Default for GlobalQuotaManager {
    fn default() -> Self {
        Self::new()
    }
}

impl GlobalQuotaManager {
    pub fn new() -> Self {
        Self {
            scopes: DashMap::new(),
            global_allowed: AtomicU64::new(0),
            global_denied: AtomicU64::new(0),
            global_degraded_allowed: AtomicU64::new(0),
            lease_renewals: AtomicU64::new(0),
            stranded_grants: AtomicU64::new(0),
        }
    }

    fn get_or_create_scope(&self, scope: &str) -> Arc<ScopeQuotaState> {
        if let Some(existing) = self.scopes.get(scope) {
            return existing.clone();
        }
        self.scopes
            .entry(scope.to_string())
            .or_insert_with(|| Arc::new(ScopeQuotaState::default()))
            .clone()
    }

    /// Returns `true` if `scope` has no active grant, is expired, or has `remaining <= low_watermark`.
    pub fn needs_replenishment(&self, scope: &str, spec: &GlobalRateLimitSpec) -> bool {
        self.needs_replenishment_at(scope, spec, Utc::now())
    }

    /// Deterministic variant of [`Self::needs_replenishment`] using caller-supplied `now`.
    pub fn needs_replenishment_at(
        &self,
        scope: &str,
        spec: &GlobalRateLimitSpec,
        now: DateTime<Utc>,
    ) -> bool {
        let Some(state) = self.scopes.get(scope) else {
            return true;
        };
        if !state.has_grant.load(Ordering::Acquire) {
            return true;
        }
        let expires_at_ms = state.expires_at_ms.load(Ordering::Acquire);
        if now.timestamp_millis() >= expires_at_ms {
            return true;
        }
        state.remaining.load(Ordering::Acquire) <= spec.low_watermark
    }

    /// Applies a leased quota grant to `scope`, ignoring stale epochs and duplicate `grant_id`s.
    ///
    /// Returns `true` if the grant was accepted and applied, or `false` if rejected as stale/duplicate.
    pub fn apply_grant(
        &self,
        scope: &str,
        grant_id: GrantId,
        epoch: FencingEpoch,
        amount: u64,
        expires_at: DateTime<Utc>,
    ) -> bool {
        let state = self.get_or_create_scope(scope);
        let mut meta = state.meta.lock().unwrap_or_else(|e| e.into_inner());

        if meta.initialized {
            if let Some(current_epoch) = meta.current_epoch {
                if epoch < current_epoch {
                    return false;
                }
            }
            if meta.seen_set.contains(&grant_id) {
                return false;
            }
        }

        // If the previous grant already expired with unconsumed tokens, count it as stranded.
        if state.has_grant.load(Ordering::Acquire) {
            let prev_exp = state.expires_at_ms.load(Ordering::Acquire);
            if Utc::now().timestamp_millis() >= prev_exp
                && state.remaining.swap(0, Ordering::AcqRel) > 0
            {
                self.stranded_grants.fetch_add(1, Ordering::Relaxed);
            }
        }

        state
            .expires_at_ms
            .store(expires_at.timestamp_millis(), Ordering::Release);
        state.remaining.store(amount, Ordering::Release);
        state.emergency_state.store(0, Ordering::Release);
        state.has_grant.store(true, Ordering::Release);
        meta.record_grant(grant_id, epoch);

        self.lease_renewals.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Convenience wrapper accepting a [`QuotaGrant`].
    pub fn apply_quota_grant(&self, scope: &str, grant: QuotaGrant) -> bool {
        self.apply_grant(
            scope,
            grant.grant_id,
            grant.fencing_epoch,
            grant.amount,
            grant.expires_at,
        )
    }

    /// Checks and atomically consumes 1 unit of global quota for `scope` at `now`.
    pub fn check_and_consume(
        &self,
        scope: &str,
        spec: &GlobalRateLimitSpec,
        now: DateTime<Utc>,
    ) -> GlobalDecision {
        let state = self.get_or_create_scope(scope);
        let now_ms = now.timestamp_millis();

        let has_grant = state.has_grant.load(Ordering::Acquire);
        let expires_at_ms = state.expires_at_ms.load(Ordering::Acquire);

        if !has_grant || now_ms >= expires_at_ms {
            if has_grant && state.remaining.swap(0, Ordering::AcqRel) > 0 {
                self.stranded_grants.fetch_add(1, Ordering::Relaxed);
            }
            return self.handle_failure_mode(&state, spec, GlobalDecision::DeniedExpired);
        }

        let consumed = state
            .remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur > 0 {
                    Some(cur - 1)
                } else {
                    None
                }
            });

        if consumed.is_ok() {
            self.global_allowed.fetch_add(1, Ordering::Relaxed);
            GlobalDecision::Allowed
        } else {
            self.handle_failure_mode(&state, spec, GlobalDecision::DeniedExhausted)
        }
    }

    fn handle_failure_mode(
        &self,
        state: &ScopeQuotaState,
        spec: &GlobalRateLimitSpec,
        closed_decision: GlobalDecision,
    ) -> GlobalDecision {
        match spec.failure_mode {
            GlobalFailureMode::FailClosed => {
                self.global_denied.fetch_add(1, Ordering::Relaxed);
                closed_decision
            }
            GlobalFailureMode::FailOpenBounded {
                emergency_allowance,
            } => {
                if state.try_consume_emergency(emergency_allowance) {
                    self.global_degraded_allowed.fetch_add(1, Ordering::Relaxed);
                    GlobalDecision::AllowedDegraded
                } else {
                    self.global_denied.fetch_add(1, Ordering::Relaxed);
                    GlobalDecision::DeniedExhausted
                }
            }
        }
    }

    /// Returns the remaining leased quota for `scope` (0 if uninitialized).
    pub fn remaining(&self, scope: &str) -> u64 {
        self.scopes
            .get(scope)
            .map(|s| s.remaining.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// Returns the current fencing epoch for `scope`, if any grant has been applied.
    pub fn current_epoch(&self, scope: &str) -> Option<FencingEpoch> {
        let state = self.scopes.get(scope)?;
        let meta = state.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.current_epoch
    }

    /// Returns the current grant ID for `scope`, if any grant has been applied.
    pub fn current_grant_id(&self, scope: &str) -> Option<GrantId> {
        let state = self.scopes.get(scope)?;
        let meta = state.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.current_grant_id
    }

    /// Returns a snapshot of global quota metrics (local fields are zeroed).
    pub fn metrics(&self) -> RateLimitMetrics {
        RateLimitMetrics {
            local_allowed: 0,
            local_denied: 0,
            global_allowed: self.global_allowed.load(Ordering::Relaxed),
            global_denied: self.global_denied.load(Ordering::Relaxed),
            global_degraded_allowed: self.global_degraded_allowed.load(Ordering::Relaxed),
            lease_renewals: self.lease_renewals.load(Ordering::Relaxed),
            stranded_grants: self.stranded_grants.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn make_spec(low_watermark: u64, failure_mode: GlobalFailureMode) -> GlobalRateLimitSpec {
        GlobalRateLimitSpec {
            requests_per_sec: 100,
            lease_size: 10,
            lease_ttl_secs: 30,
            low_watermark,
            failure_mode,
        }
    }

    #[test]
    fn atomic_consumption_and_low_watermark_replenishment() {
        let mgr = GlobalQuotaManager::new();
        let spec = make_spec(2, GlobalFailureMode::FailClosed);
        let now = Utc::now();

        // Before any grant, replenishment is needed.
        assert!(mgr.needs_replenishment_at("global-api", &spec, now));

        let g1 = GrantId::new();
        assert!(mgr.apply_grant(
            "global-api",
            g1,
            FencingEpoch(1),
            5,
            now + Duration::seconds(30)
        ));
        assert!(!mgr.needs_replenishment_at("global-api", &spec, now));

        // Consume 3 tokens -> remaining = 2 (== low_watermark) -> triggers replenishment.
        assert_eq!(
            mgr.check_and_consume("global-api", &spec, now),
            GlobalDecision::Allowed
        );
        assert_eq!(
            mgr.check_and_consume("global-api", &spec, now),
            GlobalDecision::Allowed
        );
        assert!(!mgr.needs_replenishment_at("global-api", &spec, now));

        assert_eq!(
            mgr.check_and_consume("global-api", &spec, now),
            GlobalDecision::Allowed
        );
        assert_eq!(mgr.remaining("global-api"), 2);
        assert!(mgr.needs_replenishment_at("global-api", &spec, now));

        // Expired grant also triggers replenishment.
        assert!(mgr.needs_replenishment_at("global-api", &spec, now + Duration::seconds(31)));
    }

    #[test]
    fn stale_epoch_and_duplicate_grant_rejection() {
        let mgr = GlobalQuotaManager::new();
        let now = Utc::now();
        let exp = now + Duration::seconds(30);

        let g1 = GrantId::new();
        let g2 = GrantId::new();
        let g3 = GrantId::new();

        assert!(mgr.apply_grant("scope", g1, FencingEpoch(5), 100, exp));
        assert_eq!(mgr.remaining("scope"), 100);
        assert_eq!(mgr.current_epoch("scope"), Some(FencingEpoch(5)));

        // Duplicate grant_id with same or higher epoch must be rejected.
        assert!(!mgr.apply_grant("scope", g1, FencingEpoch(5), 500, exp));
        assert!(!mgr.apply_grant("scope", g1, FencingEpoch(6), 500, exp));
        assert_eq!(mgr.remaining("scope"), 100);

        // Stale epoch must be rejected even with a new grant_id.
        assert!(!mgr.apply_grant("scope", g2, FencingEpoch(4), 500, exp));
        assert_eq!(mgr.remaining("scope"), 100);
        assert_eq!(mgr.current_grant_id("scope"), Some(g1));

        // Higher epoch with new grant_id is accepted.
        assert!(mgr.apply_grant("scope", g3, FencingEpoch(6), 250, exp));
        assert_eq!(mgr.remaining("scope"), 250);
        assert_eq!(mgr.current_epoch("scope"), Some(FencingEpoch(6)));
        assert_eq!(mgr.metrics().lease_renewals, 2);
    }

    #[test]
    fn fail_closed_on_exhaustion_and_expiry() {
        let mgr = GlobalQuotaManager::new();
        let spec = make_spec(1, GlobalFailureMode::FailClosed);
        let now = Utc::now();

        // No grant yet -> DeniedExpired.
        assert_eq!(
            mgr.check_and_consume("closed", &spec, now),
            GlobalDecision::DeniedExpired
        );

        // Grant with 1 token.
        assert!(mgr.apply_grant(
            "closed",
            GrantId::new(),
            FencingEpoch(1),
            1,
            now + Duration::seconds(10)
        ));
        assert_eq!(
            mgr.check_and_consume("closed", &spec, now),
            GlobalDecision::Allowed
        );
        // Exhausted -> DeniedExhausted.
        assert_eq!(
            mgr.check_and_consume("closed", &spec, now),
            GlobalDecision::DeniedExhausted
        );

        // New grant with 5 tokens that expires -> DeniedExpired + stranded_grants incremented.
        assert!(mgr.apply_grant(
            "closed",
            GrantId::new(),
            FencingEpoch(2),
            5,
            now + Duration::seconds(10)
        ));
        assert_eq!(
            mgr.check_and_consume("closed", &spec, now + Duration::seconds(11)),
            GlobalDecision::DeniedExpired
        );
        let m = mgr.metrics();
        assert_eq!(m.global_allowed, 1);
        assert_eq!(m.global_denied, 3);
        assert_eq!(m.stranded_grants, 1);
    }

    #[test]
    fn fail_open_bounded_on_exhaustion_and_expiry() {
        let mgr = GlobalQuotaManager::new();
        let spec = make_spec(
            1,
            GlobalFailureMode::FailOpenBounded {
                emergency_allowance: 2,
            },
        );
        let now = Utc::now();

        assert!(mgr.apply_grant(
            "open",
            GrantId::new(),
            FencingEpoch(1),
            1,
            now + Duration::seconds(10)
        ));

        // 1 normal allowed
        assert_eq!(
            mgr.check_and_consume("open", &spec, now),
            GlobalDecision::Allowed
        );
        // Exhausted: 2 degraded allowed, then DeniedExhausted.
        assert_eq!(
            mgr.check_and_consume("open", &spec, now),
            GlobalDecision::AllowedDegraded
        );
        assert_eq!(
            mgr.check_and_consume("open", &spec, now),
            GlobalDecision::AllowedDegraded
        );
        assert_eq!(
            mgr.check_and_consume("open", &spec, now),
            GlobalDecision::DeniedExhausted
        );

        // Renewing grant resets emergency allowance for future outages/expiries.
        assert!(mgr.apply_grant(
            "open",
            GrantId::new(),
            FencingEpoch(2),
            3,
            now + Duration::seconds(20)
        ));
        // Expire immediately -> 2 degraded allowed, then DeniedExhausted.
        let after_exp = now + Duration::seconds(25);
        assert_eq!(
            mgr.check_and_consume("open", &spec, after_exp),
            GlobalDecision::AllowedDegraded
        );
        assert_eq!(
            mgr.check_and_consume("open", &spec, after_exp),
            GlobalDecision::AllowedDegraded
        );
        assert_eq!(
            mgr.check_and_consume("open", &spec, after_exp),
            GlobalDecision::DeniedExhausted
        );

        let m = mgr.metrics();
        assert_eq!(m.global_allowed, 1);
        assert_eq!(m.global_degraded_allowed, 4);
        assert_eq!(m.global_denied, 2);
        assert_eq!(m.stranded_grants, 1);
    }
}
