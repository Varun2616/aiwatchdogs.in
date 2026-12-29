//! Thread-safe monotonic single-flight TTL read cache with protected core hot-route partitioning,
//! backed directly by the shared `crowdsourcecompute::cache::ReadCache` OS primitive.

use std::future::Future;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

pub const DEFAULT_TTL_SECONDS: f64 = 20.0;
pub const PUBLIC_SWR_FRESH_TTL: Duration = Duration::from_secs(20);
pub const PUBLIC_SWR_STALE_TTL: Duration = Duration::from_secs(120);
pub const DETAIL_SWR_FRESH_TTL: Duration = Duration::from_secs(30);
pub const DETAIL_SWR_STALE_TTL: Duration = Duration::from_secs(300);
pub const LIVE_SWR_FRESH_TTL: Duration = Duration::from_secs(15);
pub const LIVE_SWR_STALE_TTL: Duration = Duration::from_secs(120);
pub const SWARM_LIVE_SWR_FRESH_TTL: Duration = Duration::from_secs(5);
pub const SWARM_LIVE_SWR_STALE_TTL: Duration = Duration::from_secs(15);
const MAX_CACHE_TTL_SECONDS: f64 = 86_400.0;
const DEFAULT_MAX_ENTRIES: usize = 512;
const MIN_CORE_ENTRIES: usize = 128;

const PROTECTED_CORE_ROUTES: &[&str] = &[
    "/api/head",
    "/api/missions",
    "/api/missions/{slug}",
    "/api/missions/{slug}/matrix",
    "/api/live",
    "/api/swarm/live",
    "/api/graph",
    "/api/contributors",
    "/api/sponsors",
    "/api/reading/backlog",
    "/api/projects/sovereign-lies/summary",
    "/api/projects/auditing-government-exams/summary",
    "/api/projects/innocent-but-locked-up/summary",
    "/v1/head",
    "/v1/head/units",
    "/v1/projects",
    "/v1/projects/{slug}",
    "/v1/live",
    "/v1/leaderboard",
];

const PROTECTED_CORE_PREFIXES: &[&str] = &["head:", "missions:", "mission:"];

/// Public aggregate routes decoupled from global `write_generation` invalidation (`W3-AWD-C03`)
/// so active swarm writes do not wipe 100% of hot read caches on every claim/submit/heartbeat.
const TTL_ONLY_ROUTES: &[&str] = &[
    "/api/head",
    "/api/missions",
    "/api/missions/{slug}",
    "/api/missions/{slug}/matrix",
    "/api/missions/:slug/leaderboard",
    "/api/contributors",
    "/api/live",
    "/api/swarm/live",
    "/api/projects/sovereign-lies/summary",
    "/api/projects/auditing-government-exams/summary",
    "/api/projects/innocent-but-locked-up/summary",
    "/v1/head",
    "/v1/head/units",
    "/v1/projects",
    "/v1/projects/{slug}",
    "/v1/leaderboard",
    "/v1/leaderboard/project",
];

#[cfg(test)]
fn is_protected_route(route: &str) -> bool {
    PROTECTED_CORE_ROUTES.contains(&route)
        || PROTECTED_CORE_PREFIXES.iter().any(|p| route.starts_with(p))
}

pub fn read_cache_ttl_from_env() -> Duration {
    let raw = std::env::var("AIWATCHDOGS_READ_CACHE_TTL").unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Duration::from_secs_f64(DEFAULT_TTL_SECONDS);
    }
    match trimmed.parse::<f64>() {
        Ok(secs) if secs.is_finite() && secs >= 0.0 => {
            Duration::from_secs_f64(secs.min(MAX_CACHE_TTL_SECONDS))
        }
        _ => Duration::from_secs_f64(DEFAULT_TTL_SECONDS),
    }
}

/// Async single-flight TTL / stale-while-revalidate read cache keyed by `(route, params)`.
#[derive(Clone)]
pub struct ReadCache {
    inner: crowdsourcecompute::cache::ReadCache,
    base_ttl: Duration,
}

impl ReadCache {
    pub fn new(generation: Arc<AtomicU64>, ttl: Option<Duration>) -> Self {
        Self::with_limits(
            generation,
            ttl,
            DEFAULT_MAX_ENTRIES,
            MIN_CORE_ENTRIES.max(DEFAULT_MAX_ENTRIES),
        )
    }

    pub fn with_limits(
        generation: Arc<AtomicU64>,
        ttl: Option<Duration>,
        max_entries: usize,
        max_core_entries: usize,
    ) -> Self {
        let resolved_ttl = ttl.unwrap_or_else(read_cache_ttl_from_env);
        Self {
            inner: crowdsourcecompute::cache::ReadCache::with_config(
                generation,
                Some(resolved_ttl),
                max_entries,
                max_core_entries,
                PROTECTED_CORE_ROUTES,
                PROTECTED_CORE_PREFIXES,
            )
            .with_ttl_only_routes(TTL_ONLY_ROUTES, &[]),
            base_ttl: resolved_ttl,
        }
    }

    pub fn is_protected_route(&self, route: &str) -> bool {
        self.inner.is_protected_route(route)
    }

    pub fn is_ttl_only_route(&self, route: &str) -> bool {
        self.inner.is_ttl_only_route(route)
    }

    pub async fn get_or_compute<F, Fut, E>(
        &self,
        route: &str,
        params: &str,
        compute: F,
    ) -> Result<serde_json::Value, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<serde_json::Value, E>>,
    {
        self.inner.get_or_compute(route, params, compute).await
    }

    /// Route-scoped pure-TTL lookup decoupled from global `write_generation` invalidation.
    pub async fn get_or_compute_ttl<F, Fut, E>(
        &self,
        route: &str,
        params: &str,
        ttl: Duration,
        compute: F,
    ) -> Result<serde_json::Value, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<serde_json::Value, E>>,
    {
        if self.base_ttl.is_zero() || ttl.is_zero() {
            return compute().await;
        }
        self.inner
            .get_or_compute_ttl(route, params, ttl, compute)
            .await
    }

    /// Stale-while-revalidate lookup backed by `crowdsourcecompute::cache::ReadCache::get_or_compute_swr`.
    /// Serves fresh hits immediately, returns stale hits in <1ms while triggering a single-flight
    /// background refresh, and coalesces concurrent cold misses.
    pub async fn get_or_compute_swr<F, Fut, E>(
        &self,
        route: &str,
        params: &str,
        fresh_ttl: Duration,
        stale_ttl: Duration,
        compute: F,
    ) -> Result<serde_json::Value, E>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<serde_json::Value, E>> + Send + 'static,
        E: Send + 'static,
    {
        if self.base_ttl.is_zero() || (fresh_ttl.is_zero() && stale_ttl.is_zero()) {
            return compute().await;
        }
        self.inner
            .get_or_compute_swr(route, params, fresh_ttl, stale_ttl, compute)
            .await
    }

    /// Invalidate a single `(route, params)` cache entry without touching unrelated routes.
    pub fn invalidate(&self, route: &str, params: &str) {
        self.inner.invalidate(route, params);
    }

    /// Invalidate all cached entries for a given `route` without wiping unrelated routes.
    pub fn invalidate_route(&self, route: &str) {
        self.inner.invalidate_route(route);
    }

    pub fn clear(&self) {
        self.inner.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn core_partition_protected_from_dynamic_query_flood() {
        let gen = Arc::new(AtomicU64::new(1));
        let cache = ReadCache::with_limits(Arc::clone(&gen), Some(Duration::from_secs(30)), 4, 4);

        let v = cache
            .get_or_compute("/api/head", "", || async { Ok::<_, ()>(json!({"ok": 1})) })
            .await
            .expect("head");
        assert_eq!(v, json!({"ok": 1}));
        let sp = cache
            .get_or_compute("/api/sponsors", "", || async {
                Ok::<_, ()>(json!({"sp": 1}))
            })
            .await
            .expect("sponsors");
        assert_eq!(sp, json!({"sp": 1}));

        // Flood dynamic partition well past capacity
        for i in 0..20 {
            let _ = cache
                .get_or_compute("/api/findings", &format!("q={i}"), || async move {
                    Ok::<_, ()>(json!({"i": i}))
                })
                .await;
        }

        // Core routes MUST still be cached without recomputation!
        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&calls);
        let hit = cache
            .get_or_compute("/api/head", "", || async move {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"ok": 2}))
            })
            .await
            .expect("cached head");
        assert_eq!(hit, json!({"ok": 1}));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // W3-AWD-C03: Generation advance MUST NOT wipe TTL-only aggregate route `/api/head`,
        // while generation-checked core route `/api/sponsors` DOES recompute on gen bump.
        gen.store(2, Ordering::SeqCst);
        let c3 = Arc::clone(&calls);
        let still_warm = cache
            .get_or_compute("/api/head", "", || async move {
                c3.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"ok": 2}))
            })
            .await
            .expect("ttl-only head stays warm");
        assert_eq!(still_warm, json!({"ok": 1}));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let c4 = Arc::clone(&calls);
        let fresh_sp = cache
            .get_or_compute("/api/sponsors", "", || async move {
                c4.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"sp": 2}))
            })
            .await
            .expect("fresh sponsors");
        assert_eq!(fresh_sp, json!({"sp": 2}));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Stale generation rollback must NEVER wipe gen-2 entries!
        gen.store(1, Ordering::SeqCst);
        let (last_gen, core_len, _) = cache.inner.stats();
        assert_eq!(last_gen, Some(2));
        assert_eq!(core_len, 2);
    }

    #[tokio::test]
    async fn w3_c03_swr_ttl_only_invalidate_and_protected_routes() {
        // HUB-03: /api/missions/:slug/leaderboard is parameterized by slug/window and must NOT occupy PROTECTED_CORE_ROUTES.
        assert!(!is_protected_route("/api/missions/:slug/leaderboard"));
        assert!(is_protected_route("/api/missions/{slug}/matrix"));
        assert!(is_protected_route("/v1/head"));
        assert!(is_protected_route("/v1/head/units"));

        let gen = Arc::new(AtomicU64::new(1));
        let cache = ReadCache::new(Arc::clone(&gen), Some(Duration::from_secs(20)));
        assert!(cache.is_ttl_only_route("/api/head"));
        assert!(cache.is_ttl_only_route("/api/missions/{slug}/matrix"));
        assert!(cache.is_ttl_only_route("/api/missions/:slug/leaderboard"));
        assert!(cache.is_ttl_only_route("/api/swarm/live"));
        assert!(cache.is_ttl_only_route("/v1/leaderboard/project"));
        assert!(!cache.is_ttl_only_route("/api/findings"));

        // SWR serves stale immediately once fresh_ttl expires and refreshes in the background.
        let counter = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&counter);
        let v1 = cache
            .get_or_compute_swr(
                "/api/head",
                "swr-test",
                Duration::from_millis(30),
                Duration::from_secs(5),
                move || async move {
                    let n = c1.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok::<_, ()>(json!({"v": n}))
                },
            )
            .await
            .expect("cold swr");
        assert_eq!(v1, json!({"v": 1}));

        tokio::time::sleep(Duration::from_millis(50)).await;
        let c2 = Arc::clone(&counter);
        let stale = cache
            .get_or_compute_swr(
                "/api/head",
                "swr-test",
                Duration::from_millis(30),
                Duration::from_secs(5),
                move || async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let n = c2.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok::<_, ()>(json!({"v": n}))
                },
            )
            .await
            .expect("stale hit");
        assert_eq!(stale, json!({"v": 1}), "SWR must return stale immediately");

        tokio::time::sleep(Duration::from_millis(60)).await;
        let c3 = Arc::clone(&counter);
        let refreshed = cache
            .get_or_compute_swr(
                "/api/head",
                "swr-test",
                Duration::from_secs(5),
                Duration::from_secs(5),
                move || async move {
                    let n = c3.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok::<_, ()>(json!({"v": n}))
                },
            )
            .await
            .expect("refreshed hit");
        assert_eq!(refreshed, json!({"v": 2}));
        assert_eq!(counter.load(Ordering::SeqCst), 2);

        // Scoped `invalidate` removes only the targeted entry.
        cache.invalidate("/api/head", "swr-test");
        let c4 = Arc::clone(&counter);
        let after_inv = cache
            .get_or_compute_ttl(
                "/api/head",
                "swr-test",
                Duration::from_secs(10),
                move || async move {
                    let n = c4.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok::<_, ()>(json!({"v": n}))
                },
            )
            .await
            .expect("after invalidate");
        assert_eq!(after_inv, json!({"v": 3}));
    }

    #[tokio::test]
    async fn single_flight_deduplicates_concurrent_callers() {
        let gen = Arc::new(AtomicU64::new(1));
        let cache = ReadCache::new(gen, Some(Duration::from_secs(30)));
        let compute_count = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = cache.clone();
            let cc = Arc::clone(&compute_count);
            handles.push(tokio::spawn(async move {
                c.get_or_compute("/api/missions", "", || async move {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok::<_, ()>(json!({"computed": n}))
                })
                .await
            }));
        }
        for h in handles {
            let res = h.await.expect("join").expect("ok");
            assert_eq!(res, json!({"computed": 1}));
        }
        assert_eq!(compute_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn hc04_hc21_llms_txt_flood_cannot_evict_core_and_prune_clears_stale() {
        assert!(!is_protected_route("/llms.txt"));
        assert!(!is_protected_route("/index.md"));
        assert!(!is_protected_route("/projects.md"));
        assert!(is_protected_route("/api/head"));
        assert!(is_protected_route("/api/missions"));

        let gen = Arc::new(AtomicU64::new(1));
        let cache = ReadCache::with_limits(Arc::clone(&gen), Some(Duration::from_secs(30)), 4, 4);
        let _ = cache
            .get_or_compute("/api/head", "", || async { Ok::<_, ()>(json!({"v": 1})) })
            .await;
        for i in 0..20 {
            let _ = cache
                .get_or_compute(
                    "/llms.txt",
                    &format!("https://origin-{i}.test"),
                    || async move { Ok::<_, ()>(json!(format!("doc-{i}"))) },
                )
                .await;
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&calls);
        let v = cache
            .get_or_compute("/api/head", "", || async move {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"v": 2}))
            })
            .await
            .expect("cached head");
        assert_eq!(v, json!({"v": 1}));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn audit_f05_v1_head_units_and_base_leaderboard_are_protected_core_routes() {
        assert!(is_protected_route("/v1/head/units"));
        assert!(is_protected_route("/v1/leaderboard"));
        assert!(!is_protected_route("/v1/leaderboard/project"));
        assert!(!is_protected_route("/api/missions/{slug}/page"));

        let gen = Arc::new(AtomicU64::new(1));
        let cache = ReadCache::with_limits(Arc::clone(&gen), Some(Duration::from_secs(30)), 4, 8);
        let _ = cache
            .get_or_compute("/v1/head/units", "", || async {
                Ok::<_, ()>(json!({"open_c": 7}))
            })
            .await;
        let _ = cache
            .get_or_compute("/v1/leaderboard", "all", || async {
                Ok::<_, ()>(json!({"contributors": []}))
            })
            .await;
        for i in 0..20 {
            let _ = cache
                .get_or_compute(
                    "/v1/leaderboard/project",
                    &format!("all:p-{i}"),
                    || async move { Ok::<_, ()>(json!({"i": i})) },
                )
                .await;
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&calls);
        let hu = cache
            .get_or_compute("/v1/head/units", "", || async move {
                c1.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"open_c": 99}))
            })
            .await
            .expect("cached head units");
        assert_eq!(hu, json!({"open_c": 7}));
        let c2 = Arc::clone(&calls);
        let lb = cache
            .get_or_compute("/v1/leaderboard", "all", || async move {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"contributors": ["miss"]}))
            })
            .await
            .expect("cached leaderboard");
        assert_eq!(lb, json!({"contributors": []}));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn hub03_leaderboard_flood_cannot_evict_core_and_hub27_matrix_is_ttl_only() {
        let gen = Arc::new(AtomicU64::new(1));
        let cache = ReadCache::with_limits(Arc::clone(&gen), Some(Duration::from_secs(30)), 4, 4);

        let _ = cache
            .get_or_compute("/api/head", "", || async { Ok::<_, ()>(json!({"h": 1})) })
            .await
            .unwrap();
        let _ = cache
            .get_or_compute("/api/missions/{slug}/matrix", "gov-in", || async {
                Ok::<_, ()>(json!({"m": 1}))
            })
            .await
            .unwrap();

        // Flood /api/missions/:slug/leaderboard well past core capacity.
        for i in 0..32 {
            let _ = cache
                .get_or_compute(
                    "/api/missions/:slug/leaderboard",
                    &format!("proj-{i}:all"),
                    || async move { Ok::<_, ()>(json!({"i": i})) },
                )
                .await;
        }

        // HUB-03: /api/head MUST remain warm in protected core partition.
        let calls = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&calls);
        let h = cache
            .get_or_compute("/api/head", "", || async move {
                c1.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"h": 2}))
            })
            .await
            .unwrap();
        assert_eq!(h, json!({"h": 1}));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // HUB-27: unrelated write_generation bump MUST NOT wipe TTL-only /api/missions/{slug}/matrix.
        gen.store(99, Ordering::SeqCst);
        let c2 = Arc::clone(&calls);
        let m = cache
            .get_or_compute("/api/missions/{slug}/matrix", "gov-in", || async move {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"m": 2}))
            })
            .await
            .unwrap();
        assert_eq!(m, json!({"m": 1}));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
