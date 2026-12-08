//! Thread-safe monotonic single-flight TTL read cache with protected core hot-route partitioning,
//! backed directly by the shared `crowdsourcecompute::cache::ReadCache` OS primitive.

use std::future::Future;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

pub const DEFAULT_TTL_SECONDS: f64 = 20.0;
const MAX_CACHE_TTL_SECONDS: f64 = 86_400.0;
const DEFAULT_MAX_ENTRIES: usize = 512;
const MIN_CORE_ENTRIES: usize = 128;

const PROTECTED_CORE_ROUTES: &[&str] = &[
    "/api/head",
    "/api/missions",
    "/api/missions/{slug}",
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

/// Async single-flight TTL read cache keyed by `(generation, route, params)`.
#[derive(Clone)]
pub struct ReadCache {
    inner: crowdsourcecompute::cache::ReadCache,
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
        let resolved_ttl = Some(ttl.unwrap_or_else(read_cache_ttl_from_env));
        Self {
            inner: crowdsourcecompute::cache::ReadCache::with_config(
                generation,
                resolved_ttl,
                max_entries,
                max_core_entries,
                PROTECTED_CORE_ROUTES,
                PROTECTED_CORE_PREFIXES,
            ),
        }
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

        // Flood dynamic partition well past capacity
        for i in 0..20 {
            let _ = cache
                .get_or_compute("/api/findings", &format!("q={i}"), || async move {
                    Ok::<_, ()>(json!({"i": i}))
                })
                .await;
        }

        // Core route MUST still be cached without recomputation!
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

        // Generation advance invalidates both partitions
        gen.store(2, Ordering::SeqCst);
        let c3 = Arc::clone(&calls);
        let fresh = cache
            .get_or_compute("/api/head", "", || async move {
                c3.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({"ok": 2}))
            })
            .await
            .expect("fresh head");
        assert_eq!(fresh, json!({"ok": 2}));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Stale generation rollback must NEVER wipe gen-2 entries!
        gen.store(1, Ordering::SeqCst);
        let (last_gen, core_len, _) = cache.inner.stats();
        assert_eq!(last_gen, Some(2));
        assert_eq!(core_len, 1);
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
}
