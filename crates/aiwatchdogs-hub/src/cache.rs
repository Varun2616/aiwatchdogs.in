//! Thread-safe monotonic single-flight TTL read cache with protected core hot-route partitioning.

use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEFAULT_TTL_SECONDS: f64 = 5.0;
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
    "/api/reading/backlog",
];

const PROTECTED_CORE_PREFIXES: &[&str] = &["head:", "missions:", "mission:"];

fn is_protected_route(route: &str) -> bool {
    PROTECTED_CORE_ROUTES.contains(&route)
        || PROTECTED_CORE_PREFIXES.iter().any(|p| route.starts_with(p))
}

const MAX_CACHE_TTL_SECONDS: f64 = 86_400.0;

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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    generation: u64,
    route: String,
    params: String,
}

#[derive(Clone)]
struct CacheEntry<V> {
    expires_at: Instant,
    value: V,
}

struct LruPartition<V> {
    map: HashMap<CacheKey, CacheEntry<V>>,
    order: VecDeque<CacheKey>,
    cap: usize,
}

impl<V: Clone> LruPartition<V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn get_fresh(&mut self, key: &CacheKey, now: Instant) -> Option<V> {
        if let Some(entry) = self.map.get(key) {
            if entry.expires_at > now {
                let val = entry.value.clone();
                self.touch(key);
                return Some(val);
            }
            self.map.remove(key);
            self.order.retain(|k| k != key);
        }
        None
    }

    fn insert(
        &mut self,
        key: CacheKey,
        expires_at: Instant,
        value: V,
        generation: u64,
        now: Instant,
    ) {
        self.map
            .insert(key.clone(), CacheEntry { expires_at, value });
        self.touch(&key);
        if self.map.len() > self.cap {
            self.prune(generation, now);
        }
    }

    fn touch(&mut self, key: &CacheKey) {
        self.order.retain(|k| k != key);
        self.order.push_back(key.clone());
    }

    fn prune(&mut self, generation: u64, now: Instant) {
        let stale: Vec<CacheKey> = self
            .map
            .iter()
            .filter(|(k, v)| v.expires_at <= now || k.generation != generation)
            .map(|(k, _)| k.clone())
            .collect();
        if !stale.is_empty() {
            for k in &stale {
                self.map.remove(k);
            }
            self.order.retain(|item| self.map.contains_key(item));
        }
        while self.map.len() > self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    fn contains(&self, key: &CacheKey) -> bool {
        self.map.contains_key(key)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

struct KeyLockSlot {
    lock: Arc<tokio::sync::Mutex<()>>,
    waiters: usize,
}

struct CacheInner<V> {
    last_generation: Option<u64>,
    entries: LruPartition<V>,
    core_entries: LruPartition<V>,
    key_locks: HashMap<CacheKey, KeyLockSlot>,
}

impl<V: Clone> CacheInner<V> {
    fn advance_generation_locked(&mut self, gen: u64) {
        match self.last_generation {
            None => {
                self.last_generation = Some(gen);
            }
            Some(prev) if gen > prev => {
                self.entries.clear();
                self.core_entries.clear();
                self.key_locks
                    .retain(|_, slot| slot.waiters > 0 || slot.lock.try_lock().is_err());
                self.last_generation = Some(gen);
            }
            Some(_) => {
                // Never roll generation backward or wipe fresher entries.
            }
        }
    }

    fn prune_all(&mut self, gen: u64, now: Instant) {
        self.entries.prune(gen, now);
        self.core_entries.prune(gen, now);
        self.key_locks.retain(|k, slot| {
            self.entries.contains(k)
                || self.core_entries.contains(k)
                || slot.waiters > 0
                || slot.lock.try_lock().is_err()
        });
    }
}

struct WaiterGuard<V: Clone> {
    inner: Arc<Mutex<CacheInner<V>>>,
    key: CacheKey,
    total_cap: usize,
}

impl<V: Clone> Drop for WaiterGuard<V> {
    fn drop(&mut self) {
        let mut st = self.inner.lock();
        let mut should_remove = false;
        if let Some(slot) = st.key_locks.get_mut(&self.key) {
            slot.waiters = slot.waiters.saturating_sub(1);
            if slot.waiters == 0
                && slot.lock.try_lock().is_ok()
                && !st.entries.contains(&self.key)
                && !st.core_entries.contains(&self.key)
                && st.key_locks.len() > self.total_cap
            {
                should_remove = true;
            }
        }
        if should_remove {
            st.key_locks.remove(&self.key);
        }
    }
}

/// Async single-flight TTL read cache keyed by `(generation, route, params)`.
#[derive(Clone)]
pub struct ReadCache {
    generation: Arc<AtomicU64>,
    ttl: Duration,
    max_entries: usize,
    max_core_entries: usize,
    inner: Arc<Mutex<CacheInner<serde_json::Value>>>,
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
        let eff_max = max_entries.max(1);
        let eff_core = max_core_entries.max(1);
        Self {
            generation,
            ttl: ttl.unwrap_or_else(read_cache_ttl_from_env),
            max_entries: eff_max,
            max_core_entries: eff_core,
            inner: Arc::new(Mutex::new(CacheInner {
                last_generation: None,
                entries: LruPartition::new(eff_max),
                core_entries: LruPartition::new(eff_core),
                key_locks: HashMap::new(),
            })),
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
        if self.ttl.is_zero() {
            return compute().await;
        }

        let is_core = is_protected_route(route);
        let now = Instant::now();
        let (gen, key, key_lock_opt) = {
            let mut st = self.inner.lock();
            let gen = self.generation.load(Ordering::Acquire);
            st.advance_generation_locked(gen);
            if st.last_generation.is_some_and(|last| gen < last) {
                (
                    gen,
                    CacheKey {
                        generation: gen,
                        route: route.to_string(),
                        params: params.to_string(),
                    },
                    None,
                )
            } else {
                let key = CacheKey {
                    generation: gen,
                    route: route.to_string(),
                    params: params.to_string(),
                };
                let hit = if is_core {
                    st.core_entries.get_fresh(&key, now)
                } else {
                    st.entries.get_fresh(&key, now)
                };
                if let Some(val) = hit {
                    return Ok(val);
                }
                let slot = st
                    .key_locks
                    .entry(key.clone())
                    .or_insert_with(|| KeyLockSlot {
                        lock: Arc::new(tokio::sync::Mutex::new(())),
                        waiters: 0,
                    });
                slot.waiters += 1;
                let lk = Arc::clone(&slot.lock);
                if st.key_locks.len() > 2 * (self.max_entries + self.max_core_entries) {
                    st.prune_all(gen, now);
                }
                (gen, key, Some(lk))
            }
        };

        let Some(key_lock) = key_lock_opt else {
            return compute().await;
        };

        let _waiter_guard = WaiterGuard {
            inner: Arc::clone(&self.inner),
            key: key.clone(),
            total_cap: self.max_entries + self.max_core_entries,
        };

        let _flight_guard = key_lock.lock().await;

        // Re-check cache after acquiring single-flight lock
        {
            let mut st = self.inner.lock();
            let cur_gen = self.generation.load(Ordering::Acquire);
            st.advance_generation_locked(cur_gen);
            if cur_gen == gen && st.last_generation.is_none_or(|last| gen >= last) {
                let now_check = Instant::now();
                let hit = if is_core {
                    st.core_entries.get_fresh(&key, now_check)
                } else {
                    st.entries.get_fresh(&key, now_check)
                };
                if let Some(val) = hit {
                    return Ok(val);
                }
            }
        }

        let value = compute().await?;

        {
            let mut st = self.inner.lock();
            let cur_gen = self.generation.load(Ordering::Acquire);
            st.advance_generation_locked(cur_gen);
            if cur_gen == gen && st.last_generation.is_none_or(|last| gen >= last) {
                let now_store = Instant::now();
                let exp = now_store + self.ttl;
                if is_core {
                    st.core_entries
                        .insert(key, exp, value.clone(), cur_gen, now_store);
                } else {
                    st.entries
                        .insert(key, exp, value.clone(), cur_gen, now_store);
                }
            }
        }

        Ok(value)
    }

    pub fn clear(&self) {
        let mut st = self.inner.lock();
        st.entries.clear();
        st.core_entries.clear();
        st.key_locks
            .retain(|_, slot| slot.waiters > 0 || slot.lock.try_lock().is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;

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
        let st = cache.inner.lock();
        assert_eq!(st.last_generation, Some(2));
        assert_eq!(st.core_entries.len(), 1);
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
}
