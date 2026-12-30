//! Durable database-backed Server-Sent Events (SSE) broker with Tokio broadcast fan-out,
//! server-initialized cursor, IPv6 `/64`-collapsed per-client caps, finite-JSON sanitization,
//! and single-snapshot paginated event replay.

use crate::db::{dumps_json, loads_json, utc_now_iso, Database, DbError, DbRead, DbTx, DbValue};
use axum::response::sse::Event;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, watch};
use tokio_stream::Stream;

use crowdsourcecompute::sse::GapTracker;
pub use crowdsourcecompute::sse::{sanitize_json_value, SseLimitError};

pub const DEFAULT_MAX_SUBSCRIBERS: usize = 100;
pub const DEFAULT_MAX_PER_CLIENT: usize = 2;
pub const DEFAULT_AUTH_MAX_PER_CLIENT: usize = 5;
pub const DEFAULT_RESERVED_AUTH_SLOTS_PCT: usize = 20;
pub const DEFAULT_MAX_OPENS_PER_MIN: usize = 12;
pub const DEFAULT_DB_POLL_SECONDS: f64 = 2.0;
pub const MAX_PUBLIC_LIMIT: usize = 500;
const MAX_FETCH_LIMIT: usize = MAX_PUBLIC_LIMIT + 1; // 501 internal lookahead
const MAX_REDACT_OVERFETCH_PAGES: usize = 25;
const MAX_SEEN_IDS: usize = 2000;
const DEFAULT_GAP_TTL_SECONDS: f64 = 20.0;
const MAX_GAP_TTL_SECONDS: u64 = 30;
const MAX_CONNECT_TRACKER_KEYS: usize = 4096;
const MAX_QUARANTINE_CACHE_ENTRIES: usize = 1024;
const SSE_SEND_TIMEOUT: Duration = Duration::from_secs(12);
const INTERNAL_SUPPRESSED_KEY: &str = "_sse_suppressed";

/// Return `true` when a live SSE envelope carries redaction or quarantine markers and MUST NOT
/// be broadcast to public subscribers (`VB2-AWD-H07`).
fn is_suppressed_live_envelope(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if obj.get(INTERNAL_SUPPRESSED_KEY).and_then(Value::as_bool) == Some(true)
        || obj.get("redacted").and_then(Value::as_bool) == Some(true)
        || obj.get("quarantined").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    for key in ["finding_status", "editorial_status"] {
        if obj
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("quarantined"))
        {
            return true;
        }
    }
    false
}

fn extract_envelope_finding_id(val: &Value) -> Option<String> {
    let obj = val.as_object()?;
    for key in ["finding_id", "target_finding_id"] {
        if let Some(fid) = obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(fid.to_string());
        }
    }
    None
}

static SAFE_EVENT_TYPE_RE: OnceLock<Regex> = OnceLock::new();

fn safe_event_type_re() -> &'static Regex {
    SAFE_EVENT_TYPE_RE.get_or_init(|| Regex::new(r"^[a-z0-9_.-]{1,64}$").expect("regex"))
}

pub fn sanitize_event_type(event_type: &str) -> String {
    let cleaned = event_type.trim().to_ascii_lowercase();
    if safe_event_type_re().is_match(&cleaned) {
        cleaned
    } else {
        "whisper".to_string()
    }
}

/// Collapse IPv6 client addresses to their `/64` prefix so an IPv6 `/64` holder cannot bypass
/// per-client SSE connection limits by rotating interface identifiers.
pub fn collapse_client_ip_for_sse(raw_ip: &str) -> String {
    crowdsourcecompute::net::collapse_client_ip_for_sse(raw_ip)
}

#[derive(Clone, Copy)]
enum QuarantineFlightState {
    Pending,
    Resolved(bool),
    Aborted,
}

#[derive(Default)]
struct QuarantineCacheState {
    generation: u64,
    entries: HashMap<String, bool>,
    in_flight: HashMap<(String, u64), Arc<watch::Sender<QuarantineFlightState>>>,
}

struct QuarantineFlightGuard {
    state: Arc<Mutex<BrokerState>>,
    key: (String, u64),
    tx: Arc<watch::Sender<QuarantineFlightState>>,
    completed: bool,
}

impl QuarantineFlightGuard {
    fn complete(mut self, quarantined: bool) {
        self.completed = true;
        {
            let mut st = self.state.lock();
            if st
                .quarantine_cache
                .in_flight
                .get(&self.key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.tx))
            {
                st.quarantine_cache.in_flight.remove(&self.key);
            }
        }
        let _ = self.tx.send(QuarantineFlightState::Resolved(quarantined));
    }
}

impl Drop for QuarantineFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut st = self.state.lock();
                if st
                    .quarantine_cache
                    .in_flight
                    .get(&self.key)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &self.tx))
                {
                    st.quarantine_cache.in_flight.remove(&self.key);
                }
            }
            let _ = self.tx.send(QuarantineFlightState::Aborted);
        }
    }
}

struct BrokerState {
    client_counts: HashMap<String, usize>,
    reserved_slots: usize,
    unauth_reserved_slots: usize,
    active_subscribers: usize,
    /// Server-initialized global cursor; client `since_id` NEVER mutates this!
    global_cursor_id: i64,
    cursor_initialized: bool,
    /// Debounced DB tail check shared across all subscribers on this broker instance.
    last_db_tail_check: Option<Instant>,
    last_db_tail_id: i64,
    /// Per-collapsed-IP connection open window `(window_start_sec, open_count, rejection_strikes)`.
    connect_windows: HashMap<String, (i64, usize, u32)>,
    /// Bounded generation-scoped quarantine cache + single-flight coalescer (`W3-AWD-H02`).
    quarantine_cache: QuarantineCacheState,
}

#[derive(Clone)]
pub struct SSEBroker {
    db: Database,
    tx: broadcast::Sender<Value>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    state: Arc<Mutex<BrokerState>>,
    db_tail_refresh_lock: Arc<tokio::sync::Mutex<()>>,
    quarantine_db_queries: Arc<AtomicU64>,
    max_subscribers: usize,
    reserved_auth_slots: usize,
    max_per_client: usize,
    auth_max_per_client: usize,
    max_opens_per_min: usize,
    gap_ttl: Duration,
    db_poll_interval: Duration,
    db_poll_enabled: bool,
    /// Last event id that is hidden together with old findings, and the time it was worked out for.
    hidden_log_floor: Arc<Mutex<Option<(String, i64)>>>,
}

/// RAII slot guard guaranteeing per-client and global SSE slot release even on abrupt disconnect.
pub struct SseSlotGuard {
    broker: SSEBroker,
    client_key: String,
    authenticated: bool,
    released: bool,
}

impl Drop for SseSlotGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.broker
                .release_client_slot(&self.client_key, self.authenticated);
        }
    }
}

fn compute_reserved_auth_slots(max_subscribers: usize) -> usize {
    if let Ok(raw) = std::env::var("AIWATCHDOGS_SSE_RESERVED_AUTH_SLOTS") {
        if let Ok(parsed) = raw.trim().parse::<usize>() {
            return parsed.min(max_subscribers.saturating_sub(1));
        }
    }
    if max_subscribers < 5 {
        return 0;
    }
    let pct_slots = (max_subscribers * DEFAULT_RESERVED_AUTH_SLOTS_PCT) / 100;
    pct_slots.max(1).min(max_subscribers.saturating_sub(1))
}

impl SSEBroker {
    pub fn new(db: Database) -> Self {
        let max_subscribers = std::env::var("AIWATCHDOGS_SSE_MAX_SUBSCRIBERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_MAX_SUBSCRIBERS)
            .max(1);
        let max_per_client = std::env::var("AIWATCHDOGS_SSE_MAX_PER_CLIENT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_MAX_PER_CLIENT)
            .max(1);
        let auth_max_per_client = std::env::var("AIWATCHDOGS_SSE_AUTH_MAX_PER_CLIENT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_AUTH_MAX_PER_CLIENT)
            .max(max_per_client);
        let max_opens_per_min = std::env::var("AIWATCHDOGS_SSE_MAX_OPENS_PER_MIN")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_MAX_OPENS_PER_MIN)
            .max(1);
        let explicit_poll_env = std::env::var("AIWATCHDOGS_SSE_DB_POLL_SECONDS")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite());
        let db_poll_secs = explicit_poll_env
            .unwrap_or(DEFAULT_DB_POLL_SECONDS)
            .clamp(0.25, 30.0);
        // In single-node VPS mode (`AIWATCHDOGS_SINGLE_NODE=1`), all DB mutations execute in-process
        // and publish directly to `self.tx`, so periodic DB tail polling is disabled unless the
        // operator explicitly sets `AIWATCHDOGS_SSE_DB_POLL_SECONDS`.
        let db_poll_enabled = !crate::is_single_node_mode() || explicit_poll_env.is_some();
        let mut broker = Self::with_limits(db, max_subscribers, max_per_client);
        broker.reserved_auth_slots = compute_reserved_auth_slots(max_subscribers);
        broker.auth_max_per_client = auth_max_per_client;
        broker.max_opens_per_min = max_opens_per_min;
        broker.db_poll_interval = Duration::from_secs_f64(db_poll_secs);
        broker.db_poll_enabled = db_poll_enabled;
        broker
    }

    pub fn with_limits(db: Database, max_subscribers: usize, max_per_client: usize) -> Self {
        let (tx, _rx) = broadcast::channel(512);
        let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
        let eff_max = max_subscribers.max(1);
        let eff_per = max_per_client.max(1);
        let reserved_auth_slots = if eff_max >= 5 {
            ((eff_max * DEFAULT_RESERVED_AUTH_SLOTS_PCT) / 100)
                .max(1)
                .min(eff_max.saturating_sub(1))
        } else {
            0
        };
        Self {
            db,
            tx,
            shutdown_tx,
            state: Arc::new(Mutex::new(BrokerState {
                client_counts: HashMap::new(),
                reserved_slots: 0,
                unauth_reserved_slots: 0,
                active_subscribers: 0,
                global_cursor_id: 0,
                cursor_initialized: false,
                last_db_tail_check: None,
                last_db_tail_id: 0,
                connect_windows: HashMap::new(),
                quarantine_cache: QuarantineCacheState::default(),
            })),
            db_tail_refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            quarantine_db_queries: Arc::new(AtomicU64::new(0)),
            max_subscribers: eff_max,
            reserved_auth_slots,
            max_per_client: eff_per,
            auth_max_per_client: eff_per.max(DEFAULT_AUTH_MAX_PER_CLIENT),
            max_opens_per_min: DEFAULT_MAX_OPENS_PER_MIN,
            gap_ttl: Duration::from_secs_f64(DEFAULT_GAP_TTL_SECONDS),
            db_poll_interval: Duration::from_secs_f64(DEFAULT_DB_POLL_SECONDS),
            db_poll_enabled: true,
            hidden_log_floor: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_db_poll_enabled(mut self, enabled: bool) -> Self {
        self.db_poll_enabled = enabled;
        self
    }

    pub fn is_db_poll_enabled(&self) -> bool {
        self.db_poll_enabled
    }

    /// Total DB quarantine lookups executed by the live-path coalescer (diagnostic / test hook).
    pub fn quarantine_db_query_count(&self) -> u64 {
        self.quarantine_db_queries.load(Ordering::Relaxed)
    }

    /// Signal all active SSE streams to emit a final `reconnect` frame and exit promptly so
    /// graceful server shutdown does not stall waiting for 300s stream deadlines (HC-15).
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    /// Override the DB tailing poll interval (primarily for fast deterministic testing).
    pub fn with_db_poll_interval(mut self, interval: Duration) -> Self {
        self.db_poll_interval = interval.max(Duration::from_millis(20));
        self
    }

    /// Override the open-gap expiry TTL (primarily for deterministic testing).
    pub fn with_gap_ttl(mut self, ttl: Duration) -> Self {
        self.gap_ttl = ttl.clamp(
            Duration::from_millis(20),
            Duration::from_secs(MAX_GAP_TTL_SECONDS),
        );
        self
    }

    pub fn subscriber_count(&self) -> usize {
        self.state.lock().active_subscribers
    }

    pub fn reserved_slot_count(&self) -> usize {
        self.state.lock().reserved_slots
    }

    pub fn global_cursor_id(&self) -> i64 {
        self.state.lock().global_cursor_id
    }

    /// Pre-authentication IP open-rate gate so fake Bearer token floods cannot hit the DB
    /// when an IP has already exhausted its connection-open budget.
    pub fn check_ip_open_rate(
        &self,
        raw_client_key: &str,
        has_credentials: bool,
    ) -> Result<(), SseLimitError> {
        if crate::is_rate_limit_disabled() {
            return Ok(());
        }
        let collapsed = collapse_client_ip_for_sse(raw_client_key);
        let now_sec = chrono::Utc::now().timestamp();
        let win_start = (now_sec / 60) * 60;
        let open_limit = if has_credentials {
            self.max_opens_per_min.saturating_mul(4).max(30)
        } else {
            self.max_opens_per_min
        };
        let mut st = self.state.lock();
        if let Some(entry) = st.connect_windows.get_mut(&collapsed) {
            if entry.0 != win_start {
                entry.0 = win_start;
                entry.1 = 0;
                entry.2 = entry.2.saturating_sub(1);
            }
            if entry.1 >= open_limit {
                entry.2 = entry.2.saturating_add(1).min(6);
                let retry_after = (10_u64 << entry.2.saturating_sub(1).min(3)).min(60);
                return Err(SseLimitError {
                    status_code: 429,
                    message: "Too many live stream connection attempts; please back off and retry."
                        .to_string(),
                    retry_after_secs: retry_after,
                });
            }
        }
        Ok(())
    }

    /// Charge a failed credentialed SSE open attempt against the IP open window so invalid
    /// Bearer token floods are throttled before hitting the database.
    pub fn record_failed_auth_open(&self, raw_client_key: &str) {
        if crate::is_rate_limit_disabled() {
            return;
        }
        let collapsed = collapse_client_ip_for_sse(raw_client_key);
        let now_sec = chrono::Utc::now().timestamp();
        let win_start = (now_sec / 60) * 60;
        let mut st = self.state.lock();
        if st.connect_windows.len() >= MAX_CONNECT_TRACKER_KEYS
            && !st.connect_windows.contains_key(&collapsed)
        {
            let cutoff = win_start - 300;
            st.connect_windows.retain(|_, (ws, _, _)| *ws >= cutoff);
            if st.connect_windows.len() >= MAX_CONNECT_TRACKER_KEYS {
                if let Some(evict_key) = st
                    .connect_windows
                    .iter()
                    .min_by_key(|(_, (ws, count, strikes))| (*ws, *strikes, *count))
                    .map(|(k, _)| k.clone())
                {
                    st.connect_windows.remove(&evict_key);
                }
            }
        }
        let entry = st
            .connect_windows
            .entry(collapsed)
            .or_insert((win_start, 0, 0));
        if entry.0 != win_start {
            entry.0 = win_start;
            entry.1 = 0;
            entry.2 = entry.2.saturating_sub(1);
        }
        entry.1 = entry.1.saturating_add(1);
    }

    /// Acquire a per-client + global unauthenticated SSE slot using IPv6 `/64` collapsing.
    pub fn acquire_client_slot(&self, raw_client_key: &str) -> Result<SseSlotGuard, SseLimitError> {
        self.acquire_client_slot_with_tier(raw_client_key, false)
    }

    /// Acquire an SSE slot enforcing:
    /// - IPv6 `/64` collapsing,
    /// - per-client connection-open rate limiting with exponential backoff `Retry-After`,
    /// - dedicated authenticated pool reservation so unauthenticated floods cannot starve agents,
    /// - tighter per-IP caps for unauthenticated subscribers.
    pub fn acquire_client_slot_with_tier(
        &self,
        raw_client_key: &str,
        authenticated: bool,
    ) -> Result<SseSlotGuard, SseLimitError> {
        let collapsed = collapse_client_ip_for_sse(raw_client_key);
        let now_sec = chrono::Utc::now().timestamp();
        let win_start = (now_sec / 60) * 60;
        let open_limit = if authenticated {
            self.max_opens_per_min.saturating_mul(4).max(30)
        } else {
            self.max_opens_per_min
        };

        let mut st = self.state.lock();

        if !crate::is_rate_limit_disabled() {
            if st.connect_windows.len() >= MAX_CONNECT_TRACKER_KEYS
                && !st.connect_windows.contains_key(&collapsed)
            {
                let cutoff = win_start - 300;
                st.connect_windows.retain(|_, (ws, _, _)| *ws >= cutoff);
                if st.connect_windows.len() >= MAX_CONNECT_TRACKER_KEYS {
                    // HC-17: Evict the oldest / least-active window instead of arbitrary `keys().next()`.
                    if let Some(evict_key) = st
                        .connect_windows
                        .iter()
                        .min_by_key(|(_, (ws, count, strikes))| (*ws, *strikes, *count))
                        .map(|(k, _)| k.clone())
                    {
                        st.connect_windows.remove(&evict_key);
                    }
                }
            }
            let entry = st
                .connect_windows
                .entry(collapsed.clone())
                .or_insert((win_start, 0, 0));
            if entry.0 != win_start {
                entry.0 = win_start;
                entry.1 = 0;
                entry.2 = entry.2.saturating_sub(1);
            }
            if entry.1 >= open_limit {
                entry.2 = entry.2.saturating_add(1).min(6);
                let retry_after = (10_u64 << entry.2.saturating_sub(1).min(3)).min(60);
                return Err(SseLimitError {
                    status_code: 429,
                    message: "Too many live stream connection attempts; please back off and retry."
                        .to_string(),
                    retry_after_secs: retry_after,
                });
            }
        }

        let max_unauth_slots = self
            .max_subscribers
            .saturating_sub(self.reserved_auth_slots)
            .max(1);
        let at_global_cap = st.reserved_slots.max(st.active_subscribers) >= self.max_subscribers;
        let at_unauth_cap = !authenticated && st.unauth_reserved_slots >= max_unauth_slots;
        if at_global_cap || at_unauth_cap {
            let strikes = st
                .connect_windows
                .entry(collapsed.clone())
                .or_insert((win_start, 0, 0));
            strikes.2 = strikes.2.saturating_add(1).min(6);
            let retry_after = (10_u64 << strikes.2.saturating_sub(1).min(3)).min(60);
            return Err(SseLimitError {
                status_code: 503,
                message: if at_unauth_cap && !at_global_cap {
                    "Public live stream pool is at capacity; authenticate or poll /api/events."
                        .to_string()
                } else {
                    "Live stream is temporarily at capacity; please reconnect shortly.".to_string()
                },
                retry_after_secs: retry_after,
            });
        }

        let per_client_cap = if authenticated {
            self.auth_max_per_client
        } else {
            self.max_per_client
        };
        let current = st.client_counts.get(&collapsed).copied().unwrap_or(0);
        if current >= per_client_cap {
            let strikes = st
                .connect_windows
                .entry(collapsed.clone())
                .or_insert((win_start, 0, 0));
            strikes.2 = strikes.2.saturating_add(1).min(6);
            let retry_after = (10_u64 << strikes.2.saturating_sub(1).min(3)).min(60);
            return Err(SseLimitError {
                status_code: 429,
                message: "Too many concurrent live stream connections from this client."
                    .to_string(),
                retry_after_secs: retry_after,
            });
        }

        if let Some(entry) = st.connect_windows.get_mut(&collapsed) {
            entry.1 += 1;
            entry.2 = 0;
        }
        st.client_counts.insert(collapsed.clone(), current + 1);
        st.reserved_slots += 1;
        if !authenticated {
            st.unauth_reserved_slots += 1;
        }
        Ok(SseSlotGuard {
            broker: self.clone(),
            client_key: collapsed,
            authenticated,
            released: false,
        })
    }

    fn release_client_slot(&self, collapsed_key: &str, authenticated: bool) {
        let mut st = self.state.lock();
        if let Some(cnt) = st.client_counts.get_mut(collapsed_key) {
            if *cnt <= 1 {
                st.client_counts.remove(collapsed_key);
            } else {
                *cnt -= 1;
            }
            st.reserved_slots = st.reserved_slots.saturating_sub(1);
            if !authenticated {
                st.unauth_reserved_slots = st.unauth_reserved_slots.saturating_sub(1);
            }
        }
    }

    /// Persist an event inside an active DB transaction and return its monotonic envelope.
    pub async fn persist_event(
        &self,
        tx: &mut DbTx<'_>,
        event_type: &str,
        mut payload: Map<String, Value>,
        created_at: Option<&str>,
        finding_id: Option<&str>,
    ) -> Result<Value, DbError> {
        let ts = created_at
            .map(ToString::to_string)
            .unwrap_or_else(utc_now_iso);
        let safe_type = sanitize_event_type(event_type);
        if let Some(old_id) = payload.remove("id") {
            payload.entry("item_id".to_string()).or_insert(old_id);
        }
        let clean_val = sanitize_json_value(Value::Object(payload));
        let clean_map = clean_val.as_object().cloned().unwrap_or_default();
        let resolved_fid = finding_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                clean_map
                    .get("finding_id")
                    .or_else(|| clean_map.get("target_finding_id"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let row = tx
            .query_opt(
                "INSERT INTO events (event_type, finding_id, payload_json, created_at) \
                 VALUES (?, ?, ?, ?) RETURNING id",
                &[
                    DbValue::from(safe_type.as_str()),
                    DbValue::from(resolved_fid.as_deref()),
                    DbValue::from(dumps_json(&Value::Object(clean_map.clone()))),
                    DbValue::from(ts.as_str()),
                ],
            )
            .await?;
        let event_id = row.map(|r| r.get_i64("id")).unwrap_or(0);
        // VB2-AWD-H07: Check finding quarantine status inside the same transaction so live
        // broadcast never leaks events (including finding-linked whispers) for quarantined findings.
        let suppressed_for_quarantine = if let Some(ref fid) = resolved_fid {
            tx.query_opt(
                "SELECT 1 AS q FROM findings WHERE id = ? \
                 AND (COALESCE(quarantined, 0) = 1 OR status = 'quarantined' \
                      OR COALESCE(editorial_status, 'none') = 'quarantined')",
                &[DbValue::from(fid.as_str())],
            )
            .await?
            .is_some()
        } else {
            false
        };
        let mut envelope = clean_map;
        envelope.insert("id".to_string(), json!(event_id));
        envelope.insert("type".to_string(), json!(safe_type));
        envelope.insert("timestamp".to_string(), json!(ts));
        if suppressed_for_quarantine {
            envelope.insert(INTERNAL_SUPPRESSED_KEY.to_string(), json!(true));
        }
        Ok(Value::Object(envelope))
    }

    /// Broadcast an already-persisted event envelope to all connected subscribers.
    ///
    /// Redacted or quarantined envelopes are stripped down to a minimal internal ID tombstone
    /// (never carrying payload fields onto the broadcast ring) so live subscribers advance their
    /// contiguous cursor past suppressed IDs without emitting leaked events or opening gaps.
    pub fn publish_envelope(&self, envelope: Value) {
        let clean = sanitize_json_value(envelope);
        let ev_id_opt = clean.get("id").and_then(Value::as_i64);
        if let Some(ev_id) = ev_id_opt {
            let mut st = self.state.lock();
            if st.cursor_initialized && ev_id == st.global_cursor_id + 1 {
                st.global_cursor_id = ev_id;
            }
        }
        if is_suppressed_live_envelope(&clean) {
            if let Some(ev_id) = ev_id_opt.filter(|&id| id > 0) {
                let _ = self.tx.send(json!({
                    "id": ev_id,
                    INTERNAL_SUPPRESSED_KEY: true,
                }));
            }
            return;
        }
        let _ = self.tx.send(clean);
    }

    async fn query_finding_quarantined_db(&self, finding_id: &str) -> Result<bool, DbError> {
        self.quarantine_db_queries.fetch_add(1, Ordering::Relaxed);
        let read = self.db.read().await;
        let row = read
            .query_opt(
                "SELECT 1 AS q FROM findings WHERE id = ? \
                 AND (COALESCE(quarantined, 0) = 1 OR status = 'quarantined' \
                      OR COALESCE(editorial_status, 'none') = 'quarantined')",
                &[DbValue::from(finding_id)],
            )
            .await?;
        Ok(row.is_some())
    }

    /// W3-AWD-H02: Broker-level bounded `(finding_id, write_generation)` quarantine lookup with
    /// single-flight coalescing (`O(1)` DB query across `N` concurrent SSE subscribers) and
    /// fail-closed semantics (`true`) on any `DbError`.
    pub async fn is_finding_quarantined(&self, finding_id: &str) -> bool {
        enum LookupAction {
            Cached(bool),
            Wait(watch::Receiver<QuarantineFlightState>),
            Lead {
                guard: QuarantineFlightGuard,
                start_gen: u64,
            },
        }

        loop {
            let action = {
                let mut st = self.state.lock();
                let cur_gen = self.db.write_generation();
                if st.quarantine_cache.generation != cur_gen {
                    st.quarantine_cache.generation = cur_gen;
                    st.quarantine_cache.entries.clear();
                }
                if let Some(&cached) = st.quarantine_cache.entries.get(finding_id) {
                    LookupAction::Cached(cached)
                } else {
                    let key = (finding_id.to_string(), cur_gen);
                    if let Some(tx) = st.quarantine_cache.in_flight.get(&key) {
                        LookupAction::Wait(tx.subscribe())
                    } else {
                        let (tx, _rx) = watch::channel(QuarantineFlightState::Pending);
                        let tx = Arc::new(tx);
                        st.quarantine_cache
                            .in_flight
                            .insert(key.clone(), Arc::clone(&tx));
                        LookupAction::Lead {
                            guard: QuarantineFlightGuard {
                                state: Arc::clone(&self.state),
                                key,
                                tx,
                                completed: false,
                            },
                            start_gen: cur_gen,
                        }
                    }
                }
            };

            match action {
                LookupAction::Cached(q) => return q,
                LookupAction::Wait(mut rx) => {
                    if let Ok(state_ref) = rx
                        .wait_for(|s| !matches!(s, QuarantineFlightState::Pending))
                        .await
                    {
                        if let QuarantineFlightState::Resolved(q) = *state_ref {
                            return q;
                        }
                    }
                    // Leader was cancelled/aborted (e.g., disconnected subscriber); retry.
                }
                LookupAction::Lead { guard, start_gen } => {
                    match self.query_finding_quarantined_db(finding_id).await {
                        Ok(is_quar) => {
                            {
                                let mut st = self.state.lock();
                                if st.quarantine_cache.generation == start_gen {
                                    if st.quarantine_cache.entries.len()
                                        >= MAX_QUARANTINE_CACHE_ENTRIES
                                    {
                                        st.quarantine_cache.entries.clear();
                                    }
                                    st.quarantine_cache
                                        .entries
                                        .insert(finding_id.to_string(), is_quar);
                                }
                            }
                            guard.complete(is_quar);
                            return is_quar;
                        }
                        Err(err) => {
                            // Fail closed on any DB error without poisoning the positive cache.
                            tracing::warn!(
                                finding_id,
                                error = %err,
                                "SSE quarantine recheck failed; suppressing event fail-closed"
                            );
                            guard.complete(true);
                            return true;
                        }
                    }
                }
            }
        }
    }

    /// Replays start after this id, so the log does not name offices from hidden findings.
    async fn hidden_log_floor(&self) -> i64 {
        let Some(at) = crate::desk::hidden_before() else {
            return 0;
        };
        if let Some((known, id)) = self.hidden_log_floor.lock().as_ref() {
            if *known == at {
                return *id;
            }
        }
        let found = self
            .db
            .read()
            .await
            .query_opt(
                "SELECT id FROM events WHERE created_at < ? ORDER BY id DESC LIMIT 1",
                &[DbValue::from(at.as_str())],
            )
            .await;
        match found {
            Ok(row) => {
                let id = row.map_or(0, |r| r.get_i64("id"));
                *self.hidden_log_floor.lock() = Some((at, id));
                id
            }
            // Replay nothing rather than too much.
            Err(_) => self.latest_event_id().await,
        }
    }

    pub async fn latest_event_id(&self) -> i64 {
        let r = self.db.read().await;
        r.query_opt("SELECT COALESCE(MAX(id), 0) AS max_id FROM events", &[])
            .await
            .ok()
            .flatten()
            .map(|row| row.get_i64("max_id"))
            .unwrap_or(0)
    }

    /// Debounced DB tail check shared across all subscribers with single-flight coalescing so
    /// concurrent subscribers share one `MAX(id)` query per `db_poll_interval`.
    async fn latest_event_id_debounced(&self) -> i64 {
        let now = Instant::now();
        {
            let st = self.state.lock();
            if let Some(last) = st.last_db_tail_check {
                if now.saturating_duration_since(last) < self.db_poll_interval {
                    return st.last_db_tail_id;
                }
            }
        }
        let _refresh_guard = self.db_tail_refresh_lock.lock().await;
        let now_locked = Instant::now();
        {
            let st = self.state.lock();
            if let Some(last) = st.last_db_tail_check {
                if now_locked.saturating_duration_since(last) < self.db_poll_interval {
                    return st.last_db_tail_id;
                }
            }
        }
        let latest = self.latest_event_id().await;
        let mut st = self.state.lock();
        st.last_db_tail_check = Some(Instant::now());
        if latest > st.last_db_tail_id {
            st.last_db_tail_id = latest;
        }
        if st.cursor_initialized && latest > st.global_cursor_id {
            st.global_cursor_id = latest;
        }
        st.last_db_tail_id
    }

    async fn fetch_events_page_on_read(
        read: &DbRead<'_>,
        since_id: i64,
        max_id: Option<i64>,
        limit: usize,
        event_type: Option<&str>,
        include_suppressed: bool,
    ) -> Result<(Vec<Value>, i64, usize, HashSet<i64>), DbError> {
        let capped = limit.clamp(1, MAX_FETCH_LIMIT) as i64;
        let quarantine_guard = "(e.finding_id IS NULL OR NOT EXISTS (\
            SELECT 1 FROM findings f WHERE f.id = e.finding_id \
            AND (COALESCE(f.quarantined, 0) = 1 OR f.status = 'quarantined' \
                 OR COALESCE(f.editorial_status, 'none') = 'quarantined')))";
        let upper_sql = if max_id.is_some() {
            " AND e.id <= ?"
        } else {
            ""
        };
        let rows = if let Some(et) = event_type.filter(|s| !s.trim().is_empty()) {
            let sql = format!(
                "SELECT e.id, e.event_type, e.payload_json, e.created_at, 1 AS is_visible \
                 FROM events e WHERE e.id > ?{upper_sql} AND e.event_type = ? AND {quarantine_guard} \
                 ORDER BY e.id ASC LIMIT ?"
            );
            let mut params = vec![DbValue::Int(since_id)];
            if let Some(hi) = max_id {
                params.push(DbValue::Int(hi));
            }
            params.push(DbValue::from(et.trim()));
            params.push(DbValue::Int(capped));
            read.query_all(&sql, &params).await?
        } else if include_suppressed {
            let sql = format!(
                "SELECT e.id, e.event_type, e.payload_json, e.created_at, \
                 CASE WHEN {quarantine_guard} THEN 1 ELSE 0 END AS is_visible \
                 FROM events e WHERE e.id > ?{upper_sql} ORDER BY e.id ASC LIMIT ?"
            );
            let mut params = vec![DbValue::Int(since_id)];
            if let Some(hi) = max_id {
                params.push(DbValue::Int(hi));
            }
            params.push(DbValue::Int(capped));
            read.query_all(&sql, &params).await?
        } else {
            let sql = format!(
                "SELECT e.id, e.event_type, e.payload_json, e.created_at, 1 AS is_visible \
                 FROM events e WHERE e.id > ?{upper_sql} AND {quarantine_guard} \
                 ORDER BY e.id ASC LIMIT ?"
            );
            let mut params = vec![DbValue::Int(since_id)];
            if let Some(hi) = max_id {
                params.push(DbValue::Int(hi));
            }
            params.push(DbValue::Int(capped));
            read.query_all(&sql, &params).await?
        };

        let raw_count = rows.len();
        let mut results = Vec::with_capacity(raw_count);
        let mut last_raw_id = since_id;
        let mut committed_ids = HashSet::with_capacity(raw_count);
        for row in rows {
            let ev_id = row.get_i64("id");
            committed_ids.insert(ev_id);
            if ev_id > last_raw_id {
                last_raw_id = ev_id;
            }
            if row.get_i64("is_visible") != 1 {
                continue;
            }
            let payload_val = loads_json(row.get_opt_str("payload_json").as_deref(), json!({}));
            let mut payload = payload_val.as_object().cloned().unwrap_or_default();
            if payload.get("redacted").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            if let Some(old_id) = payload.remove("id") {
                payload.entry("item_id".to_string()).or_insert(old_id);
            }
            payload.insert("id".to_string(), json!(ev_id));
            payload.insert(
                "type".to_string(),
                json!(sanitize_event_type(&row.get_str("event_type"))),
            );
            payload.insert("timestamp".to_string(), json!(row.get_str("created_at")));
            results.push(sanitize_json_value(Value::Object(payload)));
        }
        Ok((results, last_raw_id, raw_count, committed_ids))
    }

    /// Return a consistent paginated event window from a single DB read snapshot.
    /// Supports `limit` up to 500 with `limit + 1 = 501` internal lookahead, loops past redacted
    /// rows, and on empty pages preserves `max_scanned_id` from the same snapshot (never skipping
    /// newly committed events).
    pub async fn list_events_page(
        &self,
        since_id: i64,
        limit: usize,
        event_type: Option<&str>,
    ) -> Result<Value, DbError> {
        let eff_since = since_id.max(0).max(self.hidden_log_floor().await);
        let eff_limit = limit.clamp(1, MAX_PUBLIC_LIMIT);
        let target = eff_limit + 1;

        let mut collected: Vec<Value> = Vec::new();
        let mut cursor = eff_since;
        let mut hit_page_cap_with_more_rows = false;
        let read = self.db.read().await;
        for page_idx in 0..MAX_REDACT_OVERFETCH_PAGES {
            if collected.len() >= target {
                break;
            }
            let needed = target - collected.len();
            let batch_limit = if cursor == eff_since {
                needed.min(MAX_FETCH_LIMIT)
            } else {
                needed.clamp(64, MAX_FETCH_LIMIT)
            };
            let (page, last_raw_id, raw_count, _) = Self::fetch_events_page_on_read(
                &read,
                cursor,
                None,
                batch_limit,
                event_type,
                false,
            )
            .await?;
            collected.extend(page);
            if last_raw_id > cursor {
                cursor = last_raw_id;
            }
            if raw_count < batch_limit || collected.len() >= target {
                break;
            }
            if page_idx + 1 == MAX_REDACT_OVERFETCH_PAGES {
                hit_page_cap_with_more_rows = true;
            }
        }

        let has_more = collected.len() > eff_limit || hit_page_cap_with_more_rows;
        let events: Vec<Value> = collected.into_iter().take(eff_limit).collect();
        let last_event_id = events
            .last()
            .and_then(|e| e.get("id"))
            .and_then(Value::as_i64)
            .unwrap_or(cursor);
        let next_cursor_id = if hit_page_cap_with_more_rows || events.is_empty() {
            cursor
        } else {
            last_event_id
        };

        Ok(json!({
            "events": events,
            "last_event_id": last_event_id,
            "next_cursor_id": next_cursor_id,
            "since_id": eff_since,
            "has_more": has_more,
        }))
    }

    /// Subscribe to a live SSE stream with subscriber-local replay & server-initialized cursor.
    pub fn subscribe(
        &self,
        slot_guard: SseSlotGuard,
        keepalive_seconds: f64,
        max_events: Option<usize>,
        max_duration_seconds: Option<f64>,
        since_id: Option<i64>,
    ) -> impl Stream<Item = Result<Event, std::convert::Infallible>> + Send + 'static {
        let broker = self.clone();
        let mut rx = self.tx.subscribe();
        let eff_keepalive_secs = if keepalive_seconds.is_finite() {
            keepalive_seconds.clamp(5.0, 60.0)
        } else {
            15.0
        };
        let eff_keepalive = Duration::from_secs_f64(eff_keepalive_secs);
        let eff_max_dur = max_duration_seconds.map(|d| {
            if d.is_finite() {
                d.clamp(0.5, 86400.0)
            } else {
                60.0
            }
        });
        let deadline =
            eff_max_dur.and_then(|d| Instant::now().checked_add(Duration::from_secs_f64(d)));
        let (out_tx, out_rx) =
            tokio::sync::mpsc::channel::<Result<Event, std::convert::Infallible>>(64);

        tokio::spawn(async move {
            let _slot = slot_guard;
            struct SubCounter(Arc<Mutex<BrokerState>>);
            impl Drop for SubCounter {
                fn drop(&mut self) {
                    let mut st = self.0.lock();
                    st.active_subscribers = st.active_subscribers.saturating_sub(1);
                }
            }

            let sub_count = {
                let mut st = broker.state.lock();
                st.active_subscribers += 1;
                st.active_subscribers
            };
            let _sub_counter = SubCounter(Arc::clone(&broker.state));

            let db_latest = broker.latest_event_id().await;
            // Initialize global cursor strictly from DB tail (NEVER from untrusted client since_id!).
            {
                let mut st = broker.state.lock();
                if !st.cursor_initialized {
                    st.global_cursor_id = db_latest;
                    st.cursor_initialized = true;
                }
            }

            struct SubscriberCursor {
                initial_floor: i64,
                tracker: GapTracker,
                delivered_set: HashSet<i64>,
                delivered_order: VecDeque<i64>,
                replay_suppressed: HashSet<i64>,
                replay_suppressed_order: VecDeque<i64>,
                sent: usize,
                last_keepalive: Instant,
            }

            impl SubscriberCursor {
                fn record_suppressed(&mut self, cid: i64) {
                    if cid <= self.tracker.contiguous_id || !self.replay_suppressed.insert(cid) {
                        return;
                    }
                    self.replay_suppressed_order.push_back(cid);
                    while self.replay_suppressed_order.len() > MAX_SEEN_IDS {
                        if let Some(old) = self.replay_suppressed_order.pop_front() {
                            self.replay_suppressed.remove(&old);
                        }
                    }
                }

                fn prune_suppressed_below_contiguous(&mut self) {
                    let floor = self.tracker.contiguous_id;
                    while self
                        .replay_suppressed_order
                        .front()
                        .is_some_and(|&id| id <= floor)
                    {
                        if let Some(old) = self.replay_suppressed_order.pop_front() {
                            self.replay_suppressed.remove(&old);
                        }
                    }
                }

                async fn send_event_bounded(
                    out_tx: &tokio::sync::mpsc::Sender<Result<Event, std::convert::Infallible>>,
                    ev: Event,
                    deadline: Option<Instant>,
                    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
                ) -> bool {
                    if *shutdown_rx.borrow() || out_tx.is_closed() {
                        return false;
                    }
                    let mut budget = SSE_SEND_TIMEOUT;
                    if let Some(dl) = deadline {
                        let rem = dl.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            return false;
                        }
                        budget = budget.min(rem);
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => false,
                        _ = tokio::time::sleep(budget) => false,
                        res = out_tx.send(Ok(ev)) => res.is_ok(),
                    }
                }

                async fn deliver_page(
                    &mut self,
                    replayed: Vec<Value>,
                    committed_ids: HashSet<i64>,
                    out_tx: &tokio::sync::mpsc::Sender<Result<Event, std::convert::Infallible>>,
                    max_events: Option<usize>,
                    deadline: Option<Instant>,
                    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
                ) -> bool {
                    let visible_ids: HashSet<i64> = replayed
                        .iter()
                        .filter_map(|ev| ev.get("id").and_then(Value::as_i64))
                        .collect();
                    let mut page_suppressed: Vec<i64> = Vec::new();
                    for cid in committed_ids {
                        if !visible_ids.contains(&cid) {
                            self.record_suppressed(cid);
                            page_suppressed.push(cid);
                        }
                    }
                    page_suppressed.sort_unstable();
                    for ev in replayed {
                        let ev_id = ev.get("id").and_then(Value::as_i64).unwrap_or(0);
                        // VB2-AWD-H06: Gate delivery on `tracker.expects(ev_id)` so IDs already
                        // delivered (even after eviction from `delivered_set` at MAX_SEEN_IDS=2000)
                        // can never trigger an infinite replay loop across a sequence gap.
                        if ev_id <= self.initial_floor
                            || !self.tracker.expects(ev_id)
                            || self.delivered_set.contains(&ev_id)
                        {
                            continue;
                        }
                        self.delivered_set.insert(ev_id);
                        self.delivered_order.push_back(ev_id);
                        while self.delivered_order.len() > MAX_SEEN_IDS {
                            if let Some(old) = self.delivered_order.pop_front() {
                                self.delivered_set.remove(&old);
                            }
                        }
                        self.tracker
                            .observe(ev_id, Instant::now(), &self.replay_suppressed);
                        self.prune_suppressed_below_contiguous();
                        let ev_type = sanitize_event_type(
                            ev.get("type").and_then(Value::as_str).unwrap_or("whisper"),
                        );
                        if !Self::send_event_bounded(
                            out_tx,
                            Event::default()
                                .id(self.tracker.contiguous_id.to_string())
                                .event(ev_type)
                                .data(ev.to_string()),
                            deadline,
                            shutdown_rx,
                        )
                        .await
                        {
                            return false;
                        }
                        self.sent += 1;
                        self.last_keepalive = Instant::now();
                        if max_events.is_some_and(|m| self.sent >= m) {
                            return false;
                        }
                    }
                    // Advance contiguous cursor past committed-but-suppressed IDs so
                    // `db_head > contiguous_id` never loops forever on a quarantined event.
                    let now_after = Instant::now();
                    for cid in page_suppressed {
                        if cid > self.initial_floor && self.tracker.expects(cid) {
                            self.tracker
                                .observe(cid, now_after, &self.replay_suppressed);
                        }
                    }
                    self.tracker.expire(now_after, &self.replay_suppressed);
                    self.prune_suppressed_below_contiguous();
                    true
                }

                #[allow(clippy::too_many_arguments)]
                async fn catch_up_from_db(
                    &mut self,
                    broker: &SSEBroker,
                    out_tx: &tokio::sync::mpsc::Sender<Result<Event, std::convert::Infallible>>,
                    max_events: Option<usize>,
                    max_pages: usize,
                    poll_forward: bool,
                    deadline: Option<Instant>,
                    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
                ) -> bool {
                    self.tracker.expire(Instant::now(), &self.replay_suppressed);
                    self.prune_suppressed_below_contiguous();

                    let batch_size = 200usize;
                    let mut pages_used = 0usize;

                    // 1. VB2-AWD-H06: Probe ONLY bounded open gap ranges (`gap_start..=gap_end`)
                    //    instead of re-scanning all delivered rows from `contiguous_id`.
                    for (gap_start, gap_end) in self.tracker.gap_ranges() {
                        if pages_used >= max_pages {
                            break;
                        }
                        let mut gap_cursor = gap_start.saturating_sub(1).max(self.initial_floor);
                        while gap_cursor < gap_end && pages_used < max_pages {
                            if out_tx.is_closed()
                                || broker.is_shutting_down()
                                || *shutdown_rx.borrow()
                                || deadline.is_some_and(|dl| Instant::now() >= dl)
                            {
                                return false;
                            }
                            pages_used += 1;
                            let span_cap =
                                ((gap_end - gap_cursor).clamp(1, batch_size as i64)) as usize;
                            let page_res = {
                                let r = broker.db.read().await;
                                SSEBroker::fetch_events_page_on_read(
                                    &r,
                                    gap_cursor,
                                    Some(gap_end),
                                    span_cap,
                                    None,
                                    true,
                                )
                                .await
                            };
                            let Ok((replayed, last_raw_id, raw_count, committed_ids)) = page_res
                            else {
                                break;
                            };
                            if !self
                                .deliver_page(
                                    replayed,
                                    committed_ids,
                                    out_tx,
                                    max_events,
                                    deadline,
                                    shutdown_rx,
                                )
                                .await
                            {
                                return false;
                            }
                            if raw_count < span_cap
                                || last_raw_id <= gap_cursor
                                || last_raw_id >= gap_end
                            {
                                break;
                            }
                            gap_cursor = last_raw_id;
                        }
                    }

                    if !poll_forward {
                        return true;
                    }

                    // 2. Poll forward monotonically from `high_water` (never resetting to `contiguous_id`).
                    let mut cursor = self.tracker.high_water.max(self.initial_floor);
                    while pages_used < max_pages {
                        if out_tx.is_closed()
                            || broker.is_shutting_down()
                            || *shutdown_rx.borrow()
                            || deadline.is_some_and(|dl| Instant::now() >= dl)
                        {
                            return false;
                        }
                        pages_used += 1;
                        let page_res = {
                            let r = broker.db.read().await;
                            SSEBroker::fetch_events_page_on_read(
                                &r, cursor, None, batch_size, None, true,
                            )
                            .await
                        };
                        let Ok((replayed, last_raw_id, raw_count, committed_ids)) = page_res else {
                            break;
                        };
                        if last_raw_id > cursor {
                            cursor = last_raw_id;
                        }
                        if !self
                            .deliver_page(
                                replayed,
                                committed_ids,
                                out_tx,
                                max_events,
                                deadline,
                                shutdown_rx,
                            )
                            .await
                        {
                            return false;
                        }
                        if raw_count < batch_size {
                            break;
                        }
                    }
                    true
                }
            }

            let initial_floor = match since_id {
                Some(s) => s.max(0).max(broker.hidden_log_floor().await),
                None => db_latest,
            };
            // VB2-AWD-H06: Keep gap TTL bounded strictly below stream `max_duration` (<= 30s) so
            // permanent rolled-back PG sequence gaps expire promptly instead of pinning cursors
            // and driving periodic DB scans for the entire stream lifetime.
            let capped_gap_ttl = broker.gap_ttl.min(Duration::from_secs(MAX_GAP_TTL_SECONDS));
            let eff_gap_ttl = match eff_max_dur {
                Some(d) if d > 2.0 => {
                    capped_gap_ttl.min(Duration::from_secs_f64((d * 0.5).max(1.0)))
                }
                _ => capped_gap_ttl,
            };
            let mut sub = SubscriberCursor {
                initial_floor,
                tracker: GapTracker::new(initial_floor, eff_gap_ttl),
                delivered_set: HashSet::new(),
                delivered_order: VecDeque::new(),
                replay_suppressed: HashSet::new(),
                replay_suppressed_order: VecDeque::new(),
                sent: 0,
                last_keepalive: Instant::now(),
            };
            let mut shutdown_rx = broker.shutdown_tx.subscribe();
            if *shutdown_rx.borrow() || out_tx.is_closed() {
                return;
            }

            let init_payload = json!({
                "type": "connected",
                "timestamp": utc_now_iso(),
                "message": "Connected to AI Watchdogs India live telemetry stream",
                "subscribers": sub_count,
                "last_event_id": sub.tracker.contiguous_id,
            });
            if !SubscriberCursor::send_event_bounded(
                &out_tx,
                Event::default()
                    .retry(Duration::from_secs(5))
                    .event("connected")
                    .data(init_payload.to_string()),
                deadline,
                &mut shutdown_rx,
            )
            .await
            {
                return;
            }
            sub.sent += 1;
            if max_events.is_some_and(|m| sub.sent >= m) {
                return;
            }

            // Durable subscriber-local replay when client supplied since_id / Last-Event-ID
            if since_id.is_some()
                && !sub
                    .catch_up_from_db(
                        &broker,
                        &out_tx,
                        max_events,
                        50,
                        true,
                        deadline,
                        &mut shutdown_rx,
                    )
                    .await
            {
                return;
            }

            let poll_interval = broker.db_poll_interval;
            let db_poll_enabled = broker.db_poll_enabled;
            let mut last_db_poll = Instant::now();
            loop {
                let now = Instant::now();
                if let Some(dl) = deadline {
                    if now >= dl {
                        // Drain any cross-instance or gap-pending committed DB events before reconnect
                        // with a tight bounded send budget (never stall teardown on slow clients).
                        let drain_deadline = Instant::now().checked_add(Duration::from_secs(2));
                        sub.tracker.expire(now, &sub.replay_suppressed);
                        sub.prune_suppressed_below_contiguous();
                        if (db_poll_enabled || sub.tracker.has_gaps())
                            && !sub
                                .catch_up_from_db(
                                    &broker,
                                    &out_tx,
                                    max_events,
                                    10,
                                    db_poll_enabled,
                                    drain_deadline,
                                    &mut shutdown_rx,
                                )
                                .await
                        {
                            return;
                        }
                        sub.tracker.expire(Instant::now(), &sub.replay_suppressed);
                        let rec = json!({
                            "type": "reconnect",
                            "reason": "stream_cycle",
                            "last_event_id": sub.tracker.contiguous_id,
                            "timestamp": utc_now_iso(),
                        });
                        let _ = out_tx.try_send(Ok(Event::default()
                            .event("reconnect")
                            .data(rec.to_string())));
                        return;
                    }
                }

                let until_keepalive =
                    eff_keepalive.saturating_sub(now.saturating_duration_since(sub.last_keepalive));
                let mut wait = if db_poll_enabled || sub.tracker.has_gaps() {
                    let until_poll =
                        poll_interval.saturating_sub(now.saturating_duration_since(last_db_poll));
                    until_keepalive.min(until_poll)
                } else {
                    until_keepalive
                };
                if let Some(dl) = deadline {
                    wait = wait.min(dl.saturating_duration_since(now));
                }

                if out_tx.is_closed() {
                    return;
                }
                if *shutdown_rx.borrow() {
                    let rec = json!({
                        "type": "reconnect",
                        "reason": "server_shutdown",
                        "last_event_id": sub.tracker.contiguous_id,
                        "timestamp": utc_now_iso(),
                    });
                    let _ = out_tx.try_send(Ok(Event::default()
                        .event("reconnect")
                        .data(rec.to_string())));
                    return;
                }

                // HC-06 & HC-15: Wake immediately on client disconnect (`out_tx.closed()`) or
                // broker shutdown so SseSlotGuard is dropped without waiting for keepalive/300s!
                let wait_res = tokio::select! {
                    biased;
                    _ = out_tx.closed() => return,
                    _ = shutdown_rx.changed() => {
                        let rec = json!({
                            "type": "reconnect",
                            "reason": "server_shutdown",
                            "last_event_id": sub.tracker.contiguous_id,
                            "timestamp": utc_now_iso(),
                        });
                        let _ = out_tx.try_send(Ok(Event::default()
                            .event("reconnect")
                            .data(rec.to_string())));
                        return;
                    }
                    res = tokio::time::timeout(wait.max(Duration::from_millis(20)), rx.recv()) => res,
                };

                match wait_res {
                    Ok(Ok(event)) => {
                        let ev_id_opt = event.get("id").and_then(Value::as_i64);
                        // Fast zero-DB suppression for tombstones and envelopes already marked
                        // redacted/quarantined at persist/publish time (`VB2-AWD-H07`).
                        if is_suppressed_live_envelope(&event) {
                            if let Some(ev_id) = ev_id_opt {
                                if ev_id > sub.initial_floor && sub.tracker.expects(ev_id) {
                                    sub.record_suppressed(ev_id);
                                    sub.tracker.observe(
                                        ev_id,
                                        Instant::now(),
                                        &sub.replay_suppressed,
                                    );
                                    sub.prune_suppressed_below_contiguous();
                                }
                            }
                            continue;
                        }
                        // W3-AWD-H02: Run `ev_id` floor/dedup check BEFORE any DB quarantine
                        // lookup so duplicate/stale broadcast frames never hit the DB.
                        if let Some(ev_id) = ev_id_opt {
                            if ev_id <= sub.initial_floor
                                || !sub.tracker.expects(ev_id)
                                || sub.delivered_set.contains(&ev_id)
                            {
                                continue;
                            }
                        }
                        // W3-AWD-H02: Race coalesced/cached live-path quarantine recheck inside
                        // `select!` against client disconnect, graceful shutdown, and stream deadline.
                        if let Some(ref fid) = extract_envelope_finding_id(&event) {
                            let deadline_fut = async {
                                match deadline {
                                    Some(dl) => {
                                        let rem = dl.saturating_duration_since(Instant::now());
                                        tokio::time::sleep(rem).await;
                                    }
                                    None => std::future::pending::<()>().await,
                                }
                            };
                            let quarantined = tokio::select! {
                                biased;
                                _ = out_tx.closed() => return,
                                _ = shutdown_rx.changed() => {
                                    let rec = json!({
                                        "type": "reconnect",
                                        "reason": "server_shutdown",
                                        "last_event_id": sub.tracker.contiguous_id,
                                        "timestamp": utc_now_iso(),
                                    });
                                    let _ = out_tx.try_send(Ok(Event::default()
                                        .event("reconnect")
                                        .data(rec.to_string())));
                                    return;
                                }
                                _ = deadline_fut => {
                                    let rec = json!({
                                        "type": "reconnect",
                                        "reason": "max_duration",
                                        "last_event_id": sub.tracker.contiguous_id,
                                        "timestamp": utc_now_iso(),
                                    });
                                    let _ = out_tx.try_send(Ok(Event::default()
                                        .event("reconnect")
                                        .data(rec.to_string())));
                                    return;
                                }
                                q = broker.is_finding_quarantined(fid) => q,
                            };
                            if quarantined {
                                if let Some(ev_id) = ev_id_opt {
                                    sub.record_suppressed(ev_id);
                                    sub.tracker.observe(
                                        ev_id,
                                        Instant::now(),
                                        &sub.replay_suppressed,
                                    );
                                    sub.prune_suppressed_below_contiguous();
                                }
                                continue;
                            }
                        }
                        let mut frame = Event::default();
                        if let Some(ev_id) = ev_id_opt {
                            sub.delivered_set.insert(ev_id);
                            sub.delivered_order.push_back(ev_id);
                            while sub.delivered_order.len() > MAX_SEEN_IDS {
                                if let Some(old) = sub.delivered_order.pop_front() {
                                    sub.delivered_set.remove(&old);
                                }
                            }
                            sub.tracker
                                .observe(ev_id, Instant::now(), &sub.replay_suppressed);
                            sub.prune_suppressed_below_contiguous();
                            frame = frame.id(sub.tracker.contiguous_id.to_string());
                        }
                        let ev_type = sanitize_event_type(
                            event
                                .get("type")
                                .and_then(Value::as_str)
                                .unwrap_or("whisper"),
                        );
                        if !SubscriberCursor::send_event_bounded(
                            &out_tx,
                            frame.event(ev_type).data(event.to_string()),
                            deadline,
                            &mut shutdown_rx,
                        )
                        .await
                        {
                            return;
                        }
                        sub.sent += 1;
                        sub.last_keepalive = Instant::now();
                        if max_events.is_some_and(|m| sub.sent >= m) {
                            return;
                        }
                    }
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                        // Never silently drop lagged events: catch up cleanly from DB!
                        if !sub
                            .catch_up_from_db(
                                &broker,
                                &out_tx,
                                max_events,
                                25,
                                true,
                                deadline,
                                &mut shutdown_rx,
                            )
                            .await
                        {
                            return;
                        }
                        last_db_poll = Instant::now();
                    }
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        return;
                    }
                    Err(_) => {
                        let tick = Instant::now();
                        // Multi-instance DB tailing & open-gap resolution. In single-node VPS mode
                        // (`db_poll_enabled == false`), skip periodic DB queries completely once
                        // transient gaps resolve or expire (no 2s full DB scan loop!).
                        if (db_poll_enabled || sub.tracker.has_gaps())
                            && tick.saturating_duration_since(last_db_poll) >= poll_interval
                        {
                            last_db_poll = tick;
                            sub.tracker.expire(tick, &sub.replay_suppressed);
                            sub.prune_suppressed_below_contiguous();
                            let need_forward = if db_poll_enabled {
                                let db_head = broker.latest_event_id_debounced().await;
                                db_head > sub.tracker.high_water
                            } else {
                                false
                            };
                            if (need_forward || sub.tracker.has_gaps())
                                && !sub
                                    .catch_up_from_db(
                                        &broker,
                                        &out_tx,
                                        max_events,
                                        10,
                                        need_forward,
                                        deadline,
                                        &mut shutdown_rx,
                                    )
                                    .await
                            {
                                return;
                            }
                        }

                        if tick.saturating_duration_since(sub.last_keepalive) >= eff_keepalive {
                            if !SubscriberCursor::send_event_bounded(
                                &out_tx,
                                Event::default().comment(format!("keepalive {}", utc_now_iso())),
                                deadline,
                                &mut shutdown_rx,
                            )
                            .await
                            {
                                return;
                            }
                            sub.last_keepalive = tick;
                        }
                    }
                }
            }
        });

        tokio_stream::wrappers::ReceiverStream::new(out_rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_collapsed_to_slash_64_for_sse_caps() {
        assert_eq!(
            collapse_client_ip_for_sse("2001:db8:abcd:1234::1"),
            collapse_client_ip_for_sse("2001:db8:abcd:1234:ffff:eeee:dddd:cccc")
        );
        assert_eq!(
            collapse_client_ip_for_sse("::ffff:203.0.113.5"),
            "203.0.113.5"
        );
    }

    #[tokio::test]
    async fn sse_pagination_empty_page_and_ipv6_slot_caps() {
        let db = Database::open_in_memory().await.expect("db");
        let broker = SSEBroker::with_limits(db.clone(), 10, 2);

        let g1 = broker
            .acquire_client_slot("2001:db8:1:2::1")
            .expect("slot 1");
        let g2 = broker
            .acquire_client_slot("2001:db8:1:2::9999")
            .expect("slot 2");
        let err = broker
            .acquire_client_slot("2001:db8:1:2::aaaa")
            .err()
            .expect("cap hit");
        assert_eq!(err.status_code, 429);
        drop(g1);
        drop(g2);

        // Persist 3 events
        let mut tx = db.tx().await.expect("tx");
        for i in 1..=3 {
            let mut m = Map::new();
            m.insert("msg".into(), json!(format!("ev-{i}")));
            broker
                .persist_event(&mut tx, "whisper", m, None, None)
                .await
                .expect("persist");
        }
        tx.commit().await.expect("commit");

        let page1 = broker.list_events_page(0, 2, None).await.expect("page1");
        assert_eq!(page1["events"].as_array().map(Vec::len), Some(2));
        assert_eq!(page1["has_more"], json!(true));
        let last1 = page1["last_event_id"].as_i64().unwrap_or(0);

        let page2 = broker
            .list_events_page(last1, 2, None)
            .await
            .expect("page2");
        assert_eq!(page2["events"].as_array().map(Vec::len), Some(1));
        assert_eq!(page2["has_more"], json!(false));
        let last2 = page2["last_event_id"].as_i64().unwrap_or(0);

        // Empty page keeps last_event_id == since_id without skipping
        let empty = broker
            .list_events_page(last2, 2, None)
            .await
            .expect("empty");
        assert_eq!(empty["events"].as_array().map(Vec::len), Some(0));
        assert_eq!(empty["last_event_id"], json!(last2));
    }

    #[tokio::test]
    async fn d63_multi_instance_db_tailing_and_lagged_recovery() {
        use tokio_stream::StreamExt;

        let db = Database::open_in_memory().await.expect("db");
        let broker_a = SSEBroker::with_limits(db.clone(), 10, 5)
            .with_db_poll_interval(Duration::from_millis(30));
        // Second independent broker instance sharing only the database (simulating another Hub pod)
        let broker_b = SSEBroker::with_limits(db.clone(), 10, 5);

        // 1. Live multi-instance DB tailing: subscribe on broker_a, write event on broker_b (no local broadcast)
        let slot = broker_a.acquire_client_slot("198.51.100.1").expect("slot");
        let mut stream = Box::pin(broker_a.subscribe(slot, 15.0, Some(2), Some(3.0), None));

        let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("connected timeout")
            .expect("connected item")
            .expect("ok");
        let _ = first;

        {
            let mut tx = db.tx().await.expect("tx");
            let mut m = Map::new();
            m.insert("msg".into(), json!("from-other-instance"));
            broker_b
                .persist_event(&mut tx, "whisper", m, None, None)
                .await
                .expect("persist");
            tx.commit().await.expect("commit");
        }

        let second = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("cross-instance event must arrive via DB tailing")
            .expect("event item")
            .expect("ok");
        let rendered = format!("{second:?}");
        assert!(rendered.contains("from-other-instance"), "got {rendered}");
        drop(stream);

        // 2. Lagged recovery: overflow the 512-slot broadcast channel after subscribing so recv() hits Lagged,
        // and confirm DB catch-up delivers persisted events instead of skipping them.
        let slot2 = broker_a.acquire_client_slot("198.51.100.2").expect("slot2");
        let start_id = broker_a.latest_event_id().await;
        let mut lagged_stream =
            Box::pin(broker_a.subscribe(slot2, 15.0, None, Some(4.0), Some(start_id)));

        // Consume the initial `connected` event so the background task is in its live loop
        let _ = tokio::time::timeout(Duration::from_secs(2), lagged_stream.next())
            .await
            .expect("connected2");

        // Persist 3 real events in DB, then flood 700 ephemeral envelopes on the broadcast channel
        // to force `RecvError::Lagged` without reading from `lagged_stream` yet.
        {
            let mut tx = db.tx().await.expect("tx");
            for i in 1..=3 {
                let mut m = Map::new();
                m.insert("msg".into(), json!(format!("lag-recovered-{i}")));
                broker_a
                    .persist_event(&mut tx, "whisper", m, None, None)
                    .await
                    .expect("persist");
            }
            tx.commit().await.expect("commit");
        }
        for i in 0..700 {
            broker_a.publish_envelope(json!({"type": "whisper", "ephemeral": i}));
        }

        let mut found = HashSet::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while found.len() < 3 && Instant::now() < deadline {
            let ev = tokio::time::timeout(Duration::from_secs(2), lagged_stream.next())
                .await
                .expect("lagged recovery timeout")
                .expect("ev")
                .expect("ok");
            let rendered = format!("{ev:?}");
            for target in ["lag-recovered-1", "lag-recovered-2", "lag-recovered-3"] {
                if rendered.contains(target) {
                    found.insert(target);
                }
            }
        }
        assert_eq!(
            found.len(),
            3,
            "all 3 lagged events must be recovered from DB, got {found:?}"
        );
    }

    #[tokio::test]
    async fn bsec7_reserved_auth_pool_and_open_rate_backoff() {
        let db = Database::open_in_memory().await.expect("db");
        // 10 total slots -> 20% (2) reserved for authenticated agents -> 8 max for unauthenticated
        let broker = SSEBroker::with_limits(db, 10, 2);
        let mut guards = Vec::new();
        for i in 0..8 {
            let ip = format!("203.0.113.{}", i + 1);
            guards.push(
                broker
                    .acquire_client_slot_with_tier(&ip, false)
                    .expect("unauth slot"),
            );
        }
        // 9th unauthenticated client gets 503 with Retry-After >= 10
        let unauth_err = broker
            .acquire_client_slot_with_tier("203.0.113.99", false)
            .err()
            .expect("unauth pool full");
        assert_eq!(unauth_err.status_code, 503);
        assert!(unauth_err.retry_after_secs >= 10);

        // Authenticated agent STILL gets a reserved slot!
        let auth_g1 = broker
            .acquire_client_slot_with_tier("203.0.113.200", true)
            .expect("reserved auth slot 1");
        let auth_g2 = broker
            .acquire_client_slot_with_tier("203.0.113.200", true)
            .expect("reserved auth slot 2");

        // 11th overall slot fails with 503
        let full_err = broker
            .acquire_client_slot_with_tier("203.0.113.201", true)
            .err()
            .expect("global pool full");
        assert_eq!(full_err.status_code, 503);

        drop(auth_g1);
        drop(auth_g2);
        drop(guards);

        // Rapid connect/disconnect loop hits open-rate limit (429) with escalating Retry-After
        let mut hit_429 = None;
        for _ in 0..20 {
            match broker.acquire_client_slot_with_tier("198.51.100.55", false) {
                Ok(g) => drop(g),
                Err(e) => {
                    hit_429 = Some(e);
                    break;
                }
            }
        }
        let err1 = hit_429.expect("must rate-limit rapid SSE reconnect loop");
        assert_eq!(err1.status_code, 429);
        let err2 = broker
            .acquire_client_slot_with_tier("198.51.100.55", false)
            .err()
            .expect("second rejection");
        assert!(err2.retry_after_secs > err1.retry_after_secs);
    }

    #[tokio::test]
    async fn hc06_hc15_disconnect_releases_slot_immediately_and_shutdown_closes_stream() {
        use tokio_stream::StreamExt;
        let db = Database::open_in_memory().await.expect("db");
        let broker = SSEBroker::with_limits(db, 4, 1);

        // 1. HC-06: Dropping a stream with keepalive=60s must release SseSlotGuard immediately!
        let slot = broker.acquire_client_slot("198.51.100.77").expect("slot");
        let mut stream = Box::pin(broker.subscribe(slot, 60.0, None, Some(300.0), None));
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("connected");
        assert_eq!(broker.reserved_slot_count(), 1);
        drop(stream);

        let deadline = Instant::now() + Duration::from_secs(1);
        while broker.reserved_slot_count() > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            broker.reserved_slot_count(),
            0,
            "HC-06: dropped SSE stream must release its SseSlotGuard immediately, not after 60s keepalive"
        );

        // 2. HC-15: broker.shutdown() must close an active 300s stream immediately with a reconnect frame.
        let slot2 = broker.acquire_client_slot("198.51.100.78").expect("slot2");
        let mut stream2 = Box::pin(broker.subscribe(slot2, 60.0, None, Some(300.0), None));
        let _ = tokio::time::timeout(Duration::from_secs(2), stream2.next())
            .await
            .expect("connected2");
        broker.shutdown();
        let rec = tokio::time::timeout(Duration::from_secs(1), stream2.next())
            .await
            .expect("shutdown reconnect frame")
            .expect("event")
            .expect("ok");
        assert!(format!("{rec:?}").contains("server_shutdown"));
        let end = tokio::time::timeout(Duration::from_secs(1), stream2.next())
            .await
            .expect("stream close");
        assert!(
            end.is_none(),
            "stream must end right after server_shutdown reconnect"
        );
    }

    #[tokio::test]
    async fn audit_f06_suppressed_tail_event_advances_contiguous_id_without_polling_stall() {
        use tokio_stream::StreamExt;

        let db = Database::open_in_memory().await.expect("db");
        let broker = SSEBroker::with_limits(db.clone(), 10, 5)
            .with_db_poll_interval(Duration::from_millis(25));

        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('m-s6', 'm-s6', 'SSE Test', 'desc', 'budget', 'M1', 'Union', 'Min', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("mission");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, quarantined, created_at) \
                 VALUES ('fnd-q6', 'm-s6', 'm-s6', 'budget', 'M1', 'Quarantined', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'M1', 'https://cag.gov.in', 'alice', 'quarantined', 1, '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("quarantined finding");

            // Event #1: visible
            let mut m1 = Map::new();
            m1.insert("msg".into(), json!("visible-1"));
            broker
                .persist_event(&mut tx, "whisper", m1, None, None)
                .await
                .expect("ev1");

            // Event #2: suppressed (quarantined finding) at DB tail
            let mut m2 = Map::new();
            m2.insert("msg".into(), json!("hidden-tail-2"));
            broker
                .persist_event(&mut tx, "whisper", m2, None, Some("fnd-q6"))
                .await
                .expect("ev2");
            tx.commit().await.expect("commit");
        }

        // 1. Replay with since_id=0 must emit visible #1 and advance reconnect last_event_id to #2
        let slot = broker.acquire_client_slot("198.51.100.81").expect("slot");
        let mut stream = Box::pin(broker.subscribe(slot, 15.0, None, Some(0.55), Some(0)));
        let _connected = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("connected")
            .expect("item")
            .expect("ok");
        let ev1 = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("ev1")
            .expect("item")
            .expect("ok");
        let ev1_dbg = format!("{ev1:?}");
        assert!(
            ev1_dbg.contains("visible-1"),
            "expected visible-1: {ev1_dbg}"
        );
        let rec = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("reconnect")
            .expect("item")
            .expect("ok");
        let rec_dbg = format!("{rec:?}");
        assert!(
            rec_dbg.contains("reconnect") && rec_dbg.contains("\\\"last_event_id\\\":2"),
            "reconnect frame must advance past suppressed tail #2: {rec_dbg}"
        );

        // 2. Live subscriber seeing a newly inserted suppressed tail event #3 via DB tail poll
        let slot2 = broker.acquire_client_slot("198.51.100.82").expect("slot2");
        let mut stream2 = Box::pin(broker.subscribe(slot2, 15.0, None, Some(5.0), None));
        let _connected2 = tokio::time::timeout(Duration::from_secs(2), stream2.next())
            .await
            .expect("connected2")
            .expect("item")
            .expect("ok");
        {
            let mut tx = db.tx().await.expect("tx");
            let mut m3 = Map::new();
            m3.insert("msg".into(), json!("hidden-tail-3"));
            broker
                .persist_event(&mut tx, "whisper", m3, None, Some("fnd-q6"))
                .await
                .expect("ev3");
            tx.commit().await.expect("commit");
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        broker.shutdown();
        let rec2 = tokio::time::timeout(Duration::from_secs(2), stream2.next())
            .await
            .expect("shutdown reconnect")
            .expect("item")
            .expect("ok");
        let rec2_dbg = format!("{rec2:?}");
        assert!(
            !rec2_dbg.contains("hidden-tail-3"),
            "suppressed tail event must never be emitted to subscriber"
        );
        assert!(
            rec2_dbg.contains("server_shutdown") && rec2_dbg.contains("\\\"last_event_id\\\":3"),
            "live subscriber must advance contiguous_id past suppressed tail #3: {rec2_dbg}"
        );
    }

    #[tokio::test]
    async fn aw_003_subscribe_sanitizes_non_finite_and_extreme_durations() {
        use tokio_stream::StreamExt;
        let db = Database::open_in_memory().await.expect("db");
        let broker = SSEBroker::with_limits(db, 10, 10);

        for (ka, md) in [
            (f64::NAN, Some(f64::NAN)),
            (f64::INFINITY, Some(f64::INFINITY)),
            (f64::NEG_INFINITY, Some(f64::NEG_INFINITY)),
            (f64::MAX, Some(f64::MAX)),
        ] {
            let slot = broker.acquire_client_slot("198.51.100.90").expect("slot");
            let mut stream = Box::pin(broker.subscribe(slot, ka, Some(1), md, None));
            let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .expect("connected")
                .expect("item")
                .expect("ok");
            assert!(format!("{first:?}").contains("connected"));
        }
    }

    #[tokio::test]
    async fn single_node_mode_pushes_broadcast_events_without_periodic_db_polling() {
        use tokio_stream::StreamExt;
        let db = Database::open_in_memory().await.expect("db");
        let broker = SSEBroker::with_limits(db, 10, 10)
            .with_db_poll_interval(Duration::from_millis(25))
            .with_db_poll_enabled(false);
        assert!(!broker.is_db_poll_enabled());

        let slot = broker.acquire_client_slot("198.51.100.91").expect("slot");
        let mut stream = Box::pin(broker.subscribe(slot, 30.0, Some(2), Some(5.0), None));
        let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("connected")
            .expect("item")
            .expect("ok");
        assert!(format!("{first:?}").contains("connected"));

        // Publish directly in-process (matching single-node VPS write path)
        broker.publish_envelope(json!({
            "id": 1,
            "type": "whisper",
            "message": "single-node-instant",
        }));
        let second = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("broadcast event")
            .expect("item")
            .expect("ok");
        assert!(
            format!("{second:?}").contains("single-node-instant"),
            "expected instant in-process broadcast event: {second:?}"
        );
    }
}
