//! Durable database-backed Server-Sent Events (SSE) broker with Tokio broadcast fan-out,
//! server-initialized cursor, IPv6 `/64`-collapsed per-client caps, finite-JSON sanitization,
//! and single-snapshot paginated event replay.

use crate::db::{dumps_json, loads_json, utc_now_iso, Database, DbError, DbRead, DbTx, DbValue};
use axum::response::sse::Event;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use tokio_stream::Stream;

pub const DEFAULT_MAX_SUBSCRIBERS: usize = 100;
pub const DEFAULT_MAX_PER_CLIENT: usize = 5;
pub const MAX_PUBLIC_LIMIT: usize = 500;
const MAX_FETCH_LIMIT: usize = MAX_PUBLIC_LIMIT + 1; // 501 internal lookahead
const MAX_REDACT_OVERFETCH_PAGES: usize = 25;
const MAX_SEEN_IDS: usize = 2000;
const MAX_PENDING_GAPS: usize = 500;
const DEFAULT_GAP_TTL_SECONDS: f64 = 60.0;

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

/// Recursively sanitize JSON values so no NaN/Infinity floats ever serialize into SSE or REST JSON.
pub fn sanitize_json_value(value: Value) -> Value {
    match value {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Value::Null;
                }
            }
            Value::Number(n)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, sanitize_json_value(v));
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Collapse IPv6 client addresses to their `/64` prefix so an IPv6 `/64` holder cannot bypass
/// per-client SSE connection limits by rotating interface identifiers.
pub fn collapse_client_ip_for_sse(raw_ip: &str) -> String {
    let trimmed = raw_ip.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                if let Some(v4_mapped) = v6.to_ipv4_mapped() {
                    return v4_mapped.to_string();
                }
                let segs = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", segs[0], segs[1], segs[2], segs[3])
            }
        }
    } else {
        trimmed.chars().take(64).collect()
    }
}

#[derive(Debug, Clone)]
pub struct SseLimitError {
    pub status_code: u16,
    pub message: String,
}

#[derive(Debug, Clone)]
struct GapInterval {
    lo: i64,
    hi: i64,
    ts: Instant,
}

/// Per-subscriber monotonic contiguous gap tracker (strictly subscriber-local; never shared).
struct GapTracker {
    contiguous_id: i64,
    high_water: i64,
    gap_ttl: Duration,
    intervals: Vec<GapInterval>,
}

impl GapTracker {
    fn new(initial_id: i64, gap_ttl: Duration) -> Self {
        let floor = initial_id.max(0);
        Self {
            contiguous_id: floor,
            high_water: floor,
            gap_ttl,
            intervals: Vec::new(),
        }
    }

    fn recompute_contiguous(&mut self) {
        if self.intervals.is_empty() {
            if self.high_water > self.contiguous_id {
                self.contiguous_id = self.high_water;
            }
        } else if let Some(first) = self.intervals.first() {
            let candidate = first.lo.saturating_sub(1);
            if candidate > self.contiguous_id {
                self.contiguous_id = candidate;
            }
        }
    }

    fn remove_id(&mut self, ev_id: i64) {
        if self.intervals.is_empty() {
            return;
        }
        let mut updated = Vec::with_capacity(self.intervals.len() + 1);
        for iv in self.intervals.drain(..) {
            if ev_id < iv.lo || ev_id > iv.hi {
                updated.push(iv);
            } else if iv.lo == iv.hi {
                continue;
            } else if ev_id == iv.lo {
                updated.push(GapInterval {
                    lo: iv.lo + 1,
                    hi: iv.hi,
                    ts: iv.ts,
                });
            } else if ev_id == iv.hi {
                updated.push(GapInterval {
                    lo: iv.lo,
                    hi: iv.hi - 1,
                    ts: iv.ts,
                });
            } else {
                updated.push(GapInterval {
                    lo: iv.lo,
                    hi: ev_id - 1,
                    ts: iv.ts,
                });
                updated.push(GapInterval {
                    lo: ev_id + 1,
                    hi: iv.hi,
                    ts: iv.ts,
                });
            }
        }
        if updated.len() > MAX_PENDING_GAPS {
            let drop_n = updated.len() - MAX_PENDING_GAPS;
            updated.drain(0..drop_n);
        }
        self.intervals = updated;
    }

    fn expire(&mut self, now: Instant, suppressed: &HashSet<i64>) {
        self.intervals
            .retain(|iv| now.saturating_duration_since(iv.ts) <= self.gap_ttl);
        for &sid in suppressed {
            self.remove_id(sid);
        }
        self.recompute_contiguous();
    }

    fn observe(&mut self, ev_id: i64, now: Instant, suppressed: &HashSet<i64>) {
        self.expire(now, suppressed);
        if ev_id > self.high_water {
            if ev_id > self.high_water + 1 {
                self.intervals.push(GapInterval {
                    lo: self.high_water + 1,
                    hi: ev_id - 1,
                    ts: now,
                });
                if self.intervals.len() > MAX_PENDING_GAPS {
                    let drop_n = self.intervals.len() - MAX_PENDING_GAPS;
                    self.intervals.drain(0..drop_n);
                }
            }
            self.high_water = ev_id;
            for &sid in suppressed {
                self.remove_id(sid);
            }
        } else {
            self.remove_id(ev_id);
        }
        self.recompute_contiguous();
    }
}

struct BrokerState {
    client_counts: HashMap<String, usize>,
    reserved_slots: usize,
    active_subscribers: usize,
    /// Server-initialized global cursor; client `since_id` NEVER mutates this!
    global_cursor_id: i64,
    cursor_initialized: bool,
}

#[derive(Clone)]
pub struct SSEBroker {
    db: Database,
    tx: broadcast::Sender<Value>,
    state: Arc<Mutex<BrokerState>>,
    max_subscribers: usize,
    max_per_client: usize,
    gap_ttl: Duration,
}

/// RAII slot guard guaranteeing per-client and global SSE slot release even on abrupt disconnect.
pub struct SseSlotGuard {
    broker: SSEBroker,
    client_key: String,
    released: bool,
}

impl Drop for SseSlotGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.broker.release_client_slot(&self.client_key);
        }
    }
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
        Self::with_limits(db, max_subscribers, max_per_client)
    }

    pub fn with_limits(db: Database, max_subscribers: usize, max_per_client: usize) -> Self {
        let (tx, _rx) = broadcast::channel(512);
        Self {
            db,
            tx,
            state: Arc::new(Mutex::new(BrokerState {
                client_counts: HashMap::new(),
                reserved_slots: 0,
                active_subscribers: 0,
                global_cursor_id: 0,
                cursor_initialized: false,
            })),
            max_subscribers: max_subscribers.max(1),
            max_per_client: max_per_client.max(1),
            gap_ttl: Duration::from_secs_f64(DEFAULT_GAP_TTL_SECONDS),
        }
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

    /// Acquire a per-client + global SSE slot using IPv6 `/64` collapsing.
    pub fn acquire_client_slot(&self, raw_client_key: &str) -> Result<SseSlotGuard, SseLimitError> {
        let collapsed = collapse_client_ip_for_sse(raw_client_key);
        let mut st = self.state.lock();
        if st.reserved_slots.max(st.active_subscribers) >= self.max_subscribers {
            return Err(SseLimitError {
                status_code: 503,
                message: "Live stream is temporarily at capacity; please reconnect shortly."
                    .to_string(),
            });
        }
        let current = st.client_counts.get(&collapsed).copied().unwrap_or(0);
        if current >= self.max_per_client {
            return Err(SseLimitError {
                status_code: 429,
                message: "Too many concurrent live stream connections from this client.".to_string(),
            });
        }
        st.client_counts.insert(collapsed.clone(), current + 1);
        st.reserved_slots += 1;
        Ok(SseSlotGuard {
            broker: self.clone(),
            client_key: collapsed,
            released: false,
        })
    }

    fn release_client_slot(&self, collapsed_key: &str) {
        let mut st = self.state.lock();
        if let Some(cnt) = st.client_counts.get_mut(collapsed_key) {
            if *cnt <= 1 {
                st.client_counts.remove(collapsed_key);
            } else {
                *cnt -= 1;
            }
            st.reserved_slots = st.reserved_slots.saturating_sub(1);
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
        let mut envelope = clean_map;
        envelope.insert("id".to_string(), json!(event_id));
        envelope.insert("type".to_string(), json!(safe_type));
        envelope.insert("timestamp".to_string(), json!(ts));
        Ok(Value::Object(envelope))
    }

    /// Broadcast an already-persisted event envelope to all connected subscribers.
    pub fn publish_envelope(&self, envelope: Value) {
        let clean = sanitize_json_value(envelope);
        if let Some(ev_id) = clean.get("id").and_then(Value::as_i64) {
            let mut st = self.state.lock();
            if st.cursor_initialized && ev_id == st.global_cursor_id + 1 {
                st.global_cursor_id = ev_id;
            }
        }
        let _ = self.tx.send(clean);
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

    async fn fetch_events_page_on_read(
        read: &DbRead<'_>,
        since_id: i64,
        limit: usize,
        event_type: Option<&str>,
        include_suppressed: bool,
    ) -> Result<(Vec<Value>, i64, usize, HashSet<i64>), DbError> {
        let capped = limit.clamp(1, MAX_FETCH_LIMIT) as i64;
        let quarantine_guard = "(e.finding_id IS NULL OR NOT EXISTS (\
            SELECT 1 FROM findings f WHERE f.id = e.finding_id \
            AND (COALESCE(f.quarantined, 0) = 1 OR f.status = 'quarantined')))";
        let rows = if let Some(et) = event_type.filter(|s| !s.trim().is_empty()) {
            let sql = format!(
                "SELECT e.id, e.event_type, e.payload_json, e.created_at, 1 AS is_visible \
                 FROM events e WHERE e.id > ? AND e.event_type = ? AND {quarantine_guard} \
                 ORDER BY e.id ASC LIMIT ?"
            );
            read.query_all(
                &sql,
                &[
                    DbValue::Int(since_id),
                    DbValue::from(et.trim()),
                    DbValue::Int(capped),
                ],
            )
            .await?
        } else if include_suppressed {
            let sql = format!(
                "SELECT e.id, e.event_type, e.payload_json, e.created_at, \
                 CASE WHEN {quarantine_guard} THEN 1 ELSE 0 END AS is_visible \
                 FROM events e WHERE e.id > ? ORDER BY e.id ASC LIMIT ?"
            );
            read.query_all(&sql, &[DbValue::Int(since_id), DbValue::Int(capped)])
                .await?
        } else {
            let sql = format!(
                "SELECT e.id, e.event_type, e.payload_json, e.created_at, 1 AS is_visible \
                 FROM events e WHERE e.id > ? AND {quarantine_guard} \
                 ORDER BY e.id ASC LIMIT ?"
            );
            read.query_all(&sql, &[DbValue::Int(since_id), DbValue::Int(capped)])
                .await?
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
        let eff_since = since_id.max(0);
        let eff_limit = limit.clamp(1, MAX_PUBLIC_LIMIT);
        let target = eff_limit + 1;

        let mut collected: Vec<Value> = Vec::new();
        let mut cursor = eff_since;
        let read = self.db.read().await;
        for _ in 0..MAX_REDACT_OVERFETCH_PAGES {
            if collected.len() >= target {
                break;
            }
            let needed = target - collected.len();
            let batch_limit = if cursor == eff_since {
                needed.min(MAX_FETCH_LIMIT)
            } else {
                needed.clamp(64, MAX_FETCH_LIMIT)
            };
            let (page, last_raw_id, raw_count, _) =
                Self::fetch_events_page_on_read(&read, cursor, batch_limit, event_type, false)
                    .await?;
            collected.extend(page);
            if last_raw_id > cursor {
                cursor = last_raw_id;
            }
            if raw_count < batch_limit || collected.len() >= target {
                break;
            }
        }

        let has_more = collected.len() > eff_limit;
        let events: Vec<Value> = collected.into_iter().take(eff_limit).collect();
        let last_event_id = events
            .last()
            .and_then(|e| e.get("id"))
            .and_then(Value::as_i64)
            .unwrap_or(cursor);

        Ok(json!({
            "events": events,
            "last_event_id": last_event_id,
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
        let eff_keepalive = Duration::from_secs_f64(keepalive_seconds.max(5.0));
        let deadline =
            max_duration_seconds.map(|d| Instant::now() + Duration::from_secs_f64(d.max(0.5)));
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

            let initial_floor = since_id.map(|s| s.max(0)).unwrap_or(db_latest);
            let mut tracker = GapTracker::new(initial_floor, broker.gap_ttl);
            let mut delivered_set: HashSet<i64> = HashSet::new();
            let mut delivered_order: VecDeque<i64> = VecDeque::new();
            let mut replay_suppressed: HashSet<i64> = HashSet::new();
            let mut sent = 0usize;

            let init_payload = json!({
                "type": "connected",
                "timestamp": utc_now_iso(),
                "message": "Connected to AI Watchdogs India live telemetry stream",
                "subscribers": sub_count,
                "last_event_id": tracker.contiguous_id,
            });
            if out_tx
                .send(Ok(Event::default()
                    .retry(Duration::from_secs(5))
                    .event("connected")
                    .data(init_payload.to_string())))
                .await
                .is_err()
            {
                return;
            }
            sent += 1;
            if max_events.is_some_and(|m| sent >= m) {
                return;
            }

            // Durable subscriber-local replay when client supplied since_id / Last-Event-ID
            if since_id.is_some() {
                let mut replay_cursor = initial_floor;
                let batch_size = 200usize;
                for _ in 0..50 {
                    let page_res = {
                        let r = broker.db.read().await;
                        Self::fetch_events_page_on_read(&r, replay_cursor, batch_size, None, true)
                            .await
                    };
                    let Ok((replayed, last_raw_id, raw_count, committed_ids)) = page_res else {
                        break;
                    };
                    let visible_ids: HashSet<i64> = replayed
                        .iter()
                        .filter_map(|ev| ev.get("id").and_then(Value::as_i64))
                        .collect();
                    for cid in committed_ids {
                        if !visible_ids.contains(&cid) {
                            replay_suppressed.insert(cid);
                        }
                    }
                    if last_raw_id > replay_cursor {
                        replay_cursor = last_raw_id;
                    }
                    for ev in replayed {
                        let ev_id = ev.get("id").and_then(Value::as_i64).unwrap_or(0);
                        if ev_id <= initial_floor
                            || ev_id <= tracker.contiguous_id
                            || delivered_set.contains(&ev_id)
                        {
                            continue;
                        }
                        delivered_set.insert(ev_id);
                        delivered_order.push_back(ev_id);
                        while delivered_order.len() > MAX_SEEN_IDS {
                            if let Some(old) = delivered_order.pop_front() {
                                delivered_set.remove(&old);
                            }
                        }
                        tracker.observe(ev_id, Instant::now(), &replay_suppressed);
                        let ev_type = sanitize_event_type(
                            ev.get("type").and_then(Value::as_str).unwrap_or("whisper"),
                        );
                        if out_tx
                            .send(Ok(Event::default()
                                .id(tracker.contiguous_id.to_string())
                                .event(ev_type)
                                .data(ev.to_string())))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        sent += 1;
                        if max_events.is_some_and(|m| sent >= m) {
                            return;
                        }
                    }
                    if raw_count < batch_size {
                        break;
                    }
                }
            }

            let mut last_keepalive = Instant::now();
            loop {
                let mut wait = eff_keepalive;
                if let Some(dl) = deadline {
                    let now = Instant::now();
                    if now >= dl {
                        tracker.expire(now, &replay_suppressed);
                        let rec = json!({
                            "type": "reconnect",
                            "reason": "stream_cycle",
                            "last_event_id": tracker.contiguous_id,
                            "timestamp": utc_now_iso(),
                        });
                        let _ = out_tx
                            .send(Ok(Event::default()
                                .event("reconnect")
                                .data(rec.to_string())))
                            .await;
                        return;
                    }
                    wait = wait.min(dl.saturating_duration_since(now));
                }

                match tokio::time::timeout(wait.max(Duration::from_millis(50)), rx.recv()).await {
                    Ok(Ok(event)) => {
                        let ev_id_opt = event.get("id").and_then(Value::as_i64);
                        let mut frame = Event::default();
                        if let Some(ev_id) = ev_id_opt {
                            if ev_id <= initial_floor
                                || ev_id <= tracker.contiguous_id
                                || delivered_set.contains(&ev_id)
                            {
                                continue;
                            }
                            delivered_set.insert(ev_id);
                            delivered_order.push_back(ev_id);
                            while delivered_order.len() > MAX_SEEN_IDS {
                                if let Some(old) = delivered_order.pop_front() {
                                    delivered_set.remove(&old);
                                }
                            }
                            tracker.observe(ev_id, Instant::now(), &replay_suppressed);
                            frame = frame.id(tracker.contiguous_id.to_string());
                        }
                        let ev_type = sanitize_event_type(
                            event
                                .get("type")
                                .and_then(Value::as_str)
                                .unwrap_or("whisper"),
                        );
                        if out_tx
                            .send(Ok(frame.event(ev_type).data(event.to_string())))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        sent += 1;
                        last_keepalive = Instant::now();
                        if max_events.is_some_and(|m| sent >= m) {
                            return;
                        }
                    }
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                        continue;
                    }
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        return;
                    }
                    Err(_) => {
                        let now = Instant::now();
                        if let Some(dl) = deadline {
                            if now >= dl {
                                tracker.expire(now, &replay_suppressed);
                                let rec = json!({
                                    "type": "reconnect",
                                    "reason": "stream_cycle",
                                    "last_event_id": tracker.contiguous_id,
                                    "timestamp": utc_now_iso(),
                                });
                                let _ = out_tx
                                    .send(Ok(Event::default()
                                        .event("reconnect")
                                        .data(rec.to_string())))
                                    .await;
                                return;
                            }
                        }
                        if now.saturating_duration_since(last_keepalive) >= eff_keepalive {
                            if out_tx
                                .send(Ok(Event::default()
                                    .comment(format!("keepalive {}", utc_now_iso()))))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            last_keepalive = now;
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
        assert_eq!(collapse_client_ip_for_sse("::ffff:203.0.113.5"), "203.0.113.5");
    }

    #[tokio::test]
    async fn sse_pagination_empty_page_and_ipv6_slot_caps() {
        let db = Database::open_in_memory().await.expect("db");
        let broker = SSEBroker::with_limits(db.clone(), 10, 2);

        let g1 = broker.acquire_client_slot("2001:db8:1:2::1").expect("slot 1");
        let g2 = broker.acquire_client_slot("2001:db8:1:2::9999").expect("slot 2");
        let err = broker.acquire_client_slot("2001:db8:1:2::aaaa").err().expect("cap hit");
        assert_eq!(err.status_code, 429);
        drop(g1);
        drop(g2);

        // Persist 3 events
        let mut tx = db.tx().await.expect("tx");
        for i in 1..=3 {
            let mut m = Map::new();
            m.insert("msg".into(), json!(format!("ev-{i}")));
            broker.persist_event(&mut tx, "whisper", m, None, None).await.expect("persist");
        }
        tx.commit().await.expect("commit");

        let page1 = broker.list_events_page(0, 2, None).await.expect("page1");
        assert_eq!(page1["events"].as_array().map(Vec::len), Some(2));
        assert_eq!(page1["has_more"], json!(true));
        let last1 = page1["last_event_id"].as_i64().unwrap_or(0);

        let page2 = broker.list_events_page(last1, 2, None).await.expect("page2");
        assert_eq!(page2["events"].as_array().map(Vec::len), Some(1));
        assert_eq!(page2["has_more"], json!(false));
        let last2 = page2["last_event_id"].as_i64().unwrap_or(0);

        // Empty page keeps last_event_id == since_id without skipping
        let empty = broker.list_events_page(last2, 2, None).await.expect("empty");
        assert_eq!(empty["events"].as_array().map(Vec::len), Some(0));
        assert_eq!(empty["last_event_id"], json!(last2));
    }
}
