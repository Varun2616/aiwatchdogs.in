"""Durable database-backed Server-Sent Events (SSE) broker for live swarm telemetry.

Combines fast in-process fan-out with durable monotonic integer IDs persisted in the
``events`` table so ``Last-Event-ID`` / ``since_id`` replay and cross-instance delivery
(e.g. Vercel Fluid Compute / Neon Postgres) work reliably without lost events.

Hardening controls:
- Strict global and per-client concurrent SSE subscriber caps.
- Single coalesced background DB poller running DB queries via ``asyncio.to_thread()``
  (O(1) DB query rate regardless of subscriber count, zero asyncio event-loop blocking).
- Quarantine-aware event filtering so redacted/quarantined findings never leak on replay.
- Strict single-line SSE ``event:`` token validation rejecting CR/LF frame injection.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable
from typing import TYPE_CHECKING, Any

from aiwatchdogs.hub.database import dumps_json, loads_json, utc_now_iso

if TYPE_CHECKING:
    from aiwatchdogs.hub.database import Database

_SAFE_EVENT_TYPE_RE = re.compile(r"^[a-z0-9_.-]{1,64}$")
DEFAULT_MAX_SUBSCRIBERS = int(os.environ.get("AIWATCHDOGS_SSE_MAX_SUBSCRIBERS", "100"))
DEFAULT_MAX_PER_CLIENT = int(os.environ.get("AIWATCHDOGS_SSE_MAX_PER_CLIENT", "5"))
DEFAULT_POLL_SECONDS = max(1.0, float(os.environ.get("AIWATCHDOGS_SSE_POLL_SECONDS", "8.0")))
DEFAULT_GAP_TTL_SECONDS = max(5.0, float(os.environ.get("AIWATCHDOGS_SSE_GAP_TTL_SECONDS", "60.0")))
_MAX_PENDING_GAPS = 500
_MAX_SEEN_IDS = 2000
_MAX_PUBLIC_LIMIT = 500
_MAX_FETCH_LIMIT = _MAX_PUBLIC_LIMIT + 1  # 501: allows exact limit+1 lookahead for has_more
_MAX_REDACT_OVERFETCH_PAGES = 25


def _sanitize_json_value(value: Any) -> Any:
    """Recursively replace non-finite floats (NaN/Infinity/-Infinity) with None for RFC-8259 JSON."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_json_value(item) for item in value]
    return value


class SSESubscriberLimitError(Exception):
    """Raised when global or per-client concurrent SSE subscriber limits are exceeded."""

    def __init__(self, message: str, *, status_code: int = 429) -> None:
        super().__init__(message)
        self.status_code = status_code


def _sanitize_event_type(event_type: str) -> str:
    cleaned = str(event_type or "whisper").strip().lower()
    if _SAFE_EVENT_TYPE_RE.fullmatch(cleaned):
        return cleaned
    return "whisper"


class _GapTracker:
    """Tracks out-of-order missing integer event IDs as sorted disjoint intervals.

    Maintains a monotonically non-decreasing ``contiguous_id`` that never
    advances past an unresolved gap (until filled, suppressed, or expired past
    ``gap_ttl_seconds``), ensuring SSE wire ``id:`` cursors never skip
    late-committing transactions and never move backward.
    """

    def __init__(
        self,
        initial_id: int,
        *,
        gap_ttl_seconds: float,
        max_intervals: int = _MAX_PENDING_GAPS,
    ) -> None:
        floor = max(0, int(initial_id))
        self.contiguous_id: int = floor
        self.high_water: int = floor
        self._gap_ttl_seconds: float = max(0.0, float(gap_ttl_seconds))
        self._max_intervals: int = max(1, int(max_intervals))
        self._intervals: list[list[Any]] = []

    def _recompute_contiguous(self) -> None:
        if not self._intervals:
            if self.high_water > self.contiguous_id:
                self.contiguous_id = self.high_water
        else:
            lowest_gap = int(self._intervals[0][0])
            if lowest_gap - 1 > self.contiguous_id:
                self.contiguous_id = lowest_gap - 1

    def _remove_id(self, ev_id: int) -> None:
        if not self._intervals:
            return
        updated: list[list[Any]] = []
        for lo, hi, ts in self._intervals:
            if ev_id < lo or ev_id > hi:
                updated.append([lo, hi, ts])
            elif lo == hi:
                continue
            elif ev_id == lo:
                updated.append([lo + 1, hi, ts])
            elif ev_id == hi:
                updated.append([lo, hi - 1, ts])
            else:
                updated.append([lo, ev_id - 1, ts])
                updated.append([ev_id + 1, hi, ts])
        self._intervals = updated
        if len(self._intervals) > self._max_intervals:
            self._intervals = self._intervals[-self._max_intervals :]

    def expire(self, now_mono: float, *, suppressed_ids: set[int] | None = None) -> None:
        if self._intervals:
            self._intervals = [
                iv for iv in self._intervals if (now_mono - float(iv[2])) <= self._gap_ttl_seconds
            ]
        if suppressed_ids:
            for sid in suppressed_ids:
                self._remove_id(sid)
        self._recompute_contiguous()

    def observe(
        self,
        ev_id: int,
        now_mono: float,
        *,
        suppressed_ids: set[int] | None = None,
    ) -> None:
        self.expire(now_mono, suppressed_ids=suppressed_ids)
        if ev_id > self.high_water:
            if ev_id > self.high_water + 1:
                self._intervals.append([self.high_water + 1, ev_id - 1, now_mono])
                if len(self._intervals) > self._max_intervals:
                    self._intervals = self._intervals[-self._max_intervals :]
            self.high_water = ev_id
            if suppressed_ids:
                for sid in suppressed_ids:
                    self._remove_id(sid)
        else:
            self._remove_id(ev_id)
        self._recompute_contiguous()


class SSEBroker:
    """Durable-event-aware asyncio fan-out broker for FastAPI SSE streams."""

    def __init__(
        self,
        db: Database | None = None,
        max_queue_size: int = 200,
        max_subscribers: int = DEFAULT_MAX_SUBSCRIBERS,
        max_per_client: int = DEFAULT_MAX_PER_CLIENT,
        cross_instance_poll_seconds: float = DEFAULT_POLL_SECONDS,
    ) -> None:
        self._db = db
        self._state_lock = threading.Lock()
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._client_counts: dict[str, int] = {}
        self._reserved_slots: int = 0
        self._max_queue_size = max(10, int(max_queue_size))
        self._max_subscribers = max(1, int(max_subscribers))
        self._max_per_client = max(1, int(max_per_client))
        self._poll_interval = max(1.0, float(cross_instance_poll_seconds))
        self._loop: asyncio.AbstractEventLoop | None = None
        self._poller_task: asyncio.Task[None] | None = None
        self._poller_last_id: int = 0
        self._poller_initialized: bool = False
        self._pending_gap_ids: dict[int, float] = {}
        self._poller_seen_ids: OrderedDict[int, None] = OrderedDict()
        self._suppressed_ids: OrderedDict[int, None] = OrderedDict()
        self._gap_ttl_seconds: float = DEFAULT_GAP_TTL_SECONDS

    def _mark_seen_locked(self, ev_id: int) -> None:
        self._pending_gap_ids.pop(ev_id, None)
        self._poller_seen_ids[ev_id] = None
        self._poller_seen_ids.move_to_end(ev_id)
        while len(self._poller_seen_ids) > _MAX_SEEN_IDS:
            self._poller_seen_ids.popitem(last=False)

    def _mark_suppressed_locked(self, ev_id: int) -> None:
        self._suppressed_ids[ev_id] = None
        self._suppressed_ids.move_to_end(ev_id)
        while len(self._suppressed_ids) > _MAX_SEEN_IDS:
            self._suppressed_ids.popitem(last=False)

    def _get_suppressed_snapshot(self) -> set[int]:
        with self._state_lock:
            return set(self._suppressed_ids.keys())

    def _record_gaps_locked(
        self,
        prev_high: int,
        new_high: int,
        observed_ids: set[int],
        now_mono: float,
    ) -> None:
        if new_high <= prev_high + 1:
            return
        start_id = max(prev_high + 1, new_high - _MAX_PENDING_GAPS)
        for missing_id in range(start_id, new_high):
            if (
                missing_id in observed_ids
                or missing_id in self._poller_seen_ids
                or missing_id in self._suppressed_ids
            ):
                continue
            self._pending_gap_ids.setdefault(missing_id, now_mono)
        while len(self._pending_gap_ids) > _MAX_PENDING_GAPS:
            oldest_key = min(self._pending_gap_ids, key=self._pending_gap_ids.__getitem__)
            self._pending_gap_ids.pop(oldest_key, None)

    @property
    def subscriber_count(self) -> int:
        with self._state_lock:
            return len(self._subscribers)

    @property
    def reserved_slot_count(self) -> int:
        with self._state_lock:
            return self._reserved_slots

    def acquire_client_slot(self, client_key: str) -> None:
        """Reserve an SSE subscriber slot enforcing global and per-client limits."""
        with self._state_lock:
            if max(self._reserved_slots, len(self._subscribers)) >= self._max_subscribers:
                raise SSESubscriberLimitError(
                    "Live stream is temporarily at capacity; please reconnect shortly.",
                    status_code=503,
                )
            current = self._client_counts.get(client_key, 0)
            if current >= self._max_per_client:
                raise SSESubscriberLimitError(
                    "Too many concurrent live stream connections from this client.",
                    status_code=429,
                )
            self._client_counts[client_key] = current + 1
            self._reserved_slots += 1

    def release_client_slot(self, client_key: str) -> None:
        """Release a previously reserved SSE subscriber slot."""
        with self._state_lock:
            current = self._client_counts.get(client_key, 0)
            if current <= 0:
                return
            if current == 1:
                self._client_counts.pop(client_key, None)
            else:
                self._client_counts[client_key] = current - 1
            self._reserved_slots = max(0, self._reserved_slots - 1)

    def _enqueue(self, queue: asyncio.Queue[dict[str, Any]], event: dict[str, Any]) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            pass

    def persist_event(
        self,
        conn: Any,
        event_type: str,
        payload: dict[str, Any],
        *,
        created_at: str | None = None,
        finding_id: str | None = None,
    ) -> dict[str, Any]:
        """Persist an event inside an active DB transaction and return its monotonic envelope."""
        ts = created_at or utc_now_iso()
        safe_type = _sanitize_event_type(event_type)
        clean_payload = _sanitize_json_value(dict(payload))
        if "id" in clean_payload:
            clean_payload.setdefault("item_id", clean_payload.pop("id"))
        resolved_finding_id = (
            str(finding_id or clean_payload.get("finding_id") or "").strip() or None
        )
        row = conn.execute(
            "INSERT INTO events (event_type, finding_id, payload_json, created_at) "
            "VALUES (?, ?, ?, ?) RETURNING id",
            (safe_type, resolved_finding_id, dumps_json(clean_payload), ts),
        ).fetchone()
        event_id = int(row["id"]) if row is not None else 0
        return {
            **clean_payload,
            "id": event_id,
            "type": safe_type,
            "timestamp": ts,
        }

    def publish(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        event_id: int | None = None,
        timestamp: str | None = None,
        persist: bool = True,
        finding_id: str | None = None,
    ) -> dict[str, Any]:
        """Persist (if not already persisted) and broadcast an event to all SSE subscribers."""
        ts = timestamp or utc_now_iso()
        safe_type = _sanitize_event_type(event_type)
        clean_payload = _sanitize_json_value(dict(payload))
        if "id" in clean_payload:
            clean_payload.setdefault("item_id", clean_payload.pop("id"))
        assigned_id = event_id
        if assigned_id is None and persist and self._db is not None:
            try:
                with self._db.transaction() as conn:
                    persisted = self.persist_event(
                        conn,
                        safe_type,
                        clean_payload,
                        created_at=ts,
                        finding_id=finding_id,
                    )
                    assigned_id = int(persisted["id"])
                    ts = str(persisted["timestamp"])
            except Exception:
                assigned_id = None

        envelope: dict[str, Any] = {
            **clean_payload,
            "type": safe_type,
            "timestamp": ts,
        }
        with self._state_lock:
            if assigned_id is not None:
                envelope["id"] = assigned_id
                if self._subscribers:
                    prev_high = self._poller_last_id
                    self._mark_seen_locked(assigned_id)
                    # Only advance the shared poller cursor for contiguous IDs once initialized; if
                    # assigned_id > prev_high + 1 (e.g. a burst of cross-instance writes
                    # or an uncommitted concurrent transaction), leave _poller_last_id at
                    # prev_high so _poll_once() paginates every intervening committed event
                    # without hitting the _MAX_PENDING_GAPS cap, and skips assigned_id via
                    # _poller_seen_ids.
                    if self._poller_initialized and assigned_id == prev_high + 1:
                        self._poller_last_id = assigned_id
                else:
                    # Keep poller cursor and gap tracking idle when no subscribers are connected.
                    self._poller_last_id = 0
                    self._poller_initialized = False
                    self._pending_gap_ids.clear()
            subscribers_snapshot = list(self._subscribers)
            target_loop = self._loop

        if subscribers_snapshot:
            try:
                running_loop = asyncio.get_running_loop()
            except RuntimeError:
                running_loop = None

            if running_loop is not None and (target_loop is None or running_loop is target_loop):
                for queue in subscribers_snapshot:
                    self._enqueue(queue, envelope)
            elif target_loop is not None and target_loop.is_running():
                for queue in subscribers_snapshot:
                    try:
                        target_loop.call_soon_threadsafe(self._enqueue, queue, envelope)
                    except RuntimeError:
                        break

        return envelope

    def publish_envelope(self, envelope: dict[str, Any]) -> None:
        """Broadcast an already-persisted event envelope without double-writing to DB."""
        event_type = _sanitize_event_type(str(envelope.get("type") or "whisper"))
        raw_id = envelope.get("id")
        event_id: int | None = (
            int(raw_id)
            if isinstance(raw_id, int) or (isinstance(raw_id, str) and raw_id.isdigit())
            else None
        )
        ts = str(envelope.get("timestamp") or utc_now_iso())
        payload = {k: v for k, v in envelope.items() if k not in {"id", "type", "timestamp"}}
        self.publish(
            event_type,
            payload,
            event_id=event_id,
            timestamp=ts,
            persist=False,
        )

    @staticmethod
    def _fetch_events_page_on_conn(
        conn: Any,
        since_id: int,
        *,
        limit: int = 200,
        event_type: str | None = None,
        include_suppressed: bool = False,
    ) -> tuple[list[dict[str, Any]], int, int, set[int]]:
        """Execute a single page query on an already-open read connection."""
        capped = max(1, min(int(limit), _MAX_FETCH_LIMIT))
        quarantine_guard = (
            "(e.finding_id IS NULL OR NOT EXISTS ("
            "SELECT 1 FROM findings f WHERE f.id = e.finding_id "
            "AND (COALESCE(f.quarantined, 0) = 1 OR f.status = 'quarantined')))"
        )
        if event_type:
            rows = conn.execute(
                f"""
                SELECT e.id, e.event_type, e.payload_json, e.created_at, 1 AS is_visible
                FROM events e
                WHERE e.id > ? AND e.event_type = ? AND {quarantine_guard}
                ORDER BY e.id ASC
                LIMIT ?
                """,
                (since_id, event_type, capped),
            ).fetchall()
        elif include_suppressed:
            rows = conn.execute(
                f"""
                SELECT e.id, e.event_type, e.payload_json, e.created_at,
                       CASE WHEN {quarantine_guard} THEN 1 ELSE 0 END AS is_visible
                FROM events e
                WHERE e.id > ?
                ORDER BY e.id ASC
                LIMIT ?
                """,
                (since_id, capped),
            ).fetchall()
        else:
            rows = conn.execute(
                f"""
                SELECT e.id, e.event_type, e.payload_json, e.created_at, 1 AS is_visible
                FROM events e
                WHERE e.id > ? AND {quarantine_guard}
                ORDER BY e.id ASC
                LIMIT ?
                """,
                (since_id, capped),
            ).fetchall()
        results: list[dict[str, Any]] = []
        last_raw_id = int(since_id)
        committed_ids: set[int] = set()
        for r in rows:
            ev_id = int(r["id"])
            committed_ids.add(ev_id)
            if ev_id > last_raw_id:
                last_raw_id = ev_id
            if int(r["is_visible"]) != 1:
                continue
            payload = loads_json(r["payload_json"], {})
            if not isinstance(payload, dict):
                payload = {}
            if payload.get("redacted") is True:
                continue
            if "id" in payload:
                payload.setdefault("item_id", payload.pop("id"))
            results.append(
                {
                    **payload,
                    "id": ev_id,
                    "type": _sanitize_event_type(str(r["event_type"])),
                    "timestamp": str(r["created_at"]),
                }
            )
        return results, last_raw_id, len(rows), committed_ids

    def _fetch_events_page(
        self,
        since_id: int,
        *,
        limit: int = 200,
        event_type: str | None = None,
        include_suppressed: bool = False,
    ) -> tuple[list[dict[str, Any]], int, int, set[int]]:
        """Fetch one page of persisted non-quarantined events.

        Returns ``(events, last_raw_id, raw_count, committed_ids)``. When
        ``include_suppressed=True`` (used by the live poller and SSE replay),
        quarantined/redacted rows are still filtered out of ``events`` but their
        IDs are included in ``committed_ids`` so committed suppressed rows are
        never misclassified as uncommitted transaction gaps.
        """
        if self._db is None:
            return [], int(since_id), 0, set()
        with self._db.read() as conn:
            return self._fetch_events_page_on_conn(
                conn,
                since_id,
                limit=limit,
                event_type=event_type,
                include_suppressed=include_suppressed,
            )

    def _collect_visible_events_snapshot(
        self,
        since_id: int,
        *,
        target_limit: int,
        event_type: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Collect up to ``target_limit`` visible events inside a single read snapshot.

        Continues scanning forward when Python-side redaction skips rows so callers get
        accurate pages and ``has_more`` lookahead even when redacted rows exist, and
        returns ``(events, max_scanned_id)`` from the same snapshot.
        """
        eff_since = max(0, int(since_id))
        if self._db is None:
            return [], eff_since
        target = max(1, min(int(target_limit), _MAX_FETCH_LIMIT))
        collected: list[dict[str, Any]] = []
        cursor = eff_since
        with self._db.read() as conn:
            for _ in range(_MAX_REDACT_OVERFETCH_PAGES):
                needed = target - len(collected)
                if needed <= 0:
                    break
                # Fetch at least ``needed`` rows (up to 501); when looping after redactions,
                # overfetch slightly to keep round-trips bounded.
                batch_limit = min(_MAX_FETCH_LIMIT, needed if cursor == eff_since else max(needed, 64))
                page, last_raw_id, raw_count, _ = self._fetch_events_page_on_conn(
                    conn,
                    cursor,
                    limit=batch_limit,
                    event_type=event_type,
                    include_suppressed=False,
                )
                collected.extend(page)
                if last_raw_id > cursor:
                    cursor = last_raw_id
                if raw_count < batch_limit or len(collected) >= target:
                    break
        return collected[:target], cursor

    def fetch_events_since(
        self,
        since_id: int,
        *,
        limit: int = 200,
        event_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch persisted non-quarantined, non-redacted events with strictly greater monotonic integer ID.

        Supports internal ``limit + 1`` lookahead up to 501 and loops past redacted rows
        within a single read snapshot so ``has_more`` checks remain accurate.
        """
        events, _ = self._collect_visible_events_snapshot(
            since_id,
            target_limit=limit,
            event_type=event_type,
        )
        return events

    def list_events_page(
        self,
        since_id: int = 0,
        *,
        limit: int = 100,
        event_type: str | None = None,
    ) -> dict[str, Any]:
        """Return a consistent paginated event window from a single DB read snapshot.

        On an empty page (no visible rows after ``since_id``), ``last_event_id`` stays at
        ``since_id`` (or the highest scanned ID within the SAME read snapshot) and NEVER
        performs a separate unlocked ``latest_event_id()`` read that could skip newly
        committed events.
        """
        eff_since = max(0, int(since_id))
        eff_limit = max(1, min(int(limit), _MAX_PUBLIC_LIMIT))
        fetched, max_scanned_id = self._collect_visible_events_snapshot(
            eff_since,
            target_limit=eff_limit + 1,
            event_type=event_type,
        )
        has_more = len(fetched) > eff_limit
        events = fetched[:eff_limit]
        last_event_id = int(events[-1]["id"]) if events else max_scanned_id
        return {
            "events": events,
            "last_event_id": last_event_id,
            "since_id": eff_since,
            "has_more": has_more,
        }

    def latest_event_id(self) -> int:
        """Return highest persisted monotonic event ID (0 if none)."""
        if self._db is None:
            return 0
        with self._db.read() as conn:
            row = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM events").fetchone()
            return int(row["max_id"]) if row is not None else 0

    def _ensure_poller_running(self, loop: asyncio.AbstractEventLoop, db_tail_id: int = 0) -> None:
        """Start the shared poller anchored strictly at the DB's live tail (never client since_id)."""
        if self._db is None:
            return
        safe_tail = max(0, int(db_tail_id))
        with self._state_lock:
            poller_inactive = self._poller_task is None or self._poller_task.done()
            if poller_inactive:
                if not self._poller_initialized:
                    self._poller_last_id = safe_tail
                    self._poller_initialized = True
                self._poller_task = loop.create_task(self._shared_cross_instance_poller())

    def _fetch_events_by_ids(self, event_ids: list[int]) -> tuple[list[dict[str, Any]], set[int]]:
        """Fetch committed non-quarantined events matching specific IDs (for late-committing gap recovery)."""
        if self._db is None or not event_ids:
            return [], set()
        ids = sorted({int(x) for x in event_ids if int(x) > 0})[:_MAX_PENDING_GAPS]
        if not ids:
            return [], set()
        placeholders = ", ".join("?" for _ in ids)
        quarantine_guard = (
            "(e.finding_id IS NULL OR NOT EXISTS ("
            "SELECT 1 FROM findings f WHERE f.id = e.finding_id "
            "AND (COALESCE(f.quarantined, 0) = 1 OR f.status = 'quarantined')))"
        )
        with self._db.read() as conn:
            rows = conn.execute(
                f"""
                SELECT e.id, e.event_type, e.payload_json, e.created_at,
                       CASE WHEN {quarantine_guard} THEN 1 ELSE 0 END AS is_visible
                FROM events e
                WHERE e.id IN ({placeholders})
                ORDER BY e.id ASC
                """,
                tuple(ids),
            ).fetchall()
        results: list[dict[str, Any]] = []
        found_raw_ids: set[int] = set()
        for r in rows:
            ev_id = int(r["id"])
            found_raw_ids.add(ev_id)
            if int(r["is_visible"]) != 1:
                continue
            payload = loads_json(r["payload_json"], {})
            if not isinstance(payload, dict):
                payload = {}
            if payload.get("redacted") is True:
                continue
            if "id" in payload:
                payload.setdefault("item_id", payload.pop("id"))
            results.append(
                {
                    **payload,
                    "id": ev_id,
                    "type": _sanitize_event_type(str(r["event_type"])),
                    "timestamp": str(r["created_at"]),
                }
            )
        return results, found_raw_ids

    async def _poll_once(self) -> None:
        """Run one poller cycle: resolve pending sequence gaps, then fetch newly committed events."""
        now_mono = time.monotonic()
        with self._state_lock:
            if not self._subscribers:
                return
            expired = [
                gid for gid, ts in self._pending_gap_ids.items() if (now_mono - ts) > self._gap_ttl_seconds
            ]
            for gid in expired:
                self._pending_gap_ids.pop(gid, None)
            pending_ids = sorted(self._pending_gap_ids.keys())

        if pending_ids:
            try:
                recovered, found_raw_ids = await asyncio.to_thread(self._fetch_events_by_ids, pending_ids)
            except Exception:
                recovered, found_raw_ids = [], set()
            if found_raw_ids:
                visible_recovered_ids = {int(ev["id"]) for ev in recovered if ev.get("id") is not None}
                suppressed_recovered = found_raw_ids - visible_recovered_ids
                to_deliver: list[dict[str, Any]] = []
                with self._state_lock:
                    for ev in recovered:
                        ev_id = int(ev.get("id") or 0)
                        if ev_id > 0 and ev_id not in self._poller_seen_ids:
                            to_deliver.append(ev)
                    for rid in found_raw_ids:
                        self._mark_seen_locked(rid)
                    for sid in suppressed_recovered:
                        self._mark_suppressed_locked(sid)
                    subscribers_snapshot = list(self._subscribers)
                for ev in to_deliver:
                    for queue in subscribers_snapshot:
                        self._enqueue(queue, ev)

        with self._state_lock:
            if not self._subscribers:
                return
            cursor = self._poller_last_id
        batch_limit = 100
        for _ in range(20):
            try:
                missed, last_raw_id, raw_count, committed_ids = await asyncio.to_thread(
                    self._fetch_events_page, cursor, limit=batch_limit, include_suppressed=True
                )
            except Exception:
                break
            prev_cursor = cursor
            to_deliver = []
            if last_raw_id > cursor:
                cursor = last_raw_id
                visible_ids = {int(ev["id"]) for ev in missed if ev.get("id") is not None}
                suppressed_in_batch = committed_ids - visible_ids
                with self._state_lock:
                    for ev in missed:
                        ev_id = int(ev.get("id") or 0)
                        if ev_id > 0 and ev_id not in self._poller_seen_ids:
                            to_deliver.append(ev)
                    for cid in committed_ids:
                        self._mark_seen_locked(cid)
                    for sid in suppressed_in_batch:
                        self._mark_suppressed_locked(sid)
                    if last_raw_id > self._poller_last_id:
                        self._record_gaps_locked(prev_cursor, last_raw_id, committed_ids, time.monotonic())
                        self._poller_last_id = last_raw_id
                    subscribers_snapshot = list(self._subscribers)
                for ev in to_deliver:
                    for queue in subscribers_snapshot:
                        self._enqueue(queue, ev)
            if raw_count < batch_limit:
                break

    async def _shared_cross_instance_poller(self) -> None:
        """Single O(1) background task polling DB via asyncio.to_thread and fanning out to subscribers."""
        current_task = asyncio.current_task()
        try:
            while self._db is not None:
                with self._state_lock:
                    if not self._subscribers:
                        break
                await asyncio.sleep(self._poll_interval)
                await self._poll_once()
        except asyncio.CancelledError:
            return
        finally:
            with self._state_lock:
                if self._poller_task is current_task:
                    self._poller_task = None

    async def subscribe(
        self,
        keepalive_seconds: float = 15.0,
        max_events: int | None = None,
        max_duration_seconds: float | None = None,
        since_id: int | None = None,
        cross_instance_poll_seconds: float = 2.0,
        client_key: str | None = None,
        on_close: Callable[[], None] | None = None,
    ) -> AsyncIterator[str]:
        """Yield formatted SSE frames with monotonic IDs, non-blocking DB reads, and bounded slots."""
        _ = cross_instance_poll_seconds  # Coalesced poller manages DB polling independently
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._max_queue_size)
        with self._state_lock:
            self._loop = loop
            self._subscribers.add(queue)
            sub_count = len(self._subscribers)
        sent = 0
        eff_keepalive = max(5.0, float(keepalive_seconds))

        try:
            db_latest_id = (
                await asyncio.to_thread(self.latest_event_id)
                if self._db is not None
                else 0
            )
            if since_id is not None:
                initial_floor_id = max(0, int(since_id))
            else:
                initial_floor_id = db_latest_id
            tracker = _GapTracker(initial_floor_id, gap_ttl_seconds=self._gap_ttl_seconds)
            delivered_ids: OrderedDict[int, None] = OrderedDict()

            def _record_delivered(ev_id: int) -> None:
                delivered_ids[ev_id] = None
                delivered_ids.move_to_end(ev_id)
                while len(delivered_ids) > _MAX_SEEN_IDS:
                    delivered_ids.popitem(last=False)

            # Initialize the shared poller strictly from DB live tail (NEVER client since_id)
            # so no client can blind the poller with since_id=999999999 or flood with since_id=0.
            self._ensure_poller_running(loop, db_latest_id)
            deadline = (loop.time() + max_duration_seconds) if max_duration_seconds is not None else None
            last_keepalive = loop.time()

            init_payload = {
                "type": "connected",
                "timestamp": utc_now_iso(),
                "message": "Connected to AI Watchdogs India live telemetry stream",
                "subscribers": sub_count,
                "last_event_id": tracker.contiguous_id,
            }
            yield "retry: 5000\n" + self._format_sse("connected", init_payload)
            sent += 1
            if max_events is not None and sent >= max_events:
                return

            # Durable per-subscriber replay of missed events when client provides since_id / Last-Event-ID.
            # Replay state is strictly subscriber-local and MUST NOT mutate shared _pending_gap_ids or
            # _suppressed_ids (gap tracking belongs solely to live poller progression).
            if since_id is not None and self._db is not None:
                replay_cursor = initial_floor_id
                replay_batch_size = 200
                replay_suppressed: set[int] = set()
                for _ in range(50):
                    replayed, last_raw_id, raw_count, committed_ids = await asyncio.to_thread(
                        self._fetch_events_page,
                        replay_cursor,
                        limit=replay_batch_size,
                        include_suppressed=True,
                    )
                    visible_ids = {int(ev["id"]) for ev in replayed if ev.get("id") is not None}
                    suppressed_in_batch = committed_ids - visible_ids
                    if last_raw_id > replay_cursor:
                        replay_cursor = last_raw_id
                    if suppressed_in_batch:
                        replay_suppressed.update(suppressed_in_batch)
                    suppressed_snapshot = self._get_suppressed_snapshot() | replay_suppressed
                    for ev in replayed:
                        ev_id = int(ev.get("id") or 0)
                        if (
                            ev_id <= initial_floor_id
                            or ev_id <= tracker.contiguous_id
                            or ev_id in delivered_ids
                        ):
                            continue
                        _record_delivered(ev_id)
                        tracker.observe(ev_id, time.monotonic(), suppressed_ids=suppressed_snapshot)
                        yield self._format_sse(
                            str(ev.get("type", "whisper")),
                            ev,
                            event_id=tracker.contiguous_id,
                        )
                        sent += 1
                        if max_events is not None and sent >= max_events:
                            return
                    if suppressed_in_batch and last_raw_id > tracker.high_water:
                        tracker.observe(last_raw_id, time.monotonic(), suppressed_ids=suppressed_snapshot)
                    if raw_count < replay_batch_size:
                        break

            while True:
                wait_timeout = eff_keepalive
                if deadline is not None:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        tracker.expire(time.monotonic(), suppressed_ids=self._get_suppressed_snapshot())
                        yield f": keepalive {utc_now_iso()}\n\n"
                        yield self._format_sse(
                            "reconnect",
                            {
                                "type": "reconnect",
                                "reason": "stream_cycle",
                                "last_event_id": tracker.contiguous_id,
                                "timestamp": utc_now_iso(),
                            },
                        )
                        return
                    wait_timeout = min(wait_timeout, remaining)

                try:
                    event = await asyncio.wait_for(queue.get(), timeout=max(0.05, wait_timeout))
                    ev_id_raw = event.get("id")
                    ev_id = int(ev_id_raw) if ev_id_raw is not None else None
                    wire_id: int | None = None
                    if ev_id is not None:
                        if (
                            ev_id <= initial_floor_id
                            or ev_id <= tracker.contiguous_id
                            or ev_id in delivered_ids
                        ):
                            continue
                        _record_delivered(ev_id)
                        tracker.observe(
                            ev_id,
                            time.monotonic(),
                            suppressed_ids=self._get_suppressed_snapshot(),
                        )
                        wire_id = tracker.contiguous_id
                    yield self._format_sse(str(event.get("type", "whisper")), event, event_id=wire_id)
                    sent += 1
                    last_keepalive = loop.time()
                    if max_events is not None and sent >= max_events:
                        return
                except asyncio.TimeoutError:
                    now_t = loop.time()
                    if deadline is not None and (deadline - now_t) <= 0:
                        tracker.expire(time.monotonic(), suppressed_ids=self._get_suppressed_snapshot())
                        yield f": keepalive {utc_now_iso()}\n\n"
                        yield self._format_sse(
                            "reconnect",
                            {
                                "type": "reconnect",
                                "reason": "stream_cycle",
                                "last_event_id": tracker.contiguous_id,
                                "timestamp": utc_now_iso(),
                            },
                        )
                        return
                    if now_t - last_keepalive >= eff_keepalive:
                        yield f": keepalive {utc_now_iso()}\n\n"
                        last_keepalive = now_t
        except (asyncio.CancelledError, GeneratorExit):
            return
        finally:
            task_to_cancel: asyncio.Task[None] | None = None
            with self._state_lock:
                self._subscribers.discard(queue)
                if not self._subscribers:
                    if self._poller_task is not None:
                        if not self._poller_task.done():
                            task_to_cancel = self._poller_task
                        self._poller_task = None
                    self._poller_last_id = 0
                    self._poller_initialized = False
                    self._pending_gap_ids.clear()
                    self._poller_seen_ids.clear()
                    self._suppressed_ids.clear()
            if task_to_cancel is not None:
                task_to_cancel.cancel()
            if on_close is not None:
                on_close()
            elif client_key is not None:
                self.release_client_slot(client_key)

    @staticmethod
    def _format_sse(event_type: str, data: dict[str, Any], *, event_id: int | None = None) -> str:
        safe_type = _sanitize_event_type(event_type)
        clean_data = _sanitize_json_value(data)
        encoded = json.dumps(clean_data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        prefix = f"id: {event_id}\n" if event_id is not None else ""
        return f"{prefix}event: {safe_type}\ndata: {encoded}\n\n"
