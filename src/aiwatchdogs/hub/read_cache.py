"""Tiny in-process, single-flight TTL cache for expensive public read endpoints.

A page view fires several public GETs at once and they recompute the same aggregates.
This keeps each computed result for a few seconds per (route, params) key, lets only one
caller compute a given key at a time (the others wait and reuse the result), and drops
everything as soon as this process commits a write: the Database write generation is part
of every key. Errors are never cached. Set AIWATCHDOGS_READ_CACHE_TTL=0 to disable.
"""

from __future__ import annotations

import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Hashable
from typing import Any, TypeVar

T = TypeVar("T")

DEFAULT_TTL_SECONDS = 5.0
_MAX_ENTRIES = 512
_MIN_CORE_ENTRIES = 128

_PROTECTED_CORE_ROUTES: frozenset[str] = frozenset(
    {
        "/api/head",
        "/api/missions",
        "/api/missions/{slug}",
        "/api/live",
        "/api/swarm/live",
        "/api/graph",
        "/api/contributors",
        "/api/reading/backlog",
        "/llms.txt",
        "/index.md",
        "/projects.md",
    }
)
_PROTECTED_CORE_PREFIXES: tuple[str, ...] = ("head:", "missions:", "mission:")


def _is_protected_route(route: str) -> bool:
    return route in _PROTECTED_CORE_ROUTES or route.startswith(_PROTECTED_CORE_PREFIXES)


def read_cache_ttl_from_env() -> float:
    raw = os.environ.get("AIWATCHDOGS_READ_CACHE_TTL", "").strip()
    if not raw:
        return DEFAULT_TTL_SECONDS
    try:
        return max(0.0, float(raw))
    except ValueError:
        return DEFAULT_TTL_SECONDS


class ReadCache:
    def __init__(
        self,
        generation: Callable[[], int],
        ttl_seconds: float | None = None,
        *,
        max_entries: int | None = None,
        max_core_entries: int | None = None,
    ) -> None:
        self._generation = generation
        self.ttl = read_cache_ttl_from_env() if ttl_seconds is None else max(0.0, ttl_seconds)
        self._max_entries_override = max_entries
        self._max_core_entries_override = max_core_entries
        self._lock = threading.Lock()
        self._last_generation: int | None = None
        # Dynamic / high-cardinality query entries (LRU bounded by max_entries)
        self._entries: OrderedDict[Hashable, tuple[float, Any]] = OrderedDict()
        # Protected core hot routes (head, missions, live, etc.) insulated from dynamic query floods
        self._core_entries: OrderedDict[Hashable, tuple[float, Any]] = OrderedDict()
        self._key_locks: dict[Hashable, threading.Lock] = {}
        self._key_lock_refs: dict[Hashable, int] = {}

    def _max_entries(self) -> int:
        raw = self._max_entries_override if self._max_entries_override is not None else _MAX_ENTRIES
        return max(1, int(raw))

    def _max_core_entries(self) -> int:
        if self._max_core_entries_override is not None:
            return max(1, int(self._max_core_entries_override))
        return max(_MIN_CORE_ENTRIES, self._max_entries())

    def _store_for_route(self, route: str) -> OrderedDict[Hashable, tuple[float, Any]]:
        return self._core_entries if _is_protected_route(route) else self._entries

    def _fresh(self, store: OrderedDict[Hashable, tuple[float, Any]], key: Hashable) -> tuple[bool, Any]:
        entry = store.get(key)
        if entry is not None:
            if entry[0] > time.monotonic():
                store.move_to_end(key)
                return True, entry[1]
            store.pop(key, None)
        return False, None

    def _is_key_lock_active(self, key: Hashable, lock: threading.Lock) -> bool:
        return self._key_lock_refs.get(key, 0) > 0 or lock.locked()

    def _advance_generation_locked(self, gen: int) -> None:
        """Advance generation monotonically; never let a stale generation wipe fresh entries."""
        if self._last_generation is None:
            self._last_generation = gen
            return
        if gen > self._last_generation:
            self._entries.clear()
            self._core_entries.clear()
            self._key_locks = {
                k: lk for k, lk in self._key_locks.items() if self._is_key_lock_active(k, lk)
            }
            self._last_generation = gen

    def get_or_compute(self, route: str, params: Hashable, compute: Callable[[], T]) -> T:
        if self.ttl <= 0:
            return compute()
        max_entries = self._max_entries()
        store = self._store_for_route(route)
        with self._lock:
            gen = int(self._generation())
            self._advance_generation_locked(gen)
            # If generation moved backward (e.g. stale source), compute without polluting current cache.
            if self._last_generation is not None and gen < self._last_generation:
                stale_gen = True
                key: Hashable = (gen, route, params)
                key_lock: threading.Lock | None = None
            else:
                stale_gen = False
                key = (gen, route, params)
                hit, value = self._fresh(store, key)
                if hit:
                    return value
                key_lock = self._key_locks.get(key)
                if key_lock is None:
                    key_lock = threading.Lock()
                    self._key_locks[key] = key_lock
                self._key_lock_refs[key] = self._key_lock_refs.get(key, 0) + 1
                if len(self._key_locks) > 2 * (max_entries + self._max_core_entries()):
                    self._prune(gen)
        if stale_gen or key_lock is None:
            return compute()

        try:
            with key_lock:
                with self._lock:
                    cur_gen = int(self._generation())
                    self._advance_generation_locked(cur_gen)
                    if cur_gen == gen and (self._last_generation is None or gen >= self._last_generation):
                        hit, value = self._fresh(store, key)
                        if hit:
                            return value
                value = compute()
                with self._lock:
                    cur_gen = int(self._generation())
                    self._advance_generation_locked(cur_gen)
                    if cur_gen == gen and (self._last_generation is None or gen >= self._last_generation):
                        store[key] = (time.monotonic() + self.ttl, value)
                        store.move_to_end(key)
                        limit = self._max_core_entries() if store is self._core_entries else self._max_entries()
                        if len(store) > limit:
                            self._prune(cur_gen)
                return value
        finally:
            with self._lock:
                remaining = self._key_lock_refs.get(key, 0) - 1
                if remaining <= 0:
                    self._key_lock_refs.pop(key, None)
                    lk = self._key_locks.get(key)
                    if (
                        lk is not None
                        and not lk.locked()
                        and key not in self._entries
                        and key not in self._core_entries
                        and len(self._key_locks) > max_entries + self._max_core_entries()
                    ):
                        self._key_locks.pop(key, None)
                else:
                    self._key_lock_refs[key] = remaining

    def _prune(self, generation: int) -> None:
        now = time.monotonic()
        max_entries = self._max_entries()
        max_core = self._max_core_entries()
        for store, cap in ((self._entries, max_entries), (self._core_entries, max_core)):
            stale_keys = [k for k, v in store.items() if v[0] <= now or k[0] != generation]
            for k in stale_keys:
                store.pop(k, None)
            while len(store) > cap:
                store.popitem(last=False)
        self._key_locks = {
            k: lk
            for k, lk in self._key_locks.items()
            if k in self._entries or k in self._core_entries or self._is_key_lock_active(k, lk)
        }

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._core_entries.clear()
            self._key_locks = {
                k: lk for k, lk in self._key_locks.items() if self._is_key_lock_active(k, lk)
            }
