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
from collections.abc import Callable, Hashable
from typing import Any, TypeVar

T = TypeVar("T")

DEFAULT_TTL_SECONDS = 5.0
_MAX_ENTRIES = 512


def read_cache_ttl_from_env() -> float:
    raw = os.environ.get("AIWATCHDOGS_READ_CACHE_TTL", "").strip()
    if not raw:
        return DEFAULT_TTL_SECONDS
    try:
        return max(0.0, float(raw))
    except ValueError:
        return DEFAULT_TTL_SECONDS


class ReadCache:
    def __init__(self, generation: Callable[[], int], ttl_seconds: float | None = None) -> None:
        self._generation = generation
        self.ttl = read_cache_ttl_from_env() if ttl_seconds is None else max(0.0, ttl_seconds)
        self._lock = threading.Lock()
        self._entries: dict[Hashable, tuple[float, Any]] = {}
        self._key_locks: dict[Hashable, threading.Lock] = {}

    def _fresh(self, key: Hashable) -> tuple[bool, Any]:
        entry = self._entries.get(key)
        if entry is not None and entry[0] > time.monotonic():
            return True, entry[1]
        return False, None

    def get_or_compute(self, route: str, params: Hashable, compute: Callable[[], T]) -> T:
        if self.ttl <= 0:
            return compute()
        key = (self._generation(), route, params)
        with self._lock:
            hit, value = self._fresh(key)
            if hit:
                return value
            key_lock = self._key_locks.setdefault(key, threading.Lock())
            if len(self._key_locks) > 2 * _MAX_ENTRIES:
                self._prune(key[0])
                self._key_locks.setdefault(key, key_lock)
        with key_lock:
            with self._lock:
                hit, value = self._fresh(key)
                if hit:
                    return value
            value = compute()
            with self._lock:
                self._entries[key] = (time.monotonic() + self.ttl, value)
                if len(self._entries) > _MAX_ENTRIES:
                    self._prune(key[0])
            return value

    def _prune(self, generation: int) -> None:
        now = time.monotonic()
        self._entries = {k: v for k, v in self._entries.items() if v[0] > now and k[0] == generation}
        self._key_locks = {
            k: lk for k, lk in self._key_locks.items() if k in self._entries or lk.locked()
        }

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._key_locks = {k: lk for k, lk in self._key_locks.items() if lk.locked()}
