"""Bug 53b1867 (#40): SHA-256-pinned disk cache entries expired after the TTL.

A pinned entry is re-verified against its digest on every read, so age cannot make it stale;
expiring it only forced re-downloads of identical official PDFs. Unpinned entries must still
expire, and a pin that does not match the bytes must never be served.
"""

from __future__ import annotations

import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aiwatchdogs.connectors import loader
from aiwatchdogs.core.safety import compute_sha256

from .awd_prop_support import examples

URL = "https://www.indiabudget.gov.in/doc/eb/property-pinned-ttl.csv"

bodies = st.binary(min_size=1, max_size=512)
# Ages from "just now" to ten years; TTLs from one second to ~11 days.
ages = st.integers(min_value=0, max_value=10 * 365 * 24 * 3600)
ttls = st.integers(min_value=1, max_value=1_000_000)


def _seed(cache_dir: Path, body: bytes, age_s: int) -> str:
    digest = compute_sha256(body)
    fetched_at = (datetime.now(timezone.utc) - timedelta(seconds=age_s)).isoformat(timespec="seconds")
    loader._persist_raw_cache_if_clean(URL, body, "text/csv", digest, fetched_at.replace("+00:00", "Z"), has_pii=False)
    return digest


@settings(max_examples=examples(0.6))
@given(body=bodies, age_s=ages, ttl=ttls, upper=st.booleans())
def test_pinned_entry_is_served_at_any_age(body: bytes, age_s: int, ttl: int, upper: bool) -> None:
    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        mp.setenv("AIWATCHDOGS_CACHE_DIR", str(Path(tmp) / "cache"))
        mp.setenv("AIWATCHDOGS_CACHE_TTL_SECONDS", str(ttl))
        digest = _seed(Path(tmp) / "cache", body, age_s)
        pin = digest.upper() if upper else digest
        hit = loader._read_validated_cache(URL, pin, 10_000_000)
        assert hit is not None, f"pinned entry aged {age_s}s with TTL {ttl}s was expired"
        assert hit[0] == body


@settings(max_examples=examples(0.4))
@given(body=bodies, ttl=ttls, extra=st.integers(min_value=5, max_value=10 * 365 * 24 * 3600))
def test_unpinned_entry_older_than_ttl_expires(body: bytes, ttl: int, extra: int) -> None:
    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        mp.setenv("AIWATCHDOGS_CACHE_DIR", str(Path(tmp) / "cache"))
        mp.setenv("AIWATCHDOGS_CACHE_TTL_SECONDS", str(ttl))
        _seed(Path(tmp) / "cache", body, ttl + extra)
        assert loader._read_validated_cache(URL, None, 10_000_000) is None


@settings(max_examples=examples(0.4))
@given(body=bodies, age_s=ages, wrong=st.text(alphabet="0123456789abcdef", min_size=64, max_size=64))
def test_pinned_entry_with_wrong_digest_is_never_served(body: bytes, age_s: int, wrong: str) -> None:
    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        mp.setenv("AIWATCHDOGS_CACHE_DIR", str(Path(tmp) / "cache"))
        mp.setenv("AIWATCHDOGS_CACHE_TTL_SECONDS", "3600")
        digest = _seed(Path(tmp) / "cache", body, age_s)
        if wrong == digest:
            return
        assert loader._read_validated_cache(URL, wrong, 10_000_000) is None
