"""Static asset Cache-Control headers and the in-process public read cache."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from aiwatchdogs.hub.app import create_app
from aiwatchdogs.hub.database import Database
from aiwatchdogs.hub.read_cache import ReadCache


def _dist(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>x</title>", encoding="utf-8")
    (dist / "assets" / "index-abc123.js").write_text("console.log(1)", encoding="utf-8")
    (dist / "logo.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>", encoding="utf-8")
    (dist / "theme-init.js").write_text("document.documentElement.dataset.theme='light'", encoding="utf-8")
    return dist


def test_static_files_carry_cdn_cache_headers(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "static.db", seed=False, web_dist=_dist(tmp_path)))

    asset = client.get("/assets/index-abc123.js")
    assert asset.status_code == 200
    assert asset.headers["cache-control"] == "public, max-age=31536000, s-maxage=31536000, immutable"

    logo = client.get("/logo.svg")
    assert logo.status_code == 200
    assert logo.headers["cache-control"] == "public, max-age=86400, s-maxage=604800, stale-while-revalidate=86400"
    # Unhashed scripts must not outlive a deploy in browsers (theme-init.js changes with index.html).
    theme = client.get("/theme-init.js")
    assert theme.status_code == 200
    assert theme.headers["cache-control"] == "public, max-age=0, s-maxage=86400, must-revalidate"

    for path in ("/", "/index.html", "/projects"):
        page = client.get(path)
        assert page.status_code == 200
        assert "cache-control" not in page.headers, path

    assert client.get("/assets/missing.js").status_code == 404
    assert client.get("/join.txt").headers["cache-control"] == "no-store"


def test_write_generation_bumps_only_on_commit(tmp_path: Path) -> None:
    db = Database(tmp_path / "gen.db")
    start = db.write_generation
    with db.transaction() as conn:
        with db.transaction():
            conn.execute("CREATE TABLE IF NOT EXISTS t (x INTEGER)")
        assert db.write_generation == start
    assert db.write_generation == start + 1
    try:
        with db.transaction() as conn:
            conn.execute("INSERT INTO t (x) VALUES (1)")
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert db.write_generation == start + 1


def test_read_cache_ttl_generation_and_single_flight() -> None:
    gen = [0]
    calls: list[int] = []
    cache = ReadCache(generation=lambda: gen[0], ttl_seconds=60)
    gate = threading.Event()

    def compute() -> dict[str, int]:
        calls.append(1)
        gate.wait(5)
        return {"n": len(calls)}

    results: list[dict[str, int]] = []
    threads = [threading.Thread(target=lambda: results.append(cache.get_or_compute("/r", (), compute))) for _ in range(8)]
    for t in threads:
        t.start()
    time.sleep(0.05)
    gate.set()
    for t in threads:
        t.join(5)
    assert len(calls) == 1 and results == [{"n": 1}] * 8

    assert cache.get_or_compute("/r", "other", compute) == {"n": 2}
    gen[0] += 1
    assert cache.get_or_compute("/r", (), compute) == {"n": 3}

    def boom() -> None:
        raise ValueError("not cached")

    for _ in range(2):
        try:
            cache.get_or_compute("/err", (), boom)
        except ValueError:
            pass
        else:  # pragma: no cover
            raise AssertionError("expected ValueError")

    off = ReadCache(generation=lambda: 0, ttl_seconds=0)
    assert off.get_or_compute("/r", (), lambda: 1) == 1
    assert off.get_or_compute("/r", (), lambda: 2) == 2


def test_cached_endpoints_match_uncached_and_invalidate_on_write(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AIWATCHDOGS_READ_CACHE_TTL", "0")
    plain = TestClient(create_app(db_path=tmp_path / "plain.db", seed=True))
    monkeypatch.setenv("AIWATCHDOGS_READ_CACHE_TTL", "60")
    app = create_app(db_path=tmp_path / "cached.db", seed=True)
    cached = TestClient(app)
    for path in ("/api/head", "/api/missions", "/api/live", "/api/contributors?window=hour", "/api/findings?limit=3", "/llms.txt"):
        first, second, ref = cached.get(path), cached.get(path), plain.get(path)
        assert first.status_code == second.status_code == ref.status_code == 200, path
        assert first.content == second.content, path
        assert dict(first.headers) == dict(second.headers), path
        assert cached.get("/api/missions/does-not-exist").status_code == 404

    db = app.state.desk.db
    before = db.write_generation
    with db.transaction():
        pass
    assert db.write_generation == before + 1
