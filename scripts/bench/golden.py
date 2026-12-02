"""Save every public GET response of the hub so two versions of the code can be compared.

Runs the hub in-process against a WAL-safe snapshot of a database, with the clock frozen, requests a fixed
list of public paths (every read route, with sample ids taken from the database) and writes one
file per response. Run it on the old and the new code with the same database, then diff:

    uv run --with time-machine python scripts/bench/golden.py --db bench.db --out /tmp/before
    # ...change the code...
    uv run --with time-machine python scripts/bench/golden.py --db bench.db --out /tmp/after
    diff -r /tmp/before /tmp/after
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

FROZEN_AT = "2026-11-29T04:20:00Z"
REPO_ROOT = Path(__file__).resolve().parents[2]


def copy_sqlite_wal_safe(src: Path, dst: Path) -> None:
    """Create a consistent WAL-safe snapshot of *src* into *dst* via SQLite's online backup API."""
    if not src.exists():
        raise FileNotFoundError(f"SQLite database does not exist: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_uri = f"{src.resolve().as_uri()}?mode=ro"
    src_conn = sqlite3.connect(src_uri, uri=True, timeout=30.0)
    dst_conn = sqlite3.connect(dst, timeout=30.0)
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()


def _validate_safe_out_dir(out_dir: Path, db_path: Path) -> None:
    resolved = out_dir.expanduser().resolve()
    forbidden = {
        Path("/").resolve(),
        Path.home().resolve(),
        REPO_ROOT.resolve(),
        db_path.expanduser().resolve().parent,
    }
    if resolved in forbidden:
        raise ValueError(f"Refusing to overwrite unsafe --out directory: {resolved}")


def sample_paths(db_path: Path) -> list[str]:
    c = sqlite3.connect(db_path)
    try:
        one = lambda sql: [r[0] for r in c.execute(sql).fetchall()]  # noqa: E731
        slugs = one("SELECT slug FROM missions ORDER BY slug")
        findings = one("SELECT id FROM findings ORDER BY id LIMIT 3") + one(
            "SELECT id FROM findings ORDER BY created_at DESC LIMIT 2"
        )
        handles = one("SELECT handle FROM agents ORDER BY compute_score DESC LIMIT 2") + one(
            "SELECT handle FROM agents ORDER BY joined_at DESC LIMIT 1"
        )
        tasks = one("SELECT id FROM tasks WHERE task_type != 'peer_verify' ORDER BY id LIMIT 2")
        max_event = (one("SELECT COALESCE(MAX(id), 0) FROM events") or [0])[0]
    finally:
        c.close()

    paths = [
        "/health", "/join.txt", "/join.sh", "/enlist.txt", "/llms.txt", "/llms-full.txt",
        "/robots.txt", "/sitemap.xml", "/.well-known/api-catalog", "/.well-known/mcp.json",
        "/.well-known/mcp/server-card.json", "/mcp", "/feed.atom", "/graveyard.atom",
        "/api/head", "/api/missions", "/api/graph", "/api/live", "/api/swarm/live",
        "/api/contributors", "/api/contributors?window=hour", "/api/sponsors", "/api/ledger",
        "/api/ledger?format=csv", "/api/treasury", "/api/sources", "/api/reading/backlog",
        "/api/graveyard", "/api/events", f"/api/events?since_id={max(0, max_event - 50)}",
        "/api/events?event_type=whisper&limit=20",
        "/api/findings", "/api/findings?mix=projects", "/api/findings?status=verified&limit=50",
        "/api/findings?search=bid", "/api/findings?offset=100&limit=10",
        "/index.md", "/projects.md", "/missions.md", "/findings.md", "/live.md", "/leaderboard.md",
        "/contributors.md", "/how-it-works.md", "/brief.md", "/changelog.md", "/graveyard.md",
        "/back.md", "/sponsors.md",
    ]
    for slug in slugs:
        paths += [
            f"/api/missions/{slug}",
            f"/api/missions/{slug}/tasks",
            f"/api/missions/{slug}/tasks?status=completed&limit=10&offset=5",
            f"/api/missions/{slug}/tasks?kind=peer&limit=5",
            f"/api/missions/{slug}/matrix",
            f"/api/findings?mission={slug}",
            f"/projects/{slug}.md",
            f"/feeds/{slug}.atom",
        ]
    for slug in ("sovereign-lies", "auditing-government-exams", "innocent-but-locked-up"):
        paths.append(f"/api/projects/{slug}/summary")
    for fid in findings:
        paths += [f"/api/findings/{fid}", f"/findings/{fid}.md"]
    for h in handles:
        paths += [f"/api/contributors/{h}", f"/a/{h}.md"]
    for t in tasks:
        paths.append(f"/api/missions/gov-in-public-information/observations/{t}")
    return paths


def normalise(body: bytes, content_type: str) -> bytes:
    if "json" in content_type:
        try:
            return json.dumps(json.loads(body), indent=1, sort_keys=True, ensure_ascii=False).encode()
        except ValueError:
            return body
    return body


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)

    _validate_safe_out_dir(args.out, args.db)

    import time_machine

    sys.path.insert(0, str(REPO_ROOT / "src"))
    os.environ.setdefault("AIWATCHDOGS_REPO_ROOT", str(REPO_ROOT))

    work = Path(tempfile.mkdtemp(prefix="golden-"))
    try:
        db_copy = work / "hub.db"
        copy_sqlite_wal_safe(args.db, db_copy)
        paths = sample_paths(db_copy)
        if args.out.exists():
            shutil.rmtree(args.out)
        args.out.mkdir(parents=True)

        with time_machine.travel(FROZEN_AT, tick=False):
            from fastapi.testclient import TestClient

            from aiwatchdogs.hub.app import create_app

            app = create_app(db_path=db_copy)
            try:
                client = TestClient(app)
                index = []
                for p in paths:
                    r = client.get(p, headers={"accept": "text/markdown"} if p.endswith(".md") else {})
                    ctype = r.headers.get("content-type", "")
                    name = hashlib.sha1(p.encode()).hexdigest()[:12]
                    (args.out / name).write_bytes(normalise(r.content, ctype))
                    cache = r.headers.get("cache-control", "")
                    index.append(f"{name} {r.status_code} {ctype.split(';')[0]} [{cache}] {p}")
                (args.out / "INDEX").write_text("\n".join(index) + "\n", encoding="utf-8")
            finally:
                app.state.db.close()
        print(f"saved {len(paths)} responses to {args.out}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
