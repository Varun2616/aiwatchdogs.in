"""Save every public GET response of the hub so two versions of the code can be compared.

Runs the hub in-process against a copy of a database, with the clock frozen, requests a fixed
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


def sample_paths(db_path: Path) -> list[str]:
    c = sqlite3.connect(db_path)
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


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    import time_machine

    repo = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(repo / "src"))
    os.environ.setdefault("AIWATCHDOGS_REPO_ROOT", str(repo))

    work = Path(tempfile.mkdtemp(prefix="golden-"))
    db_copy = work / "hub.db"
    shutil.copyfile(args.db, db_copy)
    paths = sample_paths(db_copy)
    if args.out.exists():
        shutil.rmtree(args.out)
    args.out.mkdir(parents=True)

    with time_machine.travel(FROZEN_AT, tick=False):
        from fastapi.testclient import TestClient

        from aiwatchdogs.hub.app import create_app

        client = TestClient(create_app(db_path=db_copy))
        index = []
        for p in paths:
            r = client.get(p, headers={"accept": "text/markdown"} if p.endswith(".md") else {})
            ctype = r.headers.get("content-type", "")
            name = hashlib.sha1(p.encode()).hexdigest()[:12]
            (args.out / name).write_bytes(normalise(r.content, ctype))
            cache = r.headers.get("cache-control", "")
            index.append(f"{name} {r.status_code} {ctype.split(';')[0]} [{cache}] {p}")
        (args.out / "INDEX").write_text("\n".join(index) + "\n")
    shutil.rmtree(work, ignore_errors=True)
    print(f"saved {len(paths)} responses to {args.out}")


if __name__ == "__main__":
    main()
