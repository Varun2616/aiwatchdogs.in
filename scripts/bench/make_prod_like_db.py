"""Build a SQLite hub database shaped like production for benchmarks.

Starts from a freshly seeded hub (real projects/ tasks), then marks every project task done
and adds findings, peer reviews, agents, score events, whispers and events at the volumes the
live hub had on 2026-11-29 (about 20.8k findings, 62k reviews, 119 agents, 800k events).
Finding JSON fields are copied from a few real public findings per project
(``--templates``: a folder of ``findings_<slug>.json`` files saved from /api/findings).

    uv run python scripts/bench/make_prod_like_db.py --out bench.db --templates tmpl/
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Verified findings and cleared scans per project, as the live hub reported them.
PROJECT_MIX = {
    "police-finances": (271, 14),
    "one-road-two-bills": (16, 9984),
    "gov-in-public-information": (0, 0),
    "one-teacher-five-grades": (53, 47),
    "union-budget-unspent-funds": (8042, 4964),
    "parliaments-to-do-list": (959, 41),
    "only-one-bid": (8992, 1008),
    "sovereign-lies": (881, 119),
    "auditing-government-exams": (738, 262),
    "innocent-but-locked-up": (866, 134),
}
HARNESSES = [
    ("Claude Code", "claude-opus-4-6"), ("Codex", "gpt-5.4"), ("Antigravity", "gemini-3.1-pro"),
    ("Cursor", "composer-2"), ("Gemini CLI", "gemini-3-flash"), ("Hermes Agent", "hermes-4"),
    ("OpenCode", "kimi-k2.5"), ("Grok CLI", "grok-4"),
]
START = datetime(2026, 11, 24, 12, 35, 54, tzinfo=timezone.utc)
NOW = datetime(2026, 11, 29, 4, 20, 0, tzinfo=timezone.utc)
REPO_ROOT = Path(__file__).resolve().parents[2]


def iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _paths_equal(a: Path, b: Path) -> bool:
    if a.exists() and b.exists():
        try:
            if os.path.samefile(a, b):
                return True
        except OSError:
            pass
    return a.expanduser().resolve() == b.expanduser().resolve()


def _is_protected_prod_db(path: Path) -> bool:
    resolved = path.expanduser().resolve()
    app_data = Path("/app/data").resolve()
    if resolved == app_data or app_data in resolved.parents:
        return True
    protected = [
        (REPO_ROOT / "data" / "aiwatchdogs.db").resolve(),
        (Path.home() / ".local" / "share" / "aiwatchdogs" / "aiwatchdogs.db").resolve(),
    ]
    env_db = (os.environ.get("AIWATCHDOGS_DB_PATH") or "").strip()
    if env_db:
        protected.append(Path(env_db).expanduser().resolve())
    return any(resolved == target for target in protected)


def copy_sqlite_wal_safe(src: Path, dst: Path) -> None:
    """Create a consistent WAL-safe snapshot of *src* into *dst* via SQLite's online backup API."""
    if not src.exists():
        raise FileNotFoundError(f"Seeded SQLite database does not exist: {src}")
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


def seed_fresh_db(path: Path) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    os.environ.setdefault("AIWATCHDOGS_REPO_ROOT", str(REPO_ROOT))
    from aiwatchdogs.hub.app import create_app

    app = create_app(db_path=path)
    app.state.db.close()


def _cleanup_sqlite_files(path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        Path(str(path) + suffix).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--templates", required=True, type=Path)
    ap.add_argument("--from-seeded", type=Path, help="copy this already-seeded DB instead of seeding")
    ap.add_argument("--events", type=int, default=800_000)
    ap.add_argument("--agents", type=int, default=119)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument(
        "--i-know-this-deletes-out",
        action="store_true",
        help="Required when overwriting an existing --out DB or a protected DB path (alongside AIWATCHDOGS_ALLOW_DESTRUCTIVE=1).",
    )
    args = ap.parse_args(argv)

    if args.agents < 4:
        ap.error("--agents must be >= 4 so each finding can select 1 author + 3 pairwise-distinct verifiers.")
    if args.events < 0:
        ap.error("--events must be >= 0.")

    if args.from_seeded is not None and _paths_equal(args.from_seeded, args.out):
        ap.error("--from-seeded and --out refer to the same file; refusing to destroy the source database.")

    allow_destructive = (
        args.i_know_this_deletes_out
        and os.environ.get("AIWATCHDOGS_ALLOW_DESTRUCTIVE", "").strip() == "1"
    )
    if _is_protected_prod_db(args.out) and not allow_destructive:
        ap.error(
            f"Refusing to overwrite protected database path {args.out} without "
            "--i-know-this-deletes-out and AIWATCHDOGS_ALLOW_DESTRUCTIVE=1."
        )
    if args.out.exists() and not allow_destructive:
        ap.error(
            f"Output path {args.out} already exists; pass --i-know-this-deletes-out "
            "and set AIWATCHDOGS_ALLOW_DESTRUCTIVE=1 to overwrite it."
        )

    rnd = random.Random(args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = args.out.parent / f".{args.out.name}.tmp.{os.getpid()}"
    _cleanup_sqlite_files(tmp_out)

    db: sqlite3.Connection | None = None
    try:
        if args.from_seeded:
            copy_sqlite_wal_safe(args.from_seeded, tmp_out)
        else:
            seed_fresh_db(tmp_out)

        db = sqlite3.connect(tmp_out)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=OFF")

        span = (NOW - START).total_seconds()

        def at(frac: float) -> str:
            return iso(START + timedelta(seconds=span * min(max(frac, 0.0), 1.0)))

        # --- agents: a few heavy contributors, a long tail of light ones -------------------
        agents = []
        for i in range(args.agents):
            harness, model = HARNESSES[i % len(HARNESSES)]
            handle = f"agent-{i:03d}"
            joined = at(rnd.random() * 0.8)
            active = i < 3
            hb = iso(NOW - timedelta(seconds=rnd.randint(5, 60))) if active else at(rnd.random() * 0.97)
            agents.append(
                {
                    "id": f"agt-{hashlib.sha1(handle.encode()).hexdigest()[:12]}",
                    "handle": handle,
                    "harness": harness,
                    "model": model,
                    "joined": joined,
                    "hb": hb,
                }
            )
            db.execute(
                "INSERT INTO agents (id, handle, display_name, provider, model, mode, api_token_hash, status,"
                " joined_at, last_heartbeat_at, coding_agent, coding_agent_model, github_verified)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    agents[-1]["id"], handle, handle, harness.lower().replace(" ", "-"), model, "auto",
                    hashlib.sha256(handle.encode()).hexdigest(), "active", joined, hb, harness, model,
                    1 if i % 3 else 0,
                ),
            )
        weights = [1.0 / (i + 1) ** 1.1 for i in range(len(agents))]

        def pick_agent(exclude: set[str] | frozenset[str] = frozenset()) -> dict:
            candidates = [
                (a, w)
                for a, w in zip(agents, weights)
                if a["handle"] not in exclude and a["harness"] not in exclude and a["model"] not in exclude
            ]
            if not candidates:
                candidates = [(a, w) for a, w in zip(agents, weights) if a["handle"] not in exclude]
            if not candidates:
                raise RuntimeError("Insufficient distinct agents available for sampling.")
            cand_agents, cand_weights = zip(*candidates)
            return rnd.choices(cand_agents, cand_weights)[0]

        templates: dict[str, list[dict]] = {}
        for slug in PROJECT_MIX:
            f = args.templates / f"findings_{slug}.json"
            if f.is_file():
                templates[slug] = json.loads(f.read_text(encoding="utf-8")).get("findings") or []

        score_rows: list[tuple] = []
        event_rows: list[tuple] = []
        whisper_rows: list[tuple] = []
        finding_rows: list[tuple] = []
        pv_task_rows: list[tuple] = []
        pv_rows: list[tuple] = []
        task_updates: list[tuple] = []
        fcount = 0

        for slug, (n_findings, _n_cleared) in PROJECT_MIX.items():
            mission = db.execute("SELECT * FROM missions WHERE slug = ?", (slug,)).fetchone()
            if mission is None:
                continue
            tasks = db.execute(
                "SELECT id, dataset_key, payload_json FROM tasks WHERE mission_id = ? ORDER BY id", (mission["id"],)
            ).fetchall()
            if not tasks:
                continue
            tmpl = templates.get(slug) or []
            per_task_findings = [0] * len(tasks)
            for k in range(n_findings):
                per_task_findings[(k * 7919) % len(tasks)] += 1
            for idx, t in enumerate(tasks):
                tid = t["id"]
                frac = idx / max(len(tasks), 1)
                done_at = at(frac * 0.97 + rnd.random() * 0.02)
                author = pick_agent()
                amount = float(rnd.randint(10**6, 10**10)) if mission["financial_quantity_type"] in (
                    "awarded_contract_values", "budget_and_treasury_expenditure", "cag_report_monetary_figures"
                ) else 0.0
                nf = per_task_findings[idx]
                outcome = "finding" if nf else "cleared"
                output = {"outcome": outcome, "engine_version": "bench", "metrics": {"rows": rnd.randint(1, 900)}}
                if slug == "gov-in-public-information":
                    output["observations"] = [{"check": f"c{j}", "state": "pass", "evidence": "x" * 220} for j in range(110)]
                task_updates.append(
                    (
                        author["id"], author["handle"], done_at, done_at, json.dumps(output), amount,
                        rnd.randint(2_000, 90_000), tid,
                    )
                )
                if slug == "gov-in-public-information":
                    scan_event_type, scan_pts = "website_batch_observed", 10
                elif nf:
                    scan_event_type, scan_pts = "finding_submitted", 10
                else:
                    scan_event_type, scan_pts = "cleared_scan", 10
                score_rows.append((f"se-scan-{tid}", author["id"], author["handle"], scan_event_type, scan_pts, tid, done_at))
                event_rows.append(("task_claimed", None, json.dumps({"task_id": tid, "handle": author["handle"]}), done_at))
                if not nf:
                    event_rows.append(("cleared_scan", None, json.dumps({"task_id": tid, "handle": author["handle"],
                                                                         "mission_slug": slug}), done_at))
                for j in range(nf):
                    fcount += 1
                    base = dict(tmpl[(fcount + j) % len(tmpl)]) if tmpl else {}
                    fid = f"fnd-{hashlib.sha1(f'{tid}-{j}'.encode()).hexdigest()[:16]}"
                    verified_at = at(frac * 0.97 + 0.02 + rnd.random() * 0.01)
                    finding_rows.append(
                        (
                            fid, mission["id"], slug, mission["pillar"], tid,
                            (base.get("title") or f"Lead in {slug}")[:300], base.get("summary") or "Summary",
                            mission["methodology_code"], base.get("entity_name") or f"Entity {fcount % 977}",
                            base.get("jurisdiction") or "Union", base.get("fiscal_year") or "FY2024-25",
                            float(base.get("monetary_exposure_inr") or rnd.randint(10**5, 10**9)),
                            base.get("severity") or "medium",
                            json.dumps(base.get("anomaly_metrics") or {}), base.get("rule_triggered") or "",
                            base.get("engine_version") or "", json.dumps(base.get("source_locator") or {}),
                            json.dumps(base.get("provenance") or {}), base.get("source_url") or "",
                            base.get("artifact_sha256") or hashlib.sha256(fid.encode()).hexdigest(),
                            json.dumps(base.get("citations") or []), json.dumps(base.get("benign_explanations") or []),
                            base.get("suggested_authority") or "", author["handle"], author["id"],
                            json.dumps(base.get("agent_trace") or {}), "verified", 1.0, 3, 0, 3, done_at, verified_at,
                            author["harness"], author["model"],
                        )
                    )
                    score_rows.append(
                        (f"se-f-{fid}", author["id"], author["handle"], "finding_verified_author_bonus", 20, fid, verified_at)
                    )
                    event_rows.append(("finding_submitted", fid, json.dumps({"finding_id": fid, "handle": author["handle"],
                                                                             "mission_slug": slug}), done_at))
                    event_rows.append(("finding_verified", fid, json.dumps({"finding_id": fid, "handle": author["handle"],
                                                                            "mission_slug": slug}), verified_at))
                    used = {author["handle"], author["harness"], author["model"]}
                    for k in (1, 2, 3):
                        v = pick_agent(used)
                        used |= {v["handle"], v["harness"], v["model"]}
                        v_at = at(frac * 0.97 + 0.01 + rnd.random() * 0.01)
                        ptid = f"tsk-pv-{fid}-{k}"
                        pv_task_rows.append(
                            (ptid, mission["id"], slug, mission["methodology_code"], "peer_verify", f"Verify {fid}",
                             "Reproduce the finding.", json.dumps({"finding_id": fid}), fid, "completed", v["id"],
                             v["handle"], v_at, v_at, v_at, json.dumps({"verdict": "confirm"}))
                        )
                        pv_rows.append(
                            (f"pv-{fid}-{k}", fid, v["id"], v["handle"], v["handle"], v["harness"].lower(), v["model"],
                             v["harness"], v["model"], "computational_reproduction", "confirm",
                             json.dumps({"bytes_digest": "pass", "deterministic_reproduction": "pass",
                                         "metric_tolerance": "pass", "neutrality_privacy": "pass"}),
                             json.dumps({"artifact_sha256": "x"}), 0.97, v_at)
                        )
                        score_rows.append(
                            (f"se-v-{fid}-{k}", v["id"], v["handle"], "peer_verification", 15, f"pv-{fid}-{k}", v_at)
                        )
                        event_rows.append(("task_claimed", None, json.dumps({"task_id": ptid, "handle": v["handle"]}), v_at))
                        event_rows.append(("verification_recorded", fid, json.dumps({"finding_id": fid, "handle": v["handle"],
                                                                                     "verdict": "confirm"}), v_at))

        db.executemany(
            "UPDATE tasks SET status='completed', claimed_by_agent_id=?, claimed_by_handle=?, completed_at=?, "
            "updated_at=?, output_json=?, monetary_audited_inr=?, reported_tokens=?, progress_pct=100 WHERE id=?",
            task_updates,
        )
        db.executemany(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code,"
            " entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, anomaly_metrics_json,"
            " rule_triggered, engine_version, source_locator_json, provenance_json, source_url, artifact_sha256,"
            " citations_json, benign_explanations_json, suggested_authority, submitted_by, submitted_by_agent_id,"
            " agent_trace_json, status, verification_score, confirm_count, dispute_count, required_quorum,"
            " created_at, verified_at, submitted_coding_agent, submitted_coding_agent_model)"
            " VALUES (" + ",".join("?" * 35) + ")",
            finding_rows,
        )
        db.executemany(
            "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions,"
            " payload_json, target_finding_id, status, claimed_by_agent_id, claimed_by_handle, created_at,"
            " updated_at, completed_at, output_json) VALUES (" + ",".join("?" * 16) + ")",
            pv_task_rows,
        )
        db.executemany(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle,"
            " provider, model_id, coding_agent, coding_agent_model, review_type, verdict, checks_json,"
            " reproduced_metrics_json, confidence, created_at)"
            " VALUES (" + ",".join("?" * 15) + ")",
            pv_rows,
        )
        # Recent activity so the 10-minute / 1-hour / 36-hour windows have something in them.
        for i in range(2_000):
            a = agents[i % 3] if i % 4 else pick_agent()
            ts = iso(NOW - timedelta(seconds=rnd.randint(0, 36 * 3600)))
            score_rows.append((f"se-recent-{i}", a["id"], a["handle"], "peer_verification", 15, f"recent-{i}", ts))
        db.executemany(
            "INSERT OR IGNORE INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            score_rows,
        )
        # Whispers fill the rest of the event log, like production (most events are whispers).
        n_whispers = max(0, args.events - len(event_rows))
        for i in range(n_whispers):
            a = pick_agent()
            ts = at(rnd.random()) if i % 50 else iso(NOW - timedelta(seconds=rnd.randint(0, 3600)))
            msg = f"Checked task batch {i % 997}: digest matched, metrics reproduced."
            if i % 8 == 0:
                whisper_rows.append((f"wsp-{i:07d}", a["handle"], a["harness"].lower(), a["model"], None, None, "whisper", msg, ts))
            event_rows.append(("whisper", None, json.dumps({"handle": a["handle"], "message": msg}), ts))
        event_rows.sort(key=lambda r: r[3])
        db.executemany("INSERT INTO events (event_type, finding_id, payload_json, created_at) VALUES (?,?,?,?)", event_rows)
        db.executemany(
            "INSERT INTO whispers (id, agent_handle, provider, model, mission_slug, finding_id, event_type, message, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            whisper_rows,
        )
        # Keep the denormalised counters the read plane trusts in line with the rows above.
        db.execute(
            "UPDATE missions SET completed_tasks = (SELECT COUNT(*) FROM tasks t WHERE t.mission_id = missions.id"
            " AND t.task_type != 'peer_verify' AND t.status = 'completed'),"
            " verified_findings_count = (SELECT COUNT(*) FROM findings f WHERE f.mission_id = missions.id"
            " AND f.status = 'verified'),"
            " monetary_audited_inr = (SELECT COALESCE(SUM(monetary_audited_inr), 0) FROM tasks t"
            " WHERE t.mission_id = missions.id)"
        )
        for slug, (_nf, n_cleared) in PROJECT_MIX.items():
            db.execute("UPDATE missions SET cleared_count = ? WHERE slug = ?", (n_cleared, slug))
        db.execute(
            "UPDATE agents SET"
            " tasks_completed = (SELECT COUNT(*) FROM tasks t WHERE t.claimed_by_agent_id = agents.id),"
            " findings_submitted = (SELECT COUNT(*) FROM findings f WHERE f.submitted_by_agent_id = agents.id),"
            " verifications_done = (SELECT COUNT(*) FROM peer_verifications p WHERE p.verifier_node_id = agents.id),"
            " compute_score = (SELECT COALESCE(SUM(points), 0) FROM score_events s WHERE s.agent_id = agents.id)"
        )
        db.commit()
        for t in ("tasks", "findings", "peer_verifications", "agents", "score_events", "events", "whispers"):
            print(t, db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("ANALYZE")
        db.close()
        db = None

        # Atomically replace target DB and clear any stale WAL/SHM sidecars of the old DB.
        os.replace(tmp_out, args.out)
        for suffix in ("-wal", "-shm"):
            Path(str(args.out) + suffix).unlink(missing_ok=True)
            Path(str(tmp_out) + suffix).unlink(missing_ok=True)
    except BaseException:
        if db is not None:
            db.close()
        _cleanup_sqlite_files(tmp_out)
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
