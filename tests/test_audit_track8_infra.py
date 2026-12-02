"""Regression tests for Track 8: Deployment, CI/CD, Scripts, Docs, Metadata & Data Integrity."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"


def _load_script_module(rel_path: str, module_name: str) -> Any:
    path = (REPO_ROOT / rel_path).resolve()
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# A. Deployment, Reverse Proxy, Makefile & pyproject.toml
# ---------------------------------------------------------------------------


def test_docker_compose_prod_hardening() -> None:
    compose_path = REPO_ROOT / "docker-compose.yml"
    raw = compose_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)

    hub = doc["services"]["hub"]
    hub_env = hub["environment"]
    assert hub_env["AIWATCHDOGS_PUBLIC_URL"] == "${AIWATCHDOGS_PUBLIC_URL:-}"
    assert "http://localhost:8000" not in str(hub_env["AIWATCHDOGS_PUBLIC_URL"])
    assert hub_env["POSTGRES_URL"] == "${POSTGRES_URL:-}"
    assert "DATABASE_URL" in hub_env
    assert "AIWATCHDOGS_ENV" in hub_env
    assert "CRON_SECRET" in hub_env
    for secret_name in (
        "AIWATCHDOGS_TOKEN_PEPPER",
        "AIWATCHDOGS_IP_HASH_SECRET",
        "AIWATCHDOGS_VOTE_SALT",
    ):
        assert secret_name in hub_env
        assert secret_name in raw

    caddy = doc["services"]["caddy"]
    assert "healthcheck" in caddy
    assert caddy["healthcheck"].get("test")

    sched = doc["services"]["release-scheduler"]
    assert "tls" in sched.get("profiles", []) or "scheduler" in sched.get("profiles", [])
    cmd_blob = " ".join(sched.get("command", [])) if isinstance(sched.get("command"), list) else str(sched.get("command", ""))
    assert "/api/releases/scan" in cmd_blob
    assert "-X POST" in cmd_blob
    assert "Authorization: Bearer" in cmd_blob


def test_caddyfile_body_limit_and_sse_timeouts() -> None:
    caddyfile = (REPO_ROOT / "Caddyfile").read_text(encoding="utf-8")

    m_size = re.search(r"max_size\s+(\d+)(MB|MiB|KB|KiB)\b", caddyfile)
    assert m_size is not None, "Expected request_body max_size directive in Caddyfile"
    val, unit = int(m_size.group(1)), m_size.group(2)
    multipliers = {"KB": 1_000, "KiB": 1_024, "MB": 1_000_000, "MiB": 1_048_576}
    assert val * multipliers[unit] >= 1_048_576, "Caddy max_size must accept valid 1 MiB /api/reading/verify bodies"

    m_idle = re.search(r"\bidle\s+(\d+)s\b", caddyfile)
    assert m_idle is not None and int(m_idle.group(1)) >= 310

    m_read = re.search(r"\bread_timeout\s+(\d+)s\b", caddyfile)
    assert m_read is not None and int(m_read.group(1)) >= 310


def test_vercel_json_content_negotiation_trailing_slashes_and_link_headers() -> None:
    from aiwatchdogs.hub.agent_access import prefers_markdown

    cfg = json.loads((REPO_ROOT / "vercel.json").read_text(encoding="utf-8"))
    rewrites = cfg["rewrites"]
    md_rules = [
        r
        for r in rewrites
        if isinstance(r.get("has"), list)
        and any(h.get("key") == "accept" and "text/markdown" in str(h.get("value", "")) for h in r["has"])
    ]
    assert md_rules
    patterns = {r["has"][0]["value"] for r in md_rules}
    assert len(patterns) == 1
    accept_re = re.compile(next(iter(patterns)))

    cases = [
        ("text/markdown", True),
        ("text/markdown, text/html;q=0.5", True),
        ("text/markdown;q=1.0, */*;q=0.1", True),
        ("text/markdown;q=0.9, text/html;q=0.8", True),
        ("text/html;q=0.5, text/markdown;q=0.9", True),
        ("text/html;q=1.0, text/markdown;q=0.5", False),
        ("text/html, text/markdown", False),
        ("text/html;q=0.8, text/markdown;q=0.8", False),
        ("text/markdown;q=0, text/html;q=0.5", False),
        ("text/html, application/xhtml+xml, */*;q=0.8", False),
        ("text/plain, text/markdown;q=0.5, text/html;q=0.9", False),
    ]
    for header, expected in cases:
        assert prefers_markdown(header) is expected, f"Origin prefers_markdown mismatch for {header!r}"
        matched = bool(accept_re.fullmatch(header))
        assert matched is expected, f"vercel.json Accept regex mismatch for {header!r}: got {matched}, expected {expected}"

    # Linear-time ReDoS guard: 100-item Accept header must match/reject in < 50ms.
    adversarial = ", ".join(f"application/x-type-{i};q=0.5" for i in range(100)) + ", text/html;q=1.0, text/markdown;q=0.4"
    t0 = time.perf_counter()
    assert accept_re.fullmatch(adversarial) is None
    assert (time.perf_counter() - t0) < 0.05

    # Trailing-slash Markdown and SPA routes present
    md_sources = {r["source"] for r in md_rules}
    for path in ("/projects/", "/findings/", "/ledger/", "/sponsors/", "/back/", "/releases/"):
        assert path in md_sources, f"Missing trailing-slash Markdown rewrite for {path}"

    spa_sources = {r["source"] for r in rewrites if r.get("destination") == "/index.html"}
    for path in ("/ledger/", "/sponsors/", "/back/", "/releases/", "/live/", "/brief/"):
        assert path in spa_sources, f"Missing trailing-slash SPA rewrite for {path}"

    # Link header rules must not overwrite Markdown responses
    link_header_rules = [
        h for h in cfg.get("headers", []) if any(hdr.get("key") == "Link" for hdr in h.get("headers", []))
    ]
    assert link_header_rules
    for rule in link_header_rules:
        missing = rule.get("missing") or []
        assert any(m.get("key") == "accept" and "text/markdown" in str(m.get("value", "")) for m in missing), (
            f"Link header rule {rule['source']!r} missing Accept:text/markdown exclusion"
        )
        if ":slug" in rule["source"]:
            assert r"\.md$" in rule["source"], f"Dynamic Link header rule {rule['source']!r} must exclude *.md"


def test_makefile_dev_cleanup_and_swarm_reliability() -> None:
    mk = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "kill 0" not in mk
    assert "HUB_PID" in mk and "WEB_PID" in mk

    swarm_section = mk.split("run-swarm:", 1)[1]
    assert "set -e" in swarm_section
    agents = re.findall(r"--coding-agent\s+\"([^\"]+)\"", swarm_section)
    models = re.findall(r"--coding-agent-model\s+\"([^\"]+)\"", swarm_section)
    assert len(agents) == 4 and len(set(agents)) == 4
    assert len(models) == 4 and len(set(models)) == 4
    assert "RUN_SUFFIX" in swarm_section


def test_pyproject_dev_dependencies_declared() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    opt_dev = "\n".join(data["project"]["optional-dependencies"]["dev"]).lower()
    grp_dev = "\n".join(data["dependency-groups"]["dev"]).lower()
    for pkg in ("hypothesis", "pyyaml"):
        assert pkg in opt_dev, f"{pkg} missing from [project.optional-dependencies].dev"
        assert pkg in grp_dev, f"{pkg} missing from [dependency-groups].dev"


# ---------------------------------------------------------------------------
# B. CI / GitHub Workflows & Dependabot
# ---------------------------------------------------------------------------


def test_ci_workflow_pipefail_nonempty_join_and_smoke_endpoints() -> None:
    raw = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    assert "pinned by digest" not in raw.lower()

    # Check both python-tests and container-smoke enforce set -euo pipefail & non-empty /join.sh before sh -n
    join_steps = []
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            run_txt = str(step.get("run") or "")
            if "sh -n" in run_txt:
                join_steps.append(run_txt)
    assert len(join_steps) >= 2
    for run_txt in join_steps:
        assert "set -euo pipefail" in run_txt
        assert "-z" in run_txt or "test -s" in run_txt or "JOIN_SH" in run_txt

    smoke_runs = "\n".join(str(s.get("run") or "") for s in doc["jobs"]["container-smoke"]["steps"])
    assert "/.well-known/crowdsourcecompute.json" in smoke_runs
    assert "/v1/projects" in smoke_runs


def test_changelog_workflow_preserves_force_with_lease() -> None:
    raw = (REPO_ROOT / ".github/workflows/changelog.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    steps = doc["jobs"]["sync-changelog"]["steps"]
    runs = [str(s.get("run") or "") for s in steps]
    joined = "\n".join(runs)
    assert "git ls-remote" in joined
    assert "--force-with-lease=" in joined
    # Must NOT fetch the remote branch right before force-with-lease push
    for run_txt in runs:
        if "--force-with-lease" in run_txt:
            assert "git fetch origin" not in run_txt


def test_announce_live_prs_latest_status_and_rapid_merge_handling() -> None:
    raw = (REPO_ROOT / ".github/workflows/announce-live-prs.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    runs = "\n".join(str(s.get("run") or "") for s in doc["jobs"]["announce"]["steps"])
    assert "sort_by(.created_at, .id) | last" in runs
    assert "vercel_success_count" in runs
    assert "behind_by" in runs


def test_deterministic_verify_and_dependabot_triggers() -> None:
    dv = yaml.safe_load((REPO_ROOT / ".github/workflows/deterministic-verify.yml").read_text(encoding="utf-8"))
    on_block = dv.get("on") or dv.get(True)
    for trigger in ("pull_request", "push"):
        paths = set(on_block[trigger]["paths"])
        for expected in (
            "src/aiwatchdogs/connectors/**",
            "src/aiwatchdogs/core/**",
            "pyproject.toml",
            "uv.lock",
        ):
            assert expected in paths, f"{expected} missing from deterministic-verify.yml {trigger}.paths"

    dep = yaml.safe_load((REPO_ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    ecosystems = {u["package-ecosystem"] for u in dep["updates"]}
    assert "docker-compose" in ecosystems
    assert {"uv", "npm", "docker", "github-actions"}.issubset(ecosystems)


# ---------------------------------------------------------------------------
# C. Operational, Benchmark & Changelog Scripts
# ---------------------------------------------------------------------------


def test_reconcile_unsupported_votes_safety_and_correctness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aiwatchdogs.hub.database import Database

    mod = _load_script_module("scripts/reconcile_unsupported_votes.py", "reconcile_unsupported_votes_t8")

    # 1. --dry-run must NOT create a missing DB file
    missing_db = tmp_path / "does_not_exist.db"
    rc = mod.main(["--db", str(missing_db), "--dry-run"])
    assert rc != 0
    assert not missing_db.exists()

    # 2. Invalid --postgres-url must fail loudly and NEVER fall back to SQLite
    rc_pg = mod.main(["--postgres-url", "sqlite:///tmp/evil.db", "--dry-run"])
    assert rc_pg != 0

    # 3. Build a real DB with:
    #    - unconfirmed flag_pii_or_legal finding (must NOT quarantine; only under_review)
    #    - server-confirmed PII finding (email in description -> MUST quarantine)
    #    - editorially settled ('restored') finding (must NOT be reopened!)
    #    - non-hardcoded score_events (25 pts instead of hardcoded 15)
    db_path = tmp_path / "reconcile_t8.db"
    db = Database(db_path)
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, "
            "ministry_or_authority, statutory_anchors_json, source_ids_json, status, created_at) "
            "VALUES ('m1', 'test-m', 'Test', 'Desc', 'audit', 'M1', 'India', 'Auth', '[]', '[]', 'active', '2026-01-01T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, mode, api_token_hash, compute_score, tasks_completed, joined_at, last_heartbeat_at) "
            "VALUES ('a-rev', 'reviewer-1', 'Reviewer 1', 'p', 'm', 'deterministic', 'h1', 40, 2, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, mode, api_token_hash, compute_score, tasks_completed, joined_at, last_heartbeat_at) "
            "VALUES ('a-rev2', 'reviewer-2', 'Reviewer 2', 'p2', 'm2', 'deterministic', 'h3', 40, 2, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO agents (id, handle, display_name, provider, model, mode, api_token_hash, compute_score, tasks_completed, joined_at, last_heartbeat_at) "
            "VALUES ('a-auth', 'author-1', 'Author 1', 'p', 'm', 'deterministic', 'h2', 10, 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        # Unconfirmed PII flag finding (clean text, zero actual PII)
        conn.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, "
            "entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, anomaly_metrics_json, "
            "rule_triggered, engine_version, source_locator_json, provenance_json, source_url, artifact_sha256, "
            "citations_json, benign_explanations_json, suggested_authority, submitted_by, submitted_by_agent_id, "
            "agent_trace_json, status, editorial_status, created_at) "
            "VALUES ('f-unconf', 'm1', 'test-m', 'audit', 'M1', 'Clean title', 'Clean budget variance summary', "
            "'Dept A', 'India', 'FY2025-26', 1000.0, 'medium', '{}', 'M1', '2.0', '{}', '{}', 'https://example.gov.in/a.pdf', "
            "'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '[]', '[\"Normal variance\"]', 'Auth', "
            "'author-1', 'a-auth', '{}', 'peer_review', 'none', '2026-01-01T00:00:00Z')"
        )
        # Confirmed PII flag finding (actual email address in summary)
        conn.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, "
            "entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, anomaly_metrics_json, "
            "rule_triggered, engine_version, source_locator_json, provenance_json, source_url, artifact_sha256, "
            "citations_json, benign_explanations_json, suggested_authority, submitted_by, submitted_by_agent_id, "
            "agent_trace_json, status, editorial_status, created_at) "
            "VALUES ('f-conf', 'm1', 'test-m', 'audit', 'M1', 'PII title', 'Contact citizen@example.org directly for files', "
            "'Dept B', 'India', 'FY2025-26', 1000.0, 'medium', '{}', 'M1', '2.0', '{}', '{}', 'https://example.gov.in/b.pdf', "
            "'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '[]', '[\"Normal variance\"]', 'Auth', "
            "'author-1', 'a-auth', '{}', 'peer_review', 'none', '2026-01-01T00:00:00Z')"
        )
        # Editorially settled ('restored') finding that must NEVER be overwritten
        conn.execute(
            "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, "
            "entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, anomaly_metrics_json, "
            "rule_triggered, engine_version, source_locator_json, provenance_json, source_url, artifact_sha256, "
            "citations_json, benign_explanations_json, suggested_authority, submitted_by, submitted_by_agent_id, "
            "agent_trace_json, status, editorial_status, created_at) "
            "VALUES ('f-settled', 'm1', 'test-m', 'audit', 'M1', 'Settled title', 'Settled summary', "
            "'Dept C', 'India', 'FY2025-26', 1000.0, 'medium', '{}', 'M1', '2.0', '{}', '{}', 'https://example.gov.in/c.pdf', "
            "'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', '[]', '[\"Normal variance\"]', 'Auth', "
            "'author-1', 'a-auth', '{}', 'verified', 'restored', '2026-01-01T00:00:00Z')"
        )
        # Unconfirmed flag_pii_or_legal + unsupported reject on same finding to trigger reconciliation
        conn.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, "
            "provider, model_id, review_type, verdict, checks_json, reproduced_metrics_json, manifest_json, confidence, notes, created_at) "
            "VALUES ('pv-1', 'f-unconf', 'a-rev', 'reviewer-1', 'reviewer-1', 'p', 'm', 'computational_reproduction', "
            "'flag_pii_or_legal', '{\"sha256_matches\": true}', '{}', '{}', 0.9, 'Suspected PII', '2026-01-02T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, "
            "provider, model_id, review_type, verdict, checks_json, reproduced_metrics_json, manifest_json, confidence, notes, created_at) "
            "VALUES ('pv-1u', 'f-unconf', 'a-rev2', 'reviewer-2', 'reviewer-2', 'p2', 'm2', 'computational_reproduction', "
            "'dispute', '{}', '{}', '{}', 0.9, 'Unsupported methodology code: M1', '2026-01-02T00:01:00Z')"
        )
        conn.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, "
            "provider, model_id, review_type, verdict, checks_json, reproduced_metrics_json, manifest_json, confidence, notes, created_at) "
            "VALUES ('pv-2', 'f-conf', 'a-rev', 'reviewer-1', 'reviewer-1', 'p', 'm', 'computational_reproduction', "
            "'flag_pii_or_legal', '{\"sha256_matches\": true}', '{}', '{}', 0.9, 'Real email PII', '2026-01-02T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, "
            "provider, model_id, review_type, verdict, checks_json, reproduced_metrics_json, manifest_json, confidence, notes, created_at) "
            "VALUES ('pv-2u', 'f-conf', 'a-rev2', 'reviewer-2', 'reviewer-2', 'p2', 'm2', 'computational_reproduction', "
            "'dispute', '{}', '{}', '{}', 0.9, 'Unsupported methodology code: M1', '2026-01-02T00:01:00Z')"
        )
        conn.execute(
            "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, "
            "provider, model_id, review_type, verdict, checks_json, reproduced_metrics_json, manifest_json, confidence, notes, created_at) "
            "VALUES ('pv-3', 'f-settled', 'a-rev', 'reviewer-1', 'reviewer-1', 'p', 'm', 'computational_reproduction', "
            "'dispute', '{}', '{}', '{}', 0.9, 'Unsupported methodology code: M1', '2026-01-02T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at) "
            "VALUES ('se-1', 'a-rev', 'reviewer-1', 'peer_verification', 25, 'pv-3', '2026-01-02T00:00:00Z')"
        )
    db.close()

    # 4. --apply without destructive confirmation MUST refuse
    monkeypatch.delenv("AIWATCHDOGS_ALLOW_DESTRUCTIVE", raising=False)
    assert mod.main(["--db", str(db_path), "--apply"]) != 0

    # 5. --apply WITH both guards applies cleanly
    monkeypatch.setenv("AIWATCHDOGS_ALLOW_DESTRUCTIVE", "1")
    assert mod.main(["--db", str(db_path), "--apply", "--i-understand"]) == 0

    db2 = Database(db_path, read_only=True, migrate=False, create_if_missing=False)
    with db2.read() as conn:
        f_unconf = conn.execute("SELECT status, editorial_status FROM findings WHERE id = 'f-unconf'").fetchone()
        f_conf = conn.execute("SELECT status, editorial_status FROM findings WHERE id = 'f-conf'").fetchone()
        f_settled = conn.execute("SELECT status, editorial_status FROM findings WHERE id = 'f-settled'").fetchone()
        rev = conn.execute("SELECT compute_score FROM agents WHERE id = 'a-rev'").fetchone()
    db2.close()

    assert f_unconf["status"] != "quarantined"
    assert f_unconf["editorial_status"] == "under_review"
    assert f_conf["status"] == "quarantined"
    assert f_settled["status"] == "verified"
    assert f_settled["editorial_status"] == "restored"
    # 40 - 25 (from actual score_events row, NOT hardcoded 15!) = 15
    assert int(rev["compute_score"]) == 15


def test_make_prod_like_db_and_golden_safety_and_wal_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aiwatchdogs.hub.app import create_app

    maker = _load_script_module("scripts/bench/make_prod_like_db.py", "make_prod_like_db_t8")
    golden = _load_script_module("scripts/bench/golden.py", "golden_t8")

    templates_path = tmp_path / "templates.json"
    templates_path.write_text("{}", encoding="utf-8")

    # 1. --agents < 4 rejected immediately
    with pytest.raises(SystemExit) as exc:
        maker.main(["--out", str(tmp_path / "x.db"), "--templates", str(templates_path), "--agents", "3", "--events", "10"])
    assert exc.value.code != 0

    # 2. Same-path refusal (--from-seeded == --out) BEFORE unlinking
    seed_db = tmp_path / "seed.db"
    conn = sqlite3.connect(seed_db)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE demo (k TEXT PRIMARY KEY, v TEXT)")
    conn.execute("INSERT INTO demo VALUES ('a', 'in-wal')")
    conn.commit()
    # Hold a reader so WAL frame stays uncheckpointed during snapshot
    reader = sqlite3.connect(seed_db)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM demo").fetchall()
    conn.execute("INSERT INTO demo VALUES ('b', 'wal-only-frame')")
    conn.commit()

    monkeypatch.setenv("AIWATCHDOGS_ALLOW_DESTRUCTIVE", "1")
    with pytest.raises(SystemExit) as exc:
        maker.main([
            "--from-seeded", str(seed_db),
            "--out", str(seed_db),
            "--templates", str(templates_path),
            "--i-know-this-deletes-out",
        ])
    assert exc.value.code != 0
    assert seed_db.exists()

    # 3. WAL-safe backup preserves WAL-only frame in BOTH maker and golden helpers
    snap1 = tmp_path / "snap1.db"
    snap2 = tmp_path / "snap2.db"
    maker.copy_sqlite_wal_safe(seed_db, snap1)
    golden.copy_sqlite_wal_safe(seed_db, snap2)
    reader.close()
    conn.close()

    for snap in (snap1, snap2):
        c = sqlite3.connect(snap)
        rows = dict(c.execute("SELECT k, v FROM demo").fetchall())
        c.close()
        assert rows == {"a": "in-wal", "b": "wal-only-frame"}

    # 4. Existing --out refused without destructive guards
    monkeypatch.delenv("AIWATCHDOGS_ALLOW_DESTRUCTIVE", raising=False)
    with pytest.raises(SystemExit) as exc:
        maker.main(["--out", str(snap1), "--templates", str(templates_path), "--agents", "4", "--events", "10"])
    assert exc.value.code != 0

    # 5. Generated DB uses canonical event_type & peer_verifications columns (fast via seeded hub DB)
    seeded_hub = tmp_path / "seeded_hub.db"
    app = create_app(db_path=seeded_hub, seed=True)
    # Seed a matching mission slug + queued tasks so maker populates findings & peer_verifications
    with app.state.db.transaction() as c2:
        c2.execute(
            "INSERT OR IGNORE INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, "
            "ministry_or_authority, statutory_anchors_json, source_ids_json, status, created_at) "
            "VALUES ('m-p1', 'police-finances', 'Police Finances', 'Desc', 'budget', 'P1', 'India', 'Auth', '[]', '[]', 'active', '2026-01-01T00:00:00Z')"
        )
        for idx in range(5):
            c2.execute(
                "INSERT OR IGNORE INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at) "
                "VALUES (?, 'm-p1', 'police-finances', 'P1', 'run_check', ?, 'Check', '{}', 'queued', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                (f"tsk-p1-{idx}", f"Task {idx}"),
            )
    app.state.db.close()

    out_db = tmp_path / "prod_like_small.db"
    assert maker.main([
        "--from-seeded", str(seeded_hub),
        "--out", str(out_db),
        "--templates", str(templates_path),
        "--agents", "6",
        "--events", "40",
        "--seed", "7",
    ]) == 0
    c = sqlite3.connect(out_db)
    event_types = {r[0] for r in c.execute("SELECT DISTINCT event_type FROM score_events").fetchall()}
    assert event_types
    assert event_types.issubset(
        {"cleared_scan", "website_batch_observed", "finding_submitted", "finding_verified_author_bonus", "peer_verification"}
    )
    pv_row = c.execute(
        "SELECT contributor_id, coding_agent, coding_agent_model FROM peer_verifications LIMIT 1"
    ).fetchone()
    c.close()
    assert pv_row is not None
    assert pv_row[0] and pv_row[1] and pv_row[2]


def test_update_changelog_revert_stack_validation_and_json_sync() -> None:
    mod = _load_script_module("scripts/update_changelog.py", "update_changelog_t8")

    # 1. Strict --repo slug validation
    assert mod.validate_repo_slug("aiwatchdogsindia/aiwatchdogs.in") == "aiwatchdogsindia/aiwatchdogs.in"
    for bad in ("bad-no-slash", "a/b;rm -rf /", "../etc/passwd", "org/repo/extra", ""):
        with pytest.raises(ValueError):
            mod.validate_repo_slug(bad)

    # 2. Revert-of-revert restores original PR while non-revert "Revert button..." is preserved
    raw_prs = [
        {"number": 200, "title": "feat: add new feature", "merged_at": "2026-11-20T10:00:00Z", "labels": [], "body": "", "html_url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/200"},
        {"number": 201, "title": 'Revert "feat: add new feature (#200)"', "merged_at": "2026-11-20T11:00:00Z", "labels": [], "body": "", "html_url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/201"},
        {"number": 202, "title": 'Revert "Revert \\"feat: add new feature (#200)\\" (#201)"', "merged_at": "2026-11-20T12:00:00Z", "labels": [], "body": "", "html_url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/202"},
        {"number": 204, "title": "Revert button on finding editor (#204)", "merged_at": "2026-11-20T13:00:00Z", "labels": [], "body": "", "html_url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/204"},
        {"number": 205, "title": "feat: permanently reverted feature", "merged_at": "2026-11-20T14:00:00Z", "labels": [], "body": "", "html_url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/205"},
        {"number": 206, "title": 'Revert "feat: permanently reverted feature (#205)"', "merged_at": "2026-11-20T15:00:00Z", "labels": [], "body": "", "html_url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/206"},
    ]
    merged_doc = mod.merge_github_prs({"schema_version": 1, "repository": "aiwatchdogsindia/aiwatchdogs.in", "entries": []}, raw_prs)
    included_prs = {e["pr"] for e in merged_doc["entries"]}
    assert 200 in included_prs, "Reverting a revert PR must restore the original PR #200"
    assert 201 not in included_prs and 202 not in included_prs
    assert 204 in included_prs, "Non-revert PR titled 'Revert button...' must NOT be misclassified"
    assert 205 not in included_prs and 206 not in included_prs

    # 3. Both changelog JSON files are synced and have no stale GET /api/releases/scan
    hub_raw = (REPO_ROOT / "src/aiwatchdogs/hub/changelog.json").read_text(encoding="utf-8")
    web_raw = (REPO_ROOT / "web/src/lib/changelog.json").read_text(encoding="utf-8")
    assert hub_raw == web_raw
    assert "GET /api/releases/scan" not in hub_raw
    assert "POST|GET /api/releases/scan" not in hub_raw


# ---------------------------------------------------------------------------
# D. Safe HTTP Helper & Build Scripts
# ---------------------------------------------------------------------------


def test_safe_http_ssrf_redirects_content_length_and_streaming(monkeypatch: pytest.MonkeyPatch) -> None:
    safe_http = _load_script_module("scripts/_safe_http.py", "_safe_http_t8")

    # 1. Blocked schemes and non-public hosts
    for bad_url in (
        "file:///etc/passwd",
        "http://127.0.0.1/secret",
        "https://127.0.0.1/secret",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
    ):
        with pytest.raises(safe_http.UnsafeUrlError):
            safe_http.validate_public_fetch_url(bad_url, require_https=True, resolve_dns=False)

    # 2. DNS resolving to private IP is blocked
    def _fake_private_dns(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_private_dns)
    with pytest.raises(safe_http.UnsafeUrlError):
        safe_http.validate_public_fetch_url("https://metadata-rebind.example.gov.in/doc.pdf", require_https=True, resolve_dns=True)

    # 3. Redirect hop to cloud metadata / loopback is blocked even when initial host is public
    def _fake_public_dns(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_public_dns)

    def _redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/redir-ssrf":
            return httpx.Response(302, headers={"Location": "https://169.254.169.254/latest/meta-data/"})
        if request.url.path == "/bad-clen":
            return httpx.Response(200, headers={"Content-Length": "not-an-integer"}, content=b"valid-body")
        if request.url.path == "/huge-stream":
            return httpx.Response(200, content=b"x" * 2048)
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_redirect_handler), follow_redirects=False) as cli:
        with pytest.raises(safe_http.UnsafeUrlError):
            safe_http.safe_fetch_bytes("https://example.gov.in/redir-ssrf", client=cli, retries=1)

        # Malformed Content-Length does not crash
        resp = safe_http.safe_fetch_bytes("https://example.gov.in/bad-clen", client=cli, retries=1, max_bytes=1024)
        assert resp.content == b"valid-body"

        # Streaming max_bytes guard aborts oversized responses
        with pytest.raises(safe_http.ResponseTooLargeError):
            safe_http.safe_fetch_bytes("https://example.gov.in/huge-stream", client=cli, retries=1, max_bytes=512)


def test_build_scripts_safe_http_and_targeted_bugfixes() -> None:
    build_scripts = [
        "scripts/build_auditing_government_exams_project.py",
        "scripts/build_innocent_but_locked_up_project.py",
        "scripts/build_one_road_two_bills_project.py",
        "scripts/build_parliaments_to_do_list_project.py",
        "scripts/build_only_one_bid_project.py",
        "scripts/build_union_budget_project.py",
        "scripts/build_one_teacher_five_grades_project.py",
        "scripts/build_sovereign_lies_project.py",
    ]
    for rel in build_scripts:
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "_safe_http" in src, f"{rel} must use scripts/_safe_http.py"
        assert "urllib.request.urlopen" not in src, f"{rel} still uses raw urllib.request.urlopen"
        assert "follow_redirects=True" not in src, f"{rel} still uses unsafe follow_redirects=True"

    # P9: _allocate_unique_p9_task_id terminates cleanly on collisions and 1-char slugs
    p9_mod = _load_script_module("scripts/build_auditing_government_exams_project.py", "build_p9_t8")
    used: set[str] = {"p9-union-exam-0001", "p9-union-exam-0002"}
    tid_1char = p9_mod._allocate_unique_p9_task_id("union", "x", 1, used)
    assert tid_1char == "p9-union-exam-0003"
    assert p9_mod.P9_TASK_ID_RE.fullmatch(tid_1char)

    p9_src = (REPO_ROOT / "scripts/build_auditing_government_exams_project.py").read_text(encoding="utf-8")
    assert "has_p9_engine" not in p9_src, "P9 builder must not silently skip engine/validator on ImportError"

    # P10: institutional_compliance_review without release_date never sets stage_4_release_verified
    p10_mod = _load_script_module("scripts/build_innocent_but_locked_up_project.py", "build_p10_t8")
    norm = p10_mod._normalize_record_from_prisons_manifest(
        {
            "portal_category": "parliament",
            "jurisdiction": "Union of India",
            "year": 2024,
            "document_date": "2024-08-01",
            "title": "RS UQ Legal Aid Compliance",
            "retrieval_url": "https://sansad.in/getFile/annex/265/AU123.pdf",
            "sha256": "a" * 64,
            "p10_context": {
                "acquittal_order_type": "institutional_compliance_review",
                "stage_4_release_verified": True,
                "release_verified": True,
                "release_date": None,
            },
        }
    )
    assert norm["spec"]["stage_4_release_verified"] is False
    assert norm["spec"]["release_verified"] is False


# ---------------------------------------------------------------------------
# E. Checked-in Project Data, README & Test Harness
# ---------------------------------------------------------------------------


def test_checked_in_project_data_and_coverage_integrity() -> None:
    # P3: union-budget coverage.json matches actual 10,011 tasks
    p3_cov = json.loads((REPO_ROOT / "projects/union-budget-unspent-funds/coverage.json").read_text(encoding="utf-8"))
    assert p3_cov["tasks"] == 10011
    assert p3_cov["ub1_tasks"] == 10000
    assert p3_cov["reading_tasks"] == 11

    # P4: one-road-two-bills 3-year window consistency
    p4_head = (REPO_ROOT / "projects/one-road-two-bills.json").read_text(encoding="utf-8")[:5000]
    assert "past 3 years" in p4_head
    assert "past 2 years" not in p4_head
    assert "3-year window" in p4_head

    # P9: HPSC task 0720 reclassified & coverage.json counts + selected-checks scope updated
    p9 = json.loads((REPO_ROOT / "projects/auditing-government-exams.json").read_text(encoding="utf-8"))
    t0720 = next(t for t in p9["tasks"] if t["id"] == "p9-state-haryana-hpsc-technical-screening-test-0720")
    assert t0720["payload"]["context"]["auditing_government_exams"]["disruption_type"] == "cancelled_before_conduct"
    assert "Cancelled Before Conduct" in t0720["instructions"]

    p9_cov = json.loads((REPO_ROOT / "projects/auditing-government-exams/coverage.json").read_text(encoding="utf-8"))
    assert p9_cov["headline_counts"]["delayed"] == 477
    assert p9_cov["headline_counts"]["cancelled_before_conduct"] == 36
    assert "not an exhaustive or random sample rate" in p9_cov["scorecard_scope"].lower()
    assert "selected checks" in p9_cov["audit_window"]["label"].lower()

    # P8: FAME-II reclassified & Sikkim NFBS / Haryana NSAP factually exact with tight tokens
    p8 = json.loads((REPO_ROOT / "projects/sovereign-lies.json").read_text(encoding="utf-8"))
    fame_tasks = [t for t in p8["tasks"] if "fame2-low-ev-adoption-share" in t["id"]]
    assert len(fame_tasks) == 10
    for ft in fame_tasks:
        sl = ft["payload"]["context"]["sovereign_lies"]
        assert sl["walkback_mechanism"] == "arrears_or_unfunded_promise"
        assert sl["retroactive_impact"] == "unfulfilled_arrears"

    sk = next(t for t in p8["tasks"] if t["id"] == "p8-state-sk-nsap-nfbs-zero-release-0463")
    sk_sl = sk["payload"]["context"]["sovereign_lies"]
    assert "0.22" in sk_sl["tranche_or_phase"] and "7.9254" not in sk_sl["tranche_or_phase"]
    assert sk_sl["record_selector"]["walkback_page"] == 5
    assert "Sikkim 0.22 0.00 0.00" in sk_sl["walkback_evidence_tokens"]

    hr = next(t for t in p8["tasks"] if t["id"] == "p8-state-hr-nsap-nfbs-zero-release-0460")
    hr_sl = hr["payload"]["context"]["sovereign_lies"]
    assert "Haryana 233.0731 0 0" in hr_sl["walkback_evidence_tokens"]
    assert hr_sl["record_selector"]["walkback_page"] == 4

    # P10: institutional_compliance_review without release_date separated from verified individual releases
    p10 = json.loads((REPO_ROOT / "projects/innocent-but-locked-up.json").read_text(encoding="utf-8"))
    bad_inst = [
        t["id"]
        for t in p10["tasks"]
        if t["payload"]["context"]["innocent_but_locked_up"].get("acquittal_order_type") == "institutional_compliance_review"
        and not t["payload"]["context"]["innocent_but_locked_up"].get("release_date")
        and (
            t["payload"]["context"]["innocent_but_locked_up"].get("stage_4_release_verified")
            or t["payload"]["context"]["innocent_but_locked_up"].get("release_verified")
        )
    ]
    assert bad_inst == []

    p10_cov = json.loads((REPO_ROOT / "projects/innocent-but-locked-up/coverage.json").read_text(encoding="utf-8"))
    assert p10_cov["verified_release_tasks"] == 525
    assert p10_cov["institutional_compliance_records"] == 252
    assert p10_cov["by_chain_status"]["partial_3_stage"] == 148
    assert p10_cov["by_chain_status"]["institutional_record"] == 704


def test_readme_consistency_and_conftest_rich_terminal_guard() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "29 active projects" in readme
    assert "gov-in-public-information" in readme
    assert "10,011 checks" in readme
    assert "past 3 years (`2024`, `2025`, `2026`)" in readme
    assert "17 registered deterministic" in readme and "19" in readme
    assert "P29" in readme and "ap-liquor-procurement" in readme

    # Verify conftest autouse fixture stabilizes terminal env even under TERM=dumb subprocess
    env = dict(os.environ, TERM="dumb", COLUMNS="20")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-k",
            "test_readme_consistency_and_conftest_rich_terminal_guard",
            "--co",
            str(REPO_ROOT / "tests/test_audit_track8_infra.py"),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert os.environ.get("COLUMNS") == "120"
    assert os.environ.get("LINES") == "40"
    assert os.environ.get("TERM") != "dumb"
