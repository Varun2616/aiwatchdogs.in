"""Comprehensive regression tests for Track 4B audit fixes (app.py, protocol.py, agent_access.py).

Covers all 29 Track 4B findings:
- app.py: R1-H5, R1-M1, R1-M16, R1-L6, R1-L7, R3-033, R3-054, R4-HIGH-03, R4-HIGH-06,
  R4-MED-01, R4-MED-02, R2-L4, R4-LOW-02
- protocol.py: R1-H3, R1-H4, R1-L3, R1-M6, R3-019, R4-HIGH-05, R1-M7, R1-M8, R1-L1,
  R3-020, R3-021, R4-MED-05, R1-L13, R2-L6, R3-018, R4-MED-08, R3-029, R3-049, R4-HIGH-04
- agent_access.py: R2-M5, R2-M6, R2-M7, R3-035, R3-046, R3-049, R4-LOW-06, R4-HIGH-10
"""

from __future__ import annotations

import csv
import io
import json
import logging
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from aiwatchdogs.hub import app as hub_app_mod
from aiwatchdogs.hub import releases as release_watch
from aiwatchdogs.hub.agent_access import (
    _call_mcp_tool,
    render_brief_md,
    render_finding_detail_md,
    render_index_md,
    render_live_md,
    render_project_detail_md,
)
from aiwatchdogs.hub.app import (
    PROTOCOL_SUBMIT_MAX_BODY_BYTES,
    SECURITY_CSP,
    _build_cors_origins,
    _extract_client_ip,
    create_app,
    get_default_app,
    validate_hub_production_secrets,
)
from aiwatchdogs.hub.database import dumps_json, utc_now_iso
from aiwatchdogs.hub.desk import MAX_CONCURRENT_LEASES_PER_AGENT
from aiwatchdogs.hub.protocol import (
    DATA_BOUNDARY_HEADER,
    PROTOCOL_ID,
    PROTOCOL_VERSION,
    _extract_unit_inputs,
    _is_safe_input_url,
    _parse_version_tuple,
    export_project_to_crowdsourcecompute_manifest,
)

REPO_PROJECTS_DIR = Path(__file__).resolve().parents[1] / "projects"


def _make_request(headers: dict[str, str], *, client_host: str = "127.0.0.1") -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/head",
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
        "client": (client_host, 12345),
    }
    return Request(scope)


def _stage_projects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *slugs: str) -> Path:
    proj_dir = tmp_path / "staged_projects"
    proj_dir.mkdir(parents=True, exist_ok=True)
    for slug in slugs:
        shutil.copy2(REPO_PROJECTS_DIR / f"{slug}.json", proj_dir / f"{slug}.json")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))
    return proj_dir


def _iso_offset(*, seconds: int = 0, days: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=seconds, days=days)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _insert_mission_and_tasks(
    db: Any,
    *,
    mission_id: str = "m-test-1",
    slug: str = "test-audit",
    title: str = "Test Civic Audit",
    description: str = "Auditing official records",
    methodology_code: str = "P1",
    status: str = "active",
    tasks: list[dict[str, Any]] | None = None,
) -> None:
    now = utc_now_iso()
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO missions (
                id, slug, title, description, pillar, methodology_code, jurisdiction,
                ministry_or_authority, status, priority, total_tasks, completed_tasks, created_at
            ) VALUES (?, ?, ?, ?, 'budget', ?, 'Union of India', 'Ministry of Finance', ?, 1, ?, 0, ?)
            """,
            (mission_id, slug, title, description, methodology_code, status, len(tasks or []), now),
        )
        for t in tasks or []:
            conn.execute(
                """
                INSERT INTO tasks (
                    id, mission_id, mission_slug, methodology_code, task_type, title,
                    instructions, payload_json, target_finding_id, excluded_handles_json,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?)
                """,
                (
                    t["id"],
                    mission_id,
                    slug,
                    t.get("methodology_code", methodology_code),
                    t.get("task_type", "anomaly_scan"),
                    t.get("title", f"Task {t['id']}"),
                    t.get("instructions", "Verify record."),
                    dumps_json(t.get("payload") or {"methodology_code": t.get("methodology_code", methodology_code)}),
                    t.get("target_finding_id"),
                    t.get("status", "queued"),
                    now,
                    now,
                ),
            )


def _register_protocol_agent(
    client: TestClient,
    handle: str,
    *,
    harness: str = "Claude Code",
    model: str = "claude-opus-4-6",
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    resp = client.post(
        "/v1/agents/register",
        headers=headers or {},
        json={
            "handle": handle,
            "agent": {"harness": harness, "model": model, "version": "1.2.0"},
        },
    )
    assert resp.status_code in (200, 201), resp.text
    return resp.json()


# ===========================================================================
# A. app.py Findings (1-11)
# ===========================================================================


def test_r1_h5_production_crypto_secrets_startup_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_vars = (
        "AIWATCHDOGS_ENV",
        "VERCEL",
        "VERCEL_ENV",
        "AIWATCHDOGS_ENFORCE_PROD_SECRETS",
        "AIWATCHDOGS_REQUIRE_CRYPTO_SECRETS",
        "AIWATCHDOGS_TOKEN_PEPPER",
        "AIWATCHDOGS_IP_HASH_SECRET",
        "AIWATCHDOGS_VOTE_SALT",
    )
    for var in secret_vars:
        monkeypatch.delenv(var, raising=False)

    # Bare dev/test mode succeeds without prod secrets
    validate_hub_production_secrets()

    # Bare VERCEL=1 (without VERCEL_ENV=production or AIWATCHDOGS_ENV=production) preserves preview/unit tests
    monkeypatch.setenv("VERCEL", "1")
    validate_hub_production_secrets()

    # Strict production modes MUST fail closed if any of the 3 secrets is missing or < 16 chars
    for prod_env in (
        {"AIWATCHDOGS_ENV": "production"},
        {"AIWATCHDOGS_ENV": "prod"},
        {"VERCEL": "1", "VERCEL_ENV": "production"},
        {"AIWATCHDOGS_ENFORCE_PROD_SECRETS": "1"},
    ):
        for var in secret_vars:
            monkeypatch.delenv(var, raising=False)
        for k, v in prod_env.items():
            monkeypatch.setenv(k, v)

        with pytest.raises(RuntimeError) as exc_info:
            create_app(db_path=tmp_path / "fail_closed.db", seed=False)
        msg = str(exc_info.value)
        assert "AIWATCHDOGS_TOKEN_PEPPER" in msg
        assert "AIWATCHDOGS_IP_HASH_SECRET" in msg
        assert "AIWATCHDOGS_VOTE_SALT" in msg

        # Short secrets (< 16 chars) also fail closed
        monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "short-1")
        monkeypatch.setenv("AIWATCHDOGS_IP_HASH_SECRET", "short-2")
        monkeypatch.setenv("AIWATCHDOGS_VOTE_SALT", "short-3")
        with pytest.raises(RuntimeError, match="at least 16 characters"):
            create_app(db_path=tmp_path / "fail_short.db", seed=False)

        # Valid >= 16-char secrets pass cleanly
        monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "p" * 24)
        monkeypatch.setenv("AIWATCHDOGS_IP_HASH_SECRET", "i" * 24)
        monkeypatch.setenv("AIWATCHDOGS_VOTE_SALT", "v" * 24)
        app = create_app(db_path=tmp_path / f"ok_{len(prod_env)}.db", seed=False)
        app.state.db.close()


def test_r1_m1_desk_write_rate_limits_enforced_and_disable_flag_respected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", raising=False)
    monkeypatch.setenv("AIWATCHDOGS_DESK_CLAIM_AGENT_LIMIT", "2")
    monkeypatch.setenv("AIWATCHDOGS_DESK_CLAIM_IP_LIMIT", "50")
    monkeypatch.setenv("AIWATCHDOGS_DESK_BEAT_AGENT_LIMIT", "2")
    monkeypatch.setenv("AIWATCHDOGS_DESK_BEAT_IP_LIMIT", "50")
    monkeypatch.setenv("AIWATCHDOGS_DESK_RELEASE_AGENT_LIMIT", "2")
    monkeypatch.setenv("AIWATCHDOGS_DESK_RELEASE_IP_LIMIT", "50")
    monkeypatch.setenv("AIWATCHDOGS_DESK_SUBMIT_AGENT_LIMIT", "2")
    monkeypatch.setenv("AIWATCHDOGS_DESK_SUBMIT_IP_LIMIT", "50")
    monkeypatch.setenv("AIWATCHDOGS_DESK_USAGE_AGENT_LIMIT", "2")
    monkeypatch.setenv("AIWATCHDOGS_DESK_USAGE_IP_LIMIT", "50")

    app = create_app(db_path=tmp_path / "desk_rl.db", seed=False)
    _insert_mission_and_tasks(
        app.state.db,
        tasks=[{"id": f"tsk-rl-{i}"} for i in range(1, 8)],
    )
    with TestClient(app) as client:
        reg = _register_protocol_agent(client, "rl-agent-one")
        tok = reg["api_token"]
        hdrs = {"X-Agent-Token": tok}
        auth = {"Authorization": f"Bearer {tok}"}

        # 2 claim calls succeed (1 via /api/desk/next, 1 via /v1/desk/claim), 3rd hits 429
        c1 = client.post("/api/desk/next", headers=hdrs, json={})
        assert c1.status_code == 200
        l1 = c1.json()["lease_id"]
        c2 = client.post("/v1/desk/claim", headers=auth, json={"allow_concurrent": True})
        assert c2.status_code == 200
        l2 = c2.json()["lease"]["lease_id"]
        c3 = client.post("/api/desk/next", headers=hdrs, json={})
        assert c3.status_code == 429
        c4 = client.post("/v1/desk/claim", headers=auth, json={"allow_concurrent": True})
        assert c4.status_code == 429

        # Heartbeat: 2 succeed, 3rd hits 429
        assert client.post("/api/desk/beat", headers=hdrs, json={"lease_id": l1}).status_code == 200
        assert client.post(f"/v1/desk/leases/{l1}/beat", headers=auth, json={"progress_pct": 50}).status_code == 200
        assert client.post("/api/desk/beat", headers=hdrs, json={"lease_id": l1}).status_code == 429

        # Release: 2 succeed (l1 and l2), 3rd hits 429
        assert client.post("/api/desk/release", headers=hdrs, json={"lease_id": l1, "reason": "out_of_time"}).status_code == 200
        assert client.post(f"/v1/desk/leases/{l2}/release", headers=auth, json={"reason": "out_of_time"}).status_code == 200
        assert client.post("/api/desk/release", headers=hdrs, json={"lease_id": l1, "reason": "out_of_time"}).status_code == 429

        # Submit: 3rd attempt hits 429 (even before lease lookup)
        client.post("/api/desk/submit", headers=hdrs, json={"lease_id": "lse-x", "outcome": "cleared"})
        client.post("/v1/desk/leases/lse-x/submit", headers=auth, json={"outcome": "cleared", "artifact": {}})
        assert client.post("/api/desk/submit", headers=hdrs, json={"lease_id": "lse-x", "outcome": "cleared"}).status_code == 429

        # Usage: 3rd attempt hits 429
        client.post("/api/desk/usage", headers=hdrs, json={"task_ids": ["tsk-rl-1"], "usage": {"input_tokens": 100}})
        client.post("/v1/desk/usage", headers=auth, json={"unit_ids": ["tsk-rl-1"], "usage": {"input_tokens": 100}})
        assert client.post("/v1/desk/usage", headers=auth, json={"unit_ids": ["tsk-rl-1"], "usage": {"input_tokens": 100}}).status_code == 429

        # AIWATCHDOGS_DISABLE_RATE_LIMIT=1 cleanly bypasses limits
        monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
        assert client.post("/v1/desk/claim", headers=auth, json={"allow_concurrent": True}).status_code == 200


def test_r1_m16_cron_secret_health_visibility_warning_and_alert_db_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.delenv("CRON_SECRET", raising=False)
    monkeypatch.delenv("AIWATCHDOGS_RELEASES_SECRET", raising=False)
    with caplog.at_level(logging.WARNING, logger="aiwatchdogs.hub"):
        app = create_app(db_path=tmp_path / "cron_warn.db", seed=False)
    assert any("CRON_SECRET" in rec.message for rec in caplog.records)

    with TestClient(app) as client:
        h_unconf = client.get("/health").json()
        assert h_unconf["release_watch_configured"] is False

        secret = "cron-super-secret-value-9999"
        monkeypatch.setenv("CRON_SECRET", secret)
        h_conf = client.get("/health").json()
        assert h_conf["release_watch_configured"] is True
        assert secret not in json.dumps(h_conf)

        # Verify _run_release_scan wires send_alerts(..., db=db) when items queued,
        # and retry_pending_alerts(db) when 0 items queued.
        calls: list[tuple[str, Any, Any]] = []
        monkeypatch.setattr(release_watch, "scan_feeds", lambda *a, **k: [])
        monkeypatch.setattr(
            release_watch,
            "store_results",
            lambda db, res: {"scanned_at": utc_now_iso(), "feeds": {}, "new_items": []},
        )
        queue_batches = iter(
            [
                {"enabled": True, "queued": [{"release_id": "rel-1", "title": "CAG Report 2026", "category": "audit", "url": "https://cag.gov.in/1"}]},
                {"enabled": True, "queued": []},
            ]
        )
        monkeypatch.setattr(release_watch, "queue_release_tasks", lambda db: next(queue_batches))
        monkeypatch.setattr(
            release_watch,
            "send_alerts",
            lambda items, **kw: calls.append(("send_alerts", len(items), kw.get("db"))) or {"discord": "ok"},
        )
        monkeypatch.setattr(
            release_watch,
            "retry_pending_alerts",
            lambda db, **kw: calls.append(("retry_pending_alerts", 0, db)) or {"discord": "ok"},
        )

        r1 = client.post("/api/releases/scan", headers={"Authorization": f"Bearer {secret}"})
        assert r1.status_code == 200
        r2 = client.post("/api/releases/scan", headers={"Authorization": f"Bearer {secret}"})
        assert r2.status_code == 200

        assert calls[0][0] == "send_alerts" and calls[0][1] == 1 and calls[0][2] is app.state.db
        assert calls[1][0] == "retry_pending_alerts" and calls[1][2] is app.state.db


def test_r1_l6_l7_cors_rejects_http_in_prod_and_csp_directives(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in ("VERCEL", "VERCEL_ENV", "AIWATCHDOGS_ENV", "AIWATCHDOGS_CORS_ORIGINS"):
        monkeypatch.delenv(var, raising=False)

    # Dev allows http://localhost and http://127.0.0.1, rejects arbitrary http:// non-loopback
    monkeypatch.setenv(
        "AIWATCHDOGS_CORS_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:4000,http://remote.example,https://partner.example",
    )
    dev_origins = _build_cors_origins()
    assert "http://localhost:3000" in dev_origins
    assert "http://127.0.0.1:4000" in dev_origins
    assert "https://partner.example" in dev_origins
    assert "http://remote.example" not in dev_origins

    # Production rejects ALL http:// origins (even localhost!) while allowing https://
    monkeypatch.setenv("AIWATCHDOGS_ENV", "production")
    prod_origins = _build_cors_origins()
    assert "https://partner.example" in prod_origins
    assert all(o.startswith("https://") for o in prod_origins), prod_origins

    # CSP directives check (R1-L7)
    assert "object-src 'none'" in SECURITY_CSP
    assert "frame-src 'none'" in SECURITY_CSP
    assert "frame-ancestors 'none'" in SECURITY_CSP
    assert "base-uri 'self'" in SECURITY_CSP
    assert "form-action 'self'" in SECURITY_CSP
    assert "upgrade-insecure-requests" in SECURITY_CSP
    script_dir = next(d for d in SECURITY_CSP.split(";") if d.strip().startswith("script-src"))
    assert "'unsafe-inline'" not in script_dir
    assert "'unsafe-eval'" not in script_dir


def test_r3_033_treasury_pagination_and_streaming_csv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "treasury_pg.db", seed=False)
    now = utc_now_iso()
    with app.state.db.transaction() as conn:
        for i in range(12):
            conn.execute(
                """
                INSERT INTO treasury_ledger (
                    id, entry_date, entry_type, direction, settlement_status, category,
                    counterparty, description, amount_inr, compute_credit_units,
                    receipt_ref, is_demo_entry, created_at
                ) VALUES (?, ?, 'pledge', 'inflow', 'reconciled', 'hosting', ?, ?, ?, 0, ?, 0, ?)
                """,
                (
                    f"led-{i:03d}",
                    f"2026-11-{10 + i:02d}",
                    f"Supporter {i}",
                    f"Grant entry {i}",
                    1000.0 * (i + 1),
                    f"REC-{i:03d}",
                    now,
                ),
            )

    with TestClient(app) as client:
        p1 = client.get("/api/treasury?limit=5&offset=0").json()
        assert p1["total"] == 12
        assert p1["limit"] == 5
        assert p1["offset"] == 0
        assert p1["has_more"] is True
        assert len(p1["entries"]) == 5

        p2 = client.get("/api/ledger?limit=5&offset=10").json()
        assert p2["total"] == 12
        assert p2["limit"] == 5
        assert p2["offset"] == 10
        assert p2["has_more"] is False
        assert len(p2["entries"]) == 2

        # Streaming CSV on /api/treasury.csv, /api/ledger.csv, and ?format=csv
        for csv_path in ("/api/treasury.csv", "/api/ledger.csv", "/api/treasury?format=csv"):
            resp = client.get(csv_path)
            assert resp.status_code == 200, csv_path
            assert "text/csv" in resp.headers["content-type"]
            rows = list(csv.DictReader(io.StringIO(resp.text)))
            assert len(rows) == 12

        # Verify iter_ledger_csv_rows streaming path handles > 2,000 rows without cap
        def _fake_stream():
            yield "id,description\n"
            for idx in range(2505):
                yield f"row-{idx},entry-{idx}\n"

        monkeypatch.setattr(app.state.desk, "iter_ledger_csv_rows", _fake_stream, raising=False)
        big_csv = client.get("/api/treasury.csv")
        assert big_csv.status_code == 200
        lines = [ln for ln in big_csv.text.splitlines() if ln.strip()]
        assert len(lines) == 2506


def test_r3_054_spa_route_specific_title_canonical_and_og_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    fake_dist = tmp_path / "dist"
    fake_dist.mkdir()
    (fake_dist / "index.html").write_text(
        """<!doctype html><html><head>
        <title>AI Watchdogs India — Default</title>
        <meta name="description" content="Default desc" />
        <link rel="canonical" href="https://aiwatchdogs.in/" />
        <link rel="alternate" type="text/markdown" title="Markdown for AI Agents" href="/index.md" />
        <meta property="og:title" content="Default OG" />
        <meta property="og:description" content="Default OG desc" />
        <meta property="og:url" content="https://aiwatchdogs.in/" />
        <meta name="twitter:title" content="Default TW" />
        <meta name="twitter:description" content="Default TW desc" />
        </head><body><div id="root"></div></body></html>""",
        encoding="utf-8",
    )

    app = create_app(db_path=tmp_path / "spa_meta.db", seed=False, web_dist=fake_dist)
    _insert_mission_and_tasks(
        app.state.db,
        mission_id="m-meta",
        slug="civic-water-audit",
        title='Water <script>alert(1)</script> & "Grants"',
        description="Checking municipal water expenditure records.",
        methodology_code="P1",
    )
    now = utc_now_iso()
    with app.state.db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO findings (
                id, mission_id, mission_slug, pillar, methodology_code, title, summary,
                severity, entity_name, jurisdiction, fiscal_year, rule_triggered,
                status, quarantined, submitted_by, created_at
            ) VALUES
                ('fnd-pub-1', 'm-meta', 'civic-water-audit', 'budget', 'P1',
                 'Variance in <Municipal> Water Grant', 'Detailed public summary of variance.',
                 'medium', 'Water Board', 'India', '2025-26', 'P1-RULE', 'verified', 0, 'aud1', ?),
                ('fnd-quar-1', 'm-meta', 'civic-water-audit', 'budget', 'P1',
                 'TOP_SECRET_QUARANTINED_TEXT', 'SHOULD_NOT_LEAK_IN_OG',
                 'medium', 'Water Board', 'India', '2025-26', 'P1-RULE', 'quarantined', 1, 'aud1', ?)
            """,
            (now, now),
        )

    with TestClient(app) as client:
        r_proj = client.get("/projects/civic-water-audit", headers={"Accept": "text/html"})
        assert r_proj.status_code == 200
        body = r_proj.text
        assert "<script>alert(1)</script>" not in body
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
        assert 'rel="canonical" href="http://testserver/projects/civic-water-audit"' in body
        assert 'property="og:url" content="http://testserver/projects/civic-water-audit"' in body
        assert 'property="og:description" content="Checking municipal water expenditure records."' in body
        assert 'name="twitter:title" content="P1 · Water &lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;Grants&quot; — AI Watchdogs India"' in body

        r_fnd = client.get("/findings/fnd-pub-1", headers={"Accept": "text/html"})
        assert r_fnd.status_code == 200
        assert "<title>Variance in &lt;Municipal&gt; Water Grant — AI Watchdogs India</title>" in r_fnd.text
        assert 'rel="canonical" href="http://testserver/findings/fnd-pub-1"' in r_fnd.text
        assert 'property="og:description" content="Detailed public summary of variance."' in r_fnd.text

        r_quar = client.get("/findings/fnd-quar-1", headers={"Accept": "text/html"})
        assert r_quar.status_code == 200
        assert "TOP_SECRET_QUARANTINED_TEXT" not in r_quar.text
        assert "SHOULD_NOT_LEAK_IN_OG" not in r_quar.text
        assert "Withheld" in r_quar.text


def test_r4_high_03_validation_error_with_pydantic_value_error_returns_422(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "val_422.db", seed=False)
    with TestClient(app) as client:
        # Empty usage triggers Pydantic @model_validator ValueError inside exc.errors() ctx
        r = client.post("/api/desk/usage", json={"task_ids": ["t1"], "usage": {}})
        assert r.status_code == 422, r.text
        assert "detail" in r.json()


def test_r4_high_06_sse_ipv6_slash64_cap_and_cloudflare_peer_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. CF-Connecting-IP requires verified Cloudflare CIDR or trusted proxy peer
    for var in ("VERCEL", "AIWATCHDOGS_TRUST_PROXY", "AIWATCHDOGS_TRUSTED_PROXY_IPS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AIWATCHDOGS_TRUST_CLOUDFLARE", "1")

    # Direct public non-Cloudflare attacker CANNOT spoof CF-Connecting-IP
    spoof_req = _make_request({"CF-Connecting-IP": "198.51.100.42"}, client_host="8.8.8.8")
    assert _extract_client_ip(spoof_req) == "8.8.8.8"
    spoof_req2 = _make_request({"CF-Connecting-IP": "198.51.100.42"}, client_host="203.0.113.99")
    assert _extract_client_ip(spoof_req2) == "203.0.113.99"

    # Real Cloudflare IPv4 & IPv6 edge peers and local trusted proxy DO trust CF-Connecting-IP
    for cf_peer in ("173.245.48.10", "104.16.1.5", "2400:cb00::1", "2606:4700::1234", "10.0.0.1"):
        cf_req = _make_request({"CF-Connecting-IP": "198.51.100.42"}, client_host=cf_peer)
        assert _extract_client_ip(cf_req) == "198.51.100.42", cf_peer

    # 2. SSE slot capping collapses IPv6 /64 prefixes so interface-ID rotation cannot bypass cap
    monkeypatch.setenv("AIWATCHDOGS_TRUST_PROXY", "1")
    monkeypatch.delenv("AIWATCHDOGS_TRUST_CLOUDFLARE", raising=False)
    app = create_app(db_path=tmp_path / "sse_v6.db", seed=False)
    app.state.broker._max_per_client = 1

    # Pre-acquire a slot for 2001:db8:abcd:1234::1 using the exact same rate_key_ip bucket
    v6_req_1 = _make_request({"X-Real-IP": "2001:db8:abcd:1234::1"}, client_host="127.0.0.1")
    key_1 = hub_app_mod._rate_key_ip(v6_req_1)
    v6_req_2 = _make_request({"X-Real-IP": "2001:db8:abcd:1234::9999"}, client_host="127.0.0.1")
    key_2 = hub_app_mod._rate_key_ip(v6_req_2)
    assert key_1 == key_2

    app.state.broker.acquire_client_slot(key_1)
    try:
        with TestClient(app) as client:
            r_blocked = client.get(
                "/api/stream?max_events=1&max_duration=0.5",
                headers={"X-Real-IP": "2001:db8:abcd:1234::9999"},
            )
            assert r_blocked.status_code == 429, r_blocked.text
    finally:
        app.state.broker.release_client_slot(key_1)


def test_r4_med_01_protocol_submit_allows_512kib_artifact_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "body_512k.db", seed=False)
    with TestClient(app) as client:
        # ~350 KiB (> 256 KiB default, < 512 KiB protocol limit) passes body middleware on /v1/desk/leases/*/submit
        payload_350k = json.dumps(
            {"outcome": "cleared", "artifact": {"blob": "x" * (350 * 1024)}}
        ).encode("utf-8")
        assert 256 * 1024 < len(payload_350k) < PROTOCOL_SUBMIT_MAX_BODY_BYTES
        r_ok = client.post(
            "/v1/desk/leases/lse-abc/submit",
            content=payload_350k,
            headers={"Content-Type": "application/json"},
        )
        assert r_ok.status_code != 413  # Reaches auth (401), not rejected by 256 KiB middleware

        # Exceeding PROTOCOL_SUBMIT_MAX_BODY_BYTES still returns 413
        payload_650k = json.dumps(
            {"outcome": "cleared", "artifact": {"blob": "x" * (650 * 1024)}}
        ).encode("utf-8")
        r_too_big = client.post(
            "/v1/desk/leases/lse-abc/submit",
            content=payload_650k,
            headers={"Content-Type": "application/json"},
        )
        assert r_too_big.status_code == 413


def test_r4_med_02_db_url_credentials_redacted_in_startup_failure_logs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(hub_app_mod, "_DEFAULT_APP", None)
    monkeypatch.setattr(hub_app_mod, "is_postgres_required", lambda: False)

    def _boom() -> Any:
        raise RuntimeError("could not connect to postgresql://admin:SuperSecretDbPass42@pg.internal:5432/prod")

    monkeypatch.setattr(hub_app_mod, "_init_default_app", _boom)
    with caplog.at_level(logging.ERROR, logger="aiwatchdogs.hub"):
        degraded = get_default_app()
    assert degraded is not None
    joined = "\n".join(rec.getMessage() + (str(rec.exc_text or "")) for rec in caplog.records)
    assert "SuperSecretDbPass42" not in joined
    assert "***" in joined


def test_r4_low_02_unknown_v1_404_envelope_and_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "v1_404.db", seed=False)
    with TestClient(app) as client:
        for method in ("GET", "POST", "DELETE"):
            resp = client.request(method, "/v1/does-not-exist")
            assert resp.status_code == 404, (method, resp.status_code, resp.text)
            assert resp.headers.get("x-crowdsourcecompute-protocol") == PROTOCOL_ID
            assert resp.headers.get("x-crowdsourcecompute-version") == PROTOCOL_VERSION
            assert resp.headers.get("x-crowdsourcecompute-data-boundary") == DATA_BOUNDARY_HEADER
            body = resp.json()
            assert body["error"] == "not_found"
            assert "message" in body

        # Known POST-only protocol route with wrong method still returns 405 + Allow + protocol headers
        r_405 = client.get("/v1/agents/register")
        assert r_405.status_code == 405
        assert "POST" in (r_405.headers.get("allow") or "")
        assert r_405.headers.get("x-crowdsourcecompute-protocol") == PROTOCOL_ID


# ===========================================================================
# B. protocol.py Findings (12-24)
# ===========================================================================


def test_r1_h3_protocol_other_release_excludes_releaser_no_reclaim_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "other_rel.db", seed=False)
    _insert_mission_and_tasks(app.state.db, tasks=[{"id": "tsk-other-1"}])
    with TestClient(app) as client:
        reg = _register_protocol_agent(client, "loop-guard-agent")
        auth = {"Authorization": f"Bearer {reg['api_token']}"}

        c1 = client.post("/v1/desk/claim", headers=auth, json={"prefer_verify": False}).json()
        assert c1["lease"] is not None
        lid = c1["lease"]["lease_id"]

        rel = client.post(
            f"/v1/desk/leases/{lid}/release",
            headers=auth,
            json={"reason": "other", "notes": "unknown executor error"},
        )
        assert rel.status_code == 200
        assert rel.json()["mapped_reason"] == "protocol_other"

        # Same agent MUST NOT reclaim the unit (no reclaim loop!)
        c2 = client.post("/v1/desk/claim", headers=auth, json={"prefer_verify": False}).json()
        assert c2["lease"] is None


def test_r1_h4_protocol_input_url_ssrf_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("VERCEL", "VERCEL_ENV", "AIWATCHDOGS_ENV"):
        monkeypatch.delenv(var, raising=False)

    # Private / cloud-metadata / credentials / non-canonical IPs rejected ALWAYS (even in dev!)
    for bad_url in (
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.1/internal.csv",
        "https://192.168.1.10/admin.json",
        "https://172.16.0.5/secret.pdf",
        "https://user:pass@indiabudget.gov.in/doc.pdf",
        "https://2130706433/secret",
        "https://0.0.0.0/x",
    ):
        assert not _is_safe_input_url(bad_url), f"Expected SSRF URL rejected: {bad_url}"

    # Public HTTPS allowed
    assert _is_safe_input_url("https://indiabudget.gov.in/doc/eb/sbe51.pdf")
    # Dev allows exact loopback
    assert _is_safe_input_url("http://127.0.0.1:8000/test.json")
    assert _is_safe_input_url("http://localhost:8787/test.json")

    # _extract_unit_inputs with public origin rejects loopback too
    inputs = _extract_unit_inputs(
        {
            "dataset_url": "https://127.0.0.1/secret.json",
            "secondary_url": "https://169.254.169.254/latest/meta-data/",
        },
        "https://aiwatchdogs.in",
    )
    assert inputs == []

    # Production rejects loopback on BOTH http and https
    monkeypatch.setenv("AIWATCHDOGS_ENV", "production")
    for loopback_url in (
        "http://127.0.0.1:8000/test.json",
        "https://127.0.0.1/test.json",
        "http://localhost:8000/test.json",
        "https://[::1]/test.json",
    ):
        assert not _is_safe_input_url(loopback_url), f"Expected prod loopback rejected: {loopback_url}"


def test_r1_l3_unified_reserved_and_generic_handles_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "handles.db", seed=False)
    with TestClient(app) as client:
        for bad_handle in (
            "admin",
            "root",
            "system",
            "claude-code",
            "claude_code",
            "codex",
            "cursor",
            "antigravity",
            "gemini-cli",
            "crowdsourcecompute",
        ):
            r = client.post(
                "/v1/agents/register",
                json={"handle": bad_handle, "agent": {"harness": "Codex", "model": "gpt-5.4"}},
            )
            assert r.status_code == 422, (bad_handle, r.status_code, r.text)
            assert r.json()["error"] == "validation_failed"


def test_r1_m6_r3_019_r4_high_05_claim_filtering_concurrency_and_wire_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "claim_filters.db", seed=False)
    now = utc_now_iso()

    # Seed S1, R1 (swarm-spawned tsk-sw-r1-*), X1, W1, P1 tasks plus X1 peer_verify and adjudication tasks
    _insert_mission_and_tasks(
        app.state.db,
        mission_id="m-mix",
        slug="mixed-audit",
        methodology_code="S1",
        tasks=[
            {"id": "tsk-s1-1", "methodology_code": "S1", "task_type": "anomaly_scan", "payload": {"methodology_code": "S1"}},
            {"id": "tsk-sw-r1-1", "methodology_code": "R1", "task_type": "anomaly_scan", "payload": {"methodology_code": "R1"}},
            {"id": "tsk-sw-x1-1", "methodology_code": "X1", "task_type": "anomaly_scan", "payload": {"methodology_code": "X1"}},
            {"id": "tsk-w1-1", "methodology_code": "W1", "task_type": "anomaly_scan", "payload": {"methodology_code": "W1"}},
            {"id": "tsk-p1-1", "methodology_code": "P1", "task_type": "anomaly_scan", "payload": {"methodology_code": "P1"}},
        ],
    )
    with app.state.db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO findings (
                id, mission_id, mission_slug, pillar, methodology_code, title, summary,
                severity, entity_name, jurisdiction, fiscal_year, rule_triggered,
                status, submitted_by, submitted_coding_agent, submitted_coding_agent_model, created_at
            ) VALUES
                ('fnd-x1-1', 'm-mix', 'mixed-audit', 'budget', 'X1', 'X1 Lead', 'Summary',
                 'medium', 'Entity', 'India', '2025-26', 'X1-RULE', 'peer_review',
                 'author-z', 'Cursor', 'model-z', ?),
                ('fnd-adj-1', 'm-mix', 'mixed-audit', 'budget', 'P1', 'Adj Lead', 'Summary',
                 'medium', 'Entity', 'India', '2025-26', 'P1-RULE', 'needs_adjudication',
                 'author-z', 'Cursor', 'model-z', ?)
            """,
            (now, now),
        )
        conn.execute(
            """
            INSERT INTO tasks (
                id, mission_id, mission_slug, methodology_code, task_type, title,
                instructions, payload_json, target_finding_id, excluded_handles_json,
                status, created_at, updated_at
            ) VALUES
                ('tsk-pv-x1', 'm-mix', 'mixed-audit', 'X1', 'peer_verify', 'Verify X1',
                 'Verify', ?, 'fnd-x1-1', '[]', 'queued', ?, ?),
                ('tsk-adj-p1', 'm-mix', 'mixed-audit', 'P1', 'peer_verify', 'Adjudicate P1',
                 'Adjudicate', ?, 'fnd-adj-1', '[]', 'queued', ?, ?)
            """,
            (
                dumps_json({"methodology_code": "X1", "review_type": "computational_reproduction"}),
                now,
                now,
                dumps_json({"methodology_code": "P1", "review_type": "adjudication"}),
                now,
                now,
            ),
        )

    with TestClient(app) as client:
        tok1 = _register_protocol_agent(client, "worker-one", harness="Claude Code", model="claude-opus-4-6")["api_token"]
        auth1 = {"Authorization": f"Bearer {tok1}"}

        # 1. engine_versions enables S1 / R1 / X1 / W1 without desk stripping them out
        for code, expected_id in (("S1", "tsk-s1-1"), ("R1", "tsk-sw-r1-1"), ("X1", "tsk-sw-x1-1"), ("W1", "tsk-w1-1")):
            r = client.post(
                "/v1/desk/claim",
                headers=auth1,
                json={"project": "mixed-audit", "engine_versions": {code: "1.0"}, "prefer_verify": False},
            )
            assert r.status_code == 200, (code, r.text)
            data = r.json()
            assert data["lease"] is not None, f"engine_versions={code} returned lease: null!"
            assert data["unit"]["id"] == expected_id
            # Release so next check can proceed with allow_concurrent=False
            client.post(
                f"/v1/desk/leases/{data['lease']['lease_id']}/release",
                headers=auth1,
                json={"reason": "out_of_time"},
            )

        # Clear release retry backoff on the step-1 tasks so steps 4-5 can immediately claim them
        with app.state.db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET available_at = NULL, retry_count = 0 WHERE mission_id = 'm-mix'"
            )

        # 2. kinds=["verify"] claims X1 peer-verify unit (NOT adjudication!)
        r_ver = client.post("/v1/desk/claim", headers=auth1, json={"project": "mixed-audit", "kinds": ["verify"]})
        assert r_ver.status_code == 200
        assert r_ver.json()["lease"] is not None
        assert r_ver.json()["unit"]["id"] == "tsk-pv-x1"
        assert r_ver.json()["unit"]["kind"] == "verify"

        # 3. allow_concurrent=False (default) blocks 2nd concurrent lease with HTTP 429; allow_concurrent=True allows it!
        r_block = client.post("/v1/desk/claim", headers=auth1, json={"project": "mixed-audit", "kinds": ["adjudicate"]})
        assert r_block.status_code == 429

        r_adj = client.post(
            "/v1/desk/claim",
            headers=auth1,
            json={"project": "mixed-audit", "kinds": ["adjudicate"], "allow_concurrent": True},
        )
        assert r_adj.status_code == 200, r_adj.text
        assert r_adj.json()["lease"] is not None
        assert r_adj.json()["unit"]["id"] == "tsk-adj-p1"
        assert r_adj.json()["unit"]["kind"] == "adjudicate"

        # 4. kinds=["extract", "verify"] when both pv tasks are leased claims R1 and NEVER leaks S1!
        r_ext = client.post(
            "/v1/desk/claim",
            headers=auth1,
            json={"project": "mixed-audit", "kinds": ["extract", "verify"], "allow_concurrent": True},
        )
        assert r_ext.status_code == 200
        assert r_ext.json()["unit"]["id"] == "tsk-sw-r1-1"
        # Next call with kinds=["extract", "verify"] MUST return lease: None (must NOT leak tsk-s1-1!)
        r_ext2 = client.post(
            "/v1/desk/claim",
            headers=auth1,
            json={"project": "mixed-audit", "kinds": ["extract", "verify"], "allow_concurrent": True},
        )
        assert r_ext2.status_code == 200
        assert r_ext2.json()["lease"] is None

        # 5. kinds=["execute"] includes X1 execute unit and skips S1!
        r_exec = client.post(
            "/v1/desk/claim",
            headers=auth1,
            json={"project": "mixed-audit", "kinds": ["execute"], "allow_concurrent": True},
        )
        assert r_exec.status_code == 200
        assert r_exec.json()["unit"]["id"] == "tsk-sw-x1-1"

        # 6. difficulties validation & filtering
        r_diff_none = client.post(
            "/v1/desk/claim",
            headers=auth1,
            json={"project": "mixed-audit", "difficulties": ["hard"], "allow_concurrent": True},
        )
        assert r_diff_none.status_code == 200
        assert r_diff_none.json()["lease"] is None

        r_diff_bad = client.post(
            "/v1/desk/claim",
            headers=auth1,
            json={"project": "mixed-audit", "difficulties": ["impossible-tier"], "allow_concurrent": True},
        )
        assert r_diff_bad.status_code == 422

        # 7. Unsupported wire fields return HTTP 422 unsupported_field
        r_pt = client.post(
            "/v1/agents/verify",
            headers=auth1,
            json={"proof_text": "inline proof", "proof_url": ""},
        )
        assert r_pt.status_code == 422
        assert r_pt.json()["error"] == "unsupported_field"

        lease_exec = r_exec.json()["lease"]["lease_id"]
        r_fc = client.post(
            f"/v1/desk/leases/{lease_exec}/submit",
            headers=auth1,
            json={"outcome": "cleared", "artifact": {}, "forecast": 0.75},
        )
        assert r_fc.status_code == 422
        assert r_fc.json()["error"] == "unsupported_field"

        r_rel_prog = client.post(
            f"/v1/desk/leases/{lease_exec}/release",
            headers=auth1,
            json={"reason": "out_of_time", "program_sha256": "a" * 64},
        )
        assert r_rel_prog.status_code == 422
        assert r_rel_prog.json()["error"] == "unsupported_field"

        r_rel_fc = client.post(
            f"/v1/desk/leases/{lease_exec}/release",
            headers=auth1,
            json={"reason": "out_of_time", "forecast": 0.5},
        )
        assert r_rel_fc.status_code == 422
        assert r_rel_fc.json()["error"] == "unsupported_field"

        # Mismatched top-level artifact_sha256 rejected with 422
        r_sha_bad = client.post(
            f"/v1/desk/leases/{lease_exec}/submit",
            headers=auth1,
            json={
                "outcome": "finding",
                "artifact_sha256": "a" * 64,
                "artifact": {"title": "T", "summary": "S", "artifact_sha256": "b" * 64},
            },
        )
        assert r_sha_bad.status_code == 422
        assert r_sha_bad.json()["error"] == "artifact_sha256_mismatch"


def test_r1_m7_v1_projects_filters_inactive_statuses_like_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "proj_parity.db", seed=False)
    _insert_mission_and_tasks(app.state.db, mission_id="m-act", slug="live-proj", status="active")
    _insert_mission_and_tasks(app.state.db, mission_id="m-arch", slug="arch-proj", status="archived")
    _insert_mission_and_tasks(app.state.db, mission_id="m-pause", slug="pause-proj", status="paused")
    _insert_mission_and_tasks(app.state.db, mission_id="m-nd", slug="nd-proj", status="needs_data")

    with TestClient(app) as client:
        disc_slugs = [p["slug"] for p in client.get("/.well-known/crowdsourcecompute.json").json()["projects"]]
        v1_slugs = [p["slug"] for p in client.get("/v1/projects").json()["projects"]]
        assert disc_slugs == ["live-proj"]
        assert v1_slugs == ["live-proj"]


def test_r1_m8_csc_export_max_concurrent_parity() -> None:
    raw = json.loads((REPO_PROJECTS_DIR / "police-finances.json").read_text(encoding="utf-8"))
    exported = export_project_to_crowdsourcecompute_manifest(raw, max_units=2)
    assert exported["lease_defaults"]["max_concurrent_per_agent"] == MAX_CONCURRENT_LEASES_PER_AGENT
    assert exported["lease_defaults"]["max_concurrent_per_agent"] == 50


def test_r3_020_021_v1_leaderboard_windowed_figures_and_project_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "lb_win.db", seed=False)
    _insert_mission_and_tasks(app.state.db, mission_id="m-lb", slug="lb-proj", tasks=[{"id": "t-lb-1"}])

    with TestClient(app) as client:
        _register_protocol_agent(client, "win-agent")
        with app.state.db.transaction() as conn:
            # Lifetime tasks_completed=50, but only 2 checks in the last hour / 3 in the last week!
            conn.execute(
                "UPDATE agents SET tasks_completed = 50, compute_score = 500 WHERE handle = 'win-agent'"
            )
            recent_iso = _iso_offset(seconds=-300)
            three_days_ago = _iso_offset(days=-3)
            forty_days_ago = _iso_offset(days=-40)
            for idx, ts in enumerate((recent_iso, recent_iso, three_days_ago, forty_days_ago)):
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, mission_id, mission_slug, methodology_code, task_type, title,
                        instructions, payload_json, excluded_handles_json,
                        status, claimed_by_handle, completed_at, created_at, updated_at
                    ) VALUES (?, 'm-lb', 'lb-proj', 'P1', 'audit_record', ?, 'Check', '{}', '[]',
                              'completed', 'win-agent', ?, ?, ?)
                    """,
                    (f"t-lb-done-{idx}", f"Done {idx}", ts, ts, ts),
                )
                conn.execute(
                    """
                    INSERT INTO score_events (
                        id, agent_handle, event_type, points, ref_id, created_at
                    ) VALUES (?, 'win-agent', 'task_cleared', 10, ?, ?)
                    """,
                    (f"se-lb-{idx}", f"t-lb-done-{idx}", ts),
                )

        lb_1h = client.get("/v1/leaderboard?window=1h").json()["leaderboard"]
        assert len(lb_1h) == 1
        # Must report windowed check count (2), NEVER lifetime tasks_completed (50)!
        assert lb_1h[0]["verified_outcomes"] == 2
        assert lb_1h[0]["verified_outcomes"] != 50

        lb_week = client.get("/v1/leaderboard?window=week").json()["leaderboard"]
        assert len(lb_week) == 1
        assert lb_week[0]["verified_outcomes"] == 3

        # Live integration with desk.get_project_leaderboard for project-scoped windowed standings
        lb_live_proj_1h = client.get("/v1/leaderboard?project=lb-proj&window=1h").json()["leaderboard"]
        assert len(lb_live_proj_1h) == 1
        assert lb_live_proj_1h[0]["handle"] == "win-agent"
        assert lb_live_proj_1h[0]["verified_outcomes"] == 2

        lb_live_proj_week = client.get("/v1/leaderboard?project=lb-proj&window=week").json()["leaderboard"]
        assert len(lb_live_proj_week) == 1
        assert lb_live_proj_week[0]["verified_outcomes"] == 3

        # Project-scoped leaderboard also accepts dict-shaped payloads and passes (slug, window, limit)
        called_args: list[tuple[str, str, int]] = []

        def _fake_proj_lb(slug: str, *, window: str = "all", limit: int = 50) -> dict[str, Any]:
            called_args.append((slug, window, limit))
            return {
                "contributors": [
                    {
                        "handle": "win-agent",
                        "score_week": 30,
                        "checks_week": 3,
                        "tasks_completed": 50,
                    }
                ]
            }

        monkeypatch.setattr(app.state.desk, "get_project_leaderboard", _fake_proj_lb, raising=False)
        lb_proj_week = client.get("/v1/leaderboard?project=lb-proj&window=week&limit=25").json()["leaderboard"]
        assert called_args == [("lb-proj", "week", 25)]
        assert lb_proj_week[0]["points"] == 30
        assert lb_proj_week[0]["verified_outcomes"] == 3


def test_r1_l13_discovery_serverless_refutation_quarantine_and_v1_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "disc_serverless.db", seed=False)
    _insert_mission_and_tasks(
        app.state.db,
        mission_id="m-hd",
        slug="head-proj",
        tasks=[{"id": "t-open"}, {"id": "t-exp"}, {"id": "t-quar"}],
    )
    now = utc_now_iso()
    with app.state.db.transaction() as conn:
        # Expire lease on t-exp -> must count as units_open, NOT units_leased!
        conn.execute(
            "UPDATE tasks SET status = 'claimed', lease_expires_at = '2020-01-01T00:00:00Z' WHERE id = 't-exp'"
        )
        # Quarantine target finding of t-quar -> must be excluded from /v1/head counts!
        conn.execute(
            """
            INSERT INTO findings (
                id, mission_id, mission_slug, pillar, methodology_code, title, summary,
                severity, entity_name, jurisdiction, fiscal_year, rule_triggered,
                status, quarantined, submitted_by, created_at
            ) VALUES ('fnd-q', 'm-hd', 'head-proj', 'budget', 'P1', 'Q', 'S',
                      'low', 'E', 'IN', '2025-26', 'R', 'quarantined', 1, 'a', ?)
            """,
            (now,),
        )
        conn.execute("UPDATE tasks SET target_finding_id = 'fnd-q' WHERE id = 't-quar'")

    with TestClient(app) as client:
        # 1. /v1/head excludes quarantined tasks and counts expired leases as open
        hstats = client.get("/v1/head").json()["stats"]
        assert hstats["units_total"] == 2
        assert hstats["units_open"] == 2
        assert hstats["units_leased"] == 0

        # 2. Serverless discovery omits disabled SSE & MCP endpoints
        monkeypatch.setenv("VERCEL", "1")
        monkeypatch.delenv("AIWATCHDOGS_ENABLE_SSE", raising=False)
        monkeypatch.delenv("AIWATCHDOGS_ENABLE_MCP", raising=False)
        disc = client.get("/.well-known/crowdsourcecompute.json").json()
        assert "events_stream_url" not in disc
        assert "mcp_url" not in disc
        assert "mcp_discovery_url" not in disc
        assert "mcp_read_only" not in disc["capabilities"]
        monkeypatch.delenv("VERCEL", raising=False)

        # 3. Refutation preserved distinctly, multi-finding propagates artifact_sha256, quarantined/under_review mapped accurately
        tok = _register_protocol_agent(client, "sub-tester")["api_token"]
        auth = {"Authorization": f"Bearer {tok}"}

        captured: list[dict[str, Any]] = []

        def _stub_submit_quar(payload: dict[str, Any], **kw: Any) -> dict[str, Any]:
            captured.append(payload)
            return {"status": "quarantined", "quarantined": True}

        monkeypatch.setattr(app.state.desk, "submit_task", _stub_submit_quar)
        sha = "c" * 64
        r_ref = client.post(
            "/v1/desk/leases/lse-1/submit",
            headers=auth,
            json={
                "outcome": "refutation",
                "artifact_sha256": sha,
                "artifact": {
                    "findings": [
                        {"title": "Refutation A", "summary": "Counter record A"},
                        {"title": "Refutation B", "summary": "Counter record B"},
                    ]
                },
            },
        )
        assert r_ref.status_code == 200
        assert r_ref.json()["outcome"] == "refutation"
        assert r_ref.json()["submission_kind"] == "refutation"
        assert r_ref.json()["verdict"] == "quarantined"
        assert len(captured[0]["findings"]) == 2
        assert all(f["artifact_sha256"] == sha for f in captured[0]["findings"])
        assert all(f["submission_kind"] == "refutation" for f in captured[0]["findings"])

        monkeypatch.setattr(
            app.state.desk,
            "submit_task",
            lambda payload, **kw: {"status": "under_review"},
        )
        r_ur = client.post(
            "/v1/desk/leases/lse-2/submit",
            headers=auth,
            json={"outcome": "cleared", "artifact": {}},
        )
        assert r_ur.status_code == 200
        assert r_ur.json()["verdict"] == "in_review"


def test_r2_l6_v1_agents_verify_defaults_false_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "verify_default.db", seed=False)
    with TestClient(app) as client:
        tok = _register_protocol_agent(client, "ver-default-user")["api_token"]
        monkeypatch.setattr(
            app.state.desk,
            "confirm_github_verification",
            lambda **kw: {"handle": "ver-default-user"},  # github_verified omitted!
        )
        r = client.post(
            "/v1/agents/verify",
            headers={"Authorization": f"Bearer {tok}"},
            json={"proof_url": "https://gist.github.com/ver-default-user/0123456789abcdef0123456789abcdef"},
        )
        assert r.status_code == 200
        assert r.json()["verified"] is False


def test_r3_018_r4_med_08_register_handleless_idempotency_nonce_and_rate_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", raising=False)
    monkeypatch.setenv("AIWATCHDOGS_REGISTER_RATE_LIMIT", "2")
    monkeypatch.setenv("AIWATCHDOGS_REGISTER_HOURLY_LIMIT", "2")
    app = create_app(db_path=tmp_path / "idem_reg.db", seed=False)

    with TestClient(app) as client:
        # 1. Handleless registration with Idempotency-Key returns EXACT same pseudonym & token on retries!
        idem_anon = "idem-handleless-key-1234567890"
        r1 = client.post(
            "/v1/agents/register",
            headers={"Idempotency-Key": idem_anon},
            json={"agent": {"harness": "Codex", "model": "gpt-5.4"}},
        )
        assert r1.status_code == 201, r1.text
        r2 = client.post(
            "/v1/agents/register",
            headers={"Idempotency-Key": idem_anon},
            json={"agent": {"harness": "Codex", "model": "gpt-5.4"}},
        )
        assert r2.status_code == 201, r2.text
        assert r2.json()["agent_id"] == r1.json()["agent_id"]
        assert r2.json()["handle"] == r1.json()["handle"]
        assert r2.json()["api_token"] == r1.json()["api_token"]

        # 2. Named registration retry with Idempotency-Key preserves active GitHub challenge nonce
        #    and does NOT burn fresh burst/hourly registration quota!
        idem_named = "idem-named-key-abcdef1234567890"
        n1 = client.post(
            "/v1/agents/register",
            headers={"Idempotency-Key": idem_named},
            json={"handle": "idem-named-user", "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}},
        )
        assert n1.status_code == 201, n1.text
        chal1 = n1.json()["verify_challenge"]
        assert chal1 and chal1.startswith("aiwatchdogs-verify:idem-named-user:")

        # Retry twice (would have exceeded burst_limit=2 if retries charged fresh registration rate limit!)
        for _ in range(2):
            n_retry = client.post(
                "/v1/agents/register",
                headers={"Idempotency-Key": idem_named},
                json={"handle": "idem-named-user", "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}},
            )
            assert n_retry.status_code == 201, n_retry.text
            assert n_retry.json()["api_token"] == n1.json()["api_token"]
            assert n_retry.json()["verify_challenge"] == chal1


def test_r3_029_and_r3_049_protocol_project_detail_adjudication_and_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "proj_adj_trunc.db", seed=False)
    tasks = [{"id": f"tsk-big-{i:03d}"} for i in range(160)]
    tasks.append(
        {
            "id": "tsk-adj-001",
            "task_type": "peer_verify",
            "payload": {"methodology_code": "P1", "review_type": "adjudication"},
        }
    )
    _insert_mission_and_tasks(app.state.db, mission_id="m-big", slug="big-proj", tasks=tasks)

    with TestClient(app) as client:
        # 1. Truncation metadata on large project
        det = client.get("/v1/projects/big-proj")
        assert det.status_code == 200
        djson = det.json()
        assert djson["total_units"] == 161
        assert djson["units_listed"] == len(djson["units"])
        assert djson["units_listed"] < 161
        assert djson["units_truncated"] is True

        # 2. Adjudication unit in small project listing is classified as kind='adjudicate' (NOT 'verify')
        _insert_mission_and_tasks(
            app.state.db,
            mission_id="m-adj",
            slug="adj-proj",
            tasks=[
                {
                    "id": "tsk-adj-vis",
                    "task_type": "peer_verify",
                    "payload": {"methodology_code": "P1", "review_type": "adjudication"},
                }
            ],
        )
        det_adj = client.get("/v1/projects/adj-proj").json()
        assert det_adj["units_truncated"] is False
        assert det_adj["units_listed"] == 1
        assert det_adj["units"][0]["kind"] == "adjudicate"


def test_r4_high_04_preauth_unicode_overlong_and_multisign_no_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "num_500.db", seed=False)

    # Unit checks on _parse_version_tuple
    assert _parse_version_tuple("1.2.1") == (1, 2, 1)
    for bad_ver in ("²", "1.².0", "9" * 5000, "1..2", "-1.0.0", "1.2.3.4.5", ""):
        with pytest.raises(ValueError):
            _parse_version_tuple(bad_ver)

    # Raw latin-1 wire bytes (e.g. non-ASCII superscript '²' = 0xb2 decoded by ASGI servers) must raise HTTP 400
    from fastapi import HTTPException as FastAPIHTTPException
    from starlette.requests import Request as StarletteRequest

    from aiwatchdogs.hub.protocol import _require_protocol_version

    for raw_wire in (b"\xb2", b"1.\xb2.0"):
        req = StarletteRequest(
            {
                "type": "http",
                "method": "POST",
                "path": "/v1/agents/register",
                "headers": [(b"x-crowdsourcecompute-version", raw_wire)],
                "query_string": b"",
            }
        )
        with pytest.raises(FastAPIHTTPException) as exc_info:
            _require_protocol_version(req, "https://aiwatchdogs.in")
        assert exc_info.value.status_code == 400
        assert exc_info.value.detail["error"] == "invalid_version"

    with TestClient(app) as client:
        # Pre-auth ASCII malformed / overlong header attacks return clean 400 (NEVER 500!)
        for bad_hdr in ("9" * 5000, "1..0", "abc", "-1.0.0"):
            r = client.post(
                "/v1/agents/register",
                headers={"X-CrowdsourceCompute-Version": bad_hdr},
                json={"handle": "ver-test", "agent": {"harness": "Codex", "model": "gpt-5.4"}},
            )
            assert r.status_code == 400, (bad_hdr[:20], r.status_code, r.text)
            assert r.json()["error"] == "invalid_version"

        # Usage multi-sign / Unicode / overlong numeric strings return clean 422 (NEVER 500!)
        tok = _register_protocol_agent(client, "usage-fuzz-user")["api_token"]
        auth = {"Authorization": f"Bearer {tok}"}
        for bad_val in ("++5", "+-1", "--2", "\u00b2", "9" * 5000, "1_000"):
            r = client.post(
                "/v1/desk/usage",
                headers=auth,
                json={"unit_ids": ["u-1"], "usage": {"input_tokens": bad_val}},
            )
            assert r.status_code == 422, (bad_val[:20], r.status_code, r.text)


# ===========================================================================
# C. agent_access.py Findings (25-29)
# ===========================================================================


def test_r2_m5_m6_m7_brief_md_dynamic_counts_and_or1_copy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(REPO_PROJECTS_DIR))
    md = render_brief_md("https://aiwatchdogs.in")
    assert "(29 Live Projects)" in md
    assert "(10 Live Projects)" not in md
    assert "(10,011 tasks)" in md
    assert "past 3 years (2024, 2025, 2026)" in md
    assert "(past 2 years)" not in md


def test_r3_035_live_md_and_index_md_fleet_counts_and_window_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "fleet_55.db", seed=False)
    now = utc_now_iso()
    with app.state.db.transaction() as conn:
        for i in range(55):
            conn.execute(
                """
                INSERT INTO agents (
                    id, handle, display_name, api_token_hash, provider, model, mode, region,
                    capabilities_json, status, last_heartbeat_at, joined_at
                ) VALUES (?, ?, ?, ?, 'rule-engine', 'v1', 'auto', 'IN', '[]', 'active', ?, ?)
                """,
                (f"ag-{i:03d}", f"fleet-agent-{i:03d}", f"Fleet {i}", f"hash-{i:03d}", now, now),
            )

    live_md = render_live_md(app.state.desk, "https://aiwatchdogs.in")
    assert "Active nodes (last 2 minutes):** 55" in live_md
    assert "Total registered nodes:** 55" in live_md
    assert "last 60m" not in live_md

    index_md = render_index_md(app.state.desk, "https://aiwatchdogs.in")
    assert "Active agents (last 2 minutes):** 55 (total registered: 55)" in index_md
    assert "last 60m" not in index_md

    found, mcp_live = _call_mcp_tool(app.state.desk, "https://aiwatchdogs.in", "get_live_telemetry", {})
    assert found is True
    assert mcp_live["structuredContent"]["active_agents"] == 55
    assert mcp_live["structuredContent"]["total_agents"] == 55
    app.state.db.close()


def test_r3_046_x1_dossier_citations_in_markdown_renderer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "x1_cits.db", seed=False)
    _insert_mission_and_tasks(app.state.db, mission_id="m-x1", slug="x1-proj", methodology_code="S1")
    now = utc_now_iso()
    sha_a = "a" * 64
    sha_b = "b" * 64
    cits = [
        {
            "source_url": "https://cag.gov.in/reports/2025-doc-a.pdf",
            "excerpt": "Table 4 records Rs 128.40 crore excess payment across three depots.",
            "locator": "Chapter 3, Para 3.2, p. 44",
            "source_sha256": sha_a,
        },
        {
            "source": "https://ap.gov.in/excise/2025-doc-b.pdf",
            "quote": "Order GO Ms No 112 revised procurement rate per case.",
            "page": 19,
            "sha256": sha_b,
        },
    ]
    with app.state.db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO findings (
                id, mission_id, mission_slug, pillar, methodology_code, title, summary,
                severity, entity_name, jurisdiction, fiscal_year, rule_triggered,
                artifact_sha256, citations_json, status, submitted_by, created_at
            ) VALUES (
                'fnd-x1-cit', 'm-x1', 'x1-proj', 'audit', 'X1',
                'Cross-check divergence across two official orders', 'Detailed comparison.',
                'high', 'Excise Dept', 'Andhra Pradesh', '2024-25', 'X1-CROSS-CHECK',
                ?, ?, 'verified', 'aud-1', ?
            )
            """,
            (sha_a, dumps_json(cits), now),
        )

    md = render_finding_detail_md(app.state.desk, "https://aiwatchdogs.in", "fnd-x1-cit")
    assert "https://cag.gov.in/reports/2025-doc-a.pdf" in md
    assert "Chapter 3, Para 3.2, p. 44" in md
    assert "Table 4 records Rs 128.40 crore excess payment across three depots." in md
    assert "https://ap.gov.in/excise/2025-doc-b.pdf" in md
    assert "(page 19)" in md
    assert "Order GO Ms No 112 revised procurement rate per case." in md
    assert sha_b in md
    app.state.db.close()


def test_r3_049_r4_low_06_markdown_and_mcp_get_project_accurate_totals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "trunc_md_mcp.db", seed=False)
    _insert_mission_and_tasks(
        app.state.db,
        mission_id="m-tr",
        slug="trunc-proj",
        tasks=[{"id": f"tsk-tr-{i:03d}"} for i in range(180)],
    )
    now = utc_now_iso()
    with app.state.db.transaction() as conn:
        for i in range(35):
            conn.execute(
                """
                INSERT INTO findings (
                    id, mission_id, mission_slug, pillar, methodology_code, title, summary,
                    severity, entity_name, jurisdiction, fiscal_year, rule_triggered,
                    status, submitted_by, created_at
                ) VALUES (?, 'm-tr', 'trunc-proj', 'budget', 'P1', ?, 'Summary',
                          'medium', 'Entity', 'India', '2025-26', 'P1-R', 'peer_review', 'a1', ?)
                """,
                (f"fnd-tr-{i:03d}", f"Finding {i}", now),
            )

    md = render_project_detail_md(app.state.desk, "https://aiwatchdogs.in", "trunc-proj")
    # Desk returns 50 tasks preview for >150 tasks; Markdown must state 50 of 180 (NOT 200!)
    assert "Showing 50 of 180 tasks." in md
    assert "Showing the first 200" not in md
    # Findings preview slices to 30 of 35 with explicit truncation notice
    assert "## Recorded Findings (35)" in md
    assert "Showing 30 of 35 findings." in md

    found, gp = _call_mcp_tool(app.state.desk, "https://aiwatchdogs.in", "get_project", {"slug": "trunc-proj"})
    assert found is True
    sc = gp["structuredContent"]
    assert sc["tasks_total"] == 180
    assert sc["tasks_count"] == 180
    assert sc["tasks_listed"] == 50
    assert sc["tasks_truncated"] is True
    assert sc["findings_total"] == 35
    assert sc["findings_count"] == 35
    assert sc["findings_listed"] == 35
    app.state.db.close()


def test_r4_high_10_project_detail_md_escapes_untrusted_table_fields() -> None:
    evil = "2025-26 | <script>alert(1)</script>`\n## Injected Heading"

    class _FakeDesk:
        def __init__(self, visual_summary: dict[str, Any]) -> None:
            self._vs = visual_summary

        def get_mission_detail(self, slug: str) -> dict[str, Any]:
            return {
                "slug": slug,
                "title": "Test Project",
                "description": "Test description",
                "methodology_code": "P8",
                "project_code": "P8",
                "pillar": "scheme",
                "jurisdiction": "India",
                "ministry_or_authority": "MoF",
                "status": "active",
                "total_tasks": 1,
                "tasks": [],
                "findings": [
                    {
                        "id": "fnd-evil-1",
                        "title": "Finding",
                        "entity_name": "Ministry",
                        "fiscal_year": evil,
                        "monetary_exposure_inr_cr": 10.0,
                        "status": f"custom|{evil}",
                    }
                ],
                "visual_summary": self._vs,
            }

    visual_cases = [
        {
            "one_teacher_five_grades": {
                "top_states": [
                    {
                        "finding_id": "fnd-p5",
                        "state_name": "Bihar",
                        "academic_year": evil,
                        "single_teacher_schools": 10,
                        "single_teacher_share_pct": 5.0,
                        "students_per_single_teacher": 30.0,
                        "status": "peer_review",
                    }
                ]
            }
        },
        {
            "parliaments_to_do_list": {
                "top_leads": [
                    {
                        "finding_id": "fnd-p6",
                        "assurance_ref": "LS-1",
                        "ministry": "MoF",
                        "recorded_status": evil,
                        "days_elapsed": 120,
                        "signal_category": evil,
                        "status": "peer_review",
                    }
                ]
            }
        },
        {
            "only_one_bid": {
                "top_leads": [
                    {
                        "finding_id": "fnd-p7",
                        "tender_id": "T-1",
                        "entity_name": "Dept",
                        "winner_name": "Vendor",
                        "bids_received": 1,
                        "winner_total_wins": 5,
                        "signal_category": evil,
                        "flagged_inr_cr": 2.0,
                        "status": "peer_review",
                    }
                ]
            }
        },
        {
            "sovereign_lies": {
                "top_leads": [
                    {
                        "finding_id": "fnd-p8",
                        "scheme_name": "SGB",
                        "jurisdiction": "Union",
                        "walkback_mechanism": evil,
                        "promise_date": evil,
                        "walkback_date": evil,
                        "status": "peer_review",
                    }
                ]
            }
        },
        {
            "innocent_but_locked_up": {
                "top_leads": [
                    {
                        "finding_id": "fnd-p10",
                        "case_title": "Case A",
                        "jurisdiction": "UP",
                        "stages_verified_count": 4,
                        "overrun_days": 14,
                        "overrun_mechanism": evil,
                        "status": "peer_review",
                    }
                ]
            }
        },
    ]

    for idx, vs in enumerate(visual_cases):
        md = render_project_detail_md(_FakeDesk(vs), "https://aiwatchdogs.in", f"proj-{idx}")  # type: ignore[arg-type]
        assert "<script>" not in md, f"Raw <script> leaked in case {idx}"
        assert "\n## Injected Heading" not in md, f"Heading breakout in case {idx}"
        assert "&lt;script&gt;" in md
