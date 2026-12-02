"""Regression tests for Track 3 audit remediation (Hub Infrastructure).

Covers:
- database.py: R4-MED-02, R4-MED-03, R4-MED-06, R4-MED-07, R4-LOW-01, R4-LOW-03, R3-088, R3-089
- quorum.py: R1-H1, R1-M4, R2-H3 (Q3), R4-MED-03
- read_cache.py: R4-HIGH-07
- sse.py: R4-HIGH-01, R4-HIGH-02, R3-022, R3-023, R4-MED-04
- releases.py: R3-017, R3-036, R3-038, R4-HIGH-14, R4-MED-15
- website_reports.py: R4-MED-15
- feed.py: R3-030, R3-037, R4-MED-14, R4-LOW-07
- seed.py: R4-LOW-08
"""

from __future__ import annotations

import asyncio
import csv
import json
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

import httpx
import pytest
from fastapi import HTTPException

from aiwatchdogs.engines import gov_pages
from aiwatchdogs.hub import database as db_mod
from aiwatchdogs.hub import releases as rw
from aiwatchdogs.hub.database import (
    DEFAULT_DB_REL_PATH,
    LATEST_SCHEMA_VERSION,
    VERCEL_DB_PATH,
    Database,
    _reconcile_pairwise_quorum_backfill,
    dumps_json,
    enforce_pg_sslmode,
    loads_json,
    redact_database_url,
    resolve_db_path,
    translate_sql_for_postgres,
    utc_now_iso,
    validate_postgres_url,
)
from aiwatchdogs.hub.feed import feed_entries, render_atom
from aiwatchdogs.hub.quorum import (
    _same_ip_sybil_conflict,
    check_pairwise_verifier_independence,
    evaluate_pairwise_quorum,
    is_attribution_required,
    is_unsupported_engine_vote,
    meets_consensus_threshold,
)
from aiwatchdogs.hub.read_cache import ReadCache
from aiwatchdogs.hub.seed import SEED_MISSIONS, seed_database
from aiwatchdogs.hub.sse import SSEBroker
from aiwatchdogs.hub.website_reports import validate_batch

ALL_PASS_CHECKS_JSON = dumps_json(
    {
        "bytes_digest": "pass",
        "deterministic_reproduction": "pass",
        "metric_tolerance": "pass",
        "neutrality_privacy": "pass",
    }
)
PROJECTS_DIR = Path(__file__).resolve().parents[1] / "projects"


# ===========================================================================
# A. database.py
# ===========================================================================


def test_r4_med_02_redact_database_url_preserves_free_text_and_masks_embedded_secrets() -> None:
    assert redact_database_url(None) is None
    assert redact_database_url("") is None

    # Bare DSN redaction preserves existing format while scrubbing secrets
    bare = redact_database_url("postgresql://alice:supersecret@db.neon.tech:5432/neondb?sslmode=require")
    assert bare == "postgresql://alice:***@db.neon.tech:5432/neondb"
    bare_no_user = redact_database_url("postgresql://:onlypass@db.neon.tech/neondb")
    assert bare_no_user is not None and "onlypass" not in bare_no_user

    # Free-text error messages MUST NOT be blanked to "***"
    plain_err = "OperationalError: connection refused to primary replica (timeout=15s)"
    assert redact_database_url(plain_err) == plain_err

    # Embedded URL credentials and libpq password= pairs in free-text logs ARE masked in place
    mixed_err = (
        "Failed connecting to postgresql://alice:s3cr3t!@ep-prod.neon.tech:5432/hub?sslmode=require&password=qpw "
        "after retry (password=libpq_secret)"
    )
    redacted = redact_database_url(mixed_err)
    assert redacted is not None
    assert "Failed connecting to" in redacted
    assert "ep-prod.neon.tech:5432/hub" in redacted
    assert "s3cr3t!" not in redacted
    assert "qpw" not in redacted
    assert "libpq_secret" not in redacted
    assert "alice:***@" in redacted


def test_r4_med_03_backfill_preserves_admin_restored_and_unconfirmed_pii_findings(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "bf_r4.db")
    now = utc_now_iso()
    try:
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, "
                "jurisdiction, ministry_or_authority, status, priority, total_tasks, completed_tasks, created_at) "
                "VALUES ('m-r4', 'm-r4', 'M', 'D', 'budget', 'P1', 'Union', 'MoF', 'active', 1, 2, 2, ?)",
                (now,),
            )
            for aid, h, iph in (
                ("a0", "auth-r4", "ip0"),
                ("a1", "v1-r4", "ip1"),
                ("a2", "v2-r4", "ip2"),
                ("a3", "v3-r4", "ip3"),
                ("a4", "v4-flag", "ip4"),
            ):
                conn.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, "
                    "registered_ip_hash, joined_at, last_heartbeat_at) "
                    "VALUES (?, ?, ?, 'rule-engine', 'v1', ?, ?, ?, ?)",
                    (aid, h, h, f"tok-{aid}", iph, now, now),
                )
            # 1) Admin-restored verified finding with 0 peer confirms -> must NOT be demoted
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, "
                "submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, "
                "quarantined, confirm_count, required_quorum, created_at, verified_at) "
                "VALUES ('f-restored', 'm-r4', 'm-r4', 'budget', 'Restored', 'Neutral.', 'P1', 'Ent', "
                "'Union', 'FY24', 'auth-r4', 'a0', 'Claude Code', 'claude-opus-4', 'verified', 'restored', "
                "0, 0, 3, ?, ?)",
                (now, now),
            )
            # 2) Verified finding with 3 pairwise-independent confirms + 1 unconfirmed flag_pii_or_legal
            #    (3/4 = 0.75 exact integer consensus, unquarantined) -> must NOT be demoted solely on unconfirmed PII flag
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, submitted_by, submitted_by_agent_id, "
                "submitted_coding_agent, submitted_coding_agent_model, status, editorial_status, "
                "quarantined, confirm_count, dispute_count, required_quorum, verification_score, created_at, verified_at) "
                "VALUES ('f-pii-unconf', 'm-r4', 'm-r4', 'budget', 'Clean Lead', 'Neutral.', 'P1', 'Ent', "
                "'Union', 'FY24', 'auth-r4', 'a0', 'Claude Code', 'claude-opus-4', 'verified', 'none', "
                "0, 3, 1, 3, 0.75, ?, ?)",
                (now, now),
            )
            for pvid, aid, h, har, mod, verdict in (
                ("pv-1", "a1", "v1-r4", "Codex", "gpt-5", "confirm"),
                ("pv-2", "a2", "v2-r4", "Antigravity", "gemini-3", "confirm"),
                ("pv-3", "a3", "v3-r4", "Cursor", "deepseek-r1", "confirm"),
                ("pv-4", "a4", "v4-flag", "Windsurf", "qwen-3", "flag_pii_or_legal"),
            ):
                conn.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, "
                    "verdict, checks_json, reproduced_metrics_json, coding_agent, coding_agent_model, notes, created_at) "
                    "VALUES (?, 'f-pii-unconf', ?, ?, ?, ?, ?, '{\"n\":1}', ?, ?, 'note', ?)",
                    (pvid, aid, h, h, verdict, ALL_PASS_CHECKS_JSON, har, mod, now),
                )
            _reconcile_pairwise_quorum_backfill(conn, is_postgres=False, set_column_default=False)

        with db.read() as conn:
            r_restored = conn.execute(
                "SELECT status, editorial_status, verified_at FROM findings WHERE id = 'f-restored'"
            ).fetchone()
            assert r_restored["status"] == "verified"
            assert r_restored["editorial_status"] == "restored"
            assert r_restored["verified_at"] == now
            pv_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = 'f-restored' AND task_type = 'peer_verify'"
            ).fetchone()["c"]
            assert int(pv_cnt) == 0

            r_pii = conn.execute(
                "SELECT status, confirm_count, dispute_count, verified_at FROM findings WHERE id = 'f-pii-unconf'"
            ).fetchone()
            assert r_pii["status"] == "verified"
            assert int(r_pii["confirm_count"]) == 3
            assert int(r_pii["dispute_count"]) == 1
            assert r_pii["verified_at"] == now
    finally:
        db.close()


def test_r4_med_06_enforce_pg_sslmode_blocks_case_and_query_host_bypasses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AIWATCHDOGS_ALLOW_INSECURE_PG", raising=False)
    monkeypatch.delenv("PGHOST", raising=False)
    monkeypatch.delenv("PGHOSTADDR", raising=False)

    # Case-insensitive POSTGRES:// / POSTGRESQL:// enforcement
    with pytest.raises(RuntimeError, match="sslmode"):
        enforce_pg_sslmode("POSTGRES://u:p@ep-prod.aws.neon.tech/neondb?sslmode=disable")
    with pytest.raises(RuntimeError, match="sslmode"):
        enforce_pg_sslmode("PostgreSQL://u:p@ep-prod.aws.neon.tech/neondb?sslmode=prefer")
    enforced_upper = enforce_pg_sslmode("POSTGRES://u:p@ep-prod.aws.neon.tech/neondb")
    assert enforced_upper.startswith("postgresql://") and "sslmode=require" in enforced_upper

    # Query host= bypass when parsed.hostname is empty
    with pytest.raises(RuntimeError, match="sslmode"):
        enforce_pg_sslmode("postgresql:///mydb?host=remote.db.example.com&sslmode=disable")
    enforced_qhost = enforce_pg_sslmode("postgresql:///mydb?host=remote.db.example.com")
    assert "sslmode=require" in enforced_qhost

    # Mixed loopback + remote host MUST still enforce TLS
    with pytest.raises(RuntimeError, match="sslmode"):
        enforce_pg_sslmode("postgresql://localhost/mydb?host=remote.db.example.com&sslmode=disable")
    with pytest.raises(RuntimeError, match="sslmode"):
        enforce_pg_sslmode("postgresql:///mydb?hostaddr=198.51.100.10&sslmode=disable")

    # Unix socket path starting with '/' and loopback hosts remain permitted
    assert enforce_pg_sslmode("postgresql:///mydb?host=/var/run/postgresql") == (
        "postgresql:///mydb?host=/var/run/postgresql"
    )
    assert enforce_pg_sslmode("postgresql://postgres:postgres@127.0.0.1:5432/test").startswith("postgresql://")


def test_r4_med_07_private_temp_dir_0600_sqlite_and_absolute_default(tmp_path: Path) -> None:
    # Default DB path is absolute (not CWD-relative data/aiwatchdogs.db)
    assert DEFAULT_DB_REL_PATH.is_absolute()

    # Vercel temp path is per-UID private (not world-predictable /tmp/aiwatchdogs-hub)
    if hasattr(os, "getuid"):
        assert f"aiwatchdogs-hub-{os.getuid()}" in str(VERCEL_DB_PATH)
    assert str(VERCEL_DB_PATH) != "/tmp/aiwatchdogs-hub/aiwatchdogs.db"

    # Symlinked aiwatchdogs-hub directory is rejected (CWE-377)
    real_target = tmp_path / "real_dir"
    real_target.mkdir()
    symlink_dir = tmp_path / "aiwatchdogs-hub-symlink"
    symlink_dir.symlink_to(real_target)
    with pytest.raises(PermissionError):
        resolve_db_path(symlink_dir / "hub.db")

    # SQLite DB file is born 0600 even under a permissive 0022 umask
    old_umask = os.umask(0o022)
    try:
        db_file = tmp_path / "perm_test.db"
        db = Database(db_path=db_file)
        try:
            mode = stat.S_IMODE(os.stat(db_file).st_mode)
            assert mode == 0o600, oct(mode)
            for suffix in ("-wal", "-shm"):
                side = Path(f"{db_file}{suffix}")
                if side.exists():
                    assert stat.S_IMODE(os.stat(side).st_mode) == 0o600
        finally:
            db.close()
    finally:
        os.umask(old_umask)


def test_r4_low_01_indexes_nested_savepoints_and_pg_health_check_no_pool_churn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = Database(db_path=tmp_path / "low01.db")
    try:
        # 1. Required indexes exist
        with db.read() as conn:
            indexes = {
                str(r["name"])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
            }
        assert "idx_tasks_claimed_handle_status" in indexes
        assert "idx_rate_limit_window_start" in indexes

        # 2. Nested transaction SAVEPOINT rollback isolates inner failure without losing outer work
        with db.transaction() as conn:
            conn.execute("CREATE TABLE sp_test (id INTEGER PRIMARY KEY)")
        g_before = db.write_generation
        with db.transaction(bump_generation=False) as conn:
            conn.execute("INSERT INTO sp_test (id) VALUES (1)")
            with pytest.raises(ValueError, match="inner boom"):
                with db.transaction(bump_generation=True) as inner:
                    inner.execute("INSERT INTO sp_test (id) VALUES (2)")
                    raise ValueError("inner boom")
            # Outer transaction remains healthy and can continue writing
            conn.execute("INSERT INTO sp_test (id) VALUES (3)")
        # Aborted inner bump_generation=True did NOT contaminate outer bump_generation=False
        assert db.write_generation == g_before
        with db.read() as conn:
            ids = [int(r["id"]) for r in conn.execute("SELECT id FROM sp_test ORDER BY id").fetchall()]
        assert ids == [1, 3]
    finally:
        db.close()

    # 3. Postgres health_check borrows an existing pooled connection and does NOT call _reconnect_pg()
    if db_mod.psycopg is not None:
        conns_opened: list[Any] = []

        class _MockCursor:
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                self._rows = rows

            def fetchone(self) -> dict[str, Any] | None:
                return self._rows[0] if self._rows else None

            def fetchall(self) -> list[dict[str, Any]]:
                return list(self._rows)

        class _MockPgConn:
            def __init__(self, cid: int) -> None:
                self.cid = cid
                self.closed = False
                self.broken = False
                self.read_only = False
                self.fail_health = False
                self.sqls: list[str] = []

            def execute(self, sql: str, params: Any = None) -> _MockCursor:
                _ = params
                self.sqls.append(sql)
                if "SHOW server_version_num" in sql:
                    return _MockCursor([{"server_version_num": "160004"}])
                if "SELECT version FROM schema_migrations" in sql:
                    return _MockCursor([{"version": v} for v in range(1, LATEST_SCHEMA_VERSION + 1)])
                if "SELECT 1 AS ok" in sql:
                    if self.fail_health:
                        self.broken = True
                        raise RuntimeError("stale connection")
                    return _MockCursor([{"ok": 1}])
                return _MockCursor([])

            def commit(self) -> None:
                pass

            def rollback(self) -> None:
                pass

            def close(self) -> None:
                self.closed = True

        def _connect(*_a: Any, **_k: Any) -> _MockPgConn:
            c = _MockPgConn(len(conns_opened) + 1)
            conns_opened.append(c)
            return c

        monkeypatch.setattr(db_mod.psycopg, "connect", _connect)
        pg_db = Database(database_url="postgresql://u:p@127.0.0.1:5432/testdb")
        try:
            # Warm a second idle pooled connection
            c2 = pg_db._open_pg_connection()
            pg_db._pg_pool.put_nowait(c2)
            assert len(conns_opened) == 2

            def _forbid_reconnect() -> Any:
                raise AssertionError("_reconnect_pg must not be called by health_check")

            monkeypatch.setattr(pg_db, "_reconnect_pg", _forbid_reconnect)

            # Healthy pooled check opens ZERO new connections
            assert pg_db.health_check() is True
            assert len(conns_opened) == 2

            # Mark top pooled connection stale -> only that connection is discarded; healthy peer stays open!
            top = pg_db._pg_pool.get_nowait()
            top.fail_health = True
            pg_db._pg_pool.put_nowait(top)
            assert pg_db.health_check() is True
            assert top.closed is True
            other = next(c for c in conns_opened[:2] if c is not top)
            assert other.closed is False

            # Nested Postgres transaction emits SAVEPOINT / ROLLBACK TO SAVEPOINT / RELEASE SAVEPOINT
            with pg_db.transaction() as outer_conn:
                with pytest.raises(RuntimeError, match="pg inner"):
                    with pg_db.transaction() as inner_conn:
                        inner_conn.execute("SELECT 1")
                        raise RuntimeError("pg inner")
                assert any(s.startswith("SAVEPOINT ") for s in outer_conn.conn.sqls)
                assert any(s.startswith("ROLLBACK TO SAVEPOINT ") for s in outer_conn.conn.sqls)
                assert any(s.startswith("RELEASE SAVEPOINT ") for s in outer_conn.conn.sqls)
        finally:
            pg_db.close()


def test_r4_low_03_translate_sql_for_postgres_comments_returning_escapes_and_jsonb() -> None:
    # Leading comments before PRAGMA -> skipped
    assert translate_sql_for_postgres("-- comment\n/* block */ PRAGMA foreign_keys = ON;") is None

    # Leading comments before CREATE TABLE -> AUTOINCREMENT & REAL translated
    ddl = translate_sql_for_postgres(
        "-- create table\n/* meta */ CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, amt REAL);"
    )
    assert ddl is not None
    assert "BIGSERIAL PRIMARY KEY" in ddl
    assert "DOUBLE PRECISION" in ddl
    assert "AUTOINCREMENT" not in ddl

    # INSERT OR IGNORE ... RETURNING -> ON CONFLICT DO NOTHING placed BEFORE RETURNING
    ins = translate_sql_for_postgres(
        "/* upsert */ INSERT OR IGNORE INTO items (a, b) VALUES (?, ?) RETURNING id;",
        parameterized=True,
    )
    assert ins is not None
    assert "ON CONFLICT DO NOTHING RETURNING id;" in ins
    assert ins.count("%s") == 2

    # E'...' escaped strings with \' and ? must keep ? intact
    esc = translate_sql_for_postgres(
        r"SELECT E'don\'t touch ? or \\\' ?' AS txt FROM t WHERE id = ?",
        parameterized=True,
    )
    assert esc is not None
    assert r"E'don\'t touch ? or \\\' ?'" in esc
    assert esc.endswith("WHERE id = %s")

    # Dollar-quoted strings $$...$$ and $tag$...$tag$ must keep ? intact
    dq = translate_sql_for_postgres(
        "SELECT $$keep ? here$$, $fn$also ? here$fn$ FROM t WHERE k = ?",
        parameterized=True,
    )
    assert dq is not None
    assert "$$keep ? here$$" in dq
    assert "$fn$also ? here$fn$" in dq
    assert dq.endswith("WHERE k = %s")

    # JSONB operators ?, ??, ?|, ?& preserved while SQLite ? placeholders translate to %s
    jb1 = translate_sql_for_postgres(
        "SELECT * FROM t WHERE payload::jsonb ? 'key' AND id = ?",
        parameterized=True,
    )
    assert jb1 == "SELECT * FROM t WHERE payload::jsonb ? 'key' AND id = %s"

    jb2 = translate_sql_for_postgres(
        "SELECT * FROM t WHERE data ?| ARRAY['a', 'b'] AND data ?& ARRAY['c'] AND data ?? 'd' AND data ? ? AND x = ?",
        parameterized=True,
    )
    assert jb2 == (
        "SELECT * FROM t WHERE data ?| ARRAY['a', 'b'] AND data ?& ARRAY['c'] "
        "AND data ?? 'd' AND data ? %s AND x = %s"
    )


def test_r3_088_r3_089_validate_postgres_url_and_read_only_no_migrate_modes(tmp_path: Path) -> None:
    # R3-088: strict Postgres URL validator rejects invalid strings and never falls back to SQLite
    for bad in ("", "   ", "mysql://u:secret@host/db", "sqlite:///tmp/x.db", "not-a-url", "postgresql://"):
        with pytest.raises(ValueError) as exc_info:
            validate_postgres_url(bad)
        assert "secret" not in str(exc_info.value)

    assert validate_postgres_url("postgresql://u:p@127.0.0.1:5432/mydb") == "postgresql://u:p@127.0.0.1:5432/mydb"
    assert validate_postgres_url("POSTGRES://u:p@127.0.0.1/mydb") == "POSTGRES://u:p@127.0.0.1/mydb"

    with pytest.raises(ValueError):
        Database(database_url="mysql://u:p@host/db")

    # R3-089: read_only=True does not create absent SQLite files or directories
    absent_dir = tmp_path / "never_created"
    absent_db = absent_dir / "hub.db"
    ro_db = Database(db_path=absent_db, read_only=True)
    try:
        assert not absent_db.exists()
        assert not absent_dir.exists()
        with ro_db.read() as conn:
            assert conn.execute("SELECT COUNT(*) AS c FROM sqlite_master").fetchone()["c"] == 0
    finally:
        ro_db.close()

    with pytest.raises(FileNotFoundError):
        Database(db_path=absent_db, read_only=True, create_if_missing=False)

    # R3-089: migrate=False opens SQLite without creating schema_migrations
    raw_path = tmp_path / "nomigrate.db"
    nomig = Database(db_path=raw_path, migrate=False)
    try:
        with nomig.read() as conn:
            tbls = [r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        assert "schema_migrations" not in tbls
    finally:
        nomig.close()


# ===========================================================================
# B. quorum.py
# ===========================================================================


def test_r1_m4_is_attribution_required_fails_closed_for_postgres_and_prod(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in (
        "AIWATCHDOGS_REQUIRE_ATTRIBUTION",
        "AIWATCHDOGS_ENV",
        "VERCEL",
        "AIWATCHDOGS_REQUIRE_POSTGRES",
        "DATABASE_URL",
        "POSTGRES_URL",
    ):
        monkeypatch.delenv(var, raising=False)

    # Local SQLite default stays False
    assert is_attribution_required() is False

    # AIWATCHDOGS_REQUIRE_POSTGRES=1 fails closed
    monkeypatch.setenv("AIWATCHDOGS_REQUIRE_POSTGRES", "1")
    assert is_attribution_required() is True
    monkeypatch.delenv("AIWATCHDOGS_REQUIRE_POSTGRES", raising=False)

    # DATABASE_URL without dev/test AIWATCHDOGS_ENV fails closed
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db.example.com/hub")
    assert is_attribution_required() is True

    # Explicitly dev/test/local AIWATCHDOGS_ENV stays exempt
    for dev_env in ("dev", "development", "test", "local"):
        monkeypatch.setenv("AIWATCHDOGS_ENV", dev_env)
        assert is_attribution_required() is False

    # Explicit override still wins
    monkeypatch.setenv("AIWATCHDOGS_REQUIRE_ATTRIBUTION", "1")
    assert is_attribution_required() is True


def test_r1_h1_empty_ip_hash_sybil_conflict_in_strict_mode() -> None:
    # Strict mode blocks unverified participants with empty IP hash
    assert (
        _same_ip_sybil_conflict(
            cand_verified=False,
            cand_gh_uid="",
            cand_ip_hash="",
            other_verified=False,
            other_gh_uid="",
            other_ip_hash="ip-author",
            require_ip_hash_or_github=True,
        )
        is True
    )
    # GitHub-verified participant with empty IP hash is allowed against identified other
    assert (
        _same_ip_sybil_conflict(
            cand_verified=True,
            cand_gh_uid="gh-200",
            cand_ip_hash="",
            other_verified=False,
            other_gh_uid="",
            other_ip_hash="ip-author",
            require_ip_hash_or_github=True,
        )
        is False
    )
    # Both GitHub-verified with distinct IDs and empty IP hashes -> allowed
    assert (
        _same_ip_sybil_conflict(
            cand_verified=True,
            cand_gh_uid="gh-200",
            cand_ip_hash="",
            other_verified=True,
            other_gh_uid="gh-100",
            other_ip_hash="",
            require_ip_hash_or_github=True,
        )
        is False
    )

    err = check_pairwise_verifier_independence(
        finding_id="f1",
        candidate_handle="v1",
        candidate_harness="Codex",
        candidate_model="gpt-5",
        author_handle="author",
        author_harness="Claude Code",
        author_model="claude-opus-4",
        author_ip_hash="ip-author",
        candidate_ip_hash="",
        candidate_github_verified=False,
        require_ip_hash_or_github=True,
    )
    assert err is not None and "Sybil" in err


def test_r4_med_03_quorum_unified_handles_dispute_independence_unknown_verdicts_and_exact_math() -> None:
    # 1. Unified case-normalized seen_handles blocks confirm+dispute double-vote by same handle
    q_dup = evaluate_pairwise_quorum(
        author_handle="Author",
        author_harness="Claude Code",
        author_model="claude-opus-4",
        votes=[
            {
                "contributor_id": "Alice",
                "verdict": "confirm",
                "checks_json": ALL_PASS_CHECKS_JSON,
                "reproduced_metrics_json": '{"x": 1}',
                "coding_agent": "Codex",
                "coding_agent_model": "gpt-5",
            },
            {
                "contributor_id": "alice",
                "verdict": "dispute",
                "coding_agent": "Cursor",
                "coding_agent_model": "deepseek-r1",
            },
        ],
        loads_json_fn=loads_json,
    )
    assert q_dup["qualified_confirms"] == 1
    assert q_dup["dispute_count"] == 0

    # 2. Pairwise harness/model independence enforced on dispute votes too
    q_disp_har = evaluate_pairwise_quorum(
        author_handle="author",
        author_harness="Claude Code",
        author_model="claude-opus-4",
        votes=[
            {"contributor_id": "d1", "verdict": "dispute", "coding_agent": "Claude Code", "coding_agent_model": "o3"},
            {"contributor_id": "d2", "verdict": "dispute", "coding_agent": "Codex", "coding_agent_model": "gpt-5"},
            {"contributor_id": "d3", "verdict": "reject_false_positive", "coding_agent": "Codex", "coding_agent_model": "gemini-3"},
            {"contributor_id": "d4", "verdict": "needs_review", "coding_agent": "Cursor", "coding_agent_model": "gpt-5"},
            {"contributor_id": "d5", "verdict": "dispute", "coding_agent": "Cursor", "coding_agent_model": "deepseek-r1"},
        ],
        loads_json_fn=loads_json,
    )
    # d1 matches author harness, d3 matches d2 harness, d4 matches d2 model -> only d2 & d5 count!
    assert q_disp_har["dispute_count"] == 2

    # 3. Unknown verdicts are ignored (never fall into else: and increment dispute_count)
    q_unknown = evaluate_pairwise_quorum(
        author_handle="author",
        author_harness="Claude Code",
        author_model="claude-opus-4",
        votes=[
            {"contributor_id": "u1", "verdict": "abstain", "coding_agent": "Codex", "coding_agent_model": "gpt-5"},
            {"contributor_id": "u2", "verdict": "comment", "coding_agent": "Cursor", "coding_agent_model": "o3"},
            {"contributor_id": "u3", "verdict": "", "coding_agent": "Windsurf", "coding_agent_model": "qwen"},
        ],
        loads_json_fn=loads_json,
    )
    assert q_unknown["dispute_count"] == 0
    assert q_unknown["effective_votes"] == 0

    # 4. Narrowed is_unsupported_engine_vote preserves confirm votes mentioning "unsupported methodology" in prose
    assert is_unsupported_engine_vote({"verdict": "dispute", "notes": "Unknown methodology_code 'P10'."}) is True
    assert is_unsupported_engine_vote({"verdict": "confirm", "notes": "Unsupported methodology P1"}) is True
    assert (
        is_unsupported_engine_vote(
            {
                "verdict": "confirm",
                "notes": "Reproduced all calculations; note that older CLIs previously failed with unsupported methodology.",
            }
        )
        is False
    )
    q_prose = evaluate_pairwise_quorum(
        author_handle="author",
        author_harness="Claude Code",
        author_model="claude-opus-4",
        votes=[
            {
                "contributor_id": "v1",
                "verdict": "confirm",
                "checks_json": ALL_PASS_CHECKS_JSON,
                "reproduced_metrics_json": '{"x": 1}',
                "coding_agent": "Codex",
                "coding_agent_model": "gpt-5",
                "notes": "Confirmed metrics; report discusses unsupported methodology in section 3.",
            }
        ],
        loads_json_fn=loads_json,
    )
    assert q_prose["qualified_confirms"] == 1

    # 5. Exact integer consensus math avoids float rounding upward at 0.7495 -> 0.750
    assert meets_consensus_threshold(3, 1) is True
    assert meets_consensus_threshold(2, 1) is False
    assert meets_consensus_threshold(0, 0) is False
    assert round(1499 / 2000, 3) == 0.75  # float rounding trap
    assert meets_consensus_threshold(1499, 501) is False  # exact integer: 4*1499=5996 < 6000=3*2000
    assert meets_consensus_threshold(1500, 500) is True


# ===========================================================================
# C. read_cache.py
# ===========================================================================


def test_r4_high_07_read_cache_monotonic_generation_single_flight_and_protected_hot_keys() -> None:
    # 1. Stale generation never wipes fresh generation entries or rolls _last_generation backward
    gen_box = [2]
    cache = ReadCache(generation=lambda: gen_box[0], ttl_seconds=60.0)
    assert cache.get_or_compute("/api/head", (), lambda: {"v": "fresh-gen2"}) == {"v": "fresh-gen2"}
    assert cache._last_generation == 2
    # Stale gen=1 call computes without wiping gen=2 or rolling back _last_generation
    gen_box[0] = 1
    assert cache.get_or_compute("/api/head", (), lambda: {"v": "stale-gen1"}) == {"v": "stale-gen1"}
    assert cache._last_generation == 2
    # Subsequent gen=2 call hits warm gen=2 entry without recomputing!
    gen_box[0] = 2
    assert cache.get_or_compute("/api/head", (), lambda: {"v": "SHOULD_NOT_RUN"}) == {"v": "fresh-gen2"}

    # 2. _prune() cannot break single-flight deduplication while threads are waiting on key_lock
    sf_cache = ReadCache(generation=lambda: 1, ttl_seconds=60.0, max_entries=2)
    started = threading.Event()
    release = threading.Event()
    compute_calls = 0

    def slow_compute() -> str:
        nonlocal compute_calls
        compute_calls += 1
        started.set()
        release.wait(5.0)
        return "computed-once"

    results: list[str] = []
    t1 = threading.Thread(target=lambda: results.append(sf_cache.get_or_compute("/api/findings", "hot", slow_compute)))
    t1.start()
    assert started.wait(2.0)

    # Hammer _prune() and clear() while t1 is computing and before/as t2 arrives!
    with sf_cache._lock:
        sf_cache._prune(1)
    sf_cache.clear()
    t2 = threading.Thread(target=lambda: results.append(sf_cache.get_or_compute("/api/findings", "hot", slow_compute)))
    t2.start()
    time.sleep(0.05)
    with sf_cache._lock:
        sf_cache._prune(1)
    release.set()
    t1.join(5.0)
    t2.join(5.0)
    assert compute_calls == 1
    assert results == ["computed-once", "computed-once"]

    # 3. High-cardinality query flood NEVER evicts core hot keys
    part_cache = ReadCache(generation=lambda: 1, ttl_seconds=60.0, max_entries=4)
    core_calls = 0

    def core_fn() -> str:
        nonlocal core_calls
        core_calls += 1
        return f"core-{core_calls}"

    assert part_cache.get_or_compute("/api/head", (), core_fn) == "core-1"
    assert part_cache.get_or_compute("/api/missions", (), core_fn) == "core-2"
    assert part_cache.get_or_compute("head:summary", (), core_fn) == "core-3"
    assert part_cache.get_or_compute("missions:list", (), core_fn) == "core-4"
    assert part_cache.get_or_compute("mission:p1", (), core_fn) == "core-5"

    # Flood 200 distinct high-cardinality /api/findings keys
    for i in range(200):
        part_cache.get_or_compute("/api/findings", ("page", i), lambda idx=i: idx)
    assert len(part_cache._entries) <= 4

    # All 5 core hot keys must still be warm hits (zero recomputation!)
    assert part_cache.get_or_compute("/api/head", (), core_fn) == "core-1"
    assert part_cache.get_or_compute("/api/missions", (), core_fn) == "core-2"
    assert part_cache.get_or_compute("head:summary", (), core_fn) == "core-3"
    assert part_cache.get_or_compute("missions:list", (), core_fn) == "core-4"
    assert part_cache.get_or_compute("mission:p1", (), core_fn) == "core-5"
    assert core_calls == 5


# ===========================================================================
# D. sse.py
# ===========================================================================


def test_r4_high_01_high_02_sse_poller_cursor_and_gap_isolation(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "sse_r4.db")
    broker = SSEBroker(db=db)
    broker._poll_interval = 0.05
    try:
        # Insert events with an intentional historical ID gap (IDs 1 and 10)
        now = utc_now_iso()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO events (id, event_type, payload_json, created_at) VALUES (1, 'tick', '{\"n\":1}', ?)",
                (now,),
            )
            conn.execute(
                "INSERT INTO events (id, event_type, payload_json, created_at) VALUES (10, 'tick', '{\"n\":10}', ?)",
                (now,),
            )

        async def _run() -> None:
            # 1. Attacker connects first with huge since_id=999999999 -> MUST NOT blind poller!
            attacker = broker.subscribe(since_id=999_999_999, max_events=2, max_duration_seconds=2.0)
            frame0 = await attacker.__anext__()
            assert "event: connected" in frame0
            assert broker._poller_last_id == 10  # anchored to DB tail, NOT 999_999_999!

            # 2. Historical replay with gaps (since_id=0 across IDs 1 & 10) MUST NOT mutate shared _pending_gap_ids!
            replayer = broker.subscribe(since_id=0, max_events=3, max_duration_seconds=2.0)
            replayed_frames = [f async for f in replayer]
            assert len(replayed_frames) == 3
            assert broker._pending_gap_ids == {}
            assert broker._poller_last_id == 10

            # 3. Live subscriber receives cross-instance event 11 (attacker could not blind poller!)
            live = broker.subscribe(since_id=None, max_events=2, max_duration_seconds=3.0)
            assert "event: connected" in await live.__anext__()
            with db.transaction() as conn:
                conn.execute(
                    "INSERT INTO events (id, event_type, payload_json, created_at) VALUES (11, 'tick', '{\"n\":11}', ?)",
                    (now,),
                )
            ev11 = await live.__anext__()
            assert "id: 11" in ev11
            await attacker.aclose()

        asyncio.run(_run())
    finally:
        db.close()


def test_r3_022_r3_023_r4_med_04_sse_pagination_redaction_empty_cursor_and_nan(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "sse_page.db")
    broker = SSEBroker(db=db)
    now = utc_now_iso()
    try:
        # Insert 505 events; mark events 1..4 redacted
        with db.transaction() as conn:
            for i in range(1, 506):
                payload = dumps_json({"seq": i, "redacted": i <= 4})
                conn.execute(
                    "INSERT INTO events (id, event_type, payload_json, created_at) VALUES (?, 'tick', ?, ?)",
                    (i, payload, now),
                )

        # R3-022: limit=500 allows 501 internal lookahead so has_more is accurately True!
        page_500 = broker.list_events_page(since_id=0, limit=500)
        assert len(page_500["events"]) == 500
        assert page_500["events"][0]["id"] == 5  # skipped redacted 1..4
        assert page_500["has_more"] is True  # event 505 exists!

        # Redacted rows at the start of a small page still return full limit=3 + has_more=True
        page_3 = broker.list_events_page(since_id=0, limit=3)
        assert [e["id"] for e in page_3["events"]] == [5, 6, 7]
        assert page_3["has_more"] is True

        # R3-023: empty page does NOT invoke latest_event_id() separately; keeps since_id
        called_latest = False
        orig_latest = broker.latest_event_id

        def _spy_latest() -> int:
            nonlocal called_latest
            called_latest = True
            return orig_latest()

        broker.latest_event_id = _spy_latest  # type: ignore[method-assign]
        empty = broker.list_events_page(since_id=505, limit=10)
        assert empty["events"] == []
        assert empty["has_more"] is False
        assert empty["last_event_id"] == 505
        assert called_latest is False

        # R4-MED-04: non-finite floats (NaN, Infinity, -Infinity) sanitized instead of crashing _format_sse
        frame = broker._format_sse(
            "metric",
            {"a": float("nan"), "b": [float("inf"), float("-inf"), {"nested": float("nan"), "ok": 1.5}]},
            event_id=77,
        )
        assert "id: 77\n" in frame
        data_line = next(ln for ln in frame.splitlines() if ln.startswith("data: "))
        parsed = json.loads(data_line[len("data: ") :])
        assert parsed == {"a": None, "b": [None, None, {"nested": None, "ok": 1.5}]}
    finally:
        db.close()


# ===========================================================================
# E. releases.py
# ===========================================================================


def test_r3_036_r4_high_14_empty_first_scan_does_not_bootstrap_feed(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "rel_boot.db")
    try:
        # Scan 1: CAG maintenance HTTP 200 page yields 0 items -> MUST NOT mark feed bootstrapped
        s1 = rw.store_results(db, [rw.FeedResult("cag", items=[])], now="2026-11-30T00:00:00Z")
        assert s1["new_items"] == []
        st1 = {s["id"]: s for s in rw.feed_statuses(db)}["cag"]
        assert st1["last_ok_at"] is None
        assert st1["total_items"] == 0

        # Scan 2: Site recovers with 2 historical audit reports -> recorded as baseline, NOT flooded as new!
        back_catalogue = [
            rw.ReleaseItem("cag", "audit", "Report No. 1 of 2026 - Union Audit", "https://cag.gov.in/en/audit-report/details/1", "CAG"),
            rw.ReleaseItem("cag", "audit", "Report No. 2 of 2026 - Railways Audit", "https://cag.gov.in/en/audit-report/details/2", "CAG"),
        ]
        s2 = rw.store_results(db, [rw.FeedResult("cag", items=back_catalogue)], now="2026-11-30T00:15:00Z")
        assert s2["new_items"] == []
        assert s2["feeds"]["cag"]["baseline"] is True
        st2 = {s["id"]: s for s in rw.feed_statuses(db)}["cag"]
        assert st2["last_ok_at"] == "2026-11-30T00:15:00Z"
        assert st2["total_items"] == 2

        # Scan 3: Genuinely new report -> reported as 'new'
        new_item = rw.ReleaseItem("cag", "audit", "Report No. 3 of 2026 - Finance Audit", "https://cag.gov.in/en/audit-report/details/3", "CAG")
        s3 = rw.store_results(db, [rw.FeedResult("cag", items=[*back_catalogue, new_item])], now="2026-11-30T00:30:00Z")
        assert [i["title"] for i in s3["new_items"]] == ["Report No. 3 of 2026 - Finance Audit"]
    finally:
        db.close()


def test_r3_017_r3_038_r4_med_15_alert_retry_task_status_orphan_budget_and_per_worker_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = Database(db_path=tmp_path / "rel_r3.db")
    now = "2026-11-30T01:00:00Z"
    try:
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, "
                "jurisdiction, ministry_or_authority, status, priority, total_tasks, completed_tasks, created_at) "
                "VALUES (?, ?, 'Just Released', 'Watched', 'disclosure', 'S1', 'Union', 'PIB', 'active', 1, 0, 0, ?)",
                (rw.RELEASES_MISSION_ID, rw.RELEASES_PROJECT_SLUG, now),
            )
            # Pre-existing orphaned tasks for dup1 and dup2
            for dup_id in ("dup1", "dup2"):
                tid = rw.release_task_id(dup_id)
                conn.execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, "
                    "payload_json, excluded_handles_json, status, dataset_key, financial_quantity_type, created_at, updated_at) "
                    "VALUES (?, ?, ?, 'S1', 'anomaly_scan', 'Orphan', 'i', '{}', '[]', 'completed', ?, 'public_record_audit', ?, ?)",
                    (tid, rw.RELEASES_MISSION_ID, rw.RELEASES_PROJECT_SLUG, tid, now, now),
                )
                conn.execute(
                    "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) "
                    "VALUES (?, 'pib', 'bill', ?, ?, 'PIB', '2026-11-30T01:00:10Z', 'new')",
                    (dup_id, f"Orphan Bill {dup_id}", f"https://pib.gov.in/PRID={dup_id}"),
                )
            # Fresh item seen slightly earlier than dup1/dup2
            conn.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status) "
                "VALUES ('fresh1', 'pib', 'bill', 'Fresh Finance Bill 2026', 'https://pib.gov.in/PRID=fresh1', 'PIB', "
                "'2026-11-30T01:00:05Z', 'new')"
            )

        # R4-MED-15: daily_cap=1 must NOT be starved by dup1/dup2 pre-existing tasks!
        monkeypatch.setenv("AIWATCHDOGS_RELEASE_DAILY_TASK_CAP", "1")
        monkeypatch.setenv("AIWATCHDOGS_RELEASE_AUTO_TASKS", "1")
        monkeypatch.delenv("AIWATCHDOGS_RELEASE_TASK_CATEGORIES", raising=False)
        q_out = rw.queue_release_tasks(db, now="2026-11-30T01:00:20Z")
        assert [q["release_id"] for q in q_out["queued"]] == ["fresh1"]

        # R3-038: list_releases includes live task_status from tasks table
        listed = {i["id"]: i for i in rw.list_releases(db)["items"]}
        assert listed["fresh1"]["task_status"] == "queued"
        assert listed["dup1"]["task_status"] is None
        with db.transaction() as conn:
            conn.execute("UPDATE tasks SET status = 'claimed' WHERE id = ?", (rw.release_task_id("fresh1"),))
        listed2 = {i["id"]: i for i in rw.list_releases(db)["items"]}
        assert listed2["fresh1"]["task_status"] == "claimed"

        # R3-017: Per-destination alert delivery persistence & retry (Discord succeeds, Telegram fails -> only Telegram retried)
        monkeypatch.setenv("AIWATCHDOGS_RELEASES_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1/tok")
        monkeypatch.setenv("AIWATCHDOGS_RELEASES_TELEGRAM_BOT_TOKEN", "123:tok")
        monkeypatch.setenv("AIWATCHDOGS_RELEASES_TELEGRAM_CHAT_ID", "-100")

        calls: list[str] = []
        tg_fail = [True]

        def _handler(req: httpx.Request) -> httpx.Response:
            calls.append(req.url.host)
            if req.url.host == "api.telegram.org" and tg_fail[0]:
                return httpx.Response(503)
            return httpx.Response(204)

        with httpx.Client(transport=httpx.MockTransport(_handler)) as c:
            res1 = rw.send_alerts(q_out["queued"], client=c, db=db, now="2026-11-30T01:00:25Z")
            assert res1 == {"discord": "ok", "telegram": "HTTP 503"}
            assert calls == ["discord.com", "api.telegram.org"]

            # Verify DB recorded Discord delivered & Telegram failed
            with db.read() as conn:
                r_state = conn.execute(
                    "SELECT discord_notified_at, telegram_notified_at, alert_delivery_json "
                    "FROM release_items WHERE id = 'fresh1'"
                ).fetchone()
            assert r_state["discord_notified_at"] == "2026-11-30T01:00:25Z"
            assert r_state["telegram_notified_at"] is None
            delivery = loads_json(r_state["alert_delivery_json"], {})
            assert delivery["discord"]["status"] == "ok"
            assert delivery["telegram"]["status"] == "failed"

            # Retry on next scan: Telegram succeeds, Discord is NOT double-posted!
            calls.clear()
            tg_fail[0] = False
            res2 = rw.retry_pending_alerts(db, client=c, now="2026-11-30T01:15:00Z")
            assert res2 == {"telegram": "ok"}
            assert calls == ["api.telegram.org"]

            # Third run: nothing left pending
            calls.clear()
            res3 = rw.retry_pending_alerts(db, client=c, now="2026-11-30T01:30:00Z")
            assert res3 == {}
            assert calls == []

        # R4-MED-15: scan_feeds creates a separate httpx.Client per worker (never closes shared client on timeout)
        created_clients: list[Any] = []

        class _FakeWorkerClient:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                self.closed = False
                self.used_after_close = False
                created_clients.append(self)

            def __enter__(self) -> _FakeWorkerClient:
                return self

            def __exit__(self, *args: Any) -> None:
                self.closed = True

            def stream(self, *args: Any, **kwargs: Any) -> Any:
                client_ref = self

                class _SlowStream:
                    status_code = 200
                    headers: dict[str, str] = {}

                    def __enter__(self) -> _SlowStream:
                        return self

                    def __exit__(self, *a: Any) -> None:
                        return None

                    def iter_bytes(self):
                        for _ in range(10):
                            if client_ref.closed:
                                client_ref.used_after_close = True
                            time.sleep(0.03)
                            yield b"x"

                return _SlowStream()

        monkeypatch.setattr(httpx, "Client", _FakeWorkerClient)
        two_feeds = (rw.FEEDS_BY_ID["pib"], rw.FEEDS_BY_ID["cag"])
        scan_res = rw.scan_feeds(two_feeds, per_feed_deadline_s=0.06, total_deadline_s=0.1)
        assert len(scan_res) == 2
        assert len(created_clients) == 2  # dedicated client per worker
        time.sleep(0.15)
        assert all(not cl.used_after_close for cl in created_clients)
    finally:
        db.close()


# ===========================================================================
# F. website_reports.py
# ===========================================================================


def _make_valid_batch_rows(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(PROJECTS_DIR))
    payload = json.loads((PROJECTS_DIR / "gov-in-public-information.json").read_text())["tasks"][0]["payload"]
    with (PROJECTS_DIR / "gov-in-public-information" / "batch-0001.csv").open(newline="") as f:
        rows = [
            {
                "domain": entry["domain"],
                "observed_at": "2026-11-25T08:30:00Z",
                "outcome": "unassessable",
                "reason": "robots_restricted",
                "pages": [],
                "checks": dict.fromkeys(gov_pages.CHECKS, "unassessable"),
            }
            for entry in csv.DictReader(f)
        ]
    return payload, rows


def test_r4_med_15_website_reports_rejects_contradictory_unavailable_pages_and_email_domain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _base_observed_row(domain: str) -> dict[str, Any]:
        checks = dict.fromkeys(gov_pages.CHECKS, "not_observed")
        checks["gov_email_domain"] = "not_applicable"
        return {
            "domain": domain,
            "observed_at": "2026-11-25T08:30:00Z",
            "outcome": "observed",
            "reason": None,
            "pages": [f"https://{domain}/"],
            "checks": checks,
        }

    # 1. contact_unavailable with 3 pages is impossible -> 422
    payload, rows = _make_valid_batch_rows(monkeypatch)
    d = rows[0]["domain"]
    row = _base_observed_row(d)
    row["reason"] = "contact_unavailable"
    row["checks"]["contact_link"] = "observed"
    row["checks"]["rti_link"] = "observed"
    for k in ("email", "postal_address", "telephone", "wim_disclosure"):
        row["checks"][k] = "unassessable"
    row["pages"] = [f"https://{d}/", f"https://{d}/contact", f"https://{d}/rti"]
    rows[0] = row
    with pytest.raises(HTTPException) as exc:
        validate_batch(payload, rows, lease_started_at="2026-11-25T08:20:00Z", received_at="2026-11-25T08:35:00Z")
    assert exc.value.status_code == 422

    # 2. rti_unavailable with 3 pages is impossible -> 422
    payload, rows = _make_valid_batch_rows(monkeypatch)
    d = rows[0]["domain"]
    row = _base_observed_row(d)
    row["reason"] = "rti_unavailable"
    row["checks"]["contact_link"] = "observed"
    row["checks"]["rti_link"] = "observed"
    row["checks"]["pio_faa_disclosure"] = "unassessable"
    row["pages"] = [f"https://{d}/", f"https://{d}/contact", f"https://{d}/rti"]
    rows[0] = row
    with pytest.raises(HTTPException) as exc:
        validate_batch(payload, rows, lease_started_at="2026-11-25T08:20:00Z", received_at="2026-11-25T08:35:00Z")
    assert exc.value.status_code == 422

    # 3. rti_unavailable with 2 pages when contact_link != observed -> 422
    payload, rows = _make_valid_batch_rows(monkeypatch)
    d = rows[0]["domain"]
    row = _base_observed_row(d)
    row["reason"] = "rti_unavailable"
    row["checks"]["rti_link"] = "observed"
    row["checks"]["pio_faa_disclosure"] = "unassessable"
    row["pages"] = [f"https://{d}/", f"https://{d}/rti"]
    rows[0] = row
    with pytest.raises(HTTPException) as exc:
        validate_batch(payload, rows, lease_started_at="2026-11-25T08:20:00Z", received_at="2026-11-25T08:35:00Z")
    assert exc.value.status_code == 422

    # 4. email == "not_observed" combined with gov_email_domain == "observed" -> 422
    payload, rows = _make_valid_batch_rows(monkeypatch)
    d = rows[0]["domain"]
    row = _base_observed_row(d)
    row["checks"]["email"] = "not_observed"
    row["checks"]["gov_email_domain"] = "observed"
    rows[0] = row
    with pytest.raises(HTTPException) as exc:
        validate_batch(payload, rows, lease_started_at="2026-11-25T08:20:00Z", received_at="2026-11-25T08:35:00Z")
    assert exc.value.status_code == 422

    # 5. Valid rti_unavailable with 2 pages (home + contact) when contact_link == observed -> passes!
    payload, rows = _make_valid_batch_rows(monkeypatch)
    d = rows[0]["domain"]
    row = _base_observed_row(d)
    row["reason"] = "rti_unavailable"
    row["checks"]["contact_link"] = "observed"
    row["checks"]["rti_link"] = "observed"
    row["checks"]["pio_faa_disclosure"] = "unassessable"
    row["pages"] = [f"https://{d}/", f"https://{d}/contact"]
    rows[0] = row
    validated = validate_batch(payload, rows, lease_started_at="2026-11-25T08:20:00Z", received_at="2026-11-25T08:35:00Z")
    assert len(validated) == len(rows)


# ===========================================================================
# G. feed.py
# ===========================================================================


def test_r3_030_r3_037_r4_med_14_r4_low_07_feed_truthfulness_filtering_and_xml_attr_sanitization(
    tmp_path: Path,
) -> None:
    db = Database(db_path=tmp_path / "feed_r4.db")
    now = "2026-11-30T10:00:00Z"
    try:
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, "
                "jurisdiction, ministry_or_authority, status, is_community_project, created_at) "
                "VALUES ('m-jr', 'just-released', 'Just Released', 'D', 'disclosure', 'S1', 'Union', 'PIB', 'active', 1, ?)",
                (now,),
            )
            for aid in ("a1", "a2", "a3"):
                conn.execute(
                    "INSERT INTO agents (id, handle, display_name, provider, model, api_token_hash, joined_at, last_heartbeat_at) "
                    "VALUES (?, ?, ?, 'rule-engine', 'v1', ?, ?, ?)",
                    (aid, aid, aid, f"tok-{aid}", now, now),
                )
            # R3-030a: Finding verified by 3 actual independent peers
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, submitted_by, status, confirm_count, required_quorum, "
                "quarantined, is_demo_sample, created_at, verified_at) "
                "VALUES ('f-peer3', 'm-jr', 'just-released', 'disclosure', 'Peer Confirmed', 's', 'S1', 'E', "
                "'Union', 'FY26', 'author', 'verified', 3, 3, 0, 0, ?, ?)",
                (now, now),
            )
            for idx, aid in enumerate(("a1", "a2", "a3"), start=1):
                conn.execute(
                    "INSERT INTO peer_verifications (id, finding_id, verifier_node_id, contributor_id, verifier_handle, "
                    "verdict, checks_json, reproduced_metrics_json, created_at) "
                    "VALUES (?, 'f-peer3', ?, ?, ?, 'confirm', ?, '{\"x\":1}', ?)",
                    (f"pv-f3-{idx}", aid, aid, aid, ALL_PASS_CHECKS_JSON, now),
                )
            # R3-030b: Finding editorially set to verified with 0 peer confirmations
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, submitted_by, status, editorial_status, confirm_count, "
                "required_quorum, quarantined, is_demo_sample, created_at, verified_at) "
                "VALUES ('f-edit', 'm-jr', 'just-released', 'disclosure', 'Editorial Verified', 's', 'S1', 'E', "
                "'Union', 'FY26', 'author', 'verified', 'restored', 0, 3, 0, 0, ?, ?)",
                (now, now),
            )
            # R3-037a: Correction on UNPUBLISHED peer_review lead -> MUST NOT appear in feed
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, submitted_by, status, quarantined, is_demo_sample, created_at) "
                "VALUES ('f-unpub', 'm-jr', 'just-released', 'disclosure', 'Unpublished Lead', 's', 'S1', 'E', "
                "'Union', 'FY26', 'author', 'retracted', 0, 0, ?)",
                (now,),
            )
            conn.execute(
                "INSERT INTO finding_corrections (id, finding_id, correction_type, previous_status, new_status, summary, created_at) "
                "VALUES ('c-unpub', 'f-unpub', 'retraction', 'peer_review', 'retracted', 'Never published.', ?)",
                (now,),
            )
            # R3-037b: Correction on previously PUBLISHED verified finding -> MUST appear in feed
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, submitted_by, status, quarantined, is_demo_sample, created_at, verified_at) "
                "VALUES ('f-pub-ret', 'm-jr', 'just-released', 'disclosure', 'Published Retracted', 's', 'S1', 'E', "
                "'Union', 'FY26', 'author', 'retracted', 0, 0, ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO finding_corrections (id, finding_id, correction_type, previous_status, new_status, summary, created_at) "
                "VALUES ('c-pub', 'f-pub-ret', 'retraction', 'verified', 'retracted', 'Withdrawn after publication.', ?)",
                (now,),
            )
            # R4-MED-14: Completed tasks — normal, hidden non_english release + R1 child, and quarantined finding's task
            for tid, meth, title, payload in (
                ("tsk-ok", "S1", "Visible Completed Task", "{}"),
                ("tsk-sw-rel-hi", "S1", "Hidden Hindi Release Task", "{}"),
                (
                    "tsk-sw-r1-hi",
                    "R1",
                    "Hidden Hindi Child Reading",
                    '{"context":{"reading":{"discovered_by_task_id":"tsk-sw-rel-hi"}}}',
                ),
                ("tsk-quar", "S1", "Quarantined Finding Primary Task", "{}"),
            ):
                conn.execute(
                    "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, "
                    "payload_json, status, claimed_by_handle, created_at, updated_at, completed_at) "
                    "VALUES (?, 'm-jr', 'just-released', ?, 'anomaly_scan', ?, 'i', ?, 'completed', 'a1', ?, ?, ?)",
                    (tid, meth, title, payload, now, now, now),
                )
            conn.execute(
                "INSERT INTO release_items (id, feed_id, category, title, url, publisher, first_seen_at, status, task_id) "
                "VALUES ('hi-rel', 'pib', 'bill', 'विधेयक', 'https://pib.gov.in/PRID=hi', 'PIB', ?, 'non_english', 'tsk-sw-rel-hi')",
                (now,),
            )
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, task_id, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, submitted_by, status, quarantined, is_demo_sample, created_at) "
                "VALUES ('f-quar', 'm-jr', 'just-released', 'disclosure', 'tsk-quar', 'Secret PII', 's', 'S1', 'E', "
                "'Union', 'FY26', 'a1', 'quarantined', 1, 0, ?)",
                (now,),
            )

        with db.read() as conn:
            entries = feed_entries(conn, limit=100)
        by_key = {e["key"]: e for e in entries}

        # R3-030 checks
        assert "three independent agents" in by_key["finding-f-peer3-verified"]["summary"]
        assert "three independent agents" not in by_key["finding-f-edit-verified"]["summary"]
        assert "editorial determination" in by_key["finding-f-edit-verified"]["summary"].lower()

        # R3-037 checks
        assert "correction-c-unpub" not in by_key
        assert "correction-c-pub" in by_key

        # R4-MED-14 checks
        assert "task-tsk-ok-completed" in by_key
        assert "task-tsk-sw-rel-hi-completed" not in by_key
        assert "task-tsk-sw-r1-hi-completed" not in by_key
        assert "task-tsk-quar-completed" not in by_key

        # R4-LOW-07: illegal XML 1.0 control characters stripped from attributes (href, term) AND text
        dirty_entry = {
            "key": "k-ctrl",
            "updated": now,
            "term": "bad\x00term\x0b\x1f",
            "title": "title\x00\x0c",
            "path": "/path\x07",
            "href": "https://aiwatchdogs.in/test\x00\x0b\x1f",
            "summary": "sum\x08",
        }
        xml_bytes = render_atom(
            [dirty_entry],
            base_url="https://aiwatchdogs.in",
            path="/feed.atom",
            title="Feed\x00Title",
            page="/",
        )
        root = ET.fromstring(xml_bytes)
        ns = {"a": "http://www.w3.org/2005/Atom"}
        cat = root.find("a:entry/a:category", ns)
        link = root.find("a:entry/a:link", ns)
        assert cat is not None and cat.attrib["term"] == "badterm"
        assert link is not None and link.attrib["href"] == "https://aiwatchdogs.in/test"
    finally:
        db.close()


# ===========================================================================
# H. seed.py
# ===========================================================================


def test_r4_low_08_seed_excludes_peer_verify_and_retired_and_archives_legacy_missions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = Database(db_path=tmp_path / "seed_r4.db")
    now = utc_now_iso()
    try:
        # 1. Seed with legacy missions active, plant peer_verify & retired tasks, re-seed (by clearing seed_state)
        monkeypatch.setenv("AIWATCHDOGS_KEEP_LEGACY_MISSIONS", "1")
        assert seed_database(db) is True

        m1_id = SEED_MISSIONS[0]["id"]
        with db.transaction() as conn:
            orig_primary = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM tasks WHERE mission_id = ? "
                    "AND task_type != 'peer_verify' AND status != 'retired'",
                    (m1_id,),
                ).fetchone()["c"]
            )
            conn.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, "
                "status, created_at, updated_at) VALUES "
                "('tsk-pv-seed-1', ?, 'assam-ocds-single-bid', 'M1', 'peer_verify', 'PV', 'i', 'queued', ?, ?), "
                "('tsk-ret-seed-1', ?, 'assam-ocds-single-bid', 'M1', 'anomaly_scan', 'Ret', 'i', 'retired', ?, ?)",
                (m1_id, now, now, m1_id, now, now),
            )
            conn.execute("UPDATE missions SET total_tasks = 999 WHERE id = ?", (m1_id,))
            conn.execute("DELETE FROM seed_state WHERE key = 'canonical_seed'")

        assert seed_database(db) is True
        with db.read() as conn:
            total_tasks = int(conn.execute("SELECT total_tasks FROM missions WHERE id = ?", (m1_id,)).fetchone()["total_tasks"])
        assert total_tasks == orig_primary  # excludes peer_verify and retired tasks!

        # 2. When AIWATCHDOGS_KEEP_LEGACY_MISSIONS is unset, previously-unreachable archive branch archives active legacy missions!
        monkeypatch.delenv("AIWATCHDOGS_KEEP_LEGACY_MISSIONS", raising=False)
        assert seed_database(db) is False
        with db.read() as conn:
            statuses = {
                str(r["id"]): str(r["status"])
                for r in conn.execute(
                    "SELECT id, status FROM missions WHERE id IN (" + ",".join("?" for _ in SEED_MISSIONS) + ")",
                    [m["id"] for m in SEED_MISSIONS],
                ).fetchall()
            }
        assert len(statuses) == len(SEED_MISSIONS)
        assert all(st == "archived" for st in statuses.values())
    finally:
        db.close()
