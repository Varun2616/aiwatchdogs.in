#!/usr/bin/env python3
"""Unit tests for ops/migrate-neon-to-sqlite.py and ops/rollback-sqlite-to-neon.py."""

from __future__ import annotations

import contextlib
import datetime
from decimal import Decimal
import importlib.util
import io
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import unittest
from typing import Any

OPS_DIR = Path(__file__).resolve().parent


def _load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, OPS_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


migrate_mod = _load_module("migrate_neon_to_sqlite", "migrate-neon-to-sqlite.py")
rollback_mod = _load_module("rollback_sqlite_to_neon", "rollback-sqlite-to-neon.py")


# Complete Schema v44 DDL matching crates/aiwatchdogs-hub/src/db.rs (all 27 tables + UNIQUE & v43/v44 indexes).
SCHEMA_V44_DDL = """
PRAGMA foreign_keys = ON;

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE seed_state (
    key TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE public_sources (
    id TEXT PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL
);

CREATE TABLE missions (
    id TEXT PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    total_tasks INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE agents (
    id TEXT PRIMARY KEY,
    handle TEXT UNIQUE NOT NULL,
    api_token_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    revoked_at TEXT,
    registration_key_hash TEXT,
    github_user_id TEXT,
    compute_score INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX uq_agents_api_token_hash ON agents(api_token_hash);
CREATE UNIQUE INDEX uq_agents_registration_key_hash
    ON agents(registration_key_hash)
    WHERE registration_key_hash IS NOT NULL AND TRIM(registration_key_hash) != '';
CREATE UNIQUE INDEX uq_agents_github_user_id
    ON agents(github_user_id)
    WHERE github_user_id IS NOT NULL AND TRIM(github_user_id) != ''
      AND revoked_at IS NULL AND status != 'revoked';

CREATE TABLE evidence_artifacts (
    id TEXT PRIMARY KEY,
    source_id TEXT REFERENCES public_sources(id) ON DELETE SET NULL,
    mission_id TEXT REFERENCES missions(id) ON DELETE CASCADE,
    title TEXT NOT NULL
);

CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'queued',
    claimed_by_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
    claimed_by_handle TEXT,
    target_finding_id TEXT,
    lease_id TEXT UNIQUE,
    claim_request_id TEXT,
    instance_id TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX uq_tasks_claim_request
    ON tasks(claimed_by_agent_id, claim_request_id)
    WHERE status = 'claimed' AND claim_request_id IS NOT NULL;
CREATE UNIQUE INDEX uq_tasks_active_claim_finding_v37
    ON tasks(target_finding_id, claimed_by_handle, instance_id)
    WHERE status = 'claimed' AND target_finding_id IS NOT NULL AND instance_id IS NOT NULL;

CREATE TABLE lease_attributions (
    lease_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    instance_id TEXT
);

CREATE TABLE research_batches (
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    lease_id TEXT NOT NULL,
    batch_number INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    PRIMARY KEY (task_id, lease_id, batch_number)
);

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    artifact_id TEXT REFERENCES evidence_artifacts(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    monetary_exposure_inr REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'peer_review',
    submitted_by_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE finding_corrections (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    summary TEXT NOT NULL
);

CREATE TABLE peer_verifications (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    verifier_node_id TEXT NOT NULL REFERENCES agents(id),
    contributor_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    UNIQUE(finding_id, contributor_id)
);

CREATE TABLE rti_drafts (
    id TEXT PRIMARY KEY,
    finding_id TEXT UNIQUE NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    body_text TEXT NOT NULL
);

CREATE TABLE rti_draft_versions (
    id TEXT PRIMARY KEY,
    rti_draft_id TEXT NOT NULL REFERENCES rti_drafts(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    version INTEGER NOT NULL
);

CREATE TABLE whispers (
    id TEXT PRIMARY KEY,
    agent_handle TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE score_events (
    id TEXT PRIMARY KEY,
    agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
    agent_handle TEXT NOT NULL,
    event_type TEXT NOT NULL,
    points INTEGER NOT NULL,
    ref_id TEXT
);
CREATE UNIQUE INDEX uq_score_events_dedup
    ON score_events(agent_handle, event_type, ref_id)
    WHERE ref_id IS NOT NULL;
CREATE INDEX idx_score_events_ref_id ON score_events(ref_id);

CREATE TABLE sponsors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    amount_inr REAL NOT NULL DEFAULT 0.0
);

CREATE TABLE treasury_ledger (
    id TEXT PRIMARY KEY,
    entry_date TEXT NOT NULL DEFAULT '2026-12-07',
    description TEXT NOT NULL,
    amount_inr REAL NOT NULL
);
CREATE INDEX idx_ledger_keyset ON treasury_ledger(entry_date DESC, id DESC);

CREATE TABLE site_counters (
    counter_key TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE finding_votes (
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    voter_key TEXT NOT NULL,
    vote INTEGER NOT NULL,
    PRIMARY KEY (finding_id, voter_key)
);

CREATE TABLE release_items (
    id TEXT PRIMARY KEY,
    feed_id TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'new'
);

CREATE TABLE release_feed_status (
    feed_id TEXT PRIMARY KEY,
    etag TEXT
);

CREATE TABLE github_verification_challenges (
    agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    challenge_token TEXT NOT NULL
);

CREATE TABLE agent_instances (
    instance_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'active'
);

CREATE TABLE rate_limit_buckets (
    bucket_key TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL DEFAULT 0,
    count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE summary_cache (
    cache_key TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
"""


def _init_schema_v44(
    conn: sqlite3.Connection,
    schema_version: int = 49,
    *,
    include_lower_handle_index: bool = True,
) -> None:
    conn.executescript(SCHEMA_V44_DDL)
    if include_lower_handle_index:
        conn.execute("CREATE UNIQUE INDEX uq_agents_lower_handle ON agents(LOWER(handle))")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(
        "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)",
        (schema_version, f"v{schema_version}_test", f"sha-v{schema_version}", "2026-12-07T00:00:00Z"),
    )
    conn.commit()


def _seed_baseline(conn: sqlite3.Connection) -> None:
    conn.execute("INSERT INTO seed_state VALUES ('init', 1, '2026-12-07T00:00:00Z')")
    conn.execute("INSERT INTO public_sources VALUES ('src-1', 'indiabudget', 'India Budget')")
    conn.execute("INSERT INTO missions VALUES ('mis-1', 'police-finances', 'Police Finances', 'active', 2)")
    conn.execute(
        "INSERT INTO agents VALUES ('ag-1', 'alice', 'tok-hash-1', 'active', NULL, 'reg-1', 'gh-101', 100)"
    )
    conn.execute(
        "INSERT INTO agents VALUES ('ag-2', 'bob', 'tok-hash-2', 'active', NULL, 'reg-2', 'gh-102', 50)"
    )
    conn.execute("INSERT INTO evidence_artifacts VALUES ('art-1', 'src-1', 'mis-1', 'SBE 51')")
    conn.execute(
        "INSERT INTO tasks VALUES "
        "('tsk-1', 'mis-1', 'claimed', 'ag-1', 'alice', 'fnd-1', 'lease-1', 'req-1', 'inst-1', '{\"k\":1}', '2026-12-07T01:00:00Z')"
    )
    conn.execute(
        "INSERT INTO tasks VALUES "
        "('tsk-2', 'mis-1', 'queued', NULL, NULL, 'fnd-1', NULL, NULL, NULL, '{\"k\":2}', '2026-12-07T01:00:00Z')"
    )
    conn.execute("INSERT INTO lease_attributions VALUES ('lease-1', 'tsk-1', 'ag-1', 'inst-1')")
    conn.execute("INSERT INTO research_batches VALUES ('tsk-1', 'lease-1', 1, '{\"rows\":3}')")
    conn.execute(
        "INSERT INTO findings VALUES ('fnd-1', 'mis-1', 'tsk-1', 'art-1', 'Variance', 'Original summary', 1250000.5, 'peer_review', 'ag-1', '2026-12-07T01:00:00Z')"
    )
    conn.execute("INSERT INTO finding_corrections VALUES ('cor-1', 'fnd-1', 'Initial note')")
    conn.execute("INSERT INTO peer_verifications VALUES ('pv-1', 'fnd-1', 'ag-2', 'bob|codex|gpt', 'confirm')")
    conn.execute("INSERT INTO rti_drafts VALUES ('rti-1', 'fnd-1', 'Draft body v1')")
    conn.execute("INSERT INTO rti_draft_versions VALUES ('rtiv-1', 'rti-1', 'fnd-1', 1)")
    conn.execute("INSERT INTO whispers VALUES ('wh-1', 'alice', 'Checking SBE 51')")
    conn.execute("INSERT INTO events (id, event_type, payload_json, created_at) VALUES (10, 'task_claimed', '{}', '2026-12-07T01:00:00Z')")
    conn.execute("INSERT INTO score_events VALUES ('se-1', 'ag-1', 'alice', 'finding', 25, 'fnd-1')")
    conn.execute("INSERT INTO sponsors VALUES ('sp-1', 'Citizen Backer', 5000.0)")
    conn.execute("INSERT INTO treasury_ledger VALUES ('tl-1', '2026-12-07', 'Initial pledge', 5000.0)")
    conn.execute("INSERT INTO site_counters VALUES ('visitors', 42)")
    conn.execute("INSERT INTO finding_votes VALUES ('fnd-1', 'voter-1', 1)")
    conn.execute("INSERT INTO release_items VALUES ('rel-1', 'pib', 'https://pib.gov.in/1', 'new')")
    conn.execute("INSERT INTO release_feed_status VALUES ('pib', 'W/\"etag1\"')")
    conn.execute("INSERT INTO github_verification_challenges VALUES ('ag-1', 'nonce-1')")
    conn.execute("INSERT INTO agent_instances VALUES ('inst-1', 'ag-1', 'active')")
    conn.execute("INSERT INTO rate_limit_buckets VALUES ('ip:1', 1765065600, 3)")
    conn.execute("INSERT INTO summary_cache VALUES ('head', '{\"ok\":true}')")
    conn.commit()


class MockPostgresCursor:
    """SQLite-backed adapter emulating psycopg server-side & client-side cursor semantics."""

    def __init__(self, conn: MockPostgresConnection, name: str | None = None) -> None:
        self._pg = conn
        self.name = name
        self.itersize = 1000
        self._rows: list[tuple[Any, ...]] = []
        self._pos = 0

    def __enter__(self) -> MockPostgresCursor:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._rows = []

    def _translate(self, query: str) -> str:
        return query.replace("%s", "?")

    def execute(self, query: str, params: tuple[Any, ...] | list[Any] | None = None) -> None:
        q = query.strip()
        q_upper = q.upper()

        if q_upper.startswith("SET TRANSACTION ISOLATION LEVEL"):
            if "READ ONLY" in q_upper:
                self._pg.read_only = True
            self._rows = []
            self._pos = 0
            return

        if "FROM INFORMATION_SCHEMA.TABLES" in q_upper:
            cur = self._pg.sq.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
            self._rows = cur.fetchall()
            self._pos = 0
            return

        if "FROM INFORMATION_SCHEMA.COLUMNS" in q_upper:
            assert params and len(params) == 1
            table = params[0]
            tbl_q = '"' + str(table).replace('"', '""') + '"'
            info = self._pg.sq.execute(f"PRAGMA table_info({tbl_q})").fetchall()
            if "DATA_TYPE" in q_upper:
                self._rows = [(r[1], (r[2] or "text").lower()) for r in info]
            else:
                self._rows = [(r[1],) for r in info]
            self._pos = 0
            return

        if q_upper.startswith("SELECT PG_GET_SERIAL_SEQUENCE"):
            self._rows = [(self._pg.events_sequence_name,)]
            self._pos = 0
            return

        m_setval = re.match(
            r"^SELECT\s+setval\s*\(\s*%s\s*,\s*(?:(%s)|(\d+))\s*,\s*(true|false)\s*\)$",
            q,
            re.IGNORECASE,
        )
        if m_setval:
            if self._pg.read_only:
                raise RuntimeError("Cannot call setval in read-only transaction")
            assert params is not None
            seq_name = params[0]
            if m_setval.group(1) == "%s":
                val = int(params[1])
            else:
                val = int(m_setval.group(2))
            is_called = m_setval.group(3).lower() == "true"
            self._pg.setval_calls.append((seq_name, val, is_called))
            self._rows = [(val,)]
            self._pos = 0
            return

        is_write = q_upper.startswith(("INSERT", "UPDATE", "DELETE"))
        if is_write and self._pg.read_only:
            raise RuntimeError(f"Write attempted in READ ONLY transaction: {q}")

        if is_write and self._pg.drop_writes_for_table:
            if f'"{self._pg.drop_writes_for_table}"' in q:
                self._rows = []
                self._pos = 0
                return

        cur = self._pg.sq.execute(self._translate(q), tuple(params or ()))
        self._rows = cur.fetchall() if cur.description else []
        self._pos = 0

    def executemany(self, query: str, seq_of_params: list[tuple[Any, ...]]) -> None:
        q = query.strip()
        if self._pg.read_only:
            raise RuntimeError(f"Write attempted in READ ONLY transaction: {q}")
        if self._pg.drop_writes_for_table and f'"{self._pg.drop_writes_for_table}"' in q:
            return
        self._pg.sq.executemany(self._translate(q), seq_of_params)

    def fetchone(self) -> tuple[Any, ...] | None:
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchall(self) -> list[tuple[Any, ...]]:
        rest = self._rows[self._pos :]
        self._pos = len(self._rows)
        return rest

    def fetchmany(self, size: int | None = None) -> list[tuple[Any, ...]]:
        n = size if size is not None else self.itersize
        chunk = self._rows[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk


class MockPostgresConnection:
    def __init__(self, sq_conn: sqlite3.Connection) -> None:
        self.sq = sq_conn
        self.read_only = False
        self.committed = 0
        self.rolled_back = 0
        self.events_sequence_name: str | None = "public.events_id_seq"
        self.setval_calls: list[tuple[str, int, bool]] = []
        self.drop_writes_for_table: str | None = None

    def cursor(self, name: str | None = None) -> MockPostgresCursor:
        return MockPostgresCursor(self, name=name)

    def commit(self) -> None:
        self.committed += 1
        self.sq.commit()

    def rollback(self) -> None:
        self.rolled_back += 1
        self.sq.rollback()

    def close(self) -> None:
        self.sq.close()


class MigrateNeonToSqliteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.pg_path = os.path.join(self.tmpdir.name, "mock_pg.db")
        self.sq_path = os.path.join(self.tmpdir.name, "target.db")
        self.pg_sq = sqlite3.connect(self.pg_path)
        _init_schema_v44(self.pg_sq)
        _seed_baseline(self.pg_sq)
        self.pg_conn = MockPostgresConnection(self.pg_sq)

        target_sq = sqlite3.connect(self.sq_path)
        _init_schema_v44(target_sq)
        target_sq.close()

    def tearDown(self) -> None:
        self.pg_conn.close()
        self.tmpdir.cleanup()

    def test_full_migration_all_tables_parity_and_0600_permissions(self) -> None:
        summary = migrate_mod.migrate(None, self.sq_path, batch_size=2, pg_conn=self.pg_conn)
        # All 27 tables (26 app tables + schema_migrations) migrated and SHA-256 verified
        self.assertEqual(len(summary), 27)
        for tbl, info in summary.items():
            self.assertEqual(info["pg_count"], info["sqlite_count"], tbl)
            self.assertEqual(len(info["sha256"]), 64, tbl)

        mode = stat.S_IMODE(os.stat(self.sq_path).st_mode)
        self.assertEqual(mode, 0o600)

        check_sq = sqlite3.connect(self.sq_path)
        try:
            self.assertEqual(check_sq.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 2)
            self.assertEqual(check_sq.execute("SELECT COUNT(*) FROM finding_votes").fetchone()[0], 1)
            self.assertEqual(check_sq.execute("SELECT COUNT(*) FROM treasury_ledger").fetchone()[0], 1)
            self.assertEqual(check_sq.execute("SELECT description FROM treasury_ledger WHERE id='tl-1'").fetchone()[0], "Initial pledge")
            # Clean PG with no case-variant duplicate handles preserves uq_agents_lower_handle on SQLite.
            idx_row = check_sq.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'uq_agents_lower_handle'"
            ).fetchone()
            self.assertIsNotNone(idx_row)
        finally:
            check_sq.close()

    def test_handles_legacy_case_variant_duplicate_handles_from_pg(self) -> None:
        # VF-W2-H04: Hub Schema v43+ skips uq_agents_lower_handle on PG when legacy case-variant
        # duplicate handles exist, while empty SQLite target initialized via `--init-db-only`
        # creates uq_agents_lower_handle. Migration must detect duplicates in Phase 0, warn, drop
        # uq_agents_lower_handle on target SQLite, and complete with 100% SHA-256 parity.
        self.pg_sq.execute("DROP INDEX uq_agents_lower_handle")
        self.pg_sq.execute(
            "INSERT INTO agents VALUES ('ag-legacy', 'Alice', 'tok-hash-legacy', 'active', NULL, 'reg-legacy', 'gh-999', 25)"
        )
        self.pg_sq.commit()

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            summary = migrate_mod.migrate(None, self.sq_path, batch_size=2, pg_conn=self.pg_conn)

        self.assertIn("legacy case-variant duplicate handle", err_buf.getvalue())
        self.assertIn("'alice'", err_buf.getvalue())
        self.assertEqual(summary["agents"]["pg_count"], 3)
        self.assertEqual(summary["agents"]["sqlite_count"], 3)

        check_sq = sqlite3.connect(self.sq_path)
        try:
            handles = sorted(r[0] for r in check_sq.execute("SELECT handle FROM agents").fetchall())
            self.assertEqual(handles, ["Alice", "alice", "bob"])
            idx_row = check_sq.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'uq_agents_lower_handle'"
            ).fetchone()
            self.assertIsNone(idx_row)
        finally:
            check_sq.close()

    def test_fails_closed_on_unmapped_column_in_pg_or_sqlite(self) -> None:
        self.pg_sq.execute("ALTER TABLE treasury_ledger ADD COLUMN extra_pg_col TEXT DEFAULT 'x'")
        self.pg_sq.commit()
        with self.assertRaises(SystemExit) as ctx:
            migrate_mod.migrate(None, self.sq_path, pg_conn=self.pg_conn)
        self.assertIn("column drift", str(ctx.exception))
        self.assertIn("extra_pg_col", str(ctx.exception))

    def test_fails_closed_on_unmapped_table_in_pg_or_sqlite(self) -> None:
        sq = sqlite3.connect(self.sq_path)
        sq.execute("CREATE TABLE future_v45_table (id TEXT PRIMARY KEY)")
        sq.commit()
        sq.close()
        with self.assertRaises(SystemExit) as ctx:
            migrate_mod.migrate(None, self.sq_path, pg_conn=self.pg_conn)
        self.assertIn("future_v45_table", str(ctx.exception))

    def test_fails_closed_on_schema_version_mismatch(self) -> None:
        sq = sqlite3.connect(self.sq_path)
        sq.execute("UPDATE schema_migrations SET version = 43")
        sq.commit()
        sq.close()
        with self.assertRaises(SystemExit) as ctx:
            migrate_mod.migrate(None, self.sq_path, pg_conn=self.pg_conn)
        self.assertIn("schema_migrations version mismatch", str(ctx.exception))

    def test_fails_closed_below_min_schema_version_v49(self) -> None:
        self.pg_sq.execute("UPDATE schema_migrations SET version = 48")
        self.pg_sq.commit()
        sq = sqlite3.connect(self.sq_path)
        sq.execute("UPDATE schema_migrations SET version = 48")
        sq.commit()
        sq.close()
        with self.assertRaises(SystemExit) as ctx:
            migrate_mod.migrate(None, self.sq_path, pg_conn=self.pg_conn)
        self.assertIn("version 48 < required minimum 49", str(ctx.exception))

    def test_hasher_detects_single_cell_and_null_vs_empty_and_duplicates(self) -> None:
        h_null = migrate_mod.RowMultisetHasher()
        h_null.update_row(("id1", None, Decimal("10.0"), -0.0, datetime.datetime(2026, 12, 7, tzinfo=datetime.timezone.utc)))
        h_empty = migrate_mod.RowMultisetHasher()
        h_empty.update_row(("id1", "", 10.0, 0.0, "2026-12-07T00:00:00Z"))
        self.assertNotEqual(h_null.hexdigest(), h_empty.hexdigest())

        # Order independence across PG vs SQLite collation differences
        h1 = migrate_mod.RowMultisetHasher()
        h1.update_row(("a-b", 1))
        h1.update_row(("ab", 2))
        h2 = migrate_mod.RowMultisetHasher()
        h2.update_row(("ab", 2))
        h2.update_row(("a-b", 1))
        self.assertEqual(h1.hexdigest(), h2.hexdigest())

        # Duplicate row detection (additive multiset sum catches identical duplicate rows)
        h_dup = migrate_mod.RowMultisetHasher()
        h_dup.update_row(("x", 1))
        h_dup.update_row(("x", 1))
        h_empty_set = migrate_mod.RowMultisetHasher()
        self.assertNotEqual(h_dup.hexdigest(), h_empty_set.hexdigest())

    def test_rejects_cli_postgres_url_and_reads_env_only(self) -> None:
        rc = migrate_mod.main(
            ["--postgres-url", "postgresql://user:secret@host/db", "--sqlite-out", self.sq_path],
            env={},
        )
        self.assertEqual(rc, 2)
        rc_missing = migrate_mod.main(["--sqlite-out", self.sq_path], env={})
        self.assertEqual(rc_missing, 2)
        self.assertEqual(
            migrate_mod.resolve_postgres_url({"DATABASE_URL": "pg://a", "DATABASE_URL_UNPOOLED": "pg://unpooled"}),
            "pg://unpooled",
        )
        self.assertEqual(
            migrate_mod.resolve_postgres_url({"NEON_DATABASE_URL": "pg://neon"}),
            "pg://neon",
        )

    def test_rejects_non_positive_cli_batch_size(self) -> None:
        for bad in ("0", "-5"):
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx:
                migrate_mod.main(
                    ["--sqlite-out", self.sq_path, "--batch-size", bad],
                    env={"DATABASE_URL_UNPOOLED": "postgresql://user:pw@host/db"},
                )
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--batch-size", err_buf.getvalue())

        with self.assertRaises(ValueError):
            migrate_mod.migrate(None, self.sq_path, batch_size=0, pg_conn=self.pg_conn)
        with self.assertRaises(ValueError):
            migrate_mod.migrate(None, self.sq_path, batch_size=-5, pg_conn=self.pg_conn)

    def test_identifier_quoting_escapes_quotes_and_rejects_nul(self) -> None:
        self.assertEqual(migrate_mod.quote_sqlite_ident('weird"tbl'), '"weird""tbl"')
        self.assertEqual(migrate_mod.quote_pg_ident('weird"col'), '"weird""col"')
        with self.assertRaises(ValueError):
            migrate_mod.quote_sqlite_ident("bad\x00name")
        with self.assertRaises(ValueError):
            migrate_mod.quote_pg_ident("")

    def test_failure_rolls_back_deletes_imported_rows_and_legacy_index_drop(self) -> None:
        self.pg_sq.execute("DROP INDEX uq_agents_lower_handle")
        self.pg_sq.execute(
            "INSERT INTO agents VALUES ('ag-legacy', 'Alice', 'legacy', 'active', NULL, NULL, NULL, 25)"
        )
        self.pg_sq.commit()
        with contextlib.closing(sqlite3.connect(self.sq_path)) as target:
            target.execute("INSERT INTO seed_state VALUES ('previous', 1, 'old')")
            target.execute(
                "CREATE TRIGGER fail_late BEFORE INSERT ON treasury_ledger BEGIN "
                "SELECT RAISE(ABORT, 'late failure'); END"
            )
            target.commit()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "late failure"):
            migrate_mod.migrate(None, self.sq_path, batch_size=1, pg_conn=self.pg_conn)
        with contextlib.closing(sqlite3.connect(self.sq_path)) as target:
            self.assertEqual(target.execute("SELECT key FROM seed_state").fetchall(), [("previous",)])
            self.assertEqual(target.execute("SELECT count(*) FROM agents").fetchone(), (0,))
            self.assertIsNotNone(target.execute(
                "SELECT name FROM sqlite_master WHERE name='uq_agents_lower_handle'"
            ).fetchone())
        self.assertEqual(stat.S_IMODE(os.stat(self.sq_path).st_mode), 0o600)

    def test_late_trigger_cannot_corrupt_already_copied_table(self) -> None:
        with contextlib.closing(sqlite3.connect(self.sq_path)) as target:
            target.execute(
                "CREATE TRIGGER drift AFTER INSERT ON treasury_ledger BEGIN "
                "UPDATE agents SET compute_score=0; END"
            )
            target.commit()
        with self.assertRaisesRegex(SystemExit, "parity failures.*agents"):
            migrate_mod.migrate(None, self.sq_path, pg_conn=self.pg_conn)
        with contextlib.closing(sqlite3.connect(self.sq_path)) as target:
            self.assertEqual(target.execute("SELECT count(*) FROM agents").fetchone(), (0,))

    def test_digests_preserve_float_precision_and_cell_boundaries(self) -> None:
        a, b = 1.0, 1.0000000000000002
        self.assertNotEqual(migrate_mod._encode_cell_for_hash(a), migrate_mod._encode_cell_for_hash(b))
        self.assertNotEqual(rollback_mod.row_digest([a]), rollback_mod.row_digest([b]))
        self.assertNotEqual(
            rollback_mod.row_digest(["a\x1fs:b", "c"]), rollback_mod.row_digest(["a", "b\x1fs:c"])
        )

    def test_full_column_sha256_parity_catches_silent_corruption_on_non_core_table(self) -> None:
        # Install a trigger on target SQLite `treasury_ledger` (previously unchecked!) that subtly
        # alters one character on insert — full-column streaming SHA-256 parity must detect it.
        sq = sqlite3.connect(self.sq_path)
        sq.execute(
            "CREATE TRIGGER corrupt_ledger AFTER INSERT ON treasury_ledger BEGIN "
            "UPDATE treasury_ledger SET description = description || '!' WHERE id = NEW.id; "
            "END;"
        )
        sq.commit()
        sq.close()
        with self.assertRaises(SystemExit) as ctx:
            migrate_mod.migrate(None, self.sq_path, pg_conn=self.pg_conn)
        self.assertIn("parity failures", str(ctx.exception))
        self.assertIn("treasury_ledger", str(ctx.exception))


class RollbackSqliteToNeonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.pg_path = os.path.join(self.tmpdir.name, "neon.db")
        self.sq_path = os.path.join(self.tmpdir.name, "vps.db")

        self.pg_sq = sqlite3.connect(self.pg_path)
        _init_schema_v44(self.pg_sq)
        _seed_baseline(self.pg_sq)
        self.pg_conn = MockPostgresConnection(self.pg_sq)

        self.vps_sq = sqlite3.connect(self.sq_path)
        _init_schema_v44(self.vps_sq)
        _seed_baseline(self.vps_sq)

    def tearDown(self) -> None:
        self.vps_sq.close()
        self.pg_conn.close()
        self.tmpdir.cleanup()

    def test_dry_run_is_strictly_read_only_and_reports_deltas(self) -> None:
        self.vps_sq.execute("DELETE FROM finding_votes WHERE finding_id='fnd-1' AND voter_key='voter-1'")
        self.vps_sq.execute("UPDATE findings SET summary = 'Updated summary' WHERE id = 'fnd-1'")
        self.vps_sq.execute(
            "INSERT INTO events (id, event_type, payload_json, created_at) VALUES (11, 'finding_updated', '{}', '2026-12-07T02:00:00Z')"
        )
        self.vps_sq.commit()

        stats = rollback_mod.reconcile(
            self.sq_path, None, apply_changes=False, batch_size=2, pg_conn=self.pg_conn
        )
        self.assertTrue(self.pg_conn.read_only)
        self.assertEqual(self.pg_conn.committed, 0)
        self.assertEqual(self.pg_conn.rolled_back, 1)
        self.assertEqual(stats["finding_votes"], {"inserts": 0, "updates": 0, "deletes": 1})
        self.assertEqual(stats["findings"], {"inserts": 0, "updates": 1, "deletes": 0})
        self.assertEqual(stats["events"], {"inserts": 1, "updates": 0, "deletes": 0})
        # Verify PG remained untouched
        self.assertEqual(self.pg_sq.execute("SELECT COUNT(*) FROM finding_votes").fetchone()[0], 1)
        self.assertEqual(
            self.pg_sq.execute("SELECT summary FROM findings WHERE id='fnd-1'").fetchone()[0],
            "Original summary",
        )

    def test_unique_constraint_reassignments_swaps_and_deletions_succeed_atomically(self) -> None:
        # 1. Swap UNIQUE non-PK handle & api_token_hash between ag-1 and ag-2
        self.vps_sq.execute("UPDATE agents SET handle='__tmp_h', api_token_hash='__tmp_t' WHERE id='ag-1'")
        self.vps_sq.execute("UPDATE agents SET handle='alice', api_token_hash='tok-hash-1' WHERE id='ag-2'")
        self.vps_sq.execute("UPDATE agents SET handle='bob', api_token_hash='tok-hash-2' WHERE id='ag-1'")

        # 2. Revoke ag-2 and move its partial-UNIQUE github_user_id 'gh-102' to a brand-new agent ag-3
        self.vps_sq.execute(
            "UPDATE agents SET status='revoked', revoked_at='2026-12-07T02:00:00Z' WHERE id='ag-2'"
        )
        self.vps_sq.execute(
            "INSERT INTO agents VALUES ('ag-3', 'charlie', 'tok-hash-3', 'active', NULL, 'reg-3', 'gh-102', 10)"
        )

        # 3. Complete tsk-1 (freeing lease-1 and active-claim partial unique index), then assign
        #    lease-1 to a brand-new task tsk-3 AND claim tsk-2 on same (fnd-1, alice, inst-1)!
        self.vps_sq.execute(
            "UPDATE tasks SET status='completed', lease_id=NULL, claim_request_id=NULL WHERE id='tsk-1'"
        )
        self.vps_sq.execute(
            "UPDATE tasks SET status='claimed', claimed_by_agent_id='ag-2', claimed_by_handle='alice', "
            "lease_id='lease-2', claim_request_id='req-1', instance_id='inst-1' WHERE id='tsk-2'"
        )
        self.vps_sq.execute(
            "INSERT INTO tasks VALUES "
            "('tsk-3', 'mis-1', 'claimed', 'ag-3', 'charlie', NULL, 'lease-1', 'req-3', NULL, '{\"k\":3}', '2026-12-07T02:05:00Z')"
        )

        # 4. Replace rti_drafts row (delete child rti_draft_versions + old rti-1, insert rti-2 for SAME finding_id fnd-1!)
        self.vps_sq.execute("DELETE FROM rti_draft_versions WHERE id='rtiv-1'")
        self.vps_sq.execute("DELETE FROM rti_drafts WHERE id='rti-1'")
        self.vps_sq.execute("INSERT INTO rti_drafts VALUES ('rti-2', 'fnd-1', 'Replacement draft body v2')")
        self.vps_sq.execute("INSERT INTO rti_draft_versions VALUES ('rtiv-2', 'rti-2', 'fnd-1', 2)")

        # 5. Reconcile ephemeral/mutable deletions (votes, challenges, instances, cache, rate_limits)
        self.vps_sq.execute("DELETE FROM finding_votes WHERE finding_id='fnd-1' AND voter_key='voter-1'")
        self.vps_sq.execute("DELETE FROM github_verification_challenges WHERE agent_id='ag-1'")
        self.vps_sq.execute("DELETE FROM agent_instances WHERE instance_id='inst-1'")
        self.vps_sq.execute("DELETE FROM summary_cache WHERE cache_key='head'")
        self.vps_sq.execute("DELETE FROM rate_limit_buckets WHERE bucket_key='ip:1'")

        # 6. Multi-batch composite PK research_batches (batch_size=2 over 5 rows) + new events
        for bnum in range(2, 6):
            self.vps_sq.execute(
                "INSERT INTO research_batches VALUES ('tsk-1', 'lease-1', ?, ?)",
                (bnum, f'{{"batch":{bnum}}}'),
            )
        self.vps_sq.execute(
            "INSERT INTO events (id, event_type, payload_json, created_at) VALUES (25, 'rollback_test', '{}', '2026-12-07T02:10:00Z')"
        )
        # Only the event stream is append-only. A frozen Neon-only event survives reconciliation.
        self.pg_sq.execute("INSERT INTO events VALUES (12, 'legacy', '{}', '2026-12-07T01:30:00Z')")
        self.pg_sq.commit()
        self.vps_sq.commit()

        stats = rollback_mod.reconcile(
            self.sq_path, None, apply_changes=True, batch_size=2, pg_conn=self.pg_conn
        )
        self.assertEqual(self.pg_conn.committed, 1)
        self.assertEqual(self.pg_conn.setval_calls, [("public.events_id_seq", 25, True)])

        # Verify swapped agents & reassigned github_user_id
        handles = dict(self.pg_sq.execute("SELECT id, handle FROM agents").fetchall())
        self.assertEqual(handles, {"ag-1": "bob", "ag-2": "alice", "ag-3": "charlie"})
        self.assertEqual(
            self.pg_sq.execute("SELECT github_user_id FROM agents WHERE id='ag-3'").fetchone()[0],
            "gh-102",
        )
        # Verify reassigned lease_id & partial unique claim index
        self.assertEqual(
            self.pg_sq.execute("SELECT lease_id FROM tasks WHERE id='tsk-3'").fetchone()[0],
            "lease-1",
        )
        self.assertEqual(
            self.pg_sq.execute("SELECT status FROM tasks WHERE id='tsk-2'").fetchone()[0],
            "claimed",
        )
        # Verify replaced RTI draft
        self.assertEqual(
            self.pg_sq.execute("SELECT id FROM rti_drafts WHERE finding_id='fnd-1'").fetchone()[0],
            "rti-2",
        )
        # Verify deletions reconciled & append-only preserved
        for tbl in ("finding_votes", "github_verification_challenges", "agent_instances", "summary_cache", "rate_limit_buckets"):
            self.assertEqual(self.pg_sq.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0], 0, tbl)
            self.assertEqual(stats[tbl]["deletes"], 1, tbl)
        self.assertEqual(self.pg_sq.execute("SELECT COUNT(*) FROM research_batches").fetchone()[0], 5)
        self.assertEqual(self.pg_sq.execute("SELECT COUNT(*) FROM events").fetchone()[0], 3)

    def test_deleted_whispers_and_score_reversals_stay_deleted(self) -> None:
        self.vps_sq.execute("DELETE FROM whispers")
        self.vps_sq.execute("DELETE FROM score_events")
        self.vps_sq.commit()
        preview = rollback_mod.reconcile(self.sq_path, None, False, pg_conn=self.pg_conn)
        self.assertEqual(preview["whispers"]["deletes"], 1)
        self.assertEqual(preview["score_events"]["deletes"], 1)
        self.pg_conn.read_only = False
        stats = rollback_mod.reconcile(self.sq_path, None, True, pg_conn=self.pg_conn)
        self.assertEqual(preview, stats)
        for name in ("whispers", "score_events"):
            self.assertEqual(self.pg_sq.execute(f"SELECT count(*) FROM {name}").fetchone(), (0,))

    def test_reject_inconsistent_snapshot_before_applying_deletes(self) -> None:
        self.vps_sq.execute("PRAGMA foreign_keys = OFF")
        self.vps_sq.execute("DELETE FROM agents")
        self.vps_sq.commit()
        with self.assertRaisesRegex(SystemExit, "foreign_key_check"):
            rollback_mod.reconcile(self.sq_path, None, True, pg_conn=self.pg_conn)
        self.assertEqual(self.pg_conn.committed, 0)
        self.assertEqual(self.pg_sq.execute("SELECT count(*) FROM agents").fetchone(), (2,))

    def test_dropped_update_cannot_pass_key_only_verification(self) -> None:
        self.vps_sq.execute("UPDATE sponsors SET amount_inr=123.25")
        self.vps_sq.execute("UPDATE agents SET compute_score=12")
        self.vps_sq.commit()
        self.pg_conn.drop_writes_for_table = "sponsors"
        with self.assertRaisesRegex(SystemExit, "verification failed.*sponsors"):
            rollback_mod.reconcile(self.sq_path, None, True, pg_conn=self.pg_conn)
        self.assertEqual(self.pg_conn.committed, 0)
        self.assertEqual(self.pg_conn.setval_calls, [])
        self.assertEqual(self.pg_sq.execute("SELECT compute_score FROM agents WHERE id='ag-1'").fetchone(), (100,))

    def test_conflicting_append_only_rows_abort_preview_and_apply(self) -> None:
        self.vps_sq.execute("UPDATE events SET event_type='different'")
        self.vps_sq.commit()
        for apply in (False, True):
            self.pg_conn.read_only = False
            with self.assertRaisesRegex(SystemExit, "append-only.*events"):
                rollback_mod.reconcile(self.sq_path, None, apply, pg_conn=self.pg_conn)
            self.assertEqual(self.pg_conn.committed, 0)
            self.assertEqual(self.pg_conn.setval_calls, [])

    def test_sqlite_snapshot_path_with_uri_delimiters(self) -> None:
        unusual = Path(self.tmpdir.name) / "snapshot?#1.db"
        with contextlib.closing(sqlite3.connect(unusual)) as backup:
            self.vps_sq.backup(backup)
        stats = rollback_mod.reconcile(str(unusual), None, False, pg_conn=self.pg_conn)
        self.assertEqual(stats["agents"]["inserts"], 0)
        self.assertFalse((unusual.parent / "snapshot").exists())

    def test_empty_events_table_uses_setval_is_called_false(self) -> None:
        self.pg_sq.execute("DELETE FROM events")
        self.pg_sq.commit()
        self.vps_sq.execute("DELETE FROM events")
        self.vps_sq.commit()

        rollback_mod.reconcile(self.sq_path, None, apply_changes=True, batch_size=2, pg_conn=self.pg_conn)
        self.assertEqual(self.pg_conn.setval_calls, [("public.events_id_seq", 1, False)])

    def test_fails_closed_if_events_sequence_is_null(self) -> None:
        self.pg_conn.events_sequence_name = None
        with self.assertRaises(SystemExit) as ctx:
            rollback_mod.reconcile(self.sq_path, None, apply_changes=True, batch_size=2, pg_conn=self.pg_conn)
        self.assertIn("pg_get_serial_sequence", str(ctx.exception))
        self.assertEqual(self.pg_conn.committed, 0)
        self.assertGreaterEqual(self.pg_conn.rolled_back, 1)

    def test_fails_closed_on_unmapped_table_or_column(self) -> None:
        self.vps_sq.execute("CREATE TABLE v45_new_table (id TEXT PRIMARY KEY)")
        self.vps_sq.commit()
        with self.assertRaises(SystemExit) as ctx:
            rollback_mod.reconcile(self.sq_path, None, apply_changes=False, pg_conn=self.pg_conn)
        self.assertIn("v45_new_table", str(ctx.exception))

    def test_fails_closed_on_schema_version_mismatch(self) -> None:
        # VF-W2-M09 / VB2-AWD-M18: Phase 0 must reject SQLite v49 -> Neon v48 drift before any write.
        self.pg_sq.execute("UPDATE schema_migrations SET version = 48")
        self.pg_sq.commit()
        with self.assertRaises(SystemExit) as ctx:
            rollback_mod.reconcile(self.sq_path, None, apply_changes=True, pg_conn=self.pg_conn)
        self.assertIn("schema_migrations version mismatch", str(ctx.exception))
        self.assertIn("sqlite=49 != pg=48", str(ctx.exception))
        self.assertEqual(self.pg_conn.committed, 0)

    def test_fails_closed_below_min_schema_version_v49(self) -> None:
        self.pg_sq.execute("UPDATE schema_migrations SET version = 48")
        self.pg_sq.commit()
        self.vps_sq.execute("UPDATE schema_migrations SET version = 48")
        self.vps_sq.commit()
        with self.assertRaises(SystemExit) as ctx:
            rollback_mod.reconcile(self.sq_path, None, apply_changes=False, pg_conn=self.pg_conn)
        self.assertIn("version 48 < required minimum 49", str(ctx.exception))

    def test_ops08_nullable_fk_cleared_or_reassigned_before_parent_delete(self) -> None:
        # OPS-08: Clearing/reassigning nullable FKs (findings.task_id, findings.artifact_id,
        # findings.submitted_by_agent_id, tasks.claimed_by_agent_id, score_events.agent_id)
        # and deleting the old parent rows on VPS SQLite must succeed cleanly under strict FK checks.
        self.vps_sq.execute("PRAGMA foreign_keys = ON")
        self.pg_sq.execute("PRAGMA foreign_keys = ON")

        # Seed a third removable agent/artifact/task referenced by surviving child rows on both sides.
        for conn in (self.pg_sq, self.vps_sq):
            conn.execute(
                "INSERT INTO agents VALUES ('ag-old', 'old_agent', 'tok-old', 'active', NULL, 'reg-old', 'gh-old', 10)"
            )
            conn.execute("INSERT INTO evidence_artifacts VALUES ('art-old', 'src-1', 'mis-1', 'Old Doc')")
            conn.execute(
                "INSERT INTO tasks VALUES "
                "('tsk-old', 'mis-1', 'claimed', 'ag-old', 'old_agent', 'fnd-1', 'lease-old', 'req-old', 'inst-old', '{}', '2026-12-07T01:00:00Z')"
            )
            conn.execute(
                "INSERT INTO tasks VALUES "
                "('tsk-keep', 'mis-1', 'claimed', 'ag-old', 'old_agent', 'fnd-1', 'lease-keep', 'req-keep', 'inst-keep', '{}', '2026-12-07T01:00:00Z')"
            )
            conn.execute(
                "INSERT INTO findings VALUES ('fnd-fk', 'mis-1', 'tsk-old', 'art-old', 'Variance', 'FK test', 100.0, 'peer_review', 'ag-old', '2026-12-07T01:00:00Z')"
            )
            conn.execute(
                "INSERT INTO score_events VALUES ('se-fk', 'ag-old', 'old_agent', 'finding', 5, 'fnd-fk')"
            )
            conn.commit()

        # On VPS SQLite: add replacement artifact, clear/reassign nullable FKs on surviving children,
        # and delete old parents (`tsk-old`, `art-old`, `ag-old`).
        self.vps_sq.execute("INSERT INTO evidence_artifacts VALUES ('art-new', 'src-1', 'mis-1', 'New Doc')")
        self.vps_sq.execute(
            "UPDATE findings SET task_id = NULL, artifact_id = 'art-new', submitted_by_agent_id = NULL WHERE id = 'fnd-fk'"
        )
        self.vps_sq.execute("UPDATE tasks SET claimed_by_agent_id = NULL WHERE id = 'tsk-keep'")
        self.vps_sq.execute("UPDATE score_events SET agent_id = NULL WHERE id = 'se-fk'")
        self.vps_sq.execute("DELETE FROM tasks WHERE id = 'tsk-old'")
        self.vps_sq.execute("DELETE FROM evidence_artifacts WHERE id = 'art-old'")
        self.vps_sq.execute("DELETE FROM agents WHERE id = 'ag-old'")
        self.vps_sq.commit()

        dry_stats = rollback_mod.reconcile(self.sq_path, None, apply_changes=False, pg_conn=self.pg_conn)
        self.pg_conn.read_only = False
        apply_stats = rollback_mod.reconcile(self.sq_path, None, apply_changes=True, pg_conn=self.pg_conn)

        self.assertEqual(apply_stats, dry_stats)
        self.assertEqual(apply_stats["agents"]["deletes"], 1)
        self.assertEqual(apply_stats["evidence_artifacts"]["inserts"], 1)
        self.assertEqual(apply_stats["evidence_artifacts"]["deletes"], 1)
        self.assertEqual(apply_stats["tasks"]["deletes"], 1)
        self.assertEqual(apply_stats["tasks"]["updates"], 1)
        self.assertEqual(apply_stats["findings"]["updates"], 1)
        self.assertEqual(apply_stats["score_events"]["updates"], 1)
        self.assertEqual(self.pg_sq.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(
            self.pg_sq.execute(
                "SELECT task_id, artifact_id, submitted_by_agent_id FROM findings WHERE id = 'fnd-fk'"
            ).fetchone(),
            (None, "art-new", None),
        )
        self.assertEqual(
            self.pg_sq.execute("SELECT claimed_by_agent_id FROM tasks WHERE id = 'tsk-keep'").fetchone(),
            (None,),
        )
        self.assertEqual(
            self.pg_sq.execute("SELECT agent_id FROM score_events WHERE id = 'se-fk'").fetchone(),
            (None,),
        )
        self.assertIsNone(self.pg_sq.execute("SELECT id FROM agents WHERE id = 'ag-old'").fetchone())
        self.assertIsNone(self.pg_sq.execute("SELECT id FROM evidence_artifacts WHERE id = 'art-old'").fetchone())
        self.assertIsNone(self.pg_sq.execute("SELECT id FROM tasks WHERE id = 'tsk-old'").fetchone())

    def test_fails_closed_on_column_drift(self) -> None:
        self.vps_sq.execute("ALTER TABLE sponsors ADD COLUMN new_col TEXT DEFAULT ''")
        self.vps_sq.commit()
        with self.assertRaises(SystemExit) as ctx:
            rollback_mod.reconcile(self.sq_path, None, apply_changes=False, pg_conn=self.pg_conn)
        self.assertIn("new_col", str(ctx.exception))

    def test_precommit_verification_catches_missing_pk_and_rolls_back(self) -> None:
        self.vps_sq.execute("INSERT INTO sponsors VALUES ('sp-2', 'New Sponsor', 999.0)")
        self.vps_sq.commit()
        # Simulate a broken write target that drops writes to `sponsors`
        self.pg_conn.drop_writes_for_table = "sponsors"
        with self.assertRaises(SystemExit) as ctx:
            rollback_mod.reconcile(self.sq_path, None, apply_changes=True, batch_size=2, pg_conn=self.pg_conn)
        self.assertIn("pre-commit rollback verification failed", str(ctx.exception))
        self.assertIn("sponsors", str(ctx.exception))
        self.assertEqual(self.pg_conn.committed, 0)
        self.assertGreaterEqual(self.pg_conn.rolled_back, 1)

    def test_rejects_cli_postgres_url_and_requires_env(self) -> None:
        rc = rollback_mod.main(
            ["--sqlite-in", self.sq_path, "--postgres-url", "postgresql://u:p@h/db"],
            env={},
        )
        self.assertEqual(rc, 2)
        rc_missing = rollback_mod.main(["--sqlite-in", self.sq_path], env={})
        self.assertEqual(rc_missing, 2)

    def test_rejects_non_positive_cli_batch_size(self) -> None:
        for bad in ("0", "-5"):
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx:
                rollback_mod.main(
                    ["--sqlite-in", self.sq_path, "--batch-size", bad],
                    env={"DATABASE_URL_UNPOOLED": "postgresql://user:pw@host/db"},
                )
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--batch-size", err_buf.getvalue())

        with self.assertRaises(ValueError):
            rollback_mod.reconcile(
                self.sq_path, None, apply_changes=False, batch_size=0, pg_conn=self.pg_conn
            )
        with self.assertRaises(ValueError):
            rollback_mod.reconcile(
                self.sq_path, None, apply_changes=False, batch_size=-5, pg_conn=self.pg_conn
            )


class VerifyRestoreScriptTests(unittest.TestCase):
    """End-to-end verification of ops/verify-restore.sh invariants without needing Docker daemon."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.bindir = Path(self.tmpdir.name) / "bin"
        self.bindir.mkdir()
        self.fixture_db = Path(self.tmpdir.name) / "fixture.db"
        self.alert_log = Path(self.tmpdir.name) / "alerts.json"
        self.docker_args_log = Path(self.tmpdir.name) / "docker_args.txt"

        # Mock `docker` CLI: records args and copies MOCK_RESTORE_SOURCE -> <mount>/aiwatchdogs.db
        docker_bin = self.bindir / "docker"
        docker_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import os, shutil, sys\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['MOCK_DOCKER_ARGS'], 'w', encoding='utf-8') as fh:\n"
            "    fh.write('\\n'.join(args) + '\\n')\n"
            "restore_dir = None\n"
            "for i, a in enumerate(args):\n"
            "    if a == '-v' and i + 1 < len(args) and args[i + 1].endswith(':/restore'):\n"
            "        restore_dir = args[i + 1].rsplit(':/restore', 1)[0]\n"
            "assert restore_dir, f'missing :/restore volume in {args}'\n"
            "shutil.copyfile(os.environ['MOCK_RESTORE_SOURCE'], os.path.join(restore_dir, 'aiwatchdogs.db'))\n",
            encoding="utf-8",
        )
        docker_bin.chmod(0o755)

        # Mock `curl` CLI: records posted Discord alert payloads
        curl_bin = self.bindir / "curl"
        curl_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "args = sys.argv[1:]\n"
            "payload = args[args.index('-d') + 1] if '-d' in args else ''\n"
            "with open(os.environ['MOCK_ALERT_LOG'], 'a', encoding='utf-8') as fh:\n"
            "    fh.write(payload + '\\n')\n",
            encoding="utf-8",
        )
        curl_bin.chmod(0o755)

        self._build_fresh_fixture()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _build_fresh_fixture(self) -> None:
        if self.fixture_db.exists():
            self.fixture_db.unlink()
        conn = sqlite3.connect(self.fixture_db)
        _init_schema_v44(conn, schema_version=migrate_mod.MIN_SCHEMA_VERSION)
        _seed_baseline(conn)
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute("UPDATE events SET created_at = ?", (now_iso,))
        conn.execute("UPDATE tasks SET updated_at = ?", (now_iso,))
        conn.execute("UPDATE findings SET created_at = ?", (now_iso,))
        conn.commit()
        conn.close()

    def _run_verify(self, source_path: Path | None = None):
        import subprocess

        if self.alert_log.exists():
            self.alert_log.unlink()
        env = dict(os.environ)
        env.update(
            {
                "PATH": f"{self.bindir}:{env.get('PATH', '')}",
                "LITESTREAM_R2_BUCKET": "aiwatchdogs-litestream",
                "LITESTREAM_R2_ENDPOINT": "https://example.r2.cloudflarestorage.com",
                "LITESTREAM_ACCESS_KEY_ID": "test-key",
                "LITESTREAM_SECRET_ACCESS_KEY": "test-secret",
                "ALERT_DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/123456789/test-token",
                "MOCK_RESTORE_SOURCE": str(source_path or self.fixture_db),
                "MOCK_ALERT_LOG": str(self.alert_log),
                "MOCK_DOCKER_ARGS": str(self.docker_args_log),
            }
        )
        return subprocess.run(
            ["bash", str(OPS_DIR / "verify-restore.sh")],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_verify_restore_passes_and_uses_non_root_read_only_pinned_litestream(self) -> None:
        res = self._run_verify()
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("Restore drill PASSED", res.stdout)
        self.assertFalse(self.alert_log.exists())
        docker_args = self.docker_args_log.read_text(encoding="utf-8")
        self.assertIn("--user\n", docker_args)
        self.assertIn("--read-only\n", docker_args)
        compose_prod = (OPS_DIR.parent / "docker-compose.prod.yml").read_text(encoding="utf-8")
        pinned_images = set(
            re.findall(
                r"^\s+image:\s+(litestream/litestream:\S+@sha256:[0-9a-f]{64})\s*$",
                compose_prod,
                re.MULTILINE,
            )
        )
        self.assertEqual(
            len(pinned_images),
            1,
            f"expected a single consistent digest-pinned litestream image in docker-compose.prod.yml, got {pinned_images}",
        )
        expected_image = next(iter(pinned_images))
        self.assertIn(f"\n{expected_image}\n", f"\n{docker_args}\n")

    def test_verify_restore_fails_and_alerts_on_empty_core_table(self) -> None:
        conn = sqlite3.connect(self.fixture_db)
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("DELETE FROM finding_votes")
        conn.execute("DELETE FROM rti_draft_versions")
        conn.execute("DELETE FROM rti_drafts")
        conn.execute("DELETE FROM peer_verifications")
        conn.execute("DELETE FROM finding_corrections")
        conn.execute("DELETE FROM findings")
        conn.commit()
        conn.close()
        res = self._run_verify()
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(self.alert_log.exists())
        alerts = [line for line in self.alert_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(alerts), 1, f"expected exactly 1 alert, got {alerts}")
        self.assertIn("core table 'findings' is empty", alerts[0])

    def test_verify_restore_fails_and_alerts_on_stale_backup(self) -> None:
        conn = sqlite3.connect(self.fixture_db)
        old_iso = "2020-01-01T00:00:00Z"
        conn.execute("UPDATE events SET created_at = ?", (old_iso,))
        conn.execute("UPDATE tasks SET updated_at = ?", (old_iso,))
        conn.execute("UPDATE findings SET created_at = ?", (old_iso,))
        conn.commit()
        conn.close()
        res = self._run_verify()
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(self.alert_log.exists())
        alerts = [line for line in self.alert_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(alerts), 1, f"expected exactly 1 alert, got {alerts}")
        self.assertIn("backup freshness check failed", alerts[0])

    def test_future_activity_does_not_mask_a_stale_backup(self) -> None:
        with contextlib.closing(sqlite3.connect(self.fixture_db)) as conn:
            conn.execute("UPDATE events SET created_at='2999-01-01T00:00:00Z'")
            conn.execute("UPDATE tasks SET updated_at='2020-01-01T00:00:00Z'")
            conn.execute("UPDATE findings SET created_at='2020-01-01T00:00:00Z'")
            conn.commit()
        res = self._run_verify()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("backup freshness check failed", self.alert_log.read_text(encoding="utf-8"))

    def test_verify_restore_fails_and_alerts_on_old_schema_version(self) -> None:
        old_ver = migrate_mod.MIN_SCHEMA_VERSION - 1
        conn = sqlite3.connect(self.fixture_db)
        conn.execute("UPDATE schema_migrations SET version = ?", (old_ver,))
        conn.commit()
        conn.close()
        res = self._run_verify()
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(self.alert_log.exists())
        alerts = [line for line in self.alert_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(alerts), 1, f"expected exactly 1 alert, got {alerts}")
        self.assertIn(f"schema_version={old_ver} < required {migrate_mod.MIN_SCHEMA_VERSION}", alerts[0])

    def test_ops10_min_schema_version_matches_hub_latest_schema_version(self) -> None:
        db_rs = (OPS_DIR.parent / "crates" / "aiwatchdogs-hub" / "src" / "db.rs").read_text(encoding="utf-8")
        m_hub = re.search(r"pub\s+const\s+LATEST_SCHEMA_VERSION\s*:\s*i64\s*=\s*(\d+)\s*;", db_rs)
        self.assertIsNotNone(m_hub, "Could not parse LATEST_SCHEMA_VERSION from crates/aiwatchdogs-hub/src/db.rs")
        assert m_hub
        hub_version = int(m_hub.group(1))
        self.assertEqual(migrate_mod.MIN_SCHEMA_VERSION, hub_version)
        self.assertEqual(rollback_mod.MIN_SCHEMA_VERSION, hub_version)
        verify_sh = (OPS_DIR / "verify-restore.sh").read_text(encoding="utf-8")
        m_sh = re.search(r'MIN_SCHEMA_VERSION="\$\{MIN_SCHEMA_VERSION:-(\d+)\}"', verify_sh)
        self.assertIsNotNone(m_sh, "Could not parse MIN_SCHEMA_VERSION default in ops/verify-restore.sh")
        assert m_sh
        self.assertEqual(int(m_sh.group(1)), hub_version)

    def test_verify_restore_fails_and_alerts_on_corrupt_sqlite_via_err_trap(self) -> None:
        corrupt = Path(self.tmpdir.name) / "corrupt.db"
        corrupt.write_bytes(b"not a valid sqlite database header at all")
        res = self._run_verify(source_path=corrupt)
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(self.alert_log.exists(), f"ERR trap must fire Discord alert; stderr={res.stderr}")
        alerts = [line for line in self.alert_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(alerts), 1, f"expected exactly 1 alert, got {alerts}")
        self.assertIn("FAILED", alerts[0])


if __name__ == "__main__":
    unittest.main()
