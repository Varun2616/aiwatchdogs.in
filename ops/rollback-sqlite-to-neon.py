#!/usr/bin/env python3
"""
Zero-Data-Loss Rollback Reconciliation Script: Option B SQLite WAL -> Neon PostgreSQL (Schema v44).

Preserves EVERY post-cutover state transition made on the Option B VPS if rolling back
to Vercel + Neon during the 7-day soak window:
  1. Freeze writes on the VPS (`AIWATCHDOGS_READ_ONLY=1`, verified via live HTTP 403 probe)
     while Vercel remains frozen (`AIWATCHDOGS_READ_ONLY=1`), preventing split-brain writes.
  2. Run without `--apply` first to audit exact post-cutover deletes/updates/inserts
     per table (read-only transaction on Neon; zero mutations).
  3. Run with `--apply` to atomically reconcile inside a single PostgreSQL transaction:
       - Phase 0: Fail-closed validation of table/column completeness and `schema_migrations` version parity (>= v44).
       - Phase 1: Reconcile deletions on mutable tables in REVERSE topological FK order
         (streaming PKs in O(batch_size) RAM so ephemeral/deleted rows do not become zombies).
       - Phase 2: Reconcile updates BEFORE inserts in FORWARD topological FK order,
         staging changed nullable/non-null UNIQUE keys first so non-PK UNIQUE constraints
         (`lease_id`, `handle`, `api_token_hash`, `github_user_id`, `slug`, `url`, etc.)
         never collide, while streaming row payloads in O(batch_size) RAM.
       - Phase 3: Verify row contents and counts, then reset the `events.id` BIGSERIAL
         sequence (handling empty tables) immediately before commit.
  4. Read Neon DSN strictly from env (`DATABASE_URL_UNPOOLED` / `DATABASE_URL` / `NEON_DATABASE_URL`);
     CLI `--postgres-url` is rejected to prevent credential exposure via `/proc/<pid>/cmdline`.

Requirements:
  pip install psycopg[binary]   (or psycopg2-binary)
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

MIN_SCHEMA_VERSION = 51

# Strict topological FK order (parents before children).
# Excludes `schema_migrations` so rollback never alters Neon's migration ledger.
TABLE_PLAN: list[tuple[str, tuple[str, ...], bool]] = [
    # (table_name, primary_key_cols, append_only_do_nothing)
    ("seed_state", ("key",), False),
    ("public_sources", ("id",), False),
    ("missions", ("id",), False),
    ("agents", ("id",), False),
    ("evidence_artifacts", ("id",), False),
    ("tasks", ("id",), False),
    ("lease_attributions", ("lease_id",), False),
    ("research_batches", ("task_id", "lease_id", "batch_number"), False),
    ("findings", ("id",), False),
    ("finding_corrections", ("id",), False),
    ("peer_verifications", ("id",), False),
    ("rti_drafts", ("id",), False),
    ("rti_draft_versions", ("id",), False),
    # Quarantine deletes whispers and project renames update them.
    ("whispers", ("id",), False),
    ("events", ("id",), True),
    # Reversing a reward removes its score event so it can be re-earned.
    ("score_events", ("id",), False),
    ("sponsors", ("id",), False),
    ("treasury_ledger", ("id",), False),
    ("site_counters", ("counter_key",), False),
    ("finding_votes", ("finding_id", "voter_key"), False),
    ("release_items", ("id",), False),
    ("release_feed_status", ("feed_id",), False),
    ("github_verification_challenges", ("agent_id",), False),
    ("agent_instances", ("instance_id",), False),
    ("rate_limit_buckets", ("bucket_key",), False),
    ("summary_cache", ("cache_key",), False),
]

# Non-PK UNIQUE columns staged before updates so key reassignments / swaps never raise UniqueViolation.
NULLABLE_UNIQUE_COLS: dict[str, tuple[str, ...]] = {
    "agents": ("registration_key_hash", "github_user_id"),
    "tasks": ("lease_id", "claim_request_id", "instance_id"),
    "score_events": ("ref_id",),
}

NONNULL_UNIQUE_TEXT_COLS: dict[str, tuple[str, ...]] = {
    "public_sources": ("slug",),
    "missions": ("slug",),
    "agents": ("handle", "api_token_hash"),
    "peer_verifications": ("contributor_id",),
    "release_items": ("url",),
}

# Nullable foreign-key columns without ON DELETE SET NULL/CASCADE in db.rs.
# Detached to NULL on surviving child rows whose SQLite FK values changed BEFORE Phase 1
# parent deletions so clearing/reassigning a child FK + deleting the old parent never raises
# PostgreSQL ForeignKeyViolation. Phase 2 restores any non-NULL reassigned FK values once
# new parent rows are in place.
NULLABLE_FK_COLS: dict[str, tuple[str, ...]] = {
    "evidence_artifacts": ("source_id", "mission_id"),
    "tasks": ("claimed_by_agent_id",),
    "findings": ("task_id", "artifact_id", "submitted_by_agent_id"),
    "score_events": ("agent_id",),
}


def connect_postgres(url: str):
    try:
        import psycopg  # type: ignore

        return psycopg.connect(url, autocommit=False)
    except ImportError:
        pass
    try:
        import psycopg2  # type: ignore

        return psycopg2.connect(url)
    except ImportError as exc:
        raise SystemExit(
            "ERROR: install 'psycopg[binary]' or 'psycopg2-binary' to run rollback reconciliation."
        ) from exc


def resolve_postgres_url(env: Mapping[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    for key in ("DATABASE_URL_UNPOOLED", "DATABASE_URL", "NEON_DATABASE_URL"):
        val = (source.get(key) or "").strip()
        if val:
            return val
    return ""


def quote_sqlite_ident(name: str) -> str:
    if not name or "\x00" in name:
        raise ValueError(f"Invalid SQLite identifier: {name!r}")
    return '"' + name.replace('"', '""') + '"'


def quote_pg_ident(name: str, pg_conn: Any = None) -> str:
    if not name or "\x00" in name:
        raise ValueError(f"Invalid PostgreSQL identifier: {name!r}")
    if pg_conn is not None:
        mod = type(pg_conn).__module__ or ""
        try:
            if mod.startswith("psycopg.") or mod == "psycopg":
                from psycopg import sql as pg_sql  # type: ignore

                return pg_sql.Identifier(name).as_string(pg_conn)
            if mod.startswith("psycopg2"):
                from psycopg2 import sql as pg2_sql  # type: ignore

                return pg2_sql.Identifier(name).as_string(pg_conn)
        except Exception:
            pass
    return '"' + name.replace('"', '""') + '"'


def normalize_for_hash(val: Any) -> str:
    if val is None:
        return "\x00"
    if isinstance(val, bool):
        return f"i:{int(val)}"
    if isinstance(val, Decimal):
        fval = float(val)
        return normalize_for_hash(fval)
    if isinstance(val, float):
        return f"f:{(0.0 if val == 0.0 else val).hex()}"
    if isinstance(val, int):
        return f"i:{val}"
    if isinstance(val, (dict, list)):
        return "s:" + json.dumps(val, separators=(",", ":"), sort_keys=True)
    if isinstance(val, memoryview):
        return "b:" + bytes(val).hex()
    if isinstance(val, bytes):
        return "b:" + val.hex()
    if hasattr(val, "isoformat"):
        return "s:" + val.isoformat().replace("+00:00", "Z")
    return f"s:{val}"


def row_digest(row: Sequence[Any]) -> str:
    h = hashlib.sha256()
    for cell in row:
        encoded = normalize_for_hash(cell).encode("utf-8")
        h.update(len(encoded).to_bytes(8, "big"))
        h.update(encoded)
    return h.hexdigest()


def list_sqlite_tables(sq: sqlite3.Connection) -> set[str]:
    rows = sq.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {r[0] for r in rows}


def list_sqlite_columns(sq: sqlite3.Connection, table: str) -> list[str]:
    return [r[1] for r in sq.execute(f"PRAGMA table_info({quote_sqlite_ident(table)})").fetchall()]


def list_pg_tables(pg_cur) -> set[str]:
    pg_cur.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'"
    )
    return {r[0] for r in pg_cur.fetchall()}


def list_pg_columns(pg_cur, table: str) -> dict[str, str]:
    pg_cur.execute(
        "SELECT column_name, data_type FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND table_name = %s",
        (table,),
    )
    return {r[0]: r[1] for r in pg_cur.fetchall()}


def coerce_for_pg(val: Any, pg_type: str) -> Any:
    if val is None:
        return None
    if pg_type == "boolean" and isinstance(val, int):
        return bool(val)
    return val


def _pk_in_clause(pk_cols_q: Sequence[str], num_pks: int, placeholder: str) -> str:
    if len(pk_cols_q) == 1:
        ph = ", ".join(placeholder for _ in range(num_pks))
        return f"{pk_cols_q[0]} IN ({ph})"
    tuple_ph = "(" + ", ".join(placeholder for _ in pk_cols_q) + ")"
    tuples = ", ".join(tuple_ph for _ in range(num_pks))
    cols_tuple = "(" + ", ".join(pk_cols_q) + ")"
    return f"{cols_tuple} IN ({tuples})"


def _flatten_pks(pks: Sequence[tuple[Any, ...]]) -> list[Any]:
    out: list[Any] = []
    for pk in pks:
        out.extend(pk)
    return out


def _sqlite_chunk_limit(num_pk_cols: int, batch_size: int) -> int:
    # Keep comfortably under SQLite's historical 999 bound-parameter limit.
    return max(1, min(batch_size, 900 // max(1, num_pk_cols)))


def _fetch_sqlite_rows_by_pks(
    sq: sqlite3.Connection,
    table: str,
    cols: Sequence[str],
    pk_cols: Sequence[str],
    pks: Sequence[tuple[Any, ...]],
    batch_size: int,
) -> dict[tuple[Any, ...], tuple[Any, ...]]:
    if not pks:
        return {}
    table_q = quote_sqlite_ident(table)
    col_sql = ", ".join(quote_sqlite_ident(c) for c in cols)
    pk_cols_q = [quote_sqlite_ident(pk) for pk in pk_cols]
    pk_indices = [cols.index(pk) for pk in pk_cols]
    limit = _sqlite_chunk_limit(len(pk_cols), batch_size)
    out: dict[tuple[Any, ...], tuple[Any, ...]] = {}
    for start in range(0, len(pks), limit):
        chunk = pks[start : start + limit]
        where_sql = _pk_in_clause(pk_cols_q, len(chunk), "?")
        cur = sq.execute(
            f"SELECT {col_sql} FROM {table_q} WHERE {where_sql}",
            _flatten_pks(chunk),
        )
        for row in cur.fetchall():
            pk_key = tuple(row[i] for i in pk_indices)
            out[pk_key] = row
    return out


def _fetch_sqlite_existing_pks(
    sq: sqlite3.Connection,
    table: str,
    pk_cols: Sequence[str],
    pks: Sequence[tuple[Any, ...]],
    batch_size: int,
) -> set[tuple[Any, ...]]:
    if not pks:
        return set()
    table_q = quote_sqlite_ident(table)
    pk_cols_q = [quote_sqlite_ident(pk) for pk in pk_cols]
    pk_sql = ", ".join(pk_cols_q)
    limit = _sqlite_chunk_limit(len(pk_cols), batch_size)
    found: set[tuple[Any, ...]] = set()
    for start in range(0, len(pks), limit):
        chunk = pks[start : start + limit]
        where_sql = _pk_in_clause(pk_cols_q, len(chunk), "?")
        cur = sq.execute(
            f"SELECT {pk_sql} FROM {table_q} WHERE {where_sql}",
            _flatten_pks(chunk),
        )
        for row in cur.fetchall():
            found.add(tuple(row))
    return found


def _fetch_pg_rows_by_pks(
    pg_cur,
    pg_conn: Any,
    table: str,
    cols: Sequence[str],
    pk_cols: Sequence[str],
    pks: Sequence[tuple[Any, ...]],
    batch_size: int,
) -> dict[tuple[Any, ...], tuple[Any, ...]]:
    if not pks:
        return {}
    table_q = quote_pg_ident(table, pg_conn)
    col_sql = ", ".join(quote_pg_ident(c, pg_conn) for c in cols)
    pk_cols_q = [quote_pg_ident(pk, pg_conn) for pk in pk_cols]
    pk_indices = [cols.index(pk) for pk in pk_cols]
    limit = _sqlite_chunk_limit(len(pk_cols), batch_size)
    out: dict[tuple[Any, ...], tuple[Any, ...]] = {}
    for start in range(0, len(pks), limit):
        chunk = pks[start : start + limit]
        where_sql = _pk_in_clause(pk_cols_q, len(chunk), "%s")
        pg_cur.execute(
            f"SELECT {col_sql} FROM {table_q} WHERE {where_sql}",
            _flatten_pks(chunk),
        )
        for row in pg_cur.fetchall():
            pk_key = tuple(row[i] for i in pk_indices)
            out[pk_key] = tuple(row)
    return out


class _PendingKeys:
    """Spill changed primary keys to temporary SQLite storage between staging passes."""

    def __init__(self, sq: sqlite3.Connection, name: str, width: int, unique: bool = False) -> None:
        self.sq = sq
        self.width = width
        self.table = "temp." + quote_sqlite_ident(name)
        self.count = 0
        self.sq.execute(f"DROP TABLE IF EXISTS {self.table}")
        columns = ", ".join(f"k{i}" for i in range(width))
        pk_clause = f", PRIMARY KEY ({columns})" if unique else ""
        self.sq.execute(f"CREATE TEMP TABLE {self.table} ({columns}{pk_clause})")
        verb = "INSERT OR IGNORE" if unique else "INSERT"
        self.sql = f"{verb} INTO {self.table} VALUES ({', '.join('?' for _ in range(width))})"

    def append(self, key: tuple[Any, ...]) -> None:
        cur = self.sq.execute(self.sql, key)
        if cur.rowcount != 0:
            self.count += 1

    def __len__(self) -> int:
        return self.count

    def contains_any(self, keys: Sequence[tuple[Any, ...]], batch_size: int) -> set[tuple[Any, ...]]:
        if not keys or not self.count:
            return set()
        cols = [f"k{i}" for i in range(self.width)]
        limit = _sqlite_chunk_limit(self.width, batch_size)
        found: set[tuple[Any, ...]] = set()
        for start in range(0, len(keys), limit):
            chunk = keys[start : start + limit]
            where_sql = _pk_in_clause(cols, len(chunk), "?")
            for row in self.sq.execute(
                f"SELECT {', '.join(cols)} FROM {self.table} WHERE {where_sql}",
                _flatten_pks(chunk),
            ).fetchall():
                found.add(tuple(row))
        return found

    def batches(self, size: int) -> Iterator[list[tuple[Any, ...]]]:
        cursor = self.sq.execute(f"SELECT * FROM {self.table}")
        while batch := cursor.fetchmany(size):
            yield batch


def reconcile(
    sqlite_path: str,
    pg_url: str | None,
    apply_changes: bool,
    batch_size: int = 1000,
    *,
    pg_conn: Any = None,
    table_plan: Sequence[tuple[str, tuple[str, ...], bool]] | None = None,
    min_schema_version: int = MIN_SCHEMA_VERSION,
) -> dict[str, dict[str, int]]:
    if not os.path.exists(sqlite_path):
        raise SystemExit(f"ERROR: source SQLite DB not found: {sqlite_path}")

    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    plan = list(TABLE_PLAN if table_plan is None else table_plan)
    owns_pg = pg_conn is None
    if owns_pg:
        if not pg_url:
            raise SystemExit(
                "ERROR: PostgreSQL URL not provided. Set DATABASE_URL_UNPOOLED, DATABASE_URL, "
                "or NEON_DATABASE_URL in the environment."
            )
        pg = connect_postgres(pg_url)
    else:
        pg = pg_conn

    sq = sqlite3.connect(Path(sqlite_path).resolve().as_uri() + "?mode=ro", uri=True)
    mode_label = "APPLY" if apply_changes else "DRY-RUN (READ-ONLY)"
    print(f"=== Rollback Reconciliation SQLite -> Neon PostgreSQL [{mode_label}] ===", flush=True)

    stats: dict[str, dict[str, int]] = {}
    try:
        pg_cur = pg.cursor()
        # Keep each side on a single snapshot across comparison, writes and verification.
        sq.execute("PRAGMA temp_store = FILE")
        sq.execute("BEGIN")
        pg_cur.execute(
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ WRITE"
            if apply_changes else "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
        )

        # Never use a damaged or inconsistent snapshot as the basis for deletions.
        if sq.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise SystemExit("ERROR: source SQLite integrity_check failed.")
        if sq.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise SystemExit("ERROR: source SQLite foreign_key_check failed.")

        # Phase 0: Fail-closed table, column & schema_migrations version parity verification.
        planned_names = {t for t, _, _ in plan}
        sq_all_tables = list_sqlite_tables(sq)
        pg_all_tables = list_pg_tables(pg_cur)
        sq_tables = sq_all_tables - {"schema_migrations"}
        pg_tables = pg_all_tables - {"schema_migrations"}

        unmapped_sq = sorted(sq_tables - planned_names)
        unmapped_pg = sorted(pg_tables - planned_names)
        missing_sq = sorted(planned_names - sq_tables)
        missing_pg = sorted(planned_names - pg_tables)
        if unmapped_sq or unmapped_pg or missing_sq or missing_pg:
            raise SystemExit(
                "ERROR: rollback TABLE_PLAN mismatch (fail-closed): "
                f"unmapped_sqlite={unmapped_sq}, unmapped_pg={unmapped_pg}, "
                f"missing_in_sqlite={missing_sq}, missing_in_pg={missing_pg}"
            )

        # Verify read-only schema_migrations version parity (`VF-W2-M09`, `VB2-AWD-M18`) while
        # keeping `schema_migrations` excluded from TABLE_PLAN writes.
        if "schema_migrations" not in sq_all_tables or "schema_migrations" not in pg_all_tables:
            raise SystemExit(
                "ERROR: schema_migrations table missing in source SQLite or target PostgreSQL (fail-closed)."
            )
        sm_pg = quote_pg_ident("schema_migrations", pg)
        sm_sq = quote_sqlite_ident("schema_migrations")
        ver_pg = quote_pg_ident("version", pg)
        ver_sq = quote_sqlite_ident("version")
        pg_cur.execute(f"SELECT COALESCE(MAX({ver_pg}), 0) FROM {sm_pg}")
        pg_schema_ver = int(pg_cur.fetchone()[0])
        sq_schema_ver = int(sq.execute(f"SELECT COALESCE(MAX({ver_sq}), 0) FROM {sm_sq}").fetchone()[0])
        if sq_schema_ver <= 0 or pg_schema_ver <= 0 or sq_schema_ver != pg_schema_ver:
            raise SystemExit(
                f"ERROR: schema_migrations version mismatch: sqlite={sq_schema_ver} != pg={pg_schema_ver}"
            )
        if sq_schema_ver < min_schema_version:
            raise SystemExit(
                f"ERROR: schema_migrations version {sq_schema_ver} < required minimum {min_schema_version}"
            )

        table_meta: dict[str, tuple[list[str], dict[str, str]]] = {}
        col_errors: list[str] = []
        for table, pk_cols, _ in plan:
            sq_cols = list_sqlite_columns(sq, table)
            pg_col_types = list_pg_columns(pg_cur, table)
            sq_only = sorted(set(sq_cols) - set(pg_col_types))
            pg_only = sorted(set(pg_col_types) - set(sq_cols))
            missing_pks = [pk for pk in pk_cols if pk not in sq_cols]
            if sq_only or pg_only or missing_pks or not sq_cols:
                col_errors.append(
                    f"{table}(sq_only={sq_only}, pg_only={pg_only}, missing_pks={missing_pks})"
                )
            else:
                table_meta[table] = (sq_cols, pg_col_types)
        if col_errors:
            raise SystemExit(
                f"ERROR: rollback column/PK mismatch between SQLite and PostgreSQL (fail-closed): {col_errors}"
            )

        total_deletes = 0
        total_updates = 0
        total_inserts = 0

        # Phase 0.5: Detach changed nullable FKs on surviving child rows BEFORE Phase 1 deletes.
        # In db.rs, several nullable FKs (e.g. findings.task_id, findings.artifact_id,
        # tasks.claimed_by_agent_id, score_events.agent_id) omit ON DELETE SET NULL/CASCADE.
        # Clearing/reassigning a child's FK and deleting its old parent on VPS SQLite would
        # otherwise hit PostgreSQL ForeignKeyViolation during Phase 1 parent deletions.
        pre_detached_by_table: dict[str, _PendingKeys] = {}
        if apply_changes:
            for tbl_idx, (table, pk_cols, append_only) in enumerate(plan):
                if append_only:
                    continue
                cols, _ = table_meta[table]
                fk_cols = [c for c in NULLABLE_FK_COLS.get(table, ()) if c in cols]
                if not fk_cols:
                    continue
                proj_cols = list(pk_cols) + [c for c in fk_cols if c not in pk_cols]
                pk_len = len(pk_cols)
                fk_indices = [(c, proj_cols.index(c)) for c in fk_cols]
                sq_table_q = quote_sqlite_ident(table)
                pg_table_q = quote_pg_ident(table, pg)
                sq_proj_sql = ", ".join(quote_sqlite_ident(c) for c in proj_cols)
                pg_pk_cols_q = [quote_pg_ident(pk, pg) for pk in pk_cols]
                where_pk_sql = " AND ".join(f"{pk_q} = %s" for pk_q in pg_pk_cols_q)
                detached = _PendingKeys(sq, f"pre_detach_{tbl_idx}", pk_len, unique=True)

                sq_cur = sq.execute(f"SELECT {sq_proj_sql} FROM {sq_table_q}")
                while True:
                    batch = sq_cur.fetchmany(batch_size)
                    if not batch:
                        break
                    chunk_pks = [tuple(row[:pk_len]) for row in batch]
                    pg_rows = _fetch_pg_rows_by_pks(
                        pg_cur, pg, table, proj_cols, pk_cols, chunk_pks, batch_size
                    )
                    detach_by_col: dict[str, list[tuple[Any, ...]]] = {c: [] for c in fk_cols}
                    for row, pk_key in zip(batch, chunk_pks):
                        pg_row = pg_rows.get(pk_key)
                        if pg_row is None:
                            continue
                        row_detached = False
                        for col_name, col_idx in fk_indices:
                            pg_val = pg_row[col_idx]
                            sq_val = row[col_idx]
                            if pg_val is not None and normalize_for_hash(pg_val) != normalize_for_hash(sq_val):
                                detach_by_col[col_name].append(pk_key)
                                row_detached = True
                        if row_detached:
                            detached.append(pk_key)
                    for col_name, col_pks in detach_by_col.items():
                        if col_pks:
                            col_q = quote_pg_ident(col_name, pg)
                            pg_cur.executemany(
                                f"UPDATE {pg_table_q} SET {col_q} = NULL WHERE {where_pk_sql}",
                                col_pks,
                            )
                if len(detached):
                    pre_detached_by_table[table] = detached

        # Phase 1: Reconcile deletions on mutable tables in REVERSE topological FK order
        # (children before parents), freeing any unique keys held by deleted rows before Phase 2.
        deletes_by_table: dict[str, int] = {t: 0 for t, _, _ in plan}
        for rev_idx, (table, pk_cols, append_only) in enumerate(reversed(plan)):
            if append_only:
                continue
            table_q = quote_pg_ident(table, pg)
            pk_cols_q = [quote_pg_ident(pk, pg) for pk in pk_cols]
            pk_sql = ", ".join(pk_cols_q)
            delete_pks = _PendingKeys(sq, "pending_delete", len(pk_cols))
            with pg.cursor(name=f"awd_rb_del_{rev_idx}") as stream_cur:
                stream_cur.itersize = batch_size
                stream_cur.execute(f"SELECT {pk_sql} FROM {table_q}")
                while True:
                    pg_pk_rows = stream_cur.fetchmany(batch_size)
                    if not pg_pk_rows:
                        break
                    chunk_pks = [tuple(r) for r in pg_pk_rows]
                    existing_sq = _fetch_sqlite_existing_pks(sq, table, pk_cols, chunk_pks, batch_size)
                    for pk in chunk_pks:
                        if pk not in existing_sq:
                            delete_pks.append(pk)

            deletes_by_table[table] = len(delete_pks)
            total_deletes += len(delete_pks)
            if apply_changes and delete_pks:
                where_eq = " AND ".join(f"{pk_q} = %s" for pk_q in pk_cols_q)
                del_sql = f"DELETE FROM {table_q} WHERE {where_eq}"
                for chunk in delete_pks.batches(batch_size):
                    pg_cur.executemany(del_sql, chunk)

        # Phase 2: Reconcile updates BEFORE inserts in FORWARD topological FK order,
        # streaming row payloads in O(batch_size) RAM and staging changed non-PK UNIQUE keys.
        for table, pk_cols, append_only in plan:
            cols, pg_col_types = table_meta[table]
            pk_indices = [cols.index(pk) for pk in pk_cols]
            sq_table_q = quote_sqlite_ident(table)
            pg_table_q = quote_pg_ident(table, pg)
            sq_col_sql = ", ".join(quote_sqlite_ident(c) for c in cols)
            pg_col_sql = ", ".join(quote_pg_ident(c, pg) for c in cols)
            pg_pk_cols_q = [quote_pg_ident(pk, pg) for pk in pk_cols]
            pg_pk_sql = ", ".join(pg_pk_cols_q)

            nullable_ucols = [c for c in NULLABLE_UNIQUE_COLS.get(table, ()) if c in cols]
            nonnull_ucols = [c for c in NONNULL_UNIQUE_TEXT_COLS.get(table, ()) if c in cols]

            insert_pks = _PendingKeys(sq, "pending_insert", len(pk_cols))
            update_pks = _PendingKeys(sq, "pending_update", len(pk_cols))
            pre_detached = pre_detached_by_table.get(table)
            pre_only_updates = 0

            sq_cur = sq.execute(f"SELECT {sq_col_sql} FROM {sq_table_q}")
            while True:
                batch = sq_cur.fetchmany(batch_size)
                if not batch:
                    break
                chunk_pks = [tuple(row[i] for i in pk_indices) for row in batch]
                pg_rows = _fetch_pg_rows_by_pks(pg_cur, pg, table, cols, pk_cols, chunk_pks, batch_size)
                detached_in_chunk = (
                    pre_detached.contains_any(chunk_pks, batch_size) if pre_detached is not None else set()
                )
                for row, pk_key in zip(batch, chunk_pks):
                    pg_row = pg_rows.get(pk_key)
                    if pg_row is None:
                        insert_pks.append(pk_key)
                    elif row_digest(row) != row_digest(pg_row):
                        if append_only:
                            raise SystemExit(f"ERROR: conflicting append-only row in {table}, refusing rollback.")
                        update_pks.append(pk_key)
                    elif pk_key in detached_in_chunk:
                        # Row was already brought into exact parity by Phase 0.5 NULL-FK detach.
                        pre_only_updates += 1

            del_cnt = deletes_by_table[table]
            ins_cnt = len(insert_pks)
            upd_cnt = len(update_pks) + pre_only_updates
            total_inserts += ins_cnt
            total_updates += upd_cnt
            stats[table] = {"inserts": ins_cnt, "updates": upd_cnt, "deletes": del_cnt}

            tag = "DELTA" if (ins_cnt or upd_cnt or del_cnt) else "SYNC "
            print(
                f"  [{tag}] {table:32s} +{ins_cnt:6d} ins  ~{upd_cnt:6d} upd  -{del_cnt:6d} del",
                flush=True,
            )

            if apply_changes and (update_pks or insert_pks):
                where_pk_sql = " AND ".join(f"{pk_q} = %s" for pk_q in pg_pk_cols_q)
                non_pk_cols = [c for c in cols if c not in pk_cols]

                # 2a. Stage nullable UNIQUE columns to NULL on all updated rows (covers partial unique
                #     indexes gated on status/revoked_at as well as direct key reassignments).
                if update_pks and nullable_ucols:
                    set_null_sql = ", ".join(f"{quote_pg_ident(c, pg)} = NULL" for c in nullable_ucols)
                    stage_sql = f"UPDATE {pg_table_q} SET {set_null_sql} WHERE {where_pk_sql}"
                    for chunk in update_pks.batches(batch_size):
                        pg_cur.executemany(stage_sql, chunk)

                # 2b. Stage NOT-NULL UNIQUE text columns to temporary unique sentinels on all updated rows.
                if update_pks and nonnull_ucols:
                    set_stage_sql = ", ".join(f"{quote_pg_ident(c, pg)} = %s" for c in nonnull_ucols)
                    stage_sql = f"UPDATE {pg_table_q} SET {set_stage_sql} WHERE {where_pk_sql}"
                    seq = 0
                    for chunk in update_pks.batches(batch_size):
                        params = []
                        for pk_key in chunk:
                            seq += 1
                            pk_tag = hashlib.sha256(
                                f"{table}:{seq}:{pk_key!r}".encode("utf-8")
                            ).hexdigest()[:20]
                            sentinels = [f"__rb_stage_{c}_{pk_tag}" for c in nonnull_ucols]
                            params.append(tuple(sentinels) + pk_key)
                        pg_cur.executemany(stage_sql, params)

                # 2c. Apply UPDATES FIRST in bounded O(batch_size) chunks.
                if update_pks and non_pk_cols:
                    set_upd_sql = ", ".join(f"{quote_pg_ident(c, pg)} = %s" for c in non_pk_cols)
                    update_sql = f"UPDATE {pg_table_q} SET {set_upd_sql} WHERE {where_pk_sql}"
                    non_pk_indices = [cols.index(c) for c in non_pk_cols]
                    for pk_chunk in update_pks.batches(batch_size):
                        sq_chunk = _fetch_sqlite_rows_by_pks(sq, table, cols, pk_cols, pk_chunk, batch_size)
                        upd_params = []
                        for pk_key in pk_chunk:
                            row = sq_chunk[pk_key]
                            non_pk_vals = tuple(
                                coerce_for_pg(row[i], pg_col_types[cols[i]]) for i in non_pk_indices
                            )
                            pk_vals = tuple(
                                coerce_for_pg(row[i], pg_col_types[cols[i]]) for i in pk_indices
                            )
                            upd_params.append(non_pk_vals + pk_vals)
                        pg_cur.executemany(update_sql, upd_params)

                # 2d. Apply INSERTS SECOND in bounded O(batch_size) chunks.
                if insert_pks:
                    placeholders = ", ".join("%s" for _ in cols)
                    if append_only or not non_pk_cols:
                        insert_sql = (
                            f"INSERT INTO {pg_table_q} ({pg_col_sql}) VALUES ({placeholders}) "
                            "ON CONFLICT DO NOTHING"
                        )
                    else:
                        set_conflict_sql = ", ".join(
                            f"{quote_pg_ident(c, pg)} = EXCLUDED.{quote_pg_ident(c, pg)}"
                            for c in non_pk_cols
                        )
                        insert_sql = (
                            f"INSERT INTO {pg_table_q} ({pg_col_sql}) VALUES ({placeholders}) "
                            f"ON CONFLICT ({pg_pk_sql}) DO UPDATE SET {set_conflict_sql}"
                        )
                    for pk_chunk in insert_pks.batches(batch_size):
                        sq_chunk = _fetch_sqlite_rows_by_pks(sq, table, cols, pk_cols, pk_chunk, batch_size)
                        ins_params = [
                            tuple(coerce_for_pg(v, pg_col_types[c]) for v, c in zip(sq_chunk[pk_key], cols))
                            for pk_key in pk_chunk
                        ]
                        pg_cur.executemany(insert_sql, ins_params)

        if apply_changes:
            # Phase 3a: A dropped UPDATE leaves keys and counts intact. Check
            # every source row after all writes, including cross-table triggers.
            verify_errors: list[str] = []
            for table, pk_cols, append_only in plan:
                cols, _ = table_meta[table]
                pk_indices = [cols.index(pk) for pk in pk_cols]
                sq_table_q = quote_sqlite_ident(table)
                pg_table_q = quote_pg_ident(table, pg)
                sq_col_sql = ", ".join(quote_sqlite_ident(c) for c in cols)
                missing_count = changed_count = sq_total = 0
                sq_cur = sq.execute(f"SELECT {sq_col_sql} FROM {sq_table_q}")
                while batch := sq_cur.fetchmany(batch_size):
                    pks = [tuple(row[i] for i in pk_indices) for row in batch]
                    sq_total += len(batch)
                    pg_rows = _fetch_pg_rows_by_pks(pg_cur, pg, table, cols, pk_cols, pks, batch_size)
                    for pk, row in zip(pks, batch):
                        if pk not in pg_rows:
                            missing_count += 1
                        elif row_digest(row) != row_digest(pg_rows[pk]):
                            changed_count += 1
                if changed_count:
                    verify_errors.append(f"{table}: {changed_count} row(s) differ from SQLite")

                pg_cur.execute(f"SELECT COUNT(*) FROM {pg_table_q}")
                pg_total = int(pg_cur.fetchone()[0])

                if missing_count > 0:
                    verify_errors.append(f"{table}: {missing_count} SQLite PK(s) missing in PostgreSQL")
                if not append_only and pg_total != sq_total:
                    verify_errors.append(f"{table}: mutable row count pg={pg_total} != sqlite={sq_total}")
                elif append_only and pg_total < sq_total:
                    verify_errors.append(f"{table}: append-only row count pg={pg_total} < sqlite={sq_total}")

            if verify_errors:
                raise SystemExit(
                    f"ERROR: pre-commit rollback verification failed (rolling back): {verify_errors}"
                )

            # setval is not undone by rollback, so run it only after verification.
            # Phase 3b: Advance `events.id` BIGSERIAL sequence safely (asserting non-NULL sequence
            # and handling empty `events` with is_called=false so the next INSERT receives id=1).
            if any(t == "events" for t, _, _ in plan):
                pg_cur.execute("SELECT pg_get_serial_sequence('events', 'id')")
                seq_row = pg_cur.fetchone()
                seq_name = seq_row[0] if seq_row else None
                if not seq_name:
                    raise SystemExit(
                        "ERROR: pg_get_serial_sequence('events', 'id') returned NULL; aborting rollback commit."
                    )
                events_q = quote_pg_ident("events", pg)
                id_q = quote_pg_ident("id", pg)
                pg_cur.execute(f"SELECT MAX({id_q}) FROM {events_q}")
                max_event_id = pg_cur.fetchone()[0]
                if max_event_id is None:
                    pg_cur.execute("SELECT setval(%s, 1, false)", (seq_name,))
                else:
                    pg_cur.execute("SELECT setval(%s, %s, true)", (seq_name, int(max_event_id)))

            pg.commit()
            print(
                f"\nRollback reconciliation VERIFIED & COMMITTED: "
                f"+{total_inserts} inserts, ~{total_updates} updates, -{total_deletes} deletes (0 missing PKs).",
                flush=True,
            )
        else:
            pg.rollback()
            print(
                f"\nDry-run summary (0 Neon writes): "
                f"+{total_inserts} inserts, ~{total_updates} updates, -{total_deletes} deletes would be reconciled.",
                flush=True,
            )
        return stats
    except BaseException:
        pg.rollback()
        raise
    finally:
        sq.close()
        if owns_pg:
            pg.close()


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"Reconcile post-cutover SQLite writes back to Neon Postgres on rollback (Schema v{MIN_SCHEMA_VERSION})"
    )
    parser.add_argument("--sqlite-in", required=True, help="Frozen VPS SQLite DB (or R2 restore) path")
    parser.add_argument(
        "--postgres-url",
        default=None,
        help="DEPRECATED / REJECTED for security: pass DSN via DATABASE_URL_UNPOOLED, DATABASE_URL, or NEON_DATABASE_URL env var.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply delta deletes/updates/inserts to Neon Postgres (default is read-only dry-run)",
    )
    parser.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args(argv)

    if args.batch_size <= 0:
        parser.error("--batch-size must be a positive integer")

    if args.postgres_url is not None:
        print(
            "ERROR: --postgres-url on CLI argv is disabled because it leaks DB passwords to "
            "/proc/<pid>/cmdline and shell history. Set DATABASE_URL_UNPOOLED, DATABASE_URL, "
            "or NEON_DATABASE_URL in the environment instead.",
            file=sys.stderr,
        )
        return 2

    pg_url = resolve_postgres_url(env)
    if not pg_url:
        print(
            "ERROR: DATABASE_URL_UNPOOLED, DATABASE_URL, or NEON_DATABASE_URL environment variable is required.",
            file=sys.stderr,
        )
        return 2

    reconcile(args.sqlite_in, pg_url, apply_changes=args.apply, batch_size=args.batch_size)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
