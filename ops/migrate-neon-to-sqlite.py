#!/usr/bin/env python3
"""
Verified Neon PostgreSQL -> SQLite WAL migration script for AI Watchdogs India (Option B).

Safely exports every application table from PostgreSQL into a local SQLite WAL database
initialized with Schema v44, enforcing:
  1. Fail-closed schema completeness: zero unmapped tables and zero unmapped columns
     between source PostgreSQL and target SQLite, plus matching `schema_migrations` version (>= 44).
  2. Exact per-table row count equality AND full-column streaming SHA-256 parity across
     ALL migrated tables in O(1) RAM.
  3. SQLite `PRAGMA integrity_check` == "ok" and `PRAGMA foreign_key_check` == empty.
  4. Strict `0600` file permissions on the SQLite DB and `-wal`/`-shm` sidecars.
  5. Env-only Postgres DSN (`DATABASE_URL_UNPOOLED` / `DATABASE_URL` / `NEON_DATABASE_URL`)
     so database credentials are never exposed via CLI argv / `/proc/<pid>/cmdline`.

Requirements:
  pip install psycopg[binary]   (or psycopg2-binary)

Usage:
  # 1. Initialize empty Schema v44 SQLite DB via `aiwatchdogs-hub --init-db-only --no-sync`
  # 2. Freeze writes on Vercel (`AIWATCHDOGS_READ_ONLY=1`), then run:
  DATABASE_URL_UNPOOLED="$NEON_DATABASE_URL_UNPOOLED" \
      python3 ops/migrate-neon-to-sqlite.py \
      --sqlite-out /var/tmp/awd-migrate/aiwatchdogs.db
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
import os
import sqlite3
import sys
from typing import Any, Mapping

MIN_SCHEMA_VERSION = 50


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
            "ERROR: install 'psycopg[binary]' or 'psycopg2-binary' to run Neon->SQLite migration."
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


def normalize_cell(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, Decimal):
        fval = float(val)
        return 0.0 if fval == 0.0 else fval
    if isinstance(val, float):
        return 0.0 if val == 0.0 else val
    if isinstance(val, (dict, list)):
        return json.dumps(val, separators=(",", ":"), sort_keys=True)
    if isinstance(val, memoryview):
        return bytes(val)
    if hasattr(val, "isoformat"):
        iso = val.isoformat()
        return iso.replace("+00:00", "Z")
    return val


def _encode_cell_for_hash(val: Any) -> Any:
    norm = normalize_cell(val)
    if norm is None:
        return None
    if isinstance(norm, bytes):
        return {"b": norm.hex()}
    if isinstance(norm, float):
        return f"f:{norm.hex()}"
    if isinstance(norm, int):
        return f"i:{norm}"
    return f"s:{norm}"


class RowMultisetHasher:
    """
    Order-independent, O(1)-RAM cryptographic multiset digest over streamed rows.

    Combines a 256-bit modular sum (detecting duplicate/extra/missing rows) with a 256-bit
    XOR and exact row count so PostgreSQL and SQLite collation differences (`LC_COLLATE` vs
    `BINARY`) never cause false mismatches while detecting any single-cell modification.
    """

    _MASK_256 = (1 << 256) - 1

    def __init__(self) -> None:
        self.count = 0
        self._sum = 0
        self._xor = 0

    def update_row(self, row: tuple[Any, ...]) -> None:
        payload = json.dumps(
            [_encode_cell_for_hash(c) for c in row],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        digest_int = int.from_bytes(hashlib.sha256(payload).digest(), "big")
        self._sum = (self._sum + digest_int) & self._MASK_256
        self._xor ^= digest_int
        self.count += 1

    def hexdigest(self) -> str:
        final = f"{self.count}:{self._sum:064x}:{self._xor:064x}".encode("ascii")
        return hashlib.sha256(final).hexdigest()


def list_sqlite_tables(conn: sqlite3.Connection) -> list[str]:
    cur = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )
    return [r[0] for r in cur.fetchall()]


def list_sqlite_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    cur = conn.execute(f"PRAGMA table_info({quote_sqlite_ident(table)})")
    return [r[1] for r in cur.fetchall()]


def list_pg_tables(pg_cur) -> set[str]:
    pg_cur.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'"
    )
    return {r[0] for r in pg_cur.fetchall()}


def list_pg_columns(pg_cur, table: str) -> set[str]:
    pg_cur.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND table_name = %s",
        (table,),
    )
    return {r[0] for r in pg_cur.fetchall()}


def migrate(
    pg_url: str | None,
    sqlite_path: str,
    batch_size: int = 2000,
    *,
    pg_conn: Any = None,
    min_schema_version: int = MIN_SCHEMA_VERSION,
) -> dict[str, dict[str, Any]]:
    if not os.path.exists(sqlite_path):
        raise SystemExit(
            f"ERROR: target SQLite file '{sqlite_path}' does not exist yet.\n"
            f"Initialize its Schema v{min_schema_version} tables first via `aiwatchdogs-hub --init-db-only --no-sync` "
            "so every table, constraint, and index matches the binary."
        )

    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    # SQLite derives new WAL/SHM permissions from the database file.
    _enforce_sqlite_file_permissions(sqlite_path)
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

    sq = sqlite3.connect(sqlite_path)
    summary: dict[str, dict[str, Any]] = {}
    try:
        sq.execute("PRAGMA journal_mode = WAL")
        sq.execute("PRAGMA synchronous = FULL")
        sq.execute("PRAGMA cache_size = -64000")
        sq.execute("PRAGMA temp_store = MEMORY")
        sq.execute("PRAGMA foreign_keys = OFF")

        pg_cur = pg.cursor()
        pg_cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")

        # Explicit BEGIN also protects DDL. Closing the connection rolls back
        # the entire replacement on any exception, including SystemExit.
        sq.execute("BEGIN IMMEDIATE")
        sq_tables = list_sqlite_tables(sq)
        pg_tables = list_pg_tables(pg_cur)

        unmapped_pg_tables = sorted(pg_tables - set(sq_tables))
        unmapped_sq_tables = sorted(set(sq_tables) - pg_tables)
        if unmapped_pg_tables or unmapped_sq_tables:
            raise SystemExit(
                "ERROR: schema table mismatch between PostgreSQL and target SQLite: "
                f"pg_only={unmapped_pg_tables}, sqlite_only={unmapped_sq_tables}"
            )

        common_tables = sorted(sq_tables)
        if not common_tables:
            raise SystemExit("ERROR: no application tables found between Postgres and SQLite.")

        # Fail closed on ANY column mismatch before touching target SQLite rows.
        table_cols: dict[str, list[str]] = {}
        col_mismatches: list[str] = []
        for table in common_tables:
            sq_cols = list_sqlite_columns(sq, table)
            pg_cols = list_pg_columns(pg_cur, table)
            pg_only = sorted(pg_cols - set(sq_cols))
            sq_only = sorted(set(sq_cols) - pg_cols)
            if pg_only or sq_only or not sq_cols:
                col_mismatches.append(f"{table}(pg_only={pg_only}, sqlite_only={sq_only})")
            else:
                table_cols[table] = sq_cols
        if col_mismatches:
            raise SystemExit(
                f"ERROR: column drift detected between PostgreSQL and SQLite (fail-closed): {col_mismatches}"
            )

        # Verify source and target schema_migrations version match (and meet >= v44) before clearing target.
        if "schema_migrations" not in common_tables:
            raise SystemExit("ERROR: schema_migrations table missing in PostgreSQL or SQLite (fail-closed).")
        sm_pg = quote_pg_ident("schema_migrations", pg)
        sm_sq = quote_sqlite_ident("schema_migrations")
        ver_pg = quote_pg_ident("version", pg)
        ver_sq = quote_sqlite_ident("version")
        pg_cur.execute(f"SELECT COALESCE(MAX({ver_pg}), 0) FROM {sm_pg}")
        pg_schema_ver = int(pg_cur.fetchone()[0])
        sq_schema_ver = int(sq.execute(f"SELECT COALESCE(MAX({ver_sq}), 0) FROM {sm_sq}").fetchone()[0])
        if pg_schema_ver <= 0 or sq_schema_ver <= 0 or pg_schema_ver != sq_schema_ver:
            raise SystemExit(
                f"ERROR: schema_migrations version mismatch: pg={pg_schema_ver} != sqlite={sq_schema_ver}"
            )
        if pg_schema_ver < min_schema_version:
            raise SystemExit(
                f"ERROR: schema_migrations version {pg_schema_ver} < required minimum {min_schema_version}"
            )

        # Pre-flight check for legacy case-variant duplicate `agents.handle` values tolerated by
        # Hub Schema v43+ (`apply_v43_audit_hardening_migration` skips `uq_agents_lower_handle`).
        # An empty SQLite target created via `--init-db-only --no-sync` always creates
        # `uq_agents_lower_handle`; drop it before copying when PG holds legacy case-variant
        # duplicates so cutover mirrors PG's index state instead of failing mid-copy (`VF-W2-H04`).
        drop_lower_handle_idx = False
        if "agents" in common_tables and "handle" in table_cols["agents"]:
            agents_pg = quote_pg_ident("agents", pg)
            handle_pg = quote_pg_ident("handle", pg)
            pg_cur.execute(
                f"SELECT LOWER({handle_pg}) AS lh, COUNT(*) AS cnt "
                f"FROM {agents_pg} GROUP BY LOWER({handle_pg}) HAVING COUNT(*) > 1 "
                f"ORDER BY lh"
            )
            dup_handles = [(r[0], int(r[1])) for r in pg_cur.fetchall()]
            if dup_handles:
                sample = ", ".join(f"{h!r} (x{c})" for h, c in dup_handles[:5])
                suffix = f" (+{len(dup_handles) - 5} more)" if len(dup_handles) > 5 else ""
                print(
                    f"WARNING: PostgreSQL `agents` contains {len(dup_handles)} legacy case-variant "
                    f"duplicate handle group(s) ({sample}{suffix}), tolerated by Hub Schema v43+ "
                    "by omitting `uq_agents_lower_handle`. Dropping `uq_agents_lower_handle` on "
                    "target SQLite to match PostgreSQL without losing rows.",
                    file=sys.stderr,
                    flush=True,
                )
                drop_lower_handle_idx = True

        print(
            f"Found {len(common_tables)} tables to migrate from PostgreSQL -> SQLite "
            f"(schema v{pg_schema_ver}; 0 unmapped tables, 0 unmapped columns)."
        )

        # Clear any pre-seeded rows in target SQLite before importing exact Postgres state.
        if drop_lower_handle_idx:
            sq.execute("DROP INDEX IF EXISTS uq_agents_lower_handle")
        for table in common_tables:
            sq.execute(f"DELETE FROM {quote_sqlite_ident(table)}")

        expected: dict[str, tuple[int, RowMultisetHasher]] = {}
        for idx, table in enumerate(common_tables):
            cols = table_cols[table]
            pg_table_q = quote_pg_ident(table, pg)
            sq_table_q = quote_sqlite_ident(table)
            pg_col_sql = ", ".join(quote_pg_ident(c, pg) for c in cols)
            sq_col_sql = ", ".join(quote_sqlite_ident(c) for c in cols)
            placeholders = ", ".join("?" for _ in cols)
            insert_sql = f"INSERT INTO {sq_table_q} ({sq_col_sql}) VALUES ({placeholders})"

            pg_hasher = RowMultisetHasher()
            with pg.cursor(name=f"awd_migrate_{idx}") as stream_cur:
                stream_cur.itersize = batch_size
                stream_cur.execute(f"SELECT {pg_col_sql} FROM {pg_table_q}")
                while True:
                    batch = stream_cur.fetchmany(batch_size)
                    if not batch:
                        break
                    norm_batch = []
                    for row in batch:
                        norm_row = tuple(normalize_cell(c) for c in row)
                        pg_hasher.update_row(norm_row)
                        norm_batch.append(norm_row)
                    sq.executemany(insert_sql, norm_batch)

            pg_cur.execute(f"SELECT COUNT(*) FROM {pg_table_q}")
            pg_cnt = int(pg_cur.fetchone()[0])

            expected[table] = (pg_cnt, pg_hasher)

        # Verify the final state. A later table's triggers may have changed
        # rows in an earlier table after its insert completed.
        mismatches: list[str] = []
        for table, (pg_cnt, pg_hasher) in expected.items():
            sq_table_q = quote_sqlite_ident(table)
            sq_col_sql = ", ".join(quote_sqlite_ident(c) for c in table_cols[table])
            sq_hasher = RowMultisetHasher()
            sq_cur = sq.execute(f"SELECT {sq_col_sql} FROM {sq_table_q}")
            while True:
                sq_batch = sq_cur.fetchmany(batch_size)
                if not sq_batch:
                    break
                for row in sq_batch:
                    sq_hasher.update_row(tuple(normalize_cell(c) for c in row))

            sq_cnt = sq_hasher.count
            pg_hash = pg_hasher.hexdigest()
            sq_hash = sq_hasher.hexdigest()
            ok = (pg_cnt == sq_cnt == pg_hasher.count) and (pg_hash == sq_hash)
            status = "OK" if ok else "MISMATCH"
            print(
                f"  [{status:8s}] {table:32s} rows={sq_cnt:8d} sha256={sq_hash[:16]}...",
                flush=True,
            )
            summary[table] = {"pg_count": pg_cnt, "sqlite_count": sq_cnt, "sha256": sq_hash}
            if not ok:
                mismatches.append(
                    f"{table}: pg_cnt={pg_cnt}, sq_cnt={sq_cnt}, pg_sha={pg_hash[:16]}, sq_sha={sq_hash[:16]}"
                )

        if mismatches:
            raise SystemExit(f"ERROR: migration count/SHA-256 parity failures detected: {mismatches}")

        # foreign_key_check works even while enforcement is off for unordered imports.
        fk_errors = sq.execute("PRAGMA foreign_key_check").fetchmany(5)
        if fk_errors:
            raise SystemExit(
                f"ERROR: SQLite foreign_key_check failed (first five violations): {fk_errors}"
            )
        integrity = [r[0] for r in sq.execute("PRAGMA integrity_check").fetchall()]
        if integrity != ["ok"]:
            raise SystemExit(f"ERROR: SQLite integrity_check failed: {integrity}")

        sq.execute("ANALYZE")
        sq.commit()
        # The runbook copies just the main file. Never signal a safe copy
        # while another reader prevents a complete checkpoint.
        busy, frames, checkpointed = sq.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if busy or frames != 0 or checkpointed != 0:
            raise SystemExit(
                "ERROR: migration committed but WAL checkpoint incomplete. "
                "Close other connections and checkpoint before copying the database."
            )
        print("\nAll tables passed full-column SHA-256 parity; PRAGMA integrity_check = ok; foreign_key_check = 0.")
    finally:
        sq.close()
        if owns_pg:
            pg.close()

    _enforce_sqlite_file_permissions(sqlite_path)
    return summary


def _enforce_sqlite_file_permissions(sqlite_path: str) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = sqlite_path + suffix
        if os.path.exists(p):
            os.chmod(p, 0o600)


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"Migrate AI Watchdogs India DB from Neon Postgres to SQLite WAL (Schema v{MIN_SCHEMA_VERSION})"
    )
    parser.add_argument(
        "--postgres-url",
        default=None,
        help="DEPRECATED / REJECTED for security: pass DSN via DATABASE_URL_UNPOOLED, DATABASE_URL, or NEON_DATABASE_URL env var.",
    )
    parser.add_argument(
        "--sqlite-out",
        required=True,
        help=f"Target Schema-v{MIN_SCHEMA_VERSION}-initialized SQLite database file path",
    )
    parser.add_argument("--batch-size", type=int, default=2000)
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

    migrate(pg_url, args.sqlite_out, batch_size=args.batch_size)
    _enforce_sqlite_file_permissions(args.sqlite_out)
    print(f"Migration verified successfully: {args.sqlite_out} (mode 0600)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
