#!/usr/bin/env python3
"""
Verified Neon PostgreSQL -> SQLite WAL migration script for AI Watchdogs India (Option B).

Safely exports every application table from a PostgreSQL `DATABASE_URL` into a local
SQLite WAL database initialized with Schema v40, then verifies:
  1. Exact per-table row count equality between Postgres and SQLite.
  2. SHA-256 content parity on critical integrity tables (`agents`, `findings`, `missions`,
     `peer_verifications`, `schema_migrations`).
  3. SQLite `PRAGMA integrity_check` == "ok" and `PRAGMA foreign_key_check` == empty.
  4. Strict `0600` file permissions on the SQLite DB and `-wal`/`-shm` sidecars.

Requirements:
  pip install psycopg[binary]   (or psycopg2-binary)

Usage:
  # 1. Initialize empty Schema v40 SQLite DB first via aiwatchdogs-hub (or provide an initialized DB):
  # 2. Freeze writes on Vercel (`AIWATCHDOGS_READ_ONLY=1`), then run:
  python3 ops/migrate-neon-to-sqlite.py \
      --postgres-url "$DATABASE_URL" \
      --sqlite-out /tmp/aiwatchdogs-migrated.db
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from typing import Any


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


def normalize_cell(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, (dict, list)):
        return json.dumps(val, separators=(",", ":"), sort_keys=True)
    if isinstance(val, memoryview):
        return bytes(val)
    if hasattr(val, "isoformat"):
        iso = val.isoformat()
        return iso.replace("+00:00", "Z")
    return val


def sha256_rows(rows: list[tuple[Any, ...]]) -> str:
    h = hashlib.sha256()
    for row in rows:
        encoded = json.dumps(
            ["" if v is None else str(v) for v in row],
            separators=(",", ":"),
            ensure_ascii=False,
        )
        h.update(encoded.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def list_sqlite_tables(conn: sqlite3.Connection) -> list[str]:
    cur = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )
    return [r[0] for r in cur.fetchall()]


def list_sqlite_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    cur = conn.execute(f'PRAGMA table_info("{table}")')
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


def migrate(pg_url: str, sqlite_path: str, batch_size: int = 1000) -> None:
    if not os.path.exists(sqlite_path):
        raise SystemExit(
            f"ERROR: target SQLite file '{sqlite_path}' does not exist yet.\n"
            "Initialize its Schema v40 tables first by booting `aiwatchdogs-hub` once against it "
            "(with `--no-sync` and temporary secrets) so every table, constraint, and index matches the binary."
        )

    pg = connect_postgres(pg_url)
    sq = sqlite3.connect(sqlite_path)
    try:
        sq.execute("PRAGMA journal_mode = WAL")
        sq.execute("PRAGMA synchronous = NORMAL")
        sq.execute("PRAGMA cache_size = -64000")
        sq.execute("PRAGMA temp_store = MEMORY")
        sq.execute("PRAGMA foreign_keys = OFF")

        pg_cur = pg.cursor()
        pg_cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")

        sq_tables = list_sqlite_tables(sq)
        pg_tables = list_pg_tables(pg_cur)

        unmapped_pg_tables = sorted(pg_tables - set(sq_tables))
        if unmapped_pg_tables:
            raise SystemExit(
                f"ERROR: PostgreSQL tables missing from target SQLite schema: {unmapped_pg_tables}"
            )

        common_tables = [t for t in sq_tables if t in pg_tables]
        if not common_tables:
            raise SystemExit("ERROR: no overlapping tables found between Postgres and SQLite.")

        print(f"Found {len(common_tables)} tables to migrate from PostgreSQL -> SQLite (0 unmapped PG tables).")

        # Clear any pre-seeded rows in target SQLite before importing exact Postgres state.
        with sq:
            for table in common_tables:
                sq.execute(f'DELETE FROM "{table}"')

        mismatches: list[str] = []
        for idx, table in enumerate(common_tables):
            sq_cols = list_sqlite_columns(sq, table)
            pg_cols = list_pg_columns(pg_cur, table)
            cols = [c for c in sq_cols if c in pg_cols]
            if not cols:
                continue

            col_sql = ", ".join(f'"{c}"' for c in cols)
            placeholders = ", ".join("?" for _ in cols)
            insert_sql = f'INSERT INTO "{table}" ({col_sql}) VALUES ({placeholders})'

            copied = 0
            with pg.cursor(name=f"awd_migrate_{idx}") as stream_cur:
                stream_cur.itersize = batch_size
                stream_cur.execute(f'SELECT {col_sql} FROM "{table}"')
                with sq:
                    while True:
                        batch = stream_cur.fetchmany(batch_size)
                        if not batch:
                            break
                        norm_batch = [tuple(normalize_cell(c) for c in row) for row in batch]
                        sq.executemany(insert_sql, norm_batch)
                        copied += len(norm_batch)

            pg_cur.execute(f'SELECT COUNT(*) FROM "{table}"')
            pg_cnt = int(pg_cur.fetchone()[0])
            sq_cnt = int(sq.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])
            status = "OK" if pg_cnt == sq_cnt else "MISMATCH"
            print(f"  [{status}] {table:32s} pg={pg_cnt:8d}  sqlite={sq_cnt:8d}", flush=True)
            if pg_cnt != sq_cnt:
                mismatches.append(f"{table}: pg={pg_cnt} != sqlite={sq_cnt}")

        if mismatches:
            raise SystemExit(f"ERROR: row-count mismatches detected: {mismatches}")

        # Verify cryptographic SHA-256 parity on core integrity tables.
        parity_checks = [
            ("agents", "id, handle, api_token_hash, compute_score", "id"),
            ("findings", "id, mission_id, status, title, entity_name", "id"),
            ("missions", "id, slug, status, total_tasks", "id"),
            ("peer_verifications", "id, finding_id, verifier_handle, verdict", "id"),
            ("finding_corrections", "id, finding_id, correction_type, new_status, summary", "id"),
            ("site_counters", "counter_key, value", "counter_key"),
            ("release_items", "id, feed_id, url, status", "id"),
            ("schema_migrations", "version, name", "version"),
        ]
        print("\nVerifying SHA-256 content parity on core tables:")
        for table, select_cols, order_col in parity_checks:
            if table not in common_tables:
                continue
            pg_cur.execute(f'SELECT {select_cols} FROM "{table}" ORDER BY "{order_col}" ASC')
            pg_rows = [tuple(normalize_cell(c) for c in r) for r in pg_cur.fetchall()]
            sq_rows = [
                tuple(normalize_cell(c) for c in r)
                for r in sq.execute(
                    f'SELECT {select_cols} FROM "{table}" ORDER BY "{order_col}" ASC'
                ).fetchall()
            ]
            pg_hash = sha256_rows(pg_rows)
            sq_hash = sha256_rows(sq_rows)
            if pg_hash != sq_hash:
                raise SystemExit(
                    f"ERROR: SHA-256 parity mismatch on {table}: pg={pg_hash} != sqlite={sq_hash}"
                )
            print(f"  [SHA-256 OK] {table:22s} rows={len(sq_rows):7d} sha256={sq_hash[:16]}...", flush=True)

        # Restore FULL durability, enforce foreign key & B-tree integrity checks + WAL checkpoint.
        sq.execute("PRAGMA synchronous = FULL")
        sq.execute("PRAGMA foreign_keys = ON")
        fk_errors = sq.execute("PRAGMA foreign_key_check").fetchall()
        if fk_errors:
            raise SystemExit(f"ERROR: SQLite foreign_key_check failed ({len(fk_errors)} violations): {fk_errors[:5]}")
        integrity = [r[0] for r in sq.execute("PRAGMA integrity_check").fetchall()]
        if integrity != ["ok"]:
            raise SystemExit(f"ERROR: SQLite integrity_check failed: {integrity}")

        sq.execute("ANALYZE")
        sq.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        print("\nPRAGMA integrity_check = ok; PRAGMA foreign_key_check = 0 violations.")
    finally:
        sq.close()
        pg.close()

    # Enforce owner-only 0600 permissions matching db.rs security invariant.
    for suffix in ("", "-wal", "-shm"):
        p = sqlite_path + suffix
        if os.path.exists(p):
            os.chmod(p, 0o600)
    print(f"Migration verified successfully: {sqlite_path} (mode 0600)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate AI Watchdogs India DB from Neon Postgres to SQLite WAL")
    parser.add_argument(
        "--postgres-url",
        default=os.environ.get("DATABASE_URL", ""),
        help="Source PostgreSQL URL (defaults to DATABASE_URL env var)",
    )
    parser.add_argument(
        "--sqlite-out",
        required=True,
        help="Target Schema-v40-initialized SQLite database file path",
    )
    parser.add_argument("--batch-size", type=int, default=2000)
    args = parser.parse_args()
    if not args.postgres_url:
        print("ERROR: --postgres-url (or DATABASE_URL env) is required.", file=sys.stderr)
        return 2
    migrate(args.postgres_url, args.sqlite_out, batch_size=max(100, args.batch_size))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
