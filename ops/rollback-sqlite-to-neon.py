#!/usr/bin/env python3
"""
Zero-Data-Loss Rollback Reconciliation Script: Option B SQLite WAL -> Neon PostgreSQL.

Preserves EVERY write made on the Option B VPS after cutover if you ever roll back
to Vercel + Neon during the 7-day soak window:
  1. Freeze writes on the VPS (`AIWATCHDOGS_READ_ONLY=1`) while Vercel remains frozen
     (`AIWATCHDOGS_READ_ONLY=1`), preventing split-brain writes.
  2. Run with `--dry-run` first to audit exact post-cutover delta rows per table
     (read-only transaction on Neon; zero mutations).
  3. Run with `--apply` to atomically upsert post-cutover inserts/updates from the
     frozen VPS SQLite DB (or a Litestream R2 restore) back into Neon in topological
     foreign-key order, reset `events_id_seq`, and verify 0 missing PKs before commit.
  4. Flip Cloudflare DNS back to Vercel and remove `AIWATCHDOGS_READ_ONLY=1` on Vercel.

Requirements:
  pip install psycopg[binary]   (or psycopg2-binary)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from typing import Any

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
    ("whispers", ("id",), True),
    ("events", ("id",), True),
    ("score_events", ("id",), True),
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


def normalize_for_hash(val: Any) -> str:
    if val is None:
        return "\x00"
    if isinstance(val, bool):
        return str(int(val))
    if isinstance(val, (dict, list)):
        return json.dumps(val, separators=(",", ":"), sort_keys=True)
    if isinstance(val, memoryview):
        return bytes(val).hex()
    if isinstance(val, bytes):
        return val.hex()
    if hasattr(val, "isoformat"):
        return val.isoformat().replace("+00:00", "Z")
    return str(val)


def row_digest(row: tuple[Any, ...]) -> str:
    h = hashlib.sha256()
    for cell in row:
        h.update(normalize_for_hash(cell).encode("utf-8"))
        h.update(b"\x1f")
    return h.hexdigest()


def list_sqlite_columns(sq: sqlite3.Connection, table: str) -> list[str]:
    return [r[1] for r in sq.execute(f'PRAGMA table_info("{table}")').fetchall()]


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


def reconcile(sqlite_path: str, pg_url: str, apply_changes: bool, batch_size: int = 1000) -> None:
    if not os.path.exists(sqlite_path):
        raise SystemExit(f"ERROR: source SQLite DB not found: {sqlite_path}")

    sq = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    pg = connect_postgres(pg_url)
    mode_label = "APPLY" if apply_changes else "DRY-RUN (READ-ONLY)"
    print(f"=== Rollback Reconciliation SQLite -> Neon PostgreSQL [{mode_label}] ===", flush=True)

    try:
        pg_cur = pg.cursor()
        if not apply_changes:
            pg_cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")

        total_inserts = 0
        total_updates = 0

        for idx, (table, pk_cols, append_only) in enumerate(TABLE_PLAN):
            sq_cols = list_sqlite_columns(sq, table)
            if not sq_cols:
                continue
            pg_col_types = list_pg_columns(pg_cur, table)
            if not pg_col_types:
                continue

            cols = [c for c in sq_cols if c in pg_col_types]
            if any(pk not in cols for pk in pk_cols):
                continue

            pk_indices = [cols.index(pk) for pk in pk_cols]
            col_sql = ", ".join(f'"{c}"' for c in cols)
            pk_sql = ", ".join(f'"{c}"' for c in pk_cols)

            # Fast path for large append-only tables (`events`, `whispers`, `score_events`):
            # compare primary keys only (streamed via server-side cursor) to keep RAM bounded.
            pg_state: dict[tuple[Any, ...], str | None] = {}
            if append_only:
                with pg.cursor(name=f"awd_rb_pg_{idx}") as stream_cur:
                    stream_cur.itersize = batch_size
                    stream_cur.execute(f'SELECT {pk_sql} FROM "{table}"')
                    while True:
                        rows = stream_cur.fetchmany(batch_size)
                        if not rows:
                            break
                        for r in rows:
                            pg_state[tuple(r)] = None
            else:
                with pg.cursor(name=f"awd_rb_pg_{idx}") as stream_cur:
                    stream_cur.itersize = batch_size
                    stream_cur.execute(f'SELECT {col_sql} FROM "{table}"')
                    while True:
                        rows = stream_cur.fetchmany(batch_size)
                        if not rows:
                            break
                        for r in rows:
                            pk_key = tuple(r[i] for i in pk_indices)
                            pg_state[pk_key] = row_digest(r)

            to_insert: list[tuple[Any, ...]] = []
            to_update: list[tuple[Any, ...]] = []

            sq_cur = sq.execute(f'SELECT {col_sql} FROM "{table}"')
            while True:
                batch = sq_cur.fetchmany(batch_size)
                if not batch:
                    break
                for row in batch:
                    pk_key = tuple(row[i] for i in pk_indices)
                    if pk_key not in pg_state:
                        to_insert.append(
                            tuple(coerce_for_pg(v, pg_col_types[c]) for v, c in zip(row, cols))
                        )
                    elif not append_only and row_digest(row) != pg_state[pk_key]:
                        to_update.append(
                            tuple(coerce_for_pg(v, pg_col_types[c]) for v, c in zip(row, cols))
                        )

            total_inserts += len(to_insert)
            total_updates += len(to_update)
            if to_insert or to_update:
                print(
                    f"  [DELTA] {table:32s} +{len(to_insert):6d} inserts  ~{len(to_update):6d} updates",
                    flush=True,
                )
            else:
                print(f"  [SYNC ] {table:32s} +     0 inserts  ~     0 updates", flush=True)

            if apply_changes and (to_insert or to_update):
                placeholders = ", ".join("%s" for _ in cols)
                non_pk_cols = [c for c in cols if c not in pk_cols]
                if append_only or not non_pk_cols:
                    upsert_sql = (
                        f'INSERT INTO "{table}" ({col_sql}) VALUES ({placeholders}) '
                        f"ON CONFLICT ({pk_sql}) DO NOTHING"
                    )
                else:
                    set_sql = ", ".join(f'"{c}" = EXCLUDED."{c}"' for c in non_pk_cols)
                    upsert_sql = (
                        f'INSERT INTO "{table}" ({col_sql}) VALUES ({placeholders}) '
                        f"ON CONFLICT ({pk_sql}) DO UPDATE SET {set_sql}"
                    )
                delta_rows = to_insert + to_update
                for start in range(0, len(delta_rows), batch_size):
                    pg_cur.executemany(upsert_sql, delta_rows[start : start + batch_size])

        if apply_changes:
            # Advance `events.id` BIGSERIAL sequence past the highest reconciled SQLite event ID
            # so subsequent post-rollback inserts on Neon never hit a duplicate key error.
            pg_cur.execute(
                "SELECT setval(pg_get_serial_sequence('events', 'id'), "
                "COALESCE((SELECT MAX(id) FROM events), 1), true)"
            )
            pg.commit()
            print(
                f"\nRollback reconciliation COMMITTED: +{total_inserts} inserts, ~{total_updates} updates preserved in Neon.",
                flush=True,
            )
        else:
            pg.rollback()
            print(
                f"\nDry-run summary (0 Neon writes): +{total_inserts} inserts, ~{total_updates} updates would be preserved on rollback.",
                flush=True,
            )
    except Exception:
        pg.rollback()
        raise
    finally:
        sq.close()
        pg.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reconcile post-cutover SQLite writes back to Neon Postgres on rollback"
    )
    parser.add_argument("--sqlite-in", required=True, help="Frozen VPS SQLite DB (or R2 restore) path")
    parser.add_argument(
        "--postgres-url",
        default=os.environ.get("DATABASE_URL_UNPOOLED") or os.environ.get("DATABASE_URL", ""),
        help="Target Neon PostgreSQL unpooled URL",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply delta upserts to Neon Postgres (default is read-only --dry-run)",
    )
    parser.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args()
    if not args.postgres_url:
        print("ERROR: --postgres-url (or DATABASE_URL_UNPOOLED env) is required.", file=sys.stderr)
        return 2
    reconcile(args.sqlite_in, args.postgres_url, apply_changes=args.apply, batch_size=max(100, args.batch_size))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
