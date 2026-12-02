#!/usr/bin/env python3
"""Reconcile historical peer-verification votes cast by stale CLIs lacking an engine.

Identifies `peer_verifications` rows whose `notes` match `Unknown methodology_code` (or
equivalent missing-engine signatures, as documented in Issues #56, #57, and #69), previews
all affected votes, findings, and contributor points in `--dry-run` mode (the default,
opened strictly read-only without migrations or DB creation), and — when invoked with
`--apply --i-understand` and `AIWATCHDOGS_ALLOW_DESTRUCTIVE=1` — removes the invalid votes,
deducts actual `score_events` point awards keyed by `agents.id`, recomputes finding
consensus using canonical `evaluate_pairwise_quorum` (applying server-confirmed PII/legal
gating and protecting editorially settled findings), and re-queues missing peer-verification
slots where needed.

Usage:
    uv run python scripts/reconcile_unsupported_votes.py --db ./data/hub.db --dry-run
    AIWATCHDOGS_ALLOW_DESTRUCTIVE=1 uv run python scripts/reconcile_unsupported_votes.py \
        --db ./data/hub.db --apply --i-understand
    uv run python scripts/reconcile_unsupported_votes.py --postgres-url "$DATABASE_URL" --dry-run
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aiwatchdogs.hub.database import Database, dumps_json, loads_json, validate_postgres_url
from aiwatchdogs.hub.desk import DeskService
from aiwatchdogs.hub.quorum import (
    DEFAULT_REQUIRED_QUORUM,
    evaluate_pairwise_quorum,
    is_unsupported_engine_vote,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFY_POINTS_PER_VOTE = 15
AUTHOR_VERIFIED_BONUS_POINTS = 20
VERIFIED_FINDING_STATUSES: frozenset[str] = frozenset({"verified", "rti_filed"})
SETTLED_FINDING_STATUSES: frozenset[str] = frozenset(
    {"retracted", "retracted_false_positive", "under_review", "quarantined", "cleared", "resolved_explained"}
)
SETTLED_EDITORIAL_STATUSES: frozenset[str] = frozenset({"restored", "retracted", "quarantined"})


def _require_github_verified_quorum() -> bool:
    """Mirror DeskService's AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM toggle."""
    return os.environ.get("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _row_get(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def _is_known_production_db_path(db_path: Path) -> bool:
    """Return True if *db_path* resolves to a known production or default live DB mount."""
    resolved = db_path.expanduser().resolve()
    prod_roots = [Path("/app/data").resolve()]
    for root in prod_roots:
        if resolved == root or root in resolved.parents:
            return True
    known_files = [
        (REPO_ROOT / "data" / "aiwatchdogs.db").resolve(),
        (Path.home() / ".local" / "share" / "aiwatchdogs" / "aiwatchdogs.db").resolve(),
    ]
    env_db = (os.environ.get("AIWATCHDOGS_DB_PATH") or "").strip()
    if env_db:
        known_files.append(Path(env_db).expanduser().resolve())
    return any(resolved == target for target in known_files)


def _is_editorially_settled(old_status: str, old_editorial: str) -> bool:
    """Return True if the finding's terminal/editorial status must not be reopened or overwritten."""
    if old_status in SETTLED_FINDING_STATUSES:
        return True
    if old_editorial in SETTLED_EDITORIAL_STATUSES:
        return True
    if old_editorial == "corrected" and old_status in (VERIFIED_FINDING_STATUSES | SETTLED_FINDING_STATUSES):
        return True
    return False


def reconcile_unsupported_votes(
    db: Database,
    *,
    apply: bool = False,
    handle_filter: str | None = None,
    finding_id_filter: str | None = None,
    require_github_verified: bool | None = None,
) -> dict[str, Any]:
    """Scan and optionally repair unsupported-engine peer-verification votes."""
    clean_handle = (handle_filter or "").strip().lstrip("@").lower() or None
    clean_fid = (finding_id_filter or "").strip() or None
    req_gh = _require_github_verified_quorum() if require_github_verified is None else bool(require_github_verified)

    ctx_mgr = db.transaction() if apply else db.read()
    with ctx_mgr as conn:
        clauses = ["1=1"]
        params: list[Any] = []
        if clean_handle:
            clauses.append(
                "(LOWER(TRIM(COALESCE(pv.contributor_id, ''))) = ? OR LOWER(TRIM(COALESCE(pv.verifier_handle, ''))) = ?)"
            )
            params.extend([clean_handle, clean_handle])
        if clean_fid:
            clauses.append("pv.finding_id = ?")
            params.append(clean_fid)

        rows = conn.execute(
            f"""
            SELECT pv.id, pv.finding_id, pv.verifier_node_id, pv.contributor_id, pv.verifier_handle,
                   pv.verdict, pv.checks_json, pv.reproduced_metrics_json, pv.notes, pv.created_at
            FROM peer_verifications pv
            WHERE {' AND '.join(clauses)}
            ORDER BY pv.created_at ASC, pv.id ASC
            """,
            params,
        ).fetchall()

        bad_votes: list[dict[str, Any]] = []
        bad_ids: set[str] = set()
        affected_findings: set[str] = set()
        bad_votes_by_finding: dict[str, int] = defaultdict(int)
        points_by_handle: dict[str, int] = defaultdict(int)
        votes_by_handle: dict[str, int] = defaultdict(int)
        points_by_agent_id: dict[str, int] = defaultdict(int)
        votes_by_agent_id: dict[str, int] = defaultdict(int)
        points_by_handle_fallback: dict[str, int] = defaultdict(int)
        votes_by_handle_fallback: dict[str, int] = defaultdict(int)

        for r in rows:
            if not is_unsupported_engine_vote(r):
                continue
            vid = str(r["id"])
            fid = str(r["finding_id"])
            hdl = str(r["contributor_id"] or r["verifier_handle"] or "").strip().lower()
            bad_ids.add(vid)
            affected_findings.add(fid)
            bad_votes_by_finding[fid] += 1
            bad_votes.append(
                {
                    "vote_id": vid,
                    "finding_id": fid,
                    "handle": hdl,
                    "verdict": str(r["verdict"] or ""),
                    "notes": str(r["notes"] or "")[:240],
                    "created_at": str(r["created_at"] or ""),
                }
            )

        finding_transitions: list[dict[str, Any]] = []
        affected_missions: set[str] = set()
        affected_authors: set[tuple[str | None, str]] = set()
        requeued_tasks = 0
        deleted_votes_count = 0
        skipped_quarantined_votes_count = 0
        now = _utc_now_iso()

        for fid in sorted(affected_findings):
            frow = conn.execute(
                """
                SELECT f.id, f.mission_id, f.mission_slug, f.methodology_code, f.title,
                       f.summary, f.editorial_interpretation, f.entity_name, f.jurisdiction,
                       f.suggested_authority, f.rule_triggered, f.benign_explanations_json,
                       f.anomaly_metrics_json, f.citations_json, f.source_locator_json, f.agent_trace_json,
                       f.status, f.editorial_status, f.quarantined, f.required_quorum, f.verified_at,
                       f.submitted_by, f.submitted_by_agent_id,
                       f.submitted_coding_agent, f.submitted_coding_agent_model,
                       fa.github_verified AS author_gh_verified,
                       fa.github_user_id AS author_gh_uid,
                       fa.registered_ip_hash AS author_ip_hash
                FROM findings f
                LEFT JOIN agents fa
                  ON fa.id = f.submitted_by_agent_id
                  OR (f.submitted_by_agent_id IS NULL AND LOWER(TRIM(fa.handle)) = LOWER(TRIM(f.submitted_by)))
                WHERE f.id = ?
                """,
                (fid,),
            ).fetchone()
            if frow is None:
                continue

            old_status = str(frow["status"] or "")
            old_editorial = str(_row_get(frow, "editorial_status", "none") or "none")
            old_quarantined = int(_row_get(frow, "quarantined", 0) or 0)
            if bool(old_quarantined) or old_status == "quarantined":
                skipped_quarantined_votes_count += bad_votes_by_finding.get(fid, 0)
                finding_transitions.append(
                    {"finding_id": fid, "old_status": old_status, "new_status": old_status, "skipped": "quarantined"}
                )
                continue

            all_votes = conn.execute(
                """
                SELECT pv.id, pv.verifier_node_id, pv.contributor_id, pv.verifier_handle, pv.verdict, pv.checks_json,
                       pv.reproduced_metrics_json, pv.confidence, pv.coding_agent, pv.coding_agent_model,
                       pv.notes, pv.created_at,
                       pva.github_verified, pva.github_user_id, pva.registered_ip_hash
                FROM peer_verifications pv
                LEFT JOIN agents pva ON pva.id = pv.verifier_node_id
                WHERE pv.finding_id = ?
                ORDER BY pv.created_at ASC, pv.id ASC
                """,
                (fid,),
            ).fetchall()

            removed_votes = [v for v in all_votes if str(v["id"]) in bad_ids]
            surviving = [v for v in all_votes if str(v["id"]) not in bad_ids]
            if not removed_votes:
                continue

            removed_for_f = [str(v["id"]) for v in removed_votes]
            ph = ",".join("?" for _ in removed_for_f)
            # Compute exact score deductions from actual score_events rows (keyed by agent_id),
            # never hardcoding 15 * count or matching solely by handle.
            se_rows = conn.execute(
                f"""
                SELECT se.id, se.agent_id, se.agent_handle, se.points, se.ref_id
                FROM score_events se
                WHERE se.event_type = 'peer_verification' AND se.ref_id IN ({ph})
                """,
                tuple(removed_for_f),
            ).fetchall()
            vote_by_id = {str(v["id"]): v for v in removed_votes}
            for se in se_rows:
                pts = int(_row_get(se, "points", 0) or 0)
                if pts <= 0:
                    continue
                ref_vote = vote_by_id.get(str(_row_get(se, "ref_id", "") or ""))
                aid = str(
                    _row_get(se, "agent_id", "")
                    or _row_get(ref_vote, "verifier_node_id", "")
                    or ""
                ).strip()
                shdl = str(
                    _row_get(se, "agent_handle", "")
                    or _row_get(ref_vote, "contributor_id", "")
                    or _row_get(ref_vote, "verifier_handle", "")
                    or ""
                ).strip().lower()
                if aid:
                    points_by_agent_id[aid] += pts
                elif shdl:
                    points_by_handle_fallback[shdl] += pts
                if shdl:
                    points_by_handle[shdl] += pts

            for v in removed_votes:
                vhdl = str(v["contributor_id"] or v["verifier_handle"] or "").strip().lower()
                vaid = str(_row_get(v, "verifier_node_id", "") or "").strip()
                if vaid:
                    votes_by_agent_id[vaid] += 1
                elif vhdl:
                    votes_by_handle_fallback[vhdl] += 1
                if vhdl:
                    votes_by_handle[vhdl] += 1
            deleted_votes_count += len(removed_votes)

            required = max(1, int(_row_get(frow, "required_quorum", DEFAULT_REQUIRED_QUORUM) or DEFAULT_REQUIRED_QUORUM))

            qres = evaluate_pairwise_quorum(
                author_handle=frow["submitted_by"],
                author_harness=_row_get(frow, "submitted_coding_agent", ""),
                author_model=_row_get(frow, "submitted_coding_agent_model", ""),
                votes=surviving,
                loads_json_fn=loads_json,
                author_github_verified=bool(int(_row_get(frow, "author_gh_verified", 0) or 0)),
                author_github_user_id=_row_get(frow, "author_gh_uid", ""),
                author_ip_hash=_row_get(frow, "author_ip_hash", ""),
                require_github_verified=req_gh,
            )

            qc = int(qres["qualified_confirms"])
            dc = int(qres["dispute_count"])
            cons = float(qres["consensus"])
            settled = _is_editorially_settled(old_status, old_editorial)

            if settled:
                new_status = old_status
                new_editorial = old_editorial
                new_quarantined = old_quarantined
            else:
                server_confirmed_pii_legal = False
                if qres["has_pii_or_legal_flag"]:
                    server_confirmed_pii_legal, _ = DeskService._server_confirms_pii_or_legal_violation(frow)

                if qres["has_pii_or_legal_flag"] and server_confirmed_pii_legal:
                    new_status = "quarantined"
                    new_editorial = "quarantined"
                    new_quarantined = 1
                else:
                    new_editorial = (
                        "under_review"
                        if (qres["has_pii_or_legal_flag"] and old_editorial == "none")
                        else old_editorial
                    )
                    new_quarantined = old_quarantined
                    if qc >= required and cons >= 0.75 and (dc == 0 or qc >= max(3, required)):
                        new_status = "rti_filed" if old_status == "rti_filed" else "verified"
                    elif dc >= 2 and cons < 0.5:
                        new_status = "retracted_false_positive" if qres["all_fp"] else "disputed"
                    else:
                        new_status = "peer_review"

            was_verified = old_status in VERIFIED_FINDING_STATUSES and not bool(old_quarantined)
            is_verified = new_status in VERIFIED_FINDING_STATUSES and not bool(new_quarantined)

            open_pv_row = conn.execute(
                "SELECT COUNT(*) AS c FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' AND status IN ('queued', 'claimed')",
                (fid,),
            ).fetchone()
            open_pv = int(open_pv_row["c"] or 0) if open_pv_row else 0
            needed_slots = max(0, (required - qc) - open_pv) if (not settled and new_status == "peer_review") else 0

            finding_transitions.append(
                {
                    "finding_id": fid,
                    "old_status": old_status,
                    "new_status": new_status,
                    "editorial_status": new_editorial,
                    "settled_protected": settled,
                    "surviving_confirms": qc,
                    "surviving_disputes": dc,
                    "consensus": cons,
                    "requeue_slots": needed_slots,
                }
            )

            if apply:
                if removed_for_f:
                    conn.execute(f"DELETE FROM peer_verifications WHERE id IN ({ph})", tuple(removed_for_f))
                    conn.execute(
                        f"DELETE FROM score_events WHERE event_type = 'peer_verification' AND ref_id IN ({ph})",
                        tuple(removed_for_f),
                    )
                new_verified_at = (
                    now
                    if (is_verified and not frow["verified_at"])
                    else (frow["verified_at"] if is_verified else None)
                )
                conn.execute(
                    """
                    UPDATE findings
                    SET confirm_count = ?, dispute_count = ?, verification_score = ?,
                        status = ?, editorial_status = ?, quarantined = ?, verified_at = ?
                    WHERE id = ?
                    """,
                    (qc, dc, cons, new_status, new_editorial, new_quarantined, new_verified_at, fid),
                )
                if was_verified != is_verified:
                    if frow["mission_id"]:
                        affected_missions.add(str(frow["mission_id"]))
                    author_id = frow["submitted_by_agent_id"]
                    author_handle = str(frow["submitted_by"] or "").strip()
                    affected_authors.add((str(author_id) if author_id else None, author_handle))

                    if was_verified and not is_verified:
                        bonus_rows = conn.execute(
                            """
                            SELECT agent_id, agent_handle, points FROM score_events
                            WHERE event_type = 'finding_verified_author_bonus' AND ref_id = ?
                            """,
                            (fid,),
                        ).fetchall()
                        if bonus_rows:
                            conn.execute(
                                "DELETE FROM score_events WHERE event_type = 'finding_verified_author_bonus' AND ref_id = ?",
                                (fid,),
                            )
                            for br in bonus_rows:
                                b_pts = int(br["points"] or 0)
                                if b_pts > 0:
                                    if br["agent_id"]:
                                        conn.execute(
                                            """
                                            UPDATE agents
                                            SET compute_score = CASE WHEN compute_score >= ? THEN compute_score - ? ELSE 0 END
                                            WHERE id = ?
                                            """,
                                            (b_pts, b_pts, br["agent_id"]),
                                        )
                                    elif br["agent_handle"]:
                                        conn.execute(
                                            """
                                            UPDATE agents
                                            SET compute_score = CASE WHEN compute_score >= ? THEN compute_score - ? ELSE 0 END
                                            WHERE LOWER(TRIM(handle)) = LOWER(TRIM(?))
                                            """,
                                            (b_pts, b_pts, br["agent_handle"]),
                                        )
                    elif not was_verified and is_verified and author_handle:
                        se_id = f"se-{secrets.token_hex(6)}"
                        cur = conn.execute(
                            """
                            INSERT INTO score_events (id, agent_id, agent_handle, event_type, points, ref_id, created_at)
                            VALUES (?, ?, ?, 'finding_verified_author_bonus', ?, ?, ?)
                            ON CONFLICT(agent_handle, event_type, ref_id) WHERE ref_id IS NOT NULL DO NOTHING
                            """,
                            (se_id, author_id, author_handle, AUTHOR_VERIFIED_BONUS_POINTS, fid, now),
                        )
                        if cur.rowcount == 1:
                            if author_id:
                                conn.execute(
                                    "UPDATE agents SET compute_score = compute_score + ? WHERE id = ?",
                                    (AUTHOR_VERIFIED_BONUS_POINTS, author_id),
                                )
                            else:
                                conn.execute(
                                    "UPDATE agents SET compute_score = compute_score + ? WHERE LOWER(TRIM(handle)) = LOWER(TRIM(?))",
                                    (AUTHOR_VERIFIED_BONUS_POINTS, author_handle),
                                )

                if needed_slots > 0:
                    sample_pv = conn.execute(
                        "SELECT payload_json, dataset_key, financial_quantity_type FROM tasks WHERE target_finding_id = ? AND task_type = 'peer_verify' ORDER BY created_at DESC LIMIT 1",
                        (fid,),
                    ).fetchone()
                    pv_payload_str = (
                        str(sample_pv["payload_json"])
                        if sample_pv is not None and sample_pv["payload_json"]
                        else dumps_json({"finding_id": fid, "methodology_code": frow["methodology_code"]})
                    )
                    sample_dkey = str(_row_get(sample_pv, "dataset_key", "") or "")
                    sample_fqt = str(_row_get(sample_pv, "financial_quantity_type", "") or "")
                    excluded_handles = sorted(qres["voter_handles"])
                    for slot in range(needed_slots):
                        tid = f"tsk-reconcile-{fid}-{secrets.token_hex(4)}"
                        conn.execute(
                            """
                            INSERT INTO tasks (
                                id, mission_id, mission_slug, methodology_code, task_type,
                                title, instructions, payload_json, target_finding_id,
                                excluded_handles_json, status, dataset_key, financial_quantity_type,
                                created_at, updated_at
                            ) VALUES (?, ?, ?, ?, 'peer_verify', ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                            """,
                            (
                                tid,
                                frow["mission_id"],
                                frow["mission_slug"],
                                frow["methodology_code"],
                                f"Peer Verify (reconciled {slot + 1}/{needed_slots}): {str(frow['title'] or '')[:84]}",
                                "Re-queued after voiding unsupported-engine peer verification vote.",
                                pv_payload_str,
                                fid,
                                dumps_json(excluded_handles),
                                sample_dkey,
                                sample_fqt,
                                now,
                                now,
                            ),
                        )
                        requeued_tasks += 1

        if apply:
            for aid in sorted(set(votes_by_agent_id) | set(points_by_agent_id)):
                vcount = int(votes_by_agent_id.get(aid, 0))
                pts = int(points_by_agent_id.get(aid, 0))
                conn.execute(
                    """
                    UPDATE agents
                    SET compute_score = CASE WHEN compute_score >= ? THEN compute_score - ? ELSE 0 END,
                        verifications_done = CASE WHEN verifications_done >= ? THEN verifications_done - ? ELSE 0 END,
                        tasks_completed = CASE WHEN tasks_completed >= ? THEN tasks_completed - ? ELSE 0 END
                    WHERE id = ?
                    """,
                    (pts, pts, vcount, vcount, vcount, vcount, aid),
                )
            for hdl in sorted(set(votes_by_handle_fallback) | set(points_by_handle_fallback)):
                vcount = int(votes_by_handle_fallback.get(hdl, 0))
                pts = int(points_by_handle_fallback.get(hdl, 0))
                conn.execute(
                    """
                    UPDATE agents
                    SET compute_score = CASE WHEN compute_score >= ? THEN compute_score - ? ELSE 0 END,
                        verifications_done = CASE WHEN verifications_done >= ? THEN verifications_done - ? ELSE 0 END,
                        tasks_completed = CASE WHEN tasks_completed >= ? THEN tasks_completed - ? ELSE 0 END
                    WHERE LOWER(TRIM(handle)) = ?
                    """,
                    (pts, pts, vcount, vcount, vcount, vcount, hdl),
                )
            for mid in sorted(affected_missions):
                cnt_row = conn.execute(
                    """
                    SELECT COUNT(*) AS c FROM findings
                    WHERE mission_id = ? AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0
                    """,
                    (mid,),
                ).fetchone()
                conn.execute(
                    "UPDATE missions SET verified_findings_count = ? WHERE id = ?",
                    (int(cnt_row["c"] or 0) if cnt_row else 0, mid),
                )
            for author_id, author_handle in affected_authors:
                if author_id:
                    acnt = conn.execute(
                        """
                        SELECT COUNT(*) AS c FROM findings
                        WHERE (submitted_by_agent_id = ? OR (submitted_by_agent_id IS NULL AND LOWER(TRIM(submitted_by)) = LOWER(TRIM(?))))
                          AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0
                        """,
                        (author_id, author_handle),
                    ).fetchone()
                    conn.execute(
                        "UPDATE agents SET findings_verified = ? WHERE id = ?",
                        (int(acnt["c"] or 0) if acnt else 0, author_id),
                    )
                elif author_handle:
                    acnt = conn.execute(
                        """
                        SELECT COUNT(*) AS c FROM findings
                        WHERE LOWER(TRIM(submitted_by)) = LOWER(TRIM(?))
                          AND status IN ('verified', 'rti_filed') AND COALESCE(quarantined, 0) = 0
                        """,
                        (author_handle,),
                    ).fetchone()
                    conn.execute(
                        "UPDATE agents SET findings_verified = ? WHERE LOWER(TRIM(handle)) = LOWER(TRIM(?))",
                        (int(acnt["c"] or 0) if acnt else 0, author_handle),
                    )

    return {
        "mode": "apply" if apply else "dry_run",
        "bad_votes_count": len(bad_votes),
        "deleted_votes_count": deleted_votes_count,
        "skipped_quarantined_votes_count": skipped_quarantined_votes_count,
        "require_github_verified": req_gh,
        "affected_findings_count": len(affected_findings),
        "requeued_peer_verify_tasks": requeued_tasks,
        "points_adjustment_by_handle": dict(sorted(points_by_handle.items())),
        "points_adjustment_by_agent_id": dict(sorted(points_by_agent_id.items())),
        "votes_removed_by_handle": dict(sorted(votes_by_handle.items())),
        "finding_transitions": finding_transitions,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reconcile unsupported-engine peer-verification votes.")
    parser.add_argument("--db", type=Path, default=None, help="Path to SQLite hub DB.")
    parser.add_argument("--postgres-url", type=str, default=None, help="PostgreSQL connection URL.")
    parser.add_argument("--handle", type=str, default=None, help="Optional single contributor handle filter.")
    parser.add_argument("--finding-id", type=str, default=None, help="Optional single finding ID filter.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Preview reconciliation read-only (default).")
    mode.add_argument("--apply", action="store_true", help="Apply reconciliation (requires --i-understand and AIWATCHDOGS_ALLOW_DESTRUCTIVE=1).")
    parser.add_argument(
        "--i-understand",
        action="store_true",
        help="Required confirmation flag for --apply acknowledging destructive DB edits.",
    )
    parser.add_argument(
        "--allow-production-path",
        action="store_true",
        help="Explicitly allow --apply against a known production/default SQLite path.",
    )
    args = parser.parse_args(argv)

    if not args.db and not args.postgres_url:
        parser.error("Provide --db <sqlite_path> or --postgres-url <url>.")
    if args.db and args.postgres_url:
        parser.error("Specify only one of --db or --postgres-url, not both.")

    pg_url: str | None = None
    if args.postgres_url is not None:
        try:
            pg_url = validate_postgres_url(args.postgres_url)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if args.apply:
        if not args.i_understand or os.environ.get("AIWATCHDOGS_ALLOW_DESTRUCTIVE", "").strip() != "1":
            print(
                "ERROR: --apply is destructive and requires BOTH --i-understand and AIWATCHDOGS_ALLOW_DESTRUCTIVE=1.",
                file=sys.stderr,
            )
            return 2
        if args.db is not None and _is_known_production_db_path(args.db) and not args.allow_production_path:
            print(
                f"ERROR: Refusing to --apply against known production DB path {args.db} without --allow-production-path.",
                file=sys.stderr,
            )
            return 2

    if not args.apply:
        try:
            db = Database(
                db_path=args.db,
                database_url=pg_url,
                read_only=True,
                migrate=False,
                create_if_missing=False,
            )
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        try:
            report = reconcile_unsupported_votes(
                db,
                apply=False,
                handle_filter=args.handle,
                finding_id_filter=args.finding_id,
            )
        finally:
            db.close()
    else:
        if args.db is not None and not args.db.exists():
            print(f"ERROR: SQLite database does not exist: {args.db}", file=sys.stderr)
            return 2
        db = Database(db_path=args.db, database_url=pg_url, migrate=False, create_if_missing=False)
        try:
            preview = reconcile_unsupported_votes(
                db,
                apply=False,
                handle_filter=args.handle,
                finding_id_filter=args.finding_id,
            )
            print(
                f"Applying reconciliation: bad_votes={preview['bad_votes_count']}, "
                f"votes_to_delete={preview['deleted_votes_count']}, "
                f"skipped_quarantined={preview['skipped_quarantined_votes_count']}, "
                f"affected_findings={preview['affected_findings_count']}, "
                f"requeue_slots={preview['requeued_peer_verify_tasks']}",
                file=sys.stderr,
            )
            report = reconcile_unsupported_votes(
                db,
                apply=True,
                handle_filter=args.handle,
                finding_id_filter=args.finding_id,
            )
        finally:
            db.close()

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
