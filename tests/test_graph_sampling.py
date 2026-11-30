"""The Observatory map samples findings from every live project, not just the newest batch."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aiwatchdogs.hub import desk as desk_module
from aiwatchdogs.hub.database import Database
from aiwatchdogs.hub.desk import DeskService
from aiwatchdogs.hub.sse import SSEBroker

_BASE = datetime(2026, 11, 1, tzinfo=UTC)


def _seed(db: Database) -> None:
    """Fifty fresh findings in P9, three older ones in P7, one in P1, and one in an archived project."""
    missions = [
        ("m-p9", "auditing-government-exams", "P9", "active"),
        ("m-p7", "only-one-bid", "P7", "active"),
        ("m-p1", "police-finances", "P1", "active"),
        ("m-old", "retired-project", "PX", "archived"),
    ]
    rows: list[tuple[str, str, str, str, str]] = []
    for i in range(50):
        rows.append((f"fnd-p9-{i:02d}", "m-p9", "auditing-government-exams", "verified", (_BASE + timedelta(days=20, minutes=i)).isoformat()))
    for i in range(3):
        rows.append((f"fnd-p7-{i}", "m-p7", "only-one-bid", "verified", (_BASE + timedelta(days=2, minutes=i)).isoformat()))
    rows.append(("fnd-p7-review", "m-p7", "only-one-bid", "peer_review", (_BASE + timedelta(days=25)).isoformat()))
    # An RTI-filed finding counts as verified, so it ranks ahead of the newer one in review.
    rows.append(("fnd-p7-rti", "m-p7", "only-one-bid", "rti_filed", _BASE.isoformat()))
    rows.append(("fnd-p1-0", "m-p1", "police-finances", "verified", (_BASE + timedelta(days=1)).isoformat()))
    rows.append(("fnd-old-0", "m-old", "retired-project", "verified", (_BASE + timedelta(days=30)).isoformat()))
    with db.transaction() as conn:
        for mid, slug, code, status in missions:
            conn.execute(
                """
                INSERT INTO missions (
                    id, slug, title, description, pillar, methodology_code, jurisdiction,
                    ministry_or_authority, status, priority, total_tasks, completed_tasks, created_at
                ) VALUES (?, ?, ?, 'Desc', 'audit', ?, 'Union', 'Ministry', ?, 1, 1, 1, ?)
                """,
                (mid, slug, f"Project {code}", code, status, _BASE.isoformat()),
            )
        for fid, mid, slug, status, when in rows:
            conn.execute(
                """
                INSERT INTO findings (
                    id, mission_id, mission_slug, pillar, title, summary, methodology_code,
                    entity_name, jurisdiction, fiscal_year, severity, rule_triggered, submitted_by,
                    status, created_at, verified_at
                ) VALUES (?, ?, ?, 'audit', ?, 'Summary', 'X', 'Entity', 'Union', '2025-26', 'medium',
                    'RULE', 'auditor-1', ?, ?, ?)
                """,
                (fid, mid, slug, f"Lead {fid}", status, when, when if status == "verified" else None),
            )


def _finding_ids_by_project(graph: dict) -> Counter:
    return Counter(n["meta"]["mission_slug"] for n in graph["nodes"] if n["type"] == "finding")


def test_graph_gives_every_live_project_a_place(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "graph.db")
    try:
        _seed(db)
        graph = DeskService(db=db, broker=SSEBroker(db=db)).get_graph()
        per_project = _finding_ids_by_project(graph)
        assert per_project == {
            "auditing-government-exams": desk_module._GRAPH_FINDINGS_PER_PROJECT,
            "only-one-bid": 5,  # three verified and one RTI-filed, then the one in review
            "police-finances": 1,
        }
        # Archived projects stay off the live map even with the newest finding.
        assert "retired-project" not in per_project
        # Within a project, verified findings come before ones in review.
        p7 = [n["id"] for n in graph["nodes"] if n["type"] == "finding" and n["meta"]["mission_slug"] == "only-one-bid"]
        assert p7[-1] == "finding:fnd-p7-review"
        # The busiest project shows its newest findings.
        p9 = {n["id"] for n in graph["nodes"] if n["type"] == "finding" and n["meta"]["mission_slug"] == "auditing-government-exams"}
        assert p9 == {f"finding:fnd-p9-{i:02d}" for i in range(49, 49 - desk_module._GRAPH_FINDINGS_PER_PROJECT, -1)}
    finally:
        db.close()


def test_graph_respects_the_overall_cap(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(desk_module, "_GRAPH_FINDINGS_LIMIT", 5)
    db = Database(db_path=tmp_path / "graph_cap.db")
    try:
        _seed(db)
        per_project = _finding_ids_by_project(DeskService(db=db, broker=SSEBroker(db=db)).get_graph())
        assert sum(per_project.values()) == 5
        # The cap is filled in turns, so every project still gets its newest finding.
        assert set(per_project) == {"auditing-government-exams", "only-one-bid", "police-finances"}
    finally:
        db.close()
