"""The unfiltered findings list takes turns between projects, so one big recent batch cannot fill a page."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from aiwatchdogs.hub.app import create_app
from aiwatchdogs.hub.database import Database
from aiwatchdogs.hub.desk import DeskService
from aiwatchdogs.hub.sse import SSEBroker

_BASE = datetime(2026, 11, 1, tzinfo=UTC)


def _seed(db: Database) -> None:
    """Ten fresh exam findings (P9), two older police ones (P1), one older budget one (UB1)."""
    rows: list[tuple[str, str, str, str]] = []
    for i in range(10):
        rows.append((f"fnd-p9-{i:02d}", "P9", "verified", (_BASE + timedelta(days=20, hours=i)).isoformat()))
    rows.append(("fnd-p1-a", "P1", "verified", (_BASE + timedelta(days=2)).isoformat()))
    rows.append(("fnd-p1-b", "P1", "verified", (_BASE + timedelta(days=1)).isoformat()))
    rows.append(("fnd-ub1-a", "UB1", "verified", (_BASE + timedelta(days=3)).isoformat()))
    rows.append(("fnd-p1-review", "P1", "peer_review", (_BASE + timedelta(days=30)).isoformat()))
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO missions (
                id, slug, title, description, pillar, methodology_code, jurisdiction,
                ministry_or_authority, status, priority, total_tasks, completed_tasks, created_at
            ) VALUES ('m-1', 'm-1', 'Mixed', 'Desc', 'budget', 'P1', 'Union', 'MoF', 'active', 1, 1, 1, ?)
            """,
            (_BASE.isoformat(),),
        )
        for fid, code, status, when in rows:
            conn.execute(
                """
                INSERT INTO findings (
                    id, mission_id, mission_slug, pillar, title, summary, methodology_code,
                    entity_name, jurisdiction, fiscal_year, severity, rule_triggered, submitted_by, status,
                    created_at, verified_at
                ) VALUES (?, 'm-1', 'm-1', 'budget', ?, 'Summary', ?, 'Entity', 'Union', '2025-26', 'medium',
                    'RULE', 'auditor-1', ?, ?, ?)
                """,
                (fid, f"Lead {fid}", code, status, when, when if status == "verified" else None),
            )


def exercise_findings_mix(db: Database) -> None:
    """Seed ``db`` and check the mixed order; the PostgreSQL integration tests reuse this."""
    _seed(db)
    desk = DeskService(db=db, broker=SSEBroker(db=db))

    plain = [f["id"] for f in desk.list_findings(limit=5)["findings"]]
    assert all(fid.startswith("fnd-p9-") for fid in plain)

    mixed = desk.list_findings(limit=100, mix="projects")
    ids = [f["id"] for f in mixed["findings"]]
    # Round 1: each project's newest, most recently active project first; round 2 the same; then P9's rest.
    assert ids[:5] == ["fnd-p9-09", "fnd-ub1-a", "fnd-p1-a", "fnd-p9-08", "fnd-p1-b"]
    assert ids[5:13] == [f"fnd-p9-{i:02d}" for i in range(7, -1, -1)]
    # Status still comes first: the peer-review lead stays after every verified one.
    assert ids[-1] == "fnd-p1-review"
    assert mixed["total"] == 14 and len(ids) == 14

    # Pages are slices of the same mixed order.
    page2 = [f["id"] for f in desk.list_findings(limit=3, offset=3, mix="projects")["findings"]]
    assert page2 == ids[3:6]

    # Picking one project ignores the mix and keeps date order.
    only_p1 = [f["id"] for f in desk.list_findings(methodology="P1", mix="projects")["findings"]]
    assert only_p1 == ["fnd-p1-a", "fnd-p1-b", "fnd-p1-review"]


def test_mix_projects_interleaves_each_status_round_robin(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "mix.db")
    try:
        exercise_findings_mix(db)
    finally:
        db.close()


def test_findings_api_accepts_mix_and_rejects_unknown_values(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "hub.db", seed=True)
    with TestClient(app) as client:
        assert client.get("/api/findings?mix=projects").status_code == 200
        assert client.get("/api/findings?mix=bogus").status_code == 422
