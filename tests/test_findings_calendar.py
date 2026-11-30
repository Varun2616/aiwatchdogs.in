"""Findings calendar: per-day counts (India Standard Time) and the ?date= filter on /api/findings."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from aiwatchdogs.hub.app import create_app
from aiwatchdogs.hub.database import Database
from aiwatchdogs.hub.desk import DeskService, ist_day_bounds
from aiwatchdogs.hub.sse import SSEBroker

# (id, created_at UTC, status). 18:29Z on the 29th is still the 29th in India; 18:30Z is the 30th.
ROWS = [
    ("fnd-a", "2026-11-29T18:29:00Z", "verified"),
    ("fnd-b", "2026-11-29T18:30:00Z", "peer_review"),
    ("fnd-c", "2026-11-30T10:00:00Z", "verified"),
    ("fnd-d", "2026-11-30T12:00:00Z", "quarantined"),
    ("fnd-e", "2026-10-15T09:00:00Z", "verified"),
]


def _seed(db: Database) -> None:
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, "
            "ministry_or_authority, status, priority, total_tasks, completed_tasks, created_at) "
            "VALUES ('m-c', 'm-c', 'Cal', 'Desc', 'budget', 'P1', 'Union', 'MoF', 'active', 1, 1, 1, '2026-10-01T00:00:00Z')"
        )
        for fid, when, status in ROWS:
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, severity, rule_triggered, submitted_by, status, created_at, "
                "verified_at, quarantined) VALUES (?, 'm-c', 'm-c', 'budget', ?, 'Summary', 'P1', 'Entity', 'Union', "
                "'2025-26', 'medium', 'RULE', 'auditor-1', ?, ?, ?, ?)",
                (fid, f"Lead {fid}", status, when, when if status == "verified" else None, 1 if status == "quarantined" else 0),
            )


def test_ist_day_bounds() -> None:
    assert ist_day_bounds("2026-11-30") == ("2026-11-29T18:30:00", "2026-11-30T18:30:00")
    assert ist_day_bounds("2026-02-30") is None


def test_calendar_counts_per_ist_day_and_hides_quarantined(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "cal.db")
    db.init_schema()
    _seed(db)
    desk = DeskService(db, SSEBroker())
    cal = desk.findings_calendar("2026-11")
    assert cal["days"] == [{"date": "2026-11-29", "count": 1}, {"date": "2026-11-30", "count": 2}]
    assert cal["total"] == 3 and cal["first_date"] == "2026-10-15" and cal["last_date"] == "2026-11-30"
    assert desk.findings_calendar("2026-10")["days"] == [{"date": "2026-10-15", "count": 1}]

    on_30th = desk.list_findings(day="2026-11-30", limit=100)
    assert sorted(f["id"] for f in on_30th["findings"]) == ["fnd-b", "fnd-c"]
    assert on_30th["total"] == 2
    assert [f["id"] for f in desk.list_findings(day="2026-11-29", limit=100)["findings"]] == ["fnd-a"]
    db.close()


def test_calendar_and_date_filter_over_http(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AIWATCHDOGS_SKIP_LEGACY_SEED", "1")
    app = create_app(db_path=str(tmp_path / "hub.db"))
    _seed(app.state.db)
    with TestClient(app) as client:
        cal = client.get("/api/findings/calendar", params={"month": "2026-11"})
        assert cal.status_code == 200 and cal.json()["total"] == 3
        assert client.get("/api/findings/calendar", params={"month": "2026-13"}).status_code == 422
        assert client.get("/api/findings/calendar", params={"month": "nov"}).status_code == 422
        listed = client.get("/api/findings", params={"date": "2026-11-30"}).json()
        assert listed["total"] == 2
        assert client.get("/api/findings", params={"date": "30-11-2026"}).status_code == 422
        assert client.get("/api/findings", params={"date": "2026-02-30"}).status_code == 422
        # The calendar route must not be mistaken for a finding id.
        assert client.get("/api/findings/calendar").status_code == 422
