"""The unfiltered findings list takes turns between projects, so one big recent batch cannot fill a page."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import HTTPException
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


def exercise_findings_sort(db: Database) -> None:
    """latest / oldest / most_read orders and the dossier read counter (reused on PostgreSQL)."""
    _seed(db)
    desk = DeskService(db=db, broker=SSEBroker(db=db))
    everything = desk.list_findings(limit=100, sort="latest")["findings"]
    stamp = lambda f: f.get("verified_at") or f.get("created_at") or ""  # noqa: E731
    stamps = [stamp(f) for f in everything]
    assert stamps == sorted(stamps, reverse=True)
    oldest = [f["id"] for f in desk.list_findings(limit=100, sort="oldest")["findings"]]
    newest_ids = [f["id"] for f in everything]
    assert oldest[0] == newest_ids[-1] and oldest[-1] == newest_ids[0]

    # Reads: the most-read finding comes first, then newest first among equals.
    target = newest_ids[-1]
    assert desk.record_finding_view(target) == 1
    assert desk.record_finding_view(target) == 2
    assert desk.record_finding_view(newest_ids[-2]) == 1
    most_read = [f["id"] for f in desk.list_findings(limit=100, sort="most_read")["findings"]]
    assert most_read[:2] == [target, newest_ids[-2]]
    assert desk.record_finding_view("fnd-does-not-exist") == 0

    # Largest amount first (ranks a project's subsidies from the biggest to the smallest).
    largest = desk.list_findings(limit=100, sort="largest")["findings"]
    amounts = [float(f.get("monetary_exposure_inr") or 0) for f in largest]
    assert amounts == sorted(amounts, reverse=True)


def test_findings_sort_orders_and_view_counter(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "sort.db")
    try:
        exercise_findings_sort(db)
    finally:
        db.close()


def exercise_finding_votes(db: Database) -> None:
    """Up/down votes: one per voter, switch, clear, totals and the "top" sort (reused on PostgreSQL)."""
    _seed(db)
    desk = DeskService(db=db, broker=SSEBroker(db=db))
    alice, bob, carol = "voter-alice-0001", "voter-bob-00002", "voter-carol-003"

    first = desk.record_finding_vote("fnd-p1-b", voter_id=alice, vote=1)
    assert first == {"finding_id": "fnd-p1-b", "upvotes": 1, "downvotes": 0, "vote_score": 1, "your_vote": 1}
    # Voting the same way again does not add a second vote.
    assert desk.record_finding_vote("fnd-p1-b", voter_id=alice, vote=1)["upvotes"] == 1
    # Switching replaces the vote.
    switched = desk.record_finding_vote("fnd-p1-b", voter_id=alice, vote=-1)
    assert (switched["upvotes"], switched["downvotes"], switched["vote_score"]) == (0, 1, -1)
    # Clearing removes it; clearing again is harmless.
    cleared = desk.record_finding_vote("fnd-p1-b", voter_id=alice, vote=0)
    assert (cleared["upvotes"], cleared["downvotes"], cleared["vote_score"], cleared["your_vote"]) == (0, 0, 0, 0)
    assert desk.record_finding_vote("fnd-p1-b", voter_id=alice, vote=0)["vote_score"] == 0

    # Two up on fnd-ub1-a, one up on fnd-p1-a, and fnd-p9-00 ends below zero.
    desk.record_finding_vote("fnd-ub1-a", voter_id=alice, vote=1)
    desk.record_finding_vote("fnd-ub1-a", voter_id=bob, vote=1)
    desk.record_finding_vote("fnd-p1-a", voter_id=carol, vote=1)
    assert desk.record_finding_vote("fnd-p9-00", voter_id=bob, vote=-1)["vote_score"] == -1

    # The stored voter key is a salted hash, never the raw id.
    with db.read() as conn:
        keys = [str(r["voter_key"]) for r in conn.execute("SELECT voter_key FROM finding_votes").fetchall()]
    assert len(keys) == 4 and all(len(k) == 64 and k not in (alice, bob, carol) for k in keys)

    top = desk.list_findings(limit=100, sort="top")["findings"]
    assert [f["id"] for f in top[:2]] == ["fnd-ub1-a", "fnd-p1-a"]
    assert top[-1]["id"] == "fnd-p9-00"
    assert (top[0]["upvotes"], top[0]["downvotes"], top[0]["vote_score"]) == (2, 0, 2)

    featured = desk.list_findings(limit=5, sort="top", min_score=1)
    assert [f["id"] for f in featured["findings"]] == ["fnd-ub1-a", "fnd-p1-a"] and featured["total"] == 2

    detail = desk.get_finding_detail("fnd-ub1-a")
    assert (detail["upvotes"], detail["downvotes"], detail["vote_score"]) == (2, 0, 2)

    # Unknown findings are refused.
    try:
        desk.record_finding_vote("fnd-does-not-exist", voter_id=alice, vote=1)
    except HTTPException as exc:
        assert exc.status_code == 404
    else:
        raise AssertionError("voting on an unknown finding must fail")


def test_finding_votes_one_per_voter_and_top_sort(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "votes.db")
    try:
        exercise_finding_votes(db)
    finally:
        db.close()


def test_finding_vote_api(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "hub.db")
    try:
        _seed(db)
    finally:
        db.close()
    app = create_app(db_path=tmp_path / "hub.db", seed=False)
    with TestClient(app) as client:
        listed = client.get("/api/findings?limit=1").json()["findings"]
        assert {"upvotes", "downvotes", "vote_score"} <= set(listed[0])
        fid = "fnd-p1-a"

        voter = "3f2b8c1e-9a4d-4e2f-8b7a-1c2d3e4f5a6b"
        up = client.post(f"/api/findings/{fid}/vote", json={"vote": 1, "voter_id": voter})
        assert up.status_code == 200, up.text
        assert up.json() == {"finding_id": fid, "upvotes": 1, "downvotes": 0, "vote_score": 1, "your_vote": 1}
        assert up.headers["cache-control"] == "no-store"
        # The list shows the vote straight away (the in-process read cache is dropped on every write).
        top = client.get("/api/findings?sort=top&min_score=1&limit=3").json()
        assert [f["id"] for f in top["findings"]] == [fid] and top["findings"][0]["vote_score"] == 1

        down = client.post(f"/api/findings/{fid}/vote", json={"vote": -1, "voter_id": voter}).json()
        assert (down["upvotes"], down["downvotes"], down["vote_score"]) == (0, 1, -1)
        assert client.get("/api/findings?sort=top&min_score=1").json()["total"] == 0

        assert client.post("/api/findings/fnd-nope/vote", json={"vote": 1, "voter_id": voter}).status_code == 404
        for bad in ({"vote": 2, "voter_id": voter}, {"vote": 1, "voter_id": "short"}, {"vote": 1, "voter_id": "has spaces in it"}):
            assert client.post(f"/api/findings/{fid}/vote", json=bad).status_code == 422
        assert client.get("/api/findings?sort=bogus").status_code == 422
