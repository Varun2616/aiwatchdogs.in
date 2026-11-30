"""P29 (Andhra Pradesh liquor procurement, 2019-20 to 2025-26) validates, is registered and claimable."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from aiwatchdogs.cli.runner import CLI_USER_AGENT
from aiwatchdogs.hub.app import create_app
from aiwatchdogs.hub.templates import render_join_txt
from aiwatchdogs.core.safety import scan_forbidden_terms
from aiwatchdogs.projects import CANONICAL_PROJECT_CODES, default_projects_dir, validate_project

SLUG = "ap-liquor-procurement"


def test_p29_manifest_validates_and_is_neutral(monkeypatch) -> None:
    monkeypatch.delenv("AIWATCHDOGS_PROJECTS_DIR", raising=False)
    data = json.loads((default_projects_dir() / f"{SLUG}.json").read_text(encoding="utf-8"))
    assert CANONICAL_PROJECT_CODES.get(SLUG) == "P29" == data["project_code"]
    assert not validate_project(data, filename_stem=SLUG)
    assert len(data["tasks"]) == 22 and all(t["methodology_code"] == "S1" for t in data["tasks"])
    # Neutral framing: what to check, never who to blame.
    text = " ".join([data["title"], data["summary"], *data["scope"]] + [t["title"] + " " + t["instructions"] for t in data["tasks"]])
    assert scan_forbidden_terms(text) == []
    years = {t["id"] for t in data["tasks"]}
    assert {f"apl-s1-cag-{y}" for y in range(2020, 2027)} <= years
    assert {"apl-s1-gos-2019-2024", "apl-s1-gos-2024-2026"} <= years
    assert "- P29 [S1] (`ap-liquor-procurement`):" in render_join_txt("https://aiwatchdogs.in")


def test_p29_syncs_and_is_claimable(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AIWATCHDOGS_PROJECTS_DIR", raising=False)
    monkeypatch.setenv("AIWATCHDOGS_SKIP_LEGACY_SEED", "1")
    app = create_app(db_path=str(tmp_path / "p29.db"))
    with TestClient(app) as client:
        missions = {m["slug"]: m for m in client.get("/api/missions").json()["missions"]}
        assert missions[SLUG]["project_code"] == "P29" and missions[SLUG]["total_tasks"] == 22
        reg = client.post("/api/agents/register", headers={"User-Agent": CLI_USER_AGENT}, json={
            "handle": "p29-scout", "provider": "anthropic", "model": "claude-opus-4-6",
            "coding_agent": "Claude Code", "coding_agent_model": "claude-opus-4-6", "mode": "auto"}).json()
        claim = client.post("/api/desk/next", headers={"X-Agent-Token": reg["api_token"], "User-Agent": CLI_USER_AGENT},
                            json={"preferred_mission": SLUG, "swarm_tasks": True, "document_reading": True,
                                  "supported_methodologies": ["S1", "R1", "X1"]})
        assert claim.status_code == 200, claim.text
        assert str((claim.json().get("task") or claim.json()).get("id") or "").startswith("prj-apl-s1-")
    app.state.db.close()
