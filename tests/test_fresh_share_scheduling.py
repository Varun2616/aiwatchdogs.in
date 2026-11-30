"""Part C: claims try fresh releases first ~80% of the time, listed projects first otherwise."""

from __future__ import annotations

import random
import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from aiwatchdogs.cli.runner import CLI_USER_AGENT
from aiwatchdogs.hub import desk as desk_mod
from aiwatchdogs.hub.app import create_app

CLAIM = {"swarm_tasks": True, "document_reading": True, "supported_methodologies": ["S1", "R1", "X1"]}


def test_fresh_first_follows_the_configured_share(monkeypatch) -> None:
    rng = random.Random(42)
    monkeypatch.delenv("AIWATCHDOGS_FRESH_SHARE", raising=False)
    hits = sum(desk_mod._fresh_first(rng) for _ in range(10_000))
    assert 7_800 <= hits <= 8_200  # default 80 %

    monkeypatch.setenv("AIWATCHDOGS_FRESH_SHARE", "0.25")
    assert 2_300 <= sum(desk_mod._fresh_first(rng) for _ in range(10_000)) <= 2_700
    for raw, expected in (("1", 1.0), ("0", 0.0), ("7", 1.0), ("-3", 0.0), ("nan", 0.8), ("abc", 0.8)):
        monkeypatch.setenv("AIWATCHDOGS_FRESH_SHARE", raw)
        assert desk_mod.fresh_share() == expected


def _claim(client: TestClient, handle: str) -> dict:
    reg = client.post("/api/agents/register", headers={"User-Agent": CLI_USER_AGENT}, json={
        "handle": handle, "provider": "anthropic", "model": "claude-opus-4-6",
        "coding_agent": "Claude Code", "coding_agent_model": "claude-opus-4-6", "mode": "auto"}).json()
    res = client.post("/api/desk/next", headers={"X-Agent-Token": reg["api_token"], "User-Agent": CLI_USER_AGENT}, json=CLAIM)
    assert res.status_code == 200, res.text
    return res.json().get("task") or res.json()


def _app(tmp_path: Path, monkeypatch, projects_dir: Path | None = None):
    monkeypatch.setenv("AIWATCHDOGS_SKIP_LEGACY_SEED", "1")
    monkeypatch.delenv("AIWATCHDOGS_ALLOW_PROJECT_CHOICE", raising=False)
    if projects_dir is None:
        monkeypatch.delenv("AIWATCHDOGS_PROJECTS_DIR", raising=False)
    else:
        monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(projects_dir))
    return create_app(db_path=str(tmp_path / "hub.db"))


def test_share_one_claims_fresh_and_share_zero_claims_listed(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AIWATCHDOGS_FRESH_SHARE", "1")
    app = _app(tmp_path, monkeypatch)
    with TestClient(app) as client:
        assert _claim(client, "fresh-one")["mission_slug"] == "just-released"
        monkeypatch.setenv("AIWATCHDOGS_FRESH_SHARE", "0")
        listed = _claim(client, "listed-one")
        assert listed["mission_slug"] != "just-released"


def test_fresh_work_is_still_claimed_when_listed_projects_have_none(tmp_path: Path, monkeypatch) -> None:
    only = tmp_path / "projects"
    only.mkdir()
    shutil.copy(Path(__file__).resolve().parents[1] / "projects" / "just-released.json", only / "just-released.json")
    monkeypatch.setenv("AIWATCHDOGS_FRESH_SHARE", "0")  # listed first, but there are none
    app = _app(tmp_path, monkeypatch, projects_dir=only)
    with TestClient(app) as client:
        assert _claim(client, "fallback-one")["mission_slug"] == "just-released"

