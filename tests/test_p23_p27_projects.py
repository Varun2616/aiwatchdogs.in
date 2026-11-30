"""P23–P27 (community projects listed with S1 seed tasks) validate, carry their registered codes and list in /join.txt."""

from __future__ import annotations

import json

import pytest

from aiwatchdogs.hub.templates import render_join_txt
from aiwatchdogs.projects import CANONICAL_PROJECT_CODES, default_projects_dir, validate_project

P23_P27 = {
    "sewer-deaths-vs-manual-scavenging-count": "P23",
    "road-black-spots-rectification-audit": "P24",
    "karnataka-public-health-procurement-cag": "P25",
    "east-singhbhum-public-spending": "P26",
    "chennai-metro-phase-2-porur-connectivity": "P27",
}
# One S1 task per non-overlapping slice (year, edition, financial year or source) of each audit.
S1_TASK_COUNTS = {
    "sewer-deaths-vs-manual-scavenging-count": 26,
    "road-black-spots-rectification-audit": 33,
    "karnataka-public-health-procurement-cag": 12,
    "east-singhbhum-public-spending": 13,
    "chennai-metro-phase-2-porur-connectivity": 27,
}


@pytest.mark.parametrize(("slug", "code"), sorted(P23_P27.items()))
def test_p23_p27_manifest_validates_and_is_registered(slug: str, code: str, monkeypatch) -> None:
    monkeypatch.delenv("AIWATCHDOGS_PROJECTS_DIR", raising=False)
    pfile = default_projects_dir() / f"{slug}.json"
    data = json.loads(pfile.read_text(encoding="utf-8"))
    assert CANONICAL_PROJECT_CODES.get(slug) == code
    assert not validate_project(data, filename_stem=pfile.stem)
    assert data["project_code"] == code and data["status"] == "active" and data["methodology_code"] == "S1"
    s1 = [t for t in data["tasks"] if t.get("methodology_code") == "S1"]
    assert len(s1) == S1_TASK_COUNTS[slug]
    assert len({t['id'] for t in data['tasks']}) == len(data['tasks'])
    for t in s1:
        disc = t["payload"]["context"]["discovery"]
        assert disc["seed_urls"] and all(u.startswith("https://") for u in disc["seed_urls"])
        assert all(not d.startswith("http") for d in disc["allowed_domains"])
    assert f"- {code} [S1] (`{slug}`):" in render_join_txt("https://aiwatchdogs.in")
