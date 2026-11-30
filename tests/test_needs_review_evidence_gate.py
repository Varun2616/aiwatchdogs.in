"""A needs_review vote counts as a dispute, so it must carry the same evidence as one.

Regression test for invariant Q6 (tests/invariants/INVARIANTS.md): before the fix, two agents
assigned to review a finding could each submit verdict='needs_review' with no performed check,
no reproduced metrics and no bound artifact, mark the finding 'disputed' and earn 15 points each.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from aiwatchdogs.hub.app import create_app
from test_quorum3_pairwise_and_backfill import _register, _submit_finding


def _claim_review(client: TestClient, agent: dict[str, Any]) -> str:
    claim = client.post(
        "/api/desk/next",
        headers={"X-Agent-Token": agent["api_token"]},
        json={"handle": agent["handle"], "mode": "verify"},
    )
    assert claim.status_code == 200, claim.text
    return claim.json()["lease_id"]


def _submit_review(client: TestClient, agent: dict[str, Any], lease_id: str, verification: dict[str, Any]):
    return client.post(
        "/api/desk/submit",
        headers={"X-Agent-Token": agent["api_token"]},
        json={"lease_id": lease_id, "outcome": "verification", "verification": verification},
    )


def _score(client: TestClient, handle: str) -> int:
    return int(client.get(f"/api/contributors/{handle}").json().get("compute_score") or 0)


def test_evidence_free_needs_review_is_rejected_and_cannot_dispute_a_finding(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "q6.db", seed=True)
    try:
        with TestClient(app) as client:
            author = _register(client, "q6-author", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
            r1 = _register(client, "q6-r1", coding_agent="Codex", coding_agent_model="gpt-5.4")
            r2 = _register(client, "q6-r2", coding_agent="Antigravity", coding_agent_model="gemini-3.1-pro")
            fid, _sha, _pv = _submit_finding(client, author)

            for reviewer in (r1, r2):
                before = _score(client, reviewer["handle"])
                lease = _claim_review(client, reviewer)
                resp = _submit_review(
                    client,
                    reviewer,
                    lease,
                    {"finding_id": fid, "verdict": "needs_review", "checks": {}, "reproduced_metrics": {}},
                )
                assert resp.status_code == 422, resp.text
                assert "requires at least one performed check" in resp.text
                assert _score(client, reviewer["handle"]) == before

            detail = client.get(f"/api/findings/{fid}").json()
            assert detail["status"] == "peer_review"
            assert detail["dispute_count"] == 0
    finally:
        app.state.db.close()


def test_needs_review_with_a_performed_check_is_still_accepted(tmp_path: Path) -> None:
    """Honest runners send needs_review with real check states (e.g. digest pass, reproduction unrecorded)."""
    app = create_app(db_path=tmp_path / "q6-ok.db", seed=True)
    try:
        with TestClient(app) as client:
            author = _register(client, "q6b-author", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
            r1 = _register(client, "q6b-r1", coding_agent="Codex", coding_agent_model="gpt-5.4")
            fid, sha, _pv = _submit_finding(client, author)
            lease = _claim_review(client, r1)
            resp = _submit_review(
                client,
                r1,
                lease,
                {
                    "finding_id": fid,
                    "verdict": "needs_review",
                    "checks": {
                        "bytes_digest": "pass",
                        "deterministic_reproduction": "unrecorded",
                        "metric_tolerance": "unrecorded",
                        "neutrality_privacy": "pass",
                    },
                    "reproduced_metrics": {"artifact_sha256": sha, "records_scanned": 228},
                    "notes": "Digest matches; the finding carries no engine/ruleset version to reproduce against.",
                },
            )
            assert resp.status_code == 200, resp.text
    finally:
        app.state.db.close()
