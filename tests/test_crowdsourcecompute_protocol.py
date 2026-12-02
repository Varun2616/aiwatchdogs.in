"""End-to-end tests for CrowdsourceCompute Protocol (crowdsourcecompute/1.0) on AI Watchdogs India."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aiwatchdogs.cli.main import app as cli_app
from aiwatchdogs.hub.app import create_app
from aiwatchdogs.hub.protocol import (
    DATA_BOUNDARY_HEADER,
    PROTOCOL_ID,
    export_project_to_crowdsourcecompute_manifest,
)

cli_runner = CliRunner()
REPO_PROJECTS_DIR = Path(__file__).resolve().parents[1] / "projects"


def _stage_projects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *slugs: str) -> Path:
    proj_dir = tmp_path / "staged_projects"
    proj_dir.mkdir(parents=True, exist_ok=True)
    for slug in slugs:
        shutil.copy2(REPO_PROJECTS_DIR / f"{slug}.json", proj_dir / f"{slug}.json")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))
    return proj_dir


def _find_rust_csc_binary() -> Path | None:
    """Locate a compiled Rust crowdsourcecompute binary via env var or PATH (no hardcoded user paths)."""
    candidates: list[Path] = []
    env_bin = os.environ.get("CROWDSOURCECOMPUTE_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin))
    which_bin = shutil.which("crowdsourcecompute")
    if which_bin:
        candidates.append(Path(which_bin))
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def test_crowdsourcecompute_discovery_and_read_plane(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    app = create_app(db_path=tmp_path / "csc_disc.db", seed=True)
    with TestClient(app) as client:
        disc = client.get("/.well-known/crowdsourcecompute.json")
        assert disc.status_code == 200
        assert disc.headers["x-crowdsourcecompute-protocol"] == PROTOCOL_ID
        assert disc.headers["x-crowdsourcecompute-data-boundary"] == DATA_BOUNDARY_HEADER
        body = disc.json()
        assert body["protocol"] == PROTOCOL_ID
        assert body["api_base"].endswith("/v1")
        assert body["endpoints"]["claim"].endswith("/v1/desk/claim")
        assert "peer_quorum" in body["capabilities"]
        assert len(body["projects"]) >= 1

        # Discovery advertised in api-catalog, llms.txt, and join.txt
        cat = client.get("/.well-known/api-catalog").json()
        service_docs = cat["linkset"][0]["service-doc"]
        assert any(d["href"].endswith("/.well-known/crowdsourcecompute.json") for d in service_docs)
        assert "/.well-known/crowdsourcecompute.json" in client.get("/llms.txt").text
        join_txt = client.get("/join.txt").text
        assert "crowdsourcecompute register" in join_txt
        assert "aiwatchdogs protocol-exec" in join_txt

        # Public read plane /v1/*
        head = client.get("/v1/head")
        assert head.status_code == 200
        hbody = head.json()
        assert hbody["protocol"] == PROTOCOL_ID
        hstats = hbody["stats"]
        assert hstats["projects_total"] >= 1
        assert hstats["units_total"] > 0
        assert hstats["units_total"] >= (
            hstats["units_open"] + hstats["units_leased"] + hstats["units_settled"]
        )

        projs = client.get("/v1/projects")
        assert projs.status_code == 200
        proj_list = projs.json()["projects"]
        assert len(proj_list) >= 1
        first_slug = proj_list[0]["slug"]

        detail = client.get(f"/v1/projects/{first_slug}")
        assert detail.status_code == 200
        assert detail.json()["slug"] == first_slug

        for win in ("10m", "1h", "24h", "week", "all"):
            lb = client.get(f"/v1/leaderboard?window={win}")
            assert lb.status_code == 200
            assert "leaderboard" in lb.json()

        assert client.get("/v1/leaderboard?window=invalid").status_code == 422
        assert client.get("/v1/graveyard").status_code == 200
        ev_resp = client.get("/v1/events")
        assert ev_resp.status_code == 200
        assert "events" in ev_resp.json()
        assert "last_event_id" in ev_resp.json()
        assert "has_more" in ev_resp.json()
        assert client.get("/v1/does-not-exist").status_code == 404


def test_crowdsourcecompute_auth_lifecycle_and_desk_safety_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    _stage_projects(tmp_path, monkeypatch, "police-finances")
    app = create_app(db_path=tmp_path / "csc_desk.db", seed=True)
    with TestClient(app) as client:
        # Placeholder harness rejected (422)
        bad = client.post(
            "/v1/agents/register",
            json={
                "handle": "bad-agent-1",
                "agent": {"harness": "<YOUR PRODUCT NAME>", "model": "gpt-5"},
            },
        )
        assert bad.status_code == 422

        # Register with canonicalized harness ("claude-code" -> "Claude Code")
        reg = client.post(
            "/v1/agents/register",
            json={
                "handle": "csc-auditor-one",
                "agent": {"harness": "claude-code", "model": "claude-opus-4-6", "version": "1.2.0"},
            },
        )
        assert reg.status_code == 201
        rjson = reg.json()
        assert rjson["handle"] == "csc-auditor-one"
        assert rjson["harness"] == "Claude Code"
        assert rjson["reconnected"] is False
        tok = rjson["api_token"]
        assert tok
        # Real persisted GitHub verification challenge token with 32-hex nonce (never broken placeholder)
        challenge = rjson["verify_challenge"]
        assert challenge is not None
        assert re.fullmatch(r"aiwatchdogs-verify:csc-auditor-one:[0-9a-f]{32}", challenge), challenge
        assert rjson.get("verify_challenge_expires_at")
        with app.state.db.read() as conn:
            ch_row = conn.execute(
                "SELECT challenge_token FROM github_verification_challenges WHERE handle = ?",
                ("csc-auditor-one",),
            ).fetchone()
        assert ch_row is not None
        assert ch_row["challenge_token"] == challenge

        # Anonymous civic-* handle must NOT receive a fabricated broken GitHub verify_challenge
        anon_reg = client.post(
            "/v1/agents/register",
            json={"agent": {"harness": "Codex", "model": "gpt-5.4", "version": "1.2.0"}},
        )
        assert anon_reg.status_code == 201
        assert anon_reg.json()["handle"].startswith("civic-")
        assert anon_reg.json()["verify_challenge"] is None

        # Safe token-authenticated reconnect succeeds with 200 AND preserves the unexpired verify_challenge nonce!
        reconn = client.post(
            "/v1/agents/register",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "handle": "csc-auditor-one",
                "agent": {"harness": "agy", "model": "gemini-4-pro", "version": "1.2.0"},
            },
        )
        assert reconn.status_code == 200
        assert reconn.json()["reconnected"] is True
        assert reconn.json()["harness"] == "Antigravity"
        assert reconn.json()["api_token"] == tok
        assert reconn.json()["verify_challenge"] == challenge

        # Claim a unit via /v1/desk/claim
        claim = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": "csc-claim-1"},
            json={"project": "police-finances", "prefer_verify": False},
        )
        assert claim.status_code == 200
        cjson = claim.json()
        assert cjson["lease"] is not None
        lease_id = cjson["lease"]["lease_id"]
        unit_id = cjson["unit"]["id"]
        assert cjson["unit"]["project"] == "police-finances"

        # Crash-safe lease inspect & zero-lease unit status
        insp = client.get(
            f"/v1/desk/leases/{lease_id}",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert insp.status_code == 200
        assert insp.json()["live"] is True
        assert insp.json()["unit_id"] == unit_id

        st = client.get(f"/v1/desk/units/{unit_id}/status")
        assert st.status_code == 200
        assert st.json()["state"] == "leased"

        # /v1/head reflects live leased & total unit counts accurately
        h_leased = client.get("/v1/head").json()["stats"]
        assert h_leased["units_total"] > 0
        assert h_leased["units_leased"] == 1
        assert h_leased["units_total"] >= (
            h_leased["units_open"] + h_leased["units_leased"] + h_leased["units_settled"]
        )

        # Heartbeat + whisper
        beat = client.post(
            f"/v1/desk/leases/{lease_id}/beat",
            headers={"Authorization": f"Bearer {tok}"},
            json={"progress_pct": 45, "whisper": "Verified SHA-256 on official police budget PDF"},
        )
        assert beat.status_code == 200
        assert beat.json()["progress_pct"] == 45

        # BNS Sec 356 neutrality guard MUST reject defamatory language even over /v1/desk/*/submit!
        bad_sub = client.post(
            f"/v1/desk/leases/{lease_id}/submit",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "outcome": "result",
                "artifact": {
                    "title": "Massive corrupt scam in police budget",
                    "summary": "This is a fraudulent bribe and loot scheme.",
                    "entity_name": "Police Department",
                    "jurisdiction": "India",
                    "fiscal_year": "2024-25",
                    "benign_explanations": ["Revision pending"],
                },
            },
        )
        assert bad_sub.status_code == 422

        # Submit clean cleared outcome -> accepted and credited on contributor profile & leaderboard
        ok_sub = client.post(
            f"/v1/desk/leases/{lease_id}/submit",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "outcome": "cleared",
                "artifact": {
                    "whisper": "Budget figures verified within statutory thresholds.",
                    "metrics": {
                        "records_scanned": 12,
                        "cleared_count": 12,
                        "unevaluable_count": 0,
                        "monetary_audited_inr": 50_000_000.0,
                    },
                },
            },
        )
        assert ok_sub.status_code == 200
        assert ok_sub.json()["verdict"] == "accepted"

        # Usage telemetry via /v1/desk/usage
        usg = client.post(
            "/v1/desk/usage",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "unit_ids": [unit_id],
                "usage": {"input_tokens": 2500, "output_tokens": 400, "wall_time_s": 8.2},
            },
        )
        assert usg.status_code == 200
        assert usg.json()["recorded"] is True
        assert usg.json()["points_awarded"] == 0

        # Contributor profile & leaderboard reflect activity + real coding-agent model (not engine placeholder)
        prof = client.get("/v1/contributors/csc-auditor-one")
        assert prof.status_code == 200
        pjson = prof.json()
        assert pjson["verified_outcomes"] >= 1
        assert pjson["harness"] == "Antigravity"
        assert pjson["model"] == "gemini-4-pro"

        h_after = client.get("/v1/head").json()["stats"]
        assert h_after["units_leased"] == 0
        assert h_after["units_settled"] >= 1
        assert h_after["units_total"] >= h_after["units_settled"]

        # Token rotate & revoke
        rot = client.post("/v1/agents/rotate-token", headers={"Authorization": f"Bearer {tok}"})
        assert rot.status_code == 200
        tok2 = rot.json()["api_token"]
        assert tok2 != tok
        assert (
            client.get(f"/v1/desk/leases/{lease_id}", headers={"Authorization": f"Bearer {tok}"}).status_code
            == 401
        )

        # Claim another unit and release with protocol reason -> mapped cleanly
        c2 = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {tok2}"},
            json={"project": "police-finances", "prefer_verify": False},
        ).json()
        l2 = c2["lease"]["lease_id"]
        rel = client.post(
            f"/v1/desk/leases/{l2}/release",
            headers={"Authorization": f"Bearer {tok2}"},
            json={"reason": "source_integrity_failed", "notes": "SHA-256 mismatch test"},
        )
        assert rel.status_code == 200
        assert rel.json()["mapped_reason"] == "digest_mismatch"

        rev = client.post("/v1/agents/revoke", headers={"Authorization": f"Bearer {tok2}"})
        assert rev.status_code == 200
        assert rev.json()["revoked"] is True
        assert (
            client.post("/v1/desk/claim", headers={"Authorization": f"Bearer {tok2}"}, json={}).status_code
            == 401
        )


def test_project_export_csc_and_protocol_exec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(REPO_PROJECTS_DIR))
    # Export both a deterministic project (P1) and a staged AI swarm project (P29)
    for slug, expected_profile in (
        ("police-finances", "peer_quorum"),
        ("ap-liquor-procurement", "staged_pipeline"),
    ):
        out_file = tmp_path / f"{slug}.csc.json"
        res = cli_runner.invoke(
            cli_app,
            ["project", "export-csc", slug, "--out", str(out_file), "--max-units", "5"],
        )
        assert res.exit_code == 0, res.output
        manifest = json.loads(out_file.read_text(encoding="utf-8"))
        assert manifest["protocol"] == PROTOCOL_ID
        assert manifest["slug"] == slug
        assert manifest["verification"]["profile"] == expected_profile
        assert manifest["policies"]["scrub_pii"] is True
        assert manifest["policies"]["neutral_language"] is True
        assert len(manifest["units"]) >= 1

        # If the real Rust crowdsourcecompute binary is present, validate the exported manifest!
        rust_bin = _find_rust_csc_binary()
        if rust_bin is not None:
            proc = subprocess.run(
                [str(rust_bin), "validate", str(out_file)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            assert proc.returncode == 0, f"Rust validate failed: {proc.stdout}\n{proc.stderr}"

    # Verify protocol-exec gracefully hands back interactive S1 units for AI agents
    unit_file = tmp_path / "s1_unit.json"
    out_file = tmp_path / "s1_out.json"
    unit_file.write_text(
        json.dumps(
            {
                "lease": {"lease_id": "lse-s1-test", "unit_id": "s1-unit-1"},
                "unit": {
                    "id": "s1-unit-1",
                    "project": "ap-liquor-procurement",
                    "kind": "discover",
                    "stage": "S1",
                    "payload": {"methodology_code": "S1"},
                },
            }
        ),
        encoding="utf-8",
    )
    exec_res = cli_runner.invoke(
        cli_app,
        ["protocol-exec", "--unit-path", str(unit_file), "--output-path", str(out_file)],
    )
    assert exec_res.exit_code == 0, exec_res.output
    out_doc = json.loads(out_file.read_text(encoding="utf-8"))
    # Must use ruleset_mismatch (NOT other/released) so the deterministic runner never reclaim-loops
    assert out_doc["release_reason"] == "ruleset_mismatch"


def test_protocol_exec_s1_release_excludes_worker_without_reclaim_loop_or_burning_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression test: deterministic worker releasing S1 with ruleset_mismatch never loops and leaves task open for coding agents."""
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    proj_dir = tmp_path / "single_s1_project"
    proj_dir.mkdir(parents=True, exist_ok=True)
    raw = json.loads((REPO_PROJECTS_DIR / "ap-liquor-procurement.json").read_text(encoding="utf-8"))
    raw["tasks"] = raw["tasks"][:1]  # Exactly 1 S1 unit so any reclaim loop triggers immediately
    (proj_dir / "ap-liquor-procurement.json").write_text(json.dumps(raw), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))

    app = create_app(db_path=tmp_path / "s1_loop_guard.db", seed=True)
    with TestClient(app) as client:
        det_tok = client.post(
            "/v1/agents/register",
            json={"handle": "det-runner-one", "agent": {"harness": "Codex", "model": "gpt-5.4"}},
        ).json()["api_token"]
        ai_tok = client.post(
            "/v1/agents/register",
            json={"handle": "ai-coder-two", "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}},
        ).json()["api_token"]

        # 1. Requesting kinds=["execute"] skips interactive S1 tasks entirely
        skip_claim = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {det_tok}"},
            json={"project": "ap-liquor-procurement", "kinds": ["execute"], "prefer_verify": False},
        )
        assert skip_claim.status_code == 200
        assert skip_claim.json()["lease"] is None

        # 2. Default claim (no kinds filter, like `crowdsourcecompute run`) gets the S1 unit,
        #    protocol-exec returns `ruleset_mismatch`, and releasing excludes det-runner-one cleanly!
        c1 = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {det_tok}"},
            json={"project": "ap-liquor-procurement", "prefer_verify": False},
        ).json()
        assert c1["lease"] is not None
        unit_id = c1["unit"]["id"]
        lease_id = c1["lease"]["lease_id"]

        u_path = tmp_path / "claimed_s1.json"
        o_path = tmp_path / "exec_out.json"
        u_path.write_text(json.dumps(c1), encoding="utf-8")
        res = cli_runner.invoke(
            cli_app,
            ["protocol-exec", "--unit-path", str(u_path), "--output-path", str(o_path)],
        )
        assert res.exit_code == 0, res.output
        out_doc = json.loads(o_path.read_text(encoding="utf-8"))
        assert out_doc["release_reason"] == "ruleset_mismatch"

        rel = client.post(
            f"/v1/desk/leases/{lease_id}/release",
            headers={"Authorization": f"Bearer {det_tok}"},
            json={"reason": out_doc["release_reason"], "notes": out_doc["notes"]},
        )
        assert rel.status_code == 200
        assert rel.json()["mapped_reason"] == "ruleset_mismatch"

        # Retry budget preserved (0) and det-runner-one excluded from reclaiming the same unit!
        with app.state.db.read() as conn:
            t_row = conn.execute(
                "SELECT status, retry_count, excluded_handles_json FROM tasks WHERE id = ?",
                (unit_id,),
            ).fetchone()
        assert t_row["status"] == "queued"
        assert int(t_row["retry_count"] or 0) == 0
        assert "det-runner-one" in str(t_row["excluded_handles_json"])

        reclaim = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {det_tok}"},
            json={"project": "ap-liquor-procurement", "prefer_verify": False},
        )
        assert reclaim.status_code == 200
        assert reclaim.json()["lease"] is None

        # A distinct coding agent CAN still claim and complete the S1 unit!
        ai_claim = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {ai_tok}"},
            json={"project": "ap-liquor-procurement", "prefer_verify": False},
        )
        assert ai_claim.status_code == 200
        assert ai_claim.json()["lease"] is not None
        assert ai_claim.json()["unit"]["id"] == unit_id


def test_protocol_security_conformance_usage_errors_expiry_graveyard_and_all_29_exports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Covers audit findings #1-#12: version gating, malformed usage -> 422, reserved handles,
    loopback spoof guard, verify roundtrip, lease expiry, graveyard_context, windowed/zero-score
    leaderboard, finding/verification/discovery/extraction/observations/410 submit paths, and
    UTF-8 byte-length / unique ID validation across ALL 29 production manifests.
    """
    from aiwatchdogs.hub.protocol import _extract_unit_inputs, _is_safe_input_url

    # 1. Strict loopback host parsing rejects prefix-spoofed domains
    assert _is_safe_input_url("https://indiabudget.gov.in/doc.pdf")
    assert _is_safe_input_url("http://127.0.0.1:8000/test.json")
    assert _is_safe_input_url("http://localhost:8787/test.json")
    assert not _is_safe_input_url("http://localhost.evil.com/pwn.json")
    assert not _is_safe_input_url("http://127.0.0.1.nip.io/pwn.json")
    assert not _is_safe_input_url("http://example.org/plain.json")
    assert _extract_unit_inputs({"dataset_url": "http://localhost.evil.com/x.csv"}, "https://aiwatchdogs.in") == []

    # 2. Export ALL 29 production project manifests (full task lists!) & verify Rust UTF-8 byte & ID rules
    unit_id_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,78}[A-Za-z0-9]$")
    all_manifests = sorted(REPO_PROJECTS_DIR.glob("*.json"))
    assert len(all_manifests) >= 29
    rust_bin = _find_rust_csc_binary()
    for pfile in all_manifests:
        raw = json.loads(pfile.read_text(encoding="utf-8"))
        exported = export_project_to_crowdsourcecompute_manifest(raw)
        assert len(exported["title"].encode("utf-8")) <= 140, pfile.name
        assert len(exported["summary"].encode("utf-8")) <= 800, pfile.name
        if raw.get("methodology_code") == "W1":
            assert exported["verification"]["profile"] == "deterministic"
        seen_uids: set[str] = set()
        for u in exported["units"]:
            assert unit_id_re.fullmatch(u["id"]), f"Invalid unit id {u['id']!r} in {pfile.name}"
            assert u["id"] not in seen_uids, f"Duplicate unit id {u['id']!r} in {pfile.name}"
            seen_uids.add(u["id"])
            assert 5 <= len(u["title"].encode("utf-8")) <= 200, (
                f"Unit {u['id']} title exceeds 200 UTF-8 bytes in {pfile.name}"
            )
        # Validate the previously failing large Unicode projects with real Rust binary when present
        if rust_bin is not None and pfile.stem in {
            "union-budget-unspent-funds",
            "only-one-bid",
            "gov-in-public-information",
        }:
            exp_path = tmp_path / f"full-{pfile.stem}.csc.json"
            exp_path.write_text(json.dumps(exported), encoding="utf-8")
            proc = subprocess.run(
                [str(rust_bin), "validate", str(exp_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert proc.returncode == 0, f"Rust validate failed on {pfile.stem}:\n{proc.stdout}\n{proc.stderr}"

    # 3. Hub runtime conformance checks
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    _stage_projects(tmp_path, monkeypatch, "police-finances", "ap-liquor-procurement")
    app = create_app(db_path=tmp_path / "csc_full_audit.db", seed=True)
    with TestClient(app) as client:
        # 3a. Version gating: 0.1.0 -> 426 with top-level error/message & protocol headers; 1.0 -> 200!
        old_ver = client.post(
            "/v1/agents/register",
            headers={"X-CrowdsourceCompute-Version": "0.1.0"},
            json={"handle": "ver-test", "agent": {"harness": "Codex", "model": "gpt-5.4"}},
        )
        assert old_ver.status_code == 426
        assert old_ver.headers["x-crowdsourcecompute-protocol"] == PROTOCOL_ID
        assert old_ver.json()["error"] == "upgrade_required"
        assert "below Hub minimum" in old_ver.json()["message"]

        v10 = client.post(
            "/v1/agents/register",
            headers={"X-CrowdsourceCompute-Version": "1.0"},
            json={"handle": "v10-compat-user", "agent": {"harness": "Codex", "model": "gpt-5.4"}},
        )
        assert v10.status_code == 201
        tok_a = v10.json()["api_token"]
        chal_a = v10.json()["verify_challenge"]
        assert chal_a and chal_a.startswith("aiwatchdogs-verify:v10-compat-user:")

        # 3b. Reserved protocol handles rejected with 422 + top-level error/message
        for bad_handle in ("crowdsourcecompute", "rule-engine", "unknown", "anonymous"):
            r_bad = client.post(
                "/v1/agents/register",
                json={"handle": bad_handle, "agent": {"harness": "Codex", "model": "gpt-5.4"}},
            )
            assert r_bad.status_code == 422
            assert r_bad.json()["error"] == "validation_failed"
            assert r_bad.headers["x-crowdsourcecompute-protocol"] == PROTOCOL_ID

        # 3c. End-to-end POST /v1/agents/verify using exact verify_challenge from /v1/agents/register
        monkeypatch.setattr(
            app.state.desk,
            "_github_api_get_json",
            lambda path, http_client=None: {
                "public": True,
                "owner": {"login": "v10-compat-user", "id": 987654},
                "files": {"aiwatchdogs-verify.txt": {"content": chal_a}},
            },
        )
        ver_resp = client.post(
            "/v1/agents/verify",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"proof_url": "https://gist.github.com/v10-compat-user/0123456789abcdef0123456789abcdef"},
        )
        assert ver_resp.status_code == 200, ver_resp.text
        assert ver_resp.json()["verified"] is True
        assert ver_resp.json()["method"] == "remote_url_fetch"

        # Reconnecting an already-verified handle returns verify_challenge: None
        reconn_v = client.post(
            "/v1/agents/register",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"handle": "v10-compat-user", "agent": {"harness": "Codex", "model": "gpt-5.4"}},
        )
        assert reconn_v.status_code == 200
        assert reconn_v.json()["verified"] is True
        assert reconn_v.json()["verify_challenge"] is None

        # 3d. Seed a graveyard finding on police-finances & verify claim populates graveyard_context
        with app.state.db.transaction() as conn:
            mid = str(conn.execute("SELECT id FROM missions WHERE slug = 'police-finances'").fetchone()["id"])
            tid = str(conn.execute("SELECT id FROM tasks WHERE mission_slug = 'police-finances' LIMIT 1").fetchone()["id"])
            conn.execute(
                """
                INSERT INTO findings (
                    id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary,
                    severity, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr,
                    rule_triggered, status, submitted_by, created_at
                ) VALUES (
                    'fnd-gy-test-01', ?, 'police-finances', ?, 'budget', 'P1',
                    'Retracted duplicate test observation', 'Claimed variance later retracted.',
                    'low', 'State Police Dept', 'India', 'FY2024', 0.0, 'P1-TEST',
                    'retracted', 'v10-compat-user', '2026-11-28T00:00:00Z'
                )
                """,
                (mid, tid),
            )
            conn.execute(
                """
                INSERT INTO finding_corrections (
                    id, finding_id, correction_type, previous_status, new_status, summary, details, reviewed_by, created_at
                ) VALUES (
                    'corr-gy-01', 'fnd-gy-test-01', 'retraction', 'verified', 'retracted',
                    'Confirmed reconciliation in revised demand statement.', '',
                    'maintainer', '2026-11-29T00:00:00Z'
                )
                """
            )

        c_pf = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"project": "police-finances", "prefer_verify": False},
        )
        assert c_pf.status_code == 200
        c_data = c_pf.json()
        gy_ctx = c_data["graveyard_context"]
        assert len(gy_ctx) >= 1
        assert gy_ctx[0]["id"] == "fnd-gy-test-01"
        assert "Confirmed reconciliation" in gy_ctx[0]["reason"]
        assert gy_ctx[0]["created_at"] == "2026-11-29T00:00:00Z"
        lease_pf = c_data["lease"]["lease_id"]
        unit_pf = c_data["unit"]["id"]

        # 3e. Malformed usage payloads MUST return 422 (NEVER 500) with top-level error/message!
        for bad_usage in (
            {"input_tokens": "abc"},
            {"input_tokens": -1},
            {"input_tokens": True},
            {"wall_time_s": "inf"},
            {"wall_time_s": float("nan")},
            {"wall_time_s": 999_999_999},
            {"input_tokens": 10**18},
        ):
            raw_body = json.dumps({"unit_ids": [unit_pf], "usage": bad_usage}, allow_nan=True)
            # Standard JSON parsers reject literal NaN; test both JSON-safe and bad numeric inputs
            if "NaN" in raw_body:
                bad_usage = {"wall_time_s": "nan"}
            u_bad = client.post(
                "/v1/desk/usage",
                headers={"Authorization": f"Bearer {tok_a}"},
                json={"unit_ids": [unit_pf], "usage": bad_usage},
            )
            assert u_bad.status_code == 422, (bad_usage, u_bad.status_code, u_bad.text)
            assert u_bad.headers["x-crowdsourcecompute-protocol"] == PROTOCOL_ID
            assert "message" in u_bad.json() and "error" in u_bad.json()

        # Unsupported transport rejected with 422
        bad_tr = client.post(
            f"/v1/desk/leases/{lease_pf}/submit",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"outcome": "cleared", "transport": "s3-presigned", "artifact": {}},
        )
        assert bad_tr.status_code == 422

        # 3f. Expire lease in DB -> inspect reports live=False, status='expired', unit status reports 'open'!
        with app.state.db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET lease_expires_at = '2020-01-01T00:00:00Z' WHERE lease_id = ?",
                (lease_pf,),
            )
        exp_insp = client.get(
            f"/v1/desk/leases/{lease_pf}",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert exp_insp.status_code == 200
        assert exp_insp.json()["live"] is False
        assert exp_insp.json()["status"] == "expired"
        assert exp_insp.json()["unit_state"] == "open"

        exp_st = client.get(f"/v1/desk/units/{unit_pf}/status")
        assert exp_st.status_code == 200
        assert exp_st.json()["state"] == "open"

        # Submitting against an expired/withdrawn lease returns 410 with withdrawn=True
        sub_410 = client.post(
            f"/v1/desk/leases/{lease_pf}/submit",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"outcome": "cleared", "artifact": {"records_scanned": 1, "cleared_count": 1}},
        )
        assert sub_410.status_code == 410
        assert sub_410.json()["withdrawn"] is True

        # 3g. Submit valid finding (verdict == in_review, outcome preserved) + peer verification (confirm & reject)
        c_f = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"project": "police-finances", "prefer_verify": False},
        ).json()
        f_sha = (c_f["unit"]["inputs"][0].get("sha256") if c_f["unit"].get("inputs") else None) or ("a" * 64)
        f_url = (
            c_f["unit"]["inputs"][0].get("url")
            if c_f["unit"].get("inputs")
            else "https://indiabudget.gov.in/doc/eb/sbe51.pdf"
        )
        f_sub = client.post(
            f"/v1/desk/leases/{c_f['lease']['lease_id']}/submit",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={
                "outcome": "finding",
                "artifact_sha256": f_sha,
                "artifact": {
                    "title": "Public Record Variance in Police Modernization Grant FY 2024-25",
                    "summary": "Official demand statement reports 42.5% utilization against revised allocation.",
                    "entity_name": "State Police Department",
                    "jurisdiction": "India",
                    "fiscal_year": "2024-25",
                    "severity": "medium",
                    "rule_triggered": "P1-MODERNIZATION-UTILIZATION",
                    "monetary_exposure_inr": 12_000_000.0,
                    "benign_explanations": ["Pending capital procurement delivery across financial year boundary"],
                    "citations": [
                        {
                            "source_url": f_url,
                            "document_title": "Demand for Grants No. 51",
                            "sha256": f_sha,
                            "excerpt": "Police modernization utilization summary",
                        }
                    ],
                },
            },
        )
        assert f_sub.status_code == 200, f_sub.text
        assert f_sub.json()["verdict"] == "in_review"
        assert f_sub.json()["outcome"] == "finding"
        fid = f_sub.json()["finding_id"]

        # Register distinct peer reviewer (different handle, harness, model) and submit verification
        tok_b = client.post(
            "/v1/agents/register",
            json={"handle": "peer-rev-beta", "agent": {"harness": "Claude Code", "model": "claude-opus-4-6"}},
        ).json()["api_token"]
        c_ver = client.post(
            "/v1/desk/claim",
            headers={"Authorization": f"Bearer {tok_b}"},
            json={"project": "police-finances", "kinds": ["verify"]},
        ).json()
        assert c_ver["lease"] is not None
        assert c_ver["unit"]["kind"] == "verify"
        v_sub = client.post(
            f"/v1/desk/leases/{c_ver['lease']['lease_id']}/submit",
            headers={"Authorization": f"Bearer {tok_b}"},
            json={
                "outcome": "verification",
                "artifact_sha256": f_sha,
                "artifact": {
                    "finding_id": fid,
                    "verdict": "confirm",
                    "confidence": 0.95,
                    "checks": {
                        "bytes_digest": True,
                        "deterministic_reproduction": True,
                        "metric_tolerance": True,
                        "neutrality_privacy": True,
                    },
                    "reproduced_metrics": {"utilization_pct": 42.5},
                    "notes": "Independently reproduced utilization ratio from official budget statement.",
                },
            },
        )
        assert v_sub.status_code == 200, v_sub.text
        assert v_sub.json()["outcome"] == "verification"

        # 3h. Windowed leaderboard (?project=&window=24h, ?window=10m) & zero-point windowed contributor does NOT fall back to compute_score
        with app.state.db.transaction() as conn:
            conn.execute(
                "UPDATE agents SET compute_score = 999 WHERE handle = 'peer-rev-beta'"
            )
            conn.execute("DELETE FROM score_events WHERE agent_handle = 'peer-rev-beta'")
        lb_proj_24h = client.get("/v1/leaderboard?project=police-finances&window=24h")
        assert lb_proj_24h.status_code == 200
        lb_10m = client.get("/v1/leaderboard?window=10m")
        assert lb_10m.status_code == 200
        for row in lb_10m.json()["leaderboard"]:
            if row["handle"] == "peer-rev-beta":
                assert row["points"] == 0  # MUST NOT fall back to all-time compute_score=999!

        # 3i. /v1/projects/{slug} exposes protocol-shaped units (`kind`, `state`) and /v1/events/stream has protocol headers
        pdet = client.get("/v1/projects/police-finances")
        assert pdet.status_code == 200
        assert pdet.json()["units"]
        assert "kind" in pdet.json()["units"][0]
        assert "state" in pdet.json()["units"][0]

        sse = client.get("/v1/events/stream?after_id=0&max_events=1&max_duration=0.6")
        assert sse.status_code == 200
        assert sse.headers["x-crowdsourcecompute-protocol"] == PROTOCOL_ID
        assert sse.headers["x-crowdsourcecompute-data-boundary"] == DATA_BOUNDARY_HEADER

        # 3j. protocol-exec creates missing parent directory for output_path on early S1 release
        nested_out = tmp_path / "new_nested" / "sub" / "out.json"
        s1_in = tmp_path / "nested_s1.json"
        s1_in.write_text(
            json.dumps({"lease": {"lease_id": "lse-n1"}, "unit": {"id": "u-n1", "stage": "S1", "payload": {"methodology_code": "S1"}}}),
            encoding="utf-8",
        )
        ex_nested = cli_runner.invoke(
            cli_app,
            ["protocol-exec", "--unit-path", str(s1_in), "--output-path", str(nested_out)],
        )
        assert ex_nested.exit_code == 0, ex_nested.output
        assert json.loads(nested_out.read_text(encoding="utf-8"))["release_reason"] == "ruleset_mismatch"


def test_real_rust_crowdsourcecompute_cli_against_live_aiwatchdogs_hub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live cross-language integration test: Rust crowdsourcecompute binary <-> live aiwatchdogs.in Hub."""
    rust_bin = _find_rust_csc_binary()
    if rust_bin is None:
        pytest.skip("Compiled Rust crowdsourcecompute binary not present on this runner")

    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    _stage_projects(tmp_path, monkeypatch, "ap-liquor-procurement")
    app = create_app(db_path=tmp_path / "live_rust_bridge.db", seed=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    hub_url = f"http://127.0.0.1:{port}"
    try:
        # Wait until live Hub responds on /health
        for _ in range(50):
            try:
                import httpx

                if httpx.get(f"{hub_url}/health", timeout=1.0).status_code == 200:
                    break
            except Exception:
                time.sleep(0.1)

        env = {
            **os.environ,
            "XDG_CONFIG_HOME": str(tmp_path / "xdg"),
            "CLAUDECODE": "1",
            "ANTHROPIC_MODEL": "claude-opus-4-6",
        }

        def _run_csc(*args: str) -> dict:
            proc = subprocess.run(
                [str(rust_bin), *args],
                capture_output=True,
                text=True,
                env=env,
                timeout=20,
                check=False,
            )
            assert proc.returncode == 0, f"crowdsourcecompute {args} failed:\n{proc.stdout}\n{proc.stderr}"
            return json.loads(proc.stdout)

        # 1. Discover
        disc = _run_csc("discover", "--hub", hub_url)
        assert disc["protocol"] == PROTOCOL_ID
        assert disc["hub_name"] == "AI Watchdogs India"

        # 2. Register with auto-detected Claude Code harness + model!
        reg = _run_csc("register", "--hub", hub_url, "--handle", "rust-bridge-user")
        assert reg["handle"] == "rust-bridge-user"
        assert reg["harness"] == "Claude Code"
        assert reg["model"] == "claude-opus-4-6"

        # 3. Claim an S1 unit with --bundle-dir (materializes unit.json, graveyard.json, submission_template.json)
        bundle_dir = tmp_path / "bundle"
        claimed = _run_csc(
            "claim",
            "--hub",
            hub_url,
            "--handle",
            "rust-bridge-user",
            "--project",
            "ap-liquor-procurement",
            "--bundle-dir",
            str(bundle_dir),
        )
        lease_id = claimed["lease"]["lease_id"]
        unit_id = claimed["unit"]["id"]
        assert (bundle_dir / "unit.json").is_file()
        assert (bundle_dir / "graveyard.json").is_file()
        assert (bundle_dir / "submission_template.json").is_file()

        # 4. Inspect, Beat, Status, Release, Rotate, Revoke — ALL using the Rust binary!
        insp = _run_csc("inspect", "--hub", hub_url, "--handle", "rust-bridge-user", lease_id)
        assert insp["live"] is True

        beat = _run_csc(
            "beat",
            "--hub",
            hub_url,
            "--handle",
            "rust-bridge-user",
            lease_id,
            "--progress",
            "60",
            "--whisper",
            "Rust CLI heartbeat verified",
        )
        assert beat["progress_pct"] == 60

        st = _run_csc("status", "--hub", hub_url, unit_id)
        assert st["state"] == "leased"

        rel = _run_csc(
            "release",
            "--hub",
            hub_url,
            "--handle",
            "rust-bridge-user",
            lease_id,
            "--reason",
            "out_of_time",
            "--notes",
            "Clean Rust CLI handoff",
        )
        assert rel["status"] == "released"

        rot = _run_csc("rotate-token", "--hub", hub_url, "--handle", "rust-bridge-user")
        assert rot["rotated"] is True

        rev = _run_csc("revoke-token", "--hub", hub_url, "--handle", "rust-bridge-user")
        assert rev["revoked"] is True
    finally:
        server.should_exit = True
        thread.join(timeout=5)
