"""Regression tests for coding-agent onboarding & R1 reading loop reliability (Codex, Cursor, Claude Code, etc.)."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aiwatchdogs.cli import config as cfg_mod
from aiwatchdogs.cli import main as cli_main
from aiwatchdogs.cli.config import (
    ENV_API_TOKEN,
    ENV_CONFIG_PATH,
    ENV_HANDLE,
    AgentConfig,
    find_temp_fallback_configs,
    get_handle_config_path,
    save_config,
    save_config_with_fallback,
)
from aiwatchdogs.cli.runner import CLI_USER_AGENT, AgentRunner
from aiwatchdogs.core.models import LoadedDataset
from aiwatchdogs.core.safety import scrub_pii
from aiwatchdogs.hub.app import create_app
from aiwatchdogs.hub.templates import render_join_txt
from aiwatchdogs.projects import validate_project

cli_runner = CliRunner()

SAMPLE_PDF_SHA = "b" * 64
SAMPLE_GT = {
    "actual_plan": 100.0,
    "actual_non_plan": 50.0,
    "actual_total": 150.0,
    "be_prev_plan": 110.0,
    "be_prev_non_plan": 55.0,
    "be_prev_total": 165.0,
    "re_prev_plan": 105.0,
    "re_prev_non_plan": 52.0,
    "re_prev_total": 157.0,
    "be_plan": 120.0,
    "be_non_plan": 60.0,
    "be_total": 180.0,
}
PAGE_1 = (
    "Actual 2013-2014 Budget 2014-2015 Revised 2014-2015 Budget 2015-2016\n"
    "Plan Non-Plan Total Plan Non-Plan Total Plan Non-Plan Total Plan Non-Plan Total\n"
    "1.01 Scheme Alpha 60.00 30.00 90.00 65.00 35.00 100.00 62.00 32.00 94.00 70.00 40.00 110.00\n"
    "1.02 Scheme Beta 40.00 20.00 60.00 45.00 20.00 65.00 43.00 20.00 63.00 50.00 20.00 70.00\n"
    "Grand Total 100.00 50.00 150.00 110.00 55.00 165.00 105.00 52.00 157.00 120.00 60.00 180.00\n"
)


def _valid_extraction(sha: str = SAMPLE_PDF_SHA) -> dict[str, Any]:
    return {
        "document_sha256": sha,
        "page": 1,
        "pages": [1],
        "column_headers": [
            "Actual 2013-2014",
            "Budget 2014-2015",
            "Revised 2014-2015",
            "Budget 2015-2016",
            "Plan",
            "Non-Plan",
            "Total",
        ],
        "printed_grand_total": dict(SAMPLE_GT),
        "rows": [
            {
                "page": 1,
                "line_number": "1.01",
                "label": "Scheme Alpha",
                "actual_plan": 60.0,
                "actual_non_plan": 30.0,
                "actual_total": 90.0,
                "be_prev_plan": 65.0,
                "be_prev_non_plan": 35.0,
                "be_prev_total": 100.0,
                "re_prev_plan": 62.0,
                "re_prev_non_plan": 32.0,
                "re_prev_total": 94.0,
                "be_plan": 70.0,
                "be_non_plan": 40.0,
                "be_total": 110.0,
                "verbatim_quote": "1.01 Scheme Alpha 60.00 30.00 90.00 65.00 35.00 100.00 62.00 32.00 94.00 70.00 40.00 110.00",
            },
            {
                "page": 1,
                "line_number": "1.02",
                "label": "Scheme Beta",
                "actual_plan": 40.0,
                "actual_non_plan": 20.0,
                "actual_total": 60.0,
                "be_prev_plan": 45.0,
                "be_prev_non_plan": 20.0,
                "be_prev_total": 65.0,
                "re_prev_plan": 43.0,
                "re_prev_non_plan": 20.0,
                "re_prev_total": 63.0,
                "be_plan": 50.0,
                "be_non_plan": 20.0,
                "be_total": 70.0,
                "verbatim_quote": "1.02 Scheme Beta 40.00 20.00 60.00 45.00 20.00 65.00 43.00 20.00 63.00 50.00 20.00 70.00",
            },
        ],
    }


def _seed_r1_hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    pdir = tmp_path / "projects"
    pages_dir = pdir / "union-budget-unspent-funds" / "reading_pages"
    pages_dir.mkdir(parents=True)
    bundle_bytes = json.dumps(
        {
            "task_id": "r1-test-d1",
            "document_sha256": SAMPLE_PDF_SHA,
            "source_url": "https://www.indiabudget.gov.in/budget2015-2016/ub2015-16/eb/sbe1.pdf",
            "pages": {"1": PAGE_1},
        }
    ).encode("utf-8")
    bundle_sha = hashlib.sha256(bundle_bytes).hexdigest()
    (pages_dir / "r1-test-d1.json").write_bytes(bundle_bytes)

    project_doc = {
        "slug": "union-budget-unspent-funds",
        "project_code": "P3",
        "title": "Union Budget Test Audit",
        "summary": "Live R1 test project verifying coding-agent reading loop.",
        "posted_by": {"name": "AI Watchdogs India"},
        "pillar": "budget",
        "methodology_code": "UB1",
        "jurisdiction": "Union of India",
        "authority": "Ministry of Finance",
        "status": "active",
        "priority": 1,
        "sources": [
            {
                "name": "Test Demand 1 PDF",
                "publisher": "Ministry of Finance",
                "url": "https://www.indiabudget.gov.in/budget2015-2016/ub2015-16/eb/sbe1.pdf",
            }
        ],
        "tasks": [
            {
                "id": "r1-test-d1",
                "title": "AI read · Test Demand 1",
                "instructions": "Extract Section A rows.",
                "type": "extract_data",
                "methodology_code": "R1",
                "dataset_key": "ub-reading-test-d1",
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "estimated_tokens": 12000,
                "estimate_basis": "1 test table page.",
                "payload": {
                    "artifact_title": "Test Demand 1 PDF",
                    "retrieval_url": "https://www.indiabudget.gov.in/budget2015-2016/ub2015-16/eb/sbe1.pdf",
                    "expected_sha256": SAMPLE_PDF_SHA,
                    "official_publisher": "Ministry of Finance",
                    "source_landing_page": "https://www.indiabudget.gov.in/budget2015-2016/ub2015-16/eb/stat2.htm",
                    "context": {
                        "reading": {
                            "document_type": "union_budget_sbe",
                            "page_count": 1,
                            "table_pages": [1, 1],
                            "min_rows": 2,
                            "page_texts_path": "union-budget-unspent-funds/reading_pages/r1-test-d1.json",
                            "page_texts_sha256": bundle_sha,
                            "periods": [
                                "Actual 2013-2014",
                                "Budget 2014-2015",
                                "Revised 2014-2015",
                                "Budget 2015-2016",
                            ],
                            "subcolumns": ["Plan", "Non-Plan", "Total"],
                            "expected_grand_total": dict(SAMPLE_GT),
                        }
                    },
                },
            }
        ],
    }
    assert validate_project(project_doc, filename_stem="union-budget-unspent-funds") == []
    (pdir / "union-budget-unspent-funds.json").write_text(json.dumps(project_doc), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(pdir))
    monkeypatch.delenv("AIWATCHDOGS_KEEP_LEGACY_MISSIONS", raising=False)
    monkeypatch.setenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", "1")
    return pdir, bundle_sha


def _isolate_config_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    monkeypatch.delenv(ENV_CONFIG_PATH, raising=False)
    monkeypatch.delenv(ENV_HANDLE, raising=False)
    monkeypatch.delenv(ENV_API_TOKEN, raising=False)
    legacy = tmp_path / "home_cfg" / "aiwatchdogs" / "config.json"
    temp_agents = tmp_path / "sandbox_tmp" / "agents"
    monkeypatch.setattr(cfg_mod, "DEFAULT_CONFIG_PATH", legacy)
    monkeypatch.setattr(cfg_mod, "_fallback_temp_agents_dir", lambda: temp_agents)
    monkeypatch.setattr(cli_main, "_fallback_temp_agents_dir", lambda: temp_agents)
    return legacy, temp_agents


def _enforce_readonly_dir(ro_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Enforce read-only semantics on ro_dir even when tests run as root (uid 0)."""
    ro_dir.chmod(0o500)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        ro_resolved = ro_dir.resolve()
        orig_mkdir = Path.mkdir
        orig_write_text = Path.write_text
        orig_open = os.open

        def _is_under_ro(target: Any) -> bool:
            try:
                p = Path(target).resolve()
                return p == ro_resolved or ro_resolved in p.parents
            except OSError:
                return False

        def _guarded_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
            if _is_under_ro(self) and self.resolve() != ro_resolved:
                raise PermissionError(errno.EACCES, "Permission denied (simulated for root)", str(self))
            return orig_mkdir(self, *args, **kwargs)

        def _guarded_write_text(self: Path, *args: Any, **kwargs: Any) -> int:
            if _is_under_ro(self):
                raise PermissionError(errno.EACCES, "Permission denied (simulated for root)", str(self))
            return orig_write_text(self, *args, **kwargs)

        def _guarded_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if (flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND)) and _is_under_ro(path):
                raise PermissionError(errno.EACCES, "Permission denied (simulated for root)", str(path))
            return orig_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(Path, "mkdir", _guarded_mkdir)
        monkeypatch.setattr(Path, "write_text", _guarded_write_text)
        monkeypatch.setattr(os, "open", _guarded_os_open)


def test_sandbox_temp_fallback_discovered_without_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In Codex-style read-only ~/.config sandboxes, read-claim/read-submit find temp fallback credentials."""
    legacy, temp_agents = _isolate_config_env(tmp_path, monkeypatch)
    monkeypatch.setattr(cli_main, "detect_github_handle", lambda: (None, ""))

    ro_parent = legacy.parent.parent
    ro_parent.mkdir(parents=True, exist_ok=True)
    _enforce_readonly_dir(ro_parent, monkeypatch)
    try:
        cfg = AgentConfig(
            handle="civic-codex-1234",
            hub_url="https://aiwatchdogs.in",
            api_token="awd_sandbox_token_999",
            coding_agent="Codex",
            coding_agent_model="gpt-6",
        )
        saved_path, used_fallback = save_config_with_fallback(cfg, path=get_handle_config_path(cfg.handle))
        assert used_fallback is True
        assert saved_path == temp_agents / "civic-codex-1234.json"

        found = find_temp_fallback_configs(hub_url="https://aiwatchdogs.in")
        assert len(found) == 1 and found[0][0].handle == "civic-codex-1234"

        loaded, loaded_path = cli_main._load_saved_config_for_command(None, hub_url="https://aiwatchdogs.in")
        assert loaded is not None
        assert loaded.handle == "civic-codex-1234"
        assert loaded.api_token == "awd_sandbox_token_999"
        assert loaded_path == saved_path
    finally:
        ro_parent.chmod(0o700)


def test_multi_handle_machine_disambiguates_via_github_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """read-claim / read-submit without --handle use local GitHub handle when multiple profiles exist."""
    _isolate_config_env(tmp_path, monkeypatch)
    save_config(
        AgentConfig(handle="alice", hub_url="https://aiwatchdogs.in", api_token="tok-alice"),
        path=get_handle_config_path("alice"),
    )
    save_config(
        AgentConfig(handle="bob", hub_url="https://aiwatchdogs.in", api_token="tok-bob"),
        path=get_handle_config_path("bob"),
    )
    monkeypatch.setattr(cli_main, "detect_github_handle", lambda: ("alice", "git config"))

    loaded, _ = cli_main._load_saved_config_for_command(None, hub_url="https://aiwatchdogs.in")
    assert loaded is not None
    assert loaded.handle == "alice"
    assert loaded.api_token == "tok-alice"


def test_read_claim_does_not_leave_lease_note_and_hub_pinned_fallback_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """read-claim skips foreground .lease notes (so Step 1B never kills R1) and falls back to Hub pinned pages."""
    _seed_r1_hub(tmp_path, monkeypatch)
    _isolate_config_env(tmp_path, monkeypatch)
    monkeypatch.setattr(cli_main, "detect_github_handle", lambda: ("codex_tester", "git config"))

    app = create_app(db_path=tmp_path / "r1_cli.db", seed=True)
    with TestClient(app, base_url="http://testserver") as client:
        reg = client.post(
            "/api/agents/register",
            headers={"User-Agent": CLI_USER_AGENT},
            json={
                "handle": "codex_tester",
                "provider": "rule-engine",
                "model": "deterministic-python-v1",
                "coding_agent": "Codex",
                "coding_agent_model": "gpt-6",
            },
        ).json()
        cfg = AgentConfig(
            handle="codex_tester",
            hub_url="http://testserver",
            api_token=reg["api_token"],
            coding_agent="Codex",
            coding_agent_model="gpt-6",
        )
        cfg_file = save_config(cfg, path=get_handle_config_path("codex_tester"))

        # Check new Hub pinned reading-pages endpoint directly
        pages_resp = client.get("/api/missions/union-budget-unspent-funds/reading-pages/prj-r1-test-d1")
        assert pages_resp.status_code == 200
        assert "must-revalidate" in pages_resp.headers.get("cache-control", "")
        assert pages_resp.headers.get("etag")

        # Wire CLI AgentRunner to our local TestClient and simulate indiabudget.gov.in returning HTTP 403
        orig_init = AgentRunner.__init__

        def _patched_init(self: AgentRunner, *args: Any, **kwargs: Any) -> None:
            kwargs["http_client"] = client
            orig_init(self, *args, **kwargs)

        monkeypatch.setattr(AgentRunner, "__init__", _patched_init)
        monkeypatch.setattr(
            AgentRunner,
            "_load_task_dataset",
            lambda self, payload, **kw: (_ for _ in ()).throw(PermissionError("Remote source returned HTTP 403")),
        )

        bundle_out = tmp_path / "reading-r1-test-d1.json"
        res_claim = cli_runner.invoke(
            cli_main.app,
            [
                "read-claim",
                "--hub",
                "http://testserver",
                "--project",
                "union-budget-unspent-funds",
                "--out",
                str(bundle_out),
                "--allow-insecure-http",
            ],
        )
        assert res_claim.exit_code == 0, res_claim.output
        assert bundle_out.is_file()
        assert "loaded SHA-256-verified pinned page text from Hub" in " ".join(res_claim.output.split())
        # Critical: NO .lease file written by read-claim!
        assert not Path(f"{cfg_file}.lease").exists()

        bundle_data = json.loads(bundle_out.read_text(encoding="utf-8"))
        lease_id = bundle_data["lease_id"]
        assert "1" in bundle_data["page_texts"]

        # Running a Step 1B rule-engine runner now MUST NOT release the active R1 lease!
        with AgentRunner(
            cfg,
            http_client=client,
            config_path=cfg_file,
            allow_insecure_http=True,
        ) as step1b_runner:
            assert step1b_runner.recover_interrupted_lease() is False
            summary = step1b_runner.run_loop(max_tasks=1, continuous=False)
            assert summary.stopped_reason == "queue_empty"

        # Now submit an invalid 1-row extraction first -> read-submit catches min_rows locally
        bad_file = tmp_path / "bad_extraction.json"
        bad_ext = _valid_extraction()
        bad_ext["rows"] = bad_ext["rows"][:1]
        bad_file.write_text(json.dumps(bad_ext), encoding="utf-8")
        res_bad = cli_runner.invoke(
            cli_main.app,
            [
                "read-submit",
                lease_id,
                str(bad_file),
                "--bundle",
                str(bundle_out),
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_bad.exit_code == 1
        assert "Local deterministic verification failed" in res_bad.output

        # Submit without --bundle using bad extraction -> Hub returns HTTP 422 and CLI shows detail cleanly
        res_hub_422 = cli_runner.invoke(
            cli_main.app,
            [
                "read-submit",
                lease_id,
                str(bad_file),
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_hub_422.exit_code == 1
        assert "Hub rejected reading submission (HTTP 422)" in res_hub_422.output

        # Now submit valid extraction -> succeeds on the still-live lease!
        good_file = tmp_path / "good_extraction.json"
        good_file.write_text(json.dumps(_valid_extraction()), encoding="utf-8")
        res_ok = cli_runner.invoke(
            cli_main.app,
            [
                "read-submit",
                lease_id,
                str(good_file),
                "--bundle",
                str(bundle_out),
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_ok.exit_code == 0, res_ok.output
        assert "accepted and verified by Hub" in res_ok.output


def test_join_txt_and_scrub_pii_fast_path() -> None:
    join_txt = render_join_txt("https://aiwatchdogs.in")
    assert "read-submit <LEASE_ID> extraction.json --bundle <BUNDLE_JSON> --hub 'https://aiwatchdogs.in'" in join_txt
    assert "do not start Step 1B concurrently on the same handle while holding an active R1 lease" in join_txt
    assert '"reading_extraction"' in join_txt

    # PR #108 fast-path preserves exact behavior on plain ASCII, Aadhaar, and Devanagari digits
    plain, cats = scrub_pii("Union Budget 2024-25 Demand 51 Rs 11,400.50 crore")
    assert plain == "Union Budget 2024-25 Demand 51 Rs 11,400.50 crore"
    assert cats == []

    redacted, cats2 = scrub_pii("Name Ram Kumar 2345 6789 0124 45 5000 12")
    assert "[REDACTED_AADHAAR]" in redacted
    assert "aadhaar" in cats2

    devanagari, cats3 = scrub_pii("आधार २३४५ ६७८९ ०१२४")
    assert "[REDACTED_AADHAAR]" in devanagari
    assert "aadhaar" in cats3


def test_read_claim_falls_back_to_temp_dir_on_readonly_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When --out is omitted and CWD is read-only (sandbox), read-claim writes to temp dir without leaking lease."""
    _seed_r1_hub(tmp_path, monkeypatch)
    _, temp_agents = _isolate_config_env(tmp_path, monkeypatch)
    monkeypatch.setattr(cli_main, "detect_github_handle", lambda: ("codex_ro_cwd", "git config"))

    app = create_app(db_path=tmp_path / "r1_ro_cwd.db", seed=True)
    with TestClient(app, base_url="http://testserver") as client:
        reg = client.post(
            "/api/agents/register",
            headers={"User-Agent": CLI_USER_AGENT},
            json={
                "handle": "codex_ro_cwd",
                "provider": "rule-engine",
                "model": "deterministic-python-v1",
                "coding_agent": "Codex",
                "coding_agent_model": "gpt-6",
            },
        ).json()
        cfg = AgentConfig(
            handle="codex_ro_cwd",
            hub_url="http://testserver",
            api_token=reg["api_token"],
            coding_agent="Codex",
            coding_agent_model="gpt-6",
        )
        save_config(cfg, path=get_handle_config_path("codex_ro_cwd"))

        orig_init = AgentRunner.__init__

        def _patched_init(self: AgentRunner, *args: Any, **kwargs: Any) -> None:
            kwargs["http_client"] = client
            orig_init(self, *args, **kwargs)

        monkeypatch.setattr(AgentRunner, "__init__", _patched_init)
        monkeypatch.setattr(
            AgentRunner,
            "_load_task_dataset",
            lambda self, payload, **kw: (_ for _ in ()).throw(httpx.ConnectError("sandbox blocked indiabudget")),
        )

        ro_cwd = tmp_path / "readonly_cwd"
        ro_cwd.mkdir()
        _enforce_readonly_dir(ro_cwd, monkeypatch)
        monkeypatch.chdir(ro_cwd)
        try:
            res = cli_runner.invoke(
                cli_main.app,
                [
                    "read-claim",
                    "--hub",
                    "http://testserver",
                    "--project",
                    "union-budget-unspent-funds",
                    "--allow-insecure-http",
                ],
            )
            assert res.exit_code == 0, res.output
            fallback_bundle = temp_agents.parent / "reading-prj-r1-test-d1.json"
            assert fallback_bundle.is_file()
        finally:
            ro_cwd.chmod(0o700)


def test_ambiguous_temp_fallback_profiles_require_explicit_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When several sandbox temp profiles exist and GitHub detection cannot disambiguate, require --handle."""
    _, temp_agents = _isolate_config_env(tmp_path, monkeypatch)
    monkeypatch.setattr(cli_main, "detect_github_handle", lambda: (None, ""))

    temp_agents.mkdir(parents=True, exist_ok=True)
    save_config(
        AgentConfig(handle="alice_sandbox", hub_url="https://aiwatchdogs.in", api_token="awd_alice_token_123456"),
        path=temp_agents / "alice_sandbox.json",
    )
    save_config(
        AgentConfig(handle="bob_sandbox", hub_url="https://aiwatchdogs.in", api_token="awd_bob_token_654321"),
        path=temp_agents / "bob_sandbox.json",
    )

    for argv in (
        ["read-claim", "--hub", "https://aiwatchdogs.in"],
        ["run", "--hub", "https://aiwatchdogs.in", "--max-tasks", "1"],
        ["join", "--yes", "--dry-run", "--hub", "https://aiwatchdogs.in"],
    ):
        res = cli_runner.invoke(cli_main.app, argv)
        assert res.exit_code == 2, f"{argv}: {res.output}"
        assert "alice_sandbox" in res.output and "bob_sandbox" in res.output
        assert "--handle" in res.output

    loaded_alice, _ = cli_main._load_saved_config_for_command("alice_sandbox", hub_url="https://aiwatchdogs.in")
    assert loaded_alice is not None
    assert loaded_alice.handle == "alice_sandbox"
    assert loaded_alice.api_token == "awd_alice_token_123456"


def test_reading_pages_endpoint_cache_headers_and_etag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only hash-addressed reading-pages URLs may be cached as immutable; unhashed/mismatched URLs must revalidate."""
    _, bundle_sha = _seed_r1_hub(tmp_path, monkeypatch)
    app = create_app(db_path=tmp_path / "r1_cache.db", seed=True)
    url = "/api/missions/union-budget-unspent-funds/reading-pages/prj-r1-test-d1"
    with TestClient(app, base_url="http://testserver") as client:
        r_unhashed = client.get(url)
        assert r_unhashed.status_code == 200
        assert r_unhashed.headers["cache-control"] == "public, max-age=0, must-revalidate"
        assert r_unhashed.headers["etag"] == f'"{bundle_sha}"'

        r_not_modified = client.get(url, headers={"If-None-Match": f'"{bundle_sha}"'})
        assert r_not_modified.status_code == 304
        assert r_not_modified.headers["etag"] == f'"{bundle_sha}"'

        r_hashed = client.get(f"{url}?sha256={bundle_sha}")
        assert r_hashed.status_code == 200
        assert r_hashed.headers["cache-control"] == "public, max-age=86400, immutable"
        assert r_hashed.headers["etag"] == f'"{bundle_sha}"'

        r_stale = client.get(f"{url}?sha256={'0' * 64}")
        assert r_stale.status_code == 200
        assert r_stale.headers["cache-control"] == "public, max-age=0, must-revalidate"


