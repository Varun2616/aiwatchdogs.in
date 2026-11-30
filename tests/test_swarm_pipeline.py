"""End-to-end tests for the 3-stage AI Swarm Civic Audit Pipeline (S1 -> R1 -> X1) and anti-parking fixes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aiwatchdogs.cli import config as cli_config
from aiwatchdogs.cli import main as cli_main
from aiwatchdogs.cli.config import AgentConfig, get_handle_config_path, save_config
from aiwatchdogs.cli.runner import CLI_USER_AGENT, AgentRunner
from aiwatchdogs.connectors.loader import LoadedDataset
from aiwatchdogs.engines.reading_verifier import verify_document_extraction
from aiwatchdogs.engines.swarm_verifier import (
    is_official_public_record_url,
    verify_cross_check_submission,
    verify_generalized_reading_agreement,
    verify_source_discovery,
)
from aiwatchdogs.hub.app import create_app
from aiwatchdogs.projects import sync_projects, validate_project

cli_runner = CliRunner()


def _sample_s1_project(slug: str = "east-singhbhum-test") -> dict[str, Any]:
    return {
        "slug": slug,
        "title": "East Singhbhum District Public Spending Audit",
        "summary": "Auditing East Singhbhum district public works and DMFT disbursements using official public records.",
        "posted_by": {"name": "Abhishek", "handle": "gietabhi10", "url": "https://github.com/gietabhi10"},
        "pillar": "budget",
        "status": "active",
        "methodology_code": "S1",
        "jurisdiction": "East Singhbhum, Jharkhand",
        "authority": "Office of the Deputy Commissioner, East Singhbhum",
        "scope": [
            "Reconcile annual district plan allocations against published expenditure reports",
            "Compare approved DMFT project sanctions against reported disbursement figures",
        ],
        "out_of_scope": [
            "Anything about private individuals",
            "Investigations beyond published public records",
        ],
        "statutory_anchors": [
            "Mines and Minerals (Development and Regulation) Act, 1957 Section 9B",
        ],
        "sources": [
            {
                "name": "East Singhbhum District Official Portal",
                "publisher": "District Administration, East Singhbhum",
                "url": "https://jamshedpur.nic.in/",
            },
        ],
        "tasks": [
            {
                "id": f"{slug}-discover-1",
                "type": "find_sources",
                "methodology_code": "S1",
                "title": "Locate official East Singhbhum DMFT expenditure ledgers",
                "instructions": "Find official PDF/CSV DMFT expenditure statements on jamshedpur.nic.in and submit verified SHA-256s.",
                "dataset_key": f"{slug}-discovery-1",
                "financial_quantity_type": "not_applicable",
                "estimated_tokens": 200000,
                "estimate_basis": "Stage 1 swarm discovery across official district portals",
                "payload": {
                    "official_publisher": "District Administration, East Singhbhum",
                    "source_landing_page": "https://jamshedpur.nic.in/",
                    "context": {
                        "discovery": {
                            "audit_question": "Compare sanctioned DMFT project allocations against actual expenditure reported in official ledgers.",
                            "seed_urls": ["https://jamshedpur.nic.in/"],
                            "max_sources": 5,
                            "extraction_schema": {
                                "document_type": "public_record",
                                "extraction_goal": "Extract each DMFT work: label, sanctioned_cr, spent_cr, and verbatim quote.",
                                "required_fields": ["label", "sanctioned_cr", "spent_cr"],
                                "numeric_fields": ["sanctioned_cr", "spent_cr"],
                                "min_rows": 2,
                                "spawn_cross_check": True,
                            },
                        }
                    },
                },
            }
        ],
        "planned_tasks": [],
    }


def _isolate_cli_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg_root = tmp_path / "cfg_home"
    cfg_root.mkdir(parents=True, exist_ok=True)
    default_cfg = cfg_root / "config.json"
    monkeypatch.setattr(cli_config, "DEFAULT_CONFIG_PATH", default_cfg)
    monkeypatch.setattr(cli_config, "_fallback_temp_agents_dir", lambda: tmp_path / "temp_fb" / "agents")
    monkeypatch.setattr(cli_main, "_fallback_temp_agents_dir", lambda: tmp_path / "temp_fb" / "agents")
    for env_k in ("AIWATCHDOGS_CONFIG_PATH", "AIWATCHDOGS_HANDLE", "AIWATCHDOGS_API_TOKEN", "AIWATCHDOGS_HUB_URL"):
        monkeypatch.delenv(env_k, raising=False)
    return cfg_root


def test_s1_project_validation_accepts_lightweight_swarm_project_and_rejects_bad_inputs() -> None:
    proj = _sample_s1_project()
    assert validate_project(proj, filename_stem=proj["slug"]) == []

    # Missing discovery context is rejected
    bad_ctx = _sample_s1_project()
    bad_ctx["tasks"][0]["payload"]["context"] = {}
    errs = validate_project(bad_ctx, filename_stem=bad_ctx["slug"])
    assert any("context.discovery" in e for e in errs)

    # Excessive max_sources (> 25) is rejected
    bad_cap = _sample_s1_project()
    bad_cap["tasks"][0]["payload"]["context"]["discovery"]["max_sources"] = 99
    errs_cap = validate_project(bad_cap, filename_stem=bad_cap["slug"])
    assert any("max_sources" in e for e in errs_cap)

    # Non-HTTPS seed URL is rejected
    bad_url = _sample_s1_project()
    bad_url["tasks"][0]["payload"]["context"]["discovery"]["seed_urls"] = ["http://127.0.0.1/secret.pdf"]
    errs_url = validate_project(bad_url, filename_stem=bad_url["slug"])
    assert any("seed_urls" in e for e in errs_url)


def test_s1_source_discovery_domain_and_safety_guardrails() -> None:
    ok_nic, _ = is_official_public_record_url("https://jamshedpur.nic.in/dmft-2025.pdf")
    assert ok_nic
    ok_sansad, _ = is_official_public_record_url("https://sansad.in/getFile/annex/AU265.pdf")
    assert ok_sansad

    # Rejects non-official random domains, non-Indian .gov, broad .edu.in, SSRF private IPs, and HTTP
    ok_blog, reason_blog = is_official_public_record_url("https://random-blog.example.com/report.pdf")
    assert not ok_blog and "not an official" in reason_blog
    ok_us_gov, _ = is_official_public_record_url("https://data.gov/some-file.pdf")
    assert not ok_us_gov
    ok_edu, _ = is_official_public_record_url("https://example-college.edu.in/paper.pdf")
    assert not ok_edu
    ok_ssrf, _ = is_official_public_record_url("https://169.254.169.254/latest/meta-data/")
    assert not ok_ssrf
    ok_http, _ = is_official_public_record_url("http://jamshedpur.nic.in/dmft.pdf")
    assert not ok_http

    # Explicitly allowed domain from project sources passes
    ok_extra, _ = is_official_public_record_url(
        "https://openbudgetsindia.org/dataset/jharkhand.csv",
        extra_allowed_domains={"openbudgetsindia.org"},
    )
    assert ok_extra

    # verify_source_discovery rejects bad domain, PII, accusatory wording, and duplicates
    valid_sha = "a" * 64
    res_bad = verify_source_discovery(
        [
            {
                "url": "https://evil-site.example.org/file.pdf",
                "sha256": valid_sha,
                "byte_length": 2048,
                "content_type": "application/pdf",
                "title": "District corruption scam ledger",
                "official_publisher": "District Office",
                "relevance_quote": "DMFT budget expenditure 2024-25 total 145 crore",
            }
        ]
    )
    assert not res_bad.accepted
    assert any("not an official" in e for e in res_bad.errors)

    res_dup = verify_source_discovery(
        [
            {
                "url": "https://jamshedpur.nic.in/dmft-2025.pdf",
                "sha256": valid_sha,
                "byte_length": 4096,
                "content_type": "application/pdf",
                "title": "DMFT Expenditure Ledger FY2024-25",
                "official_publisher": "District Administration, East Singhbhum",
                "relevance_quote": "DMFT expenditure statement FY2024-25 showing sanctioned and spent funds",
            }
        ],
        existing_sha256s={valid_sha},
    )
    assert not res_dup.accepted
    assert any("duplicates" in e for e in res_dup.errors)


def test_generalized_r1_verifier_and_two_model_agreement() -> None:
    doc_sha = "b" * 64
    page_text = (
        "East Singhbhum DMFT Ledger FY 2024-25\n"
        "1. Primary Health Centre Upgrade Potka | Sanctioned: 12.50 Cr | Spent: 3.10 Cr\n"
        "2. Rural Drinking Water Pipeline Ghatshila | Sanctioned: 18.00 Cr | Spent: 4.50 Cr\n"
    )
    good_sub = {
        "document_sha256": doc_sha,
        "page": 1,
        "rows": [
            {
                "page": 1,
                "label": "Primary Health Centre Upgrade Potka",
                "sanctioned_cr": 12.50,
                "spent_cr": 3.10,
                "verbatim_quote": "Primary Health Centre Upgrade Potka | Sanctioned: 12.50 Cr | Spent: 3.10 Cr",
            },
            {
                "page": 1,
                "label": "Rural Drinking Water Pipeline Ghatshila",
                "sanctioned_cr": 18.00,
                "spent_cr": 4.50,
                "verbatim_quote": "Rural Drinking Water Pipeline Ghatshila | Sanctioned: 18.00 Cr | Spent: 4.50 Cr",
            },
        ],
    }

    # With text layer -> deterministic_verified (no printed_grand_total needed for public_record!)
    res_text = verify_document_extraction(
        good_sub,
        document_type="public_record",
        expected_sha256=doc_sha,
        page_texts={1: page_text},
        required_fields=["label", "sanctioned_cr", "spent_cr"],
        numeric_fields=["sanctioned_cr", "spent_cr"],
        min_rows=2,
    )
    assert res_text.accepted
    assert res_text.verification_mode == "deterministic_verified"
    assert res_text.column_sums["sanctioned_cr"] == pytest.approx(30.50)
    assert res_text.column_sums["spent_cr"] == pytest.approx(7.60)

    # Without server-pinned text layer -> requires_second_model
    res_no_text = verify_document_extraction(
        good_sub,
        document_type="public_record",
        expected_sha256=doc_sha,
        page_texts=None,
        required_fields=["label", "sanctioned_cr", "spent_cr"],
        numeric_fields=["sanctioned_cr", "spent_cr"],
        min_rows=2,
    )
    assert res_no_text.accepted
    assert res_no_text.verification_mode == "requires_second_model"

    # Fabricated figure not on page -> rejected
    bad_sub = json.loads(json.dumps(good_sub))
    bad_sub["rows"][0]["spent_cr"] = 99.99
    res_bad = verify_document_extraction(
        bad_sub,
        document_type="public_record",
        expected_sha256=doc_sha,
        page_texts={1: page_text},
        required_fields=["label", "sanctioned_cr", "spent_cr"],
        numeric_fields=["sanctioned_cr", "spent_cr"],
        min_rows=2,
    )
    assert not res_bad.accepted
    assert any("not printed on page 1" in e for e in res_bad.errors)

    # Swapped figure from another row on the same page (printed on page, NOT in row's own quote) -> rejected!
    swapped_quote_sub = json.loads(json.dumps(good_sub))
    swapped_quote_sub["rows"][0]["spent_cr"] = 4.50  # printed on row 2, not in row 1's verbatim_quote
    res_swapped_q = verify_document_extraction(
        swapped_quote_sub,
        document_type="public_record",
        expected_sha256=doc_sha,
        page_texts={1: page_text},
        required_fields=["label", "sanctioned_cr", "spent_cr"],
        numeric_fields=["sanctioned_cr", "spent_cr"],
        min_rows=2,
    )
    assert not res_swapped_q.accepted
    assert any("not present in verbatim_quote" in e for e in res_swapped_q.errors)

    # Fabricated entity label paired with real quote -> rejected!
    fake_label_sub = json.loads(json.dumps(good_sub))
    fake_label_sub["rows"][0]["label"] = "Imaginary Express Highway Ranchi"
    res_fake_lbl = verify_document_extraction(
        fake_label_sub,
        document_type="public_record",
        expected_sha256=doc_sha,
        page_texts={1: page_text},
        required_fields=["label", "sanctioned_cr", "spent_cr"],
        numeric_fields=["sanctioned_cr", "spent_cr"],
        min_rows=2,
    )
    assert not res_fake_lbl.accepted
    assert any("not grounded in page 1" in e for e in res_fake_lbl.errors)

    # 2-model agreement passes on matching extraction, fails on diverging numbers OR swapped row amounts!
    agreed, details = verify_generalized_reading_agreement(
        good_sub,
        good_sub,
        document_type="public_record",
        first_column_sums=res_text.column_sums,
        second_column_sums=res_text.column_sums,
    )
    assert agreed, details

    swapped_rows_sub = json.loads(json.dumps(good_sub))
    swapped_rows_sub["rows"][0]["sanctioned_cr"] = 18.00
    swapped_rows_sub["rows"][1]["sanctioned_cr"] = 12.50
    agreed_swapped, details_swapped = verify_generalized_reading_agreement(
        good_sub,
        swapped_rows_sub,
        document_type="public_record",
        first_column_sums=res_text.column_sums,
        second_column_sums=res_text.column_sums,  # identical totals, swapped rows!
    )
    assert not agreed_swapped
    assert details_swapped["mismatches"]

    missing_col_sub = json.loads(json.dumps(good_sub))
    for r in missing_col_sub["rows"]:
        r.pop("spent_cr", None)
    agreed_missing_col, details_missing_col = verify_generalized_reading_agreement(
        good_sub,
        missing_col_sub,
        document_type="public_record",
        first_column_sums=res_text.column_sums,
        second_column_sums={"sanctioned_cr": 30.50},
    )
    assert not agreed_missing_col
    assert any("missing column" in m.lower() for m in details_missing_col["mismatches"])

    disagreed, details_bad = verify_generalized_reading_agreement(
        good_sub,
        bad_sub,
        document_type="public_record",
        first_column_sums=res_text.column_sums,
        second_column_sums={"sanctioned_cr": 30.50, "spent_cr": 104.49},
    )
    assert not disagreed
    assert details_bad["mismatches"]

    # Two-body ledger with printed_grand_total: swapping amounts across bodies MUST disagree even when totals match!
    cag_reader_1 = {
        "document_sha256": doc_sha,
        "page": 168,
        "printed_grand_total": {"recovery_lakh": 4.61},
        "rows": [
            {
                "page": 168,
                "label": "Steel Authority of India Limited",
                "recovery_lakh": 3.61,
                "verbatim_quote": "Steel Authority of India Limited recovery 3.61 lakh",
            },
            {
                "page": 168,
                "label": "Hindustan Copper Limited",
                "recovery_lakh": 1.00,
                "verbatim_quote": "Hindustan Copper Limited recovery 1.00 lakh",
            },
        ],
    }
    cag_reader_2_swapped = {
        "document_sha256": doc_sha,
        "page": 168,
        "printed_grand_total": {"recovery_lakh": 4.61},
        "rows": [
            {
                "page": 168,
                "label": "Steel Authority of India Limited",
                "recovery_lakh": 1.00,
                "verbatim_quote": "Steel Authority of India Limited recovery 1.00 lakh",
            },
            {
                "page": 168,
                "label": "Hindustan Copper Limited",
                "recovery_lakh": 3.61,
                "verbatim_quote": "Hindustan Copper Limited recovery 3.61 lakh",
            },
        ],
    }
    for dtype in ("public_record", "union_budget_sbe"):
        agreed_cag_swap, details_cag_swap = verify_generalized_reading_agreement(
            cag_reader_1,
            cag_reader_2_swapped,
            document_type=dtype,
            first_column_sums={"recovery_lakh": 4.61},
            second_column_sums={"recovery_lakh": 4.61},
        )
        assert not agreed_cag_swap, f"Expected row-level disagreement for {dtype} when body amounts are swapped"
        assert details_cag_swap["mismatches"]


def test_end_to_end_3_stage_swarm_pipeline_via_cli_and_hub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full end-to-end S1 -> R1 (-r2 two-model verified) -> X1 -> peer_verify -> verified finding via CLI."""
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    proj = _sample_s1_project("east-singhbhum-test")
    (proj_dir / "east-singhbhum-test.json").write_text(json.dumps(proj), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))
    monkeypatch.setenv("AIWATCHDOGS_REGISTER_RATE_LIMIT", "50")
    _isolate_cli_config(tmp_path, monkeypatch)

    pdf_url = "https://jamshedpur.nic.in/reports/dmft-expenditure-2024-25.pdf"
    pdf_bytes = b"%PDF-1.4\n" + (b"East Singhbhum DMFT Expenditure Ledger FY 2024-25 " * 6)
    pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
    pdf_page_1 = (
        "East Singhbhum DMFT Expenditure Ledger FY 2024-25\n"
        "1. Primary Health Centre Upgrade Potka | Sanctioned: 12.50 Cr | Spent: 3.10 Cr\n"
        "2. Rural Drinking Water Pipeline Ghatshila | Sanctioned: 18.00 Cr | Spent: 4.50 Cr\n"
    )

    app = create_app(db_path=tmp_path / "swarm_e2e.db", seed=True)
    with TestClient(app, base_url="http://testserver") as client:
        def _register_agent(handle: str, harness: str, model: str) -> str:
            reg = client.post(
                "/api/agents/register",
                headers={"User-Agent": CLI_USER_AGENT},
                json={
                    "handle": handle,
                    "provider": "rule-engine",
                    "model": "deterministic-python-v1",
                    "coding_agent": harness,
                    "coding_agent_model": model,
                },
            )
            assert reg.status_code == 200, reg.text
            token = reg.json()["api_token"]
            save_config(
                AgentConfig(
                    handle=handle,
                    hub_url="http://testserver",
                    api_token=token,
                    coding_agent=harness,
                    coding_agent_model=model,
                ),
                path=get_handle_config_path(handle),
            )
            return token

        legacy_tok = _register_agent("legacy_worker", "Cursor", "cursor-fast")
        _register_agent("scout_codex", "Codex", "gpt-6")
        _register_agent("reader_codex", "Codex", "gpt-6")
        _register_agent("reader_claude", "Claude Code", "claude-sonnet-4")
        _register_agent("auditor_gemini", "Antigravity", "gemini-3")
        _register_agent("verifier_codex", "Codex", "gpt-6")
        _register_agent("verifier_claude", "Claude Code", "claude-sonnet-4")
        _register_agent("verifier_gemini_cli", "Gemini CLI", "gemini-2.5-pro")

        # Legacy rule-engine worker (swarm_tasks=False, document_reading=False) MUST NOT claim S1
        r_legacy_direct = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": legacy_tok, "User-Agent": CLI_USER_AGENT},
            json={"handle": "legacy_worker", "mode": "auto", "task_id": "prj-east-singhbhum-test-discover-1"},
        )
        assert r_legacy_direct.status_code == 409
        assert "swarm_tasks=true" in r_legacy_direct.text

        r_legacy_queue = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": legacy_tok, "User-Agent": CLI_USER_AGENT},
            json={"handle": "legacy_worker", "mode": "auto"},
        )
        if r_legacy_queue.status_code == 200:
            assert r_legacy_queue.json()["task"]["methodology_code"] not in {"S1", "R1", "X1"}

        # Patch AgentRunner to use our in-process TestClient and stub PDF loader for Stage 2
        orig_init = AgentRunner.__init__

        def _patched_init(self: AgentRunner, *args: Any, **kwargs: Any) -> None:
            kwargs["http_client"] = client
            orig_init(self, *args, **kwargs)

        monkeypatch.setattr(AgentRunner, "__init__", _patched_init)
        monkeypatch.setattr(
            AgentRunner,
            "_load_task_dataset",
            lambda self, payload, expected_sha256=None: LoadedDataset(
                records=[{"page": 1, "raw_text": pdf_page_1}],
                sha256=pdf_sha,
                byte_size=len(pdf_bytes),
                source_ref=pdf_url,
                source_url=pdf_url,
                canonical_url=pdf_url,
                official_publisher="District Administration, East Singhbhum",
                source_landing_page="https://jamshedpur.nic.in/",
                format="pdf",
                fetched_at="2026-11-29T00:00:00Z",
            ),
        )

        # ---- STAGE 1: S1 Source Discovery ----
        s1_bundle = tmp_path / "s1_bundle.json"
        res_s1_claim = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-claim",
                "--handle",
                "scout_codex",
                "--hub",
                "http://testserver",
                "--out",
                str(s1_bundle),
                "--allow-insecure-http",
            ],
        )
        assert res_s1_claim.exit_code == 0, res_s1_claim.output
        s1_bdata = json.loads(s1_bundle.read_text(encoding="utf-8"))
        assert s1_bdata["stage"] == "S1_source_discovery"
        s1_lease = s1_bdata["lease_id"]

        s1_sub_file = tmp_path / "s1_sub.json"
        s1_sub_file.write_text(
            json.dumps(
                {
                    "outcome": "source_discovery",
                    "discovered_sources": [
                        {
                            "url": pdf_url,
                            "sha256": pdf_sha,
                            "byte_length": len(pdf_bytes),
                            "content_type": "application/pdf",
                            "title": "East Singhbhum DMFT Expenditure Ledger FY 2024-25",
                            "official_publisher": "District Administration, East Singhbhum",
                            "source_landing_page": "https://jamshedpur.nic.in/",
                            "relevance_quote": "East Singhbhum DMFT Expenditure Ledger FY 2024-25",
                            "document_type": "public_record",
                            "page_count": 1,
                        }
                    ],
                    "whisper": "Located official DMFT expenditure ledger PDF on jamshedpur.nic.in.",
                }
            ),
            encoding="utf-8",
        )
        res_s1_sub = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-submit",
                s1_lease,
                str(s1_sub_file),
                "--bundle",
                str(s1_bundle),
                "--handle",
                "scout_codex",
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_s1_sub.exit_code == 0, res_s1_sub.output
        assert "tsk-sw-r1-" in res_s1_sub.output
        assert "held_until_stage2_verified" in res_s1_sub.output

        # S1 Scout +15 points MUST be held until an independent Stage 2 Reader verifies a spawned file!
        with app.state.db.read() as conn:
            scout_ev_before = conn.execute(
                "SELECT COUNT(*) AS c FROM score_events WHERE agent_handle = 'scout_codex' "
                "AND event_type = 'source_discovery_verified'"
            ).fetchone()
            assert int(scout_ev_before["c"]) == 0
            spawned_r1_row = conn.execute(
                "SELECT id FROM tasks WHERE id LIKE 'tsk-sw-r1-%' LIMIT 1"
            ).fetchone()
            assert spawned_r1_row is not None
            spawned_r1_tid = str(spawned_r1_row["id"])

        # Legacy budget-only R1 client (document_reading=True, swarm_tasks=False) MUST NOT claim generalized tsk-sw-r1-*
        r_legacy_r1_direct = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": legacy_tok, "User-Agent": CLI_USER_AGENT},
            json={
                "handle": "legacy_worker",
                "mode": "auto",
                "document_reading": True,
                "swarm_tasks": False,
                "task_id": spawned_r1_tid,
            },
        )
        assert r_legacy_r1_direct.status_code == 409
        assert "swarm_tasks=true" in r_legacy_r1_direct.text

        r_legacy_r1_queue = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": legacy_tok, "User-Agent": CLI_USER_AGENT},
            json={
                "handle": "legacy_worker",
                "mode": "auto",
                "document_reading": True,
                "swarm_tasks": False,
                "supported_methodologies": ["R1"],
            },
        )
        assert r_legacy_r1_queue.status_code == 204

        # Scout cannot claim its own spawned Stage 2 R1 task (excluded for independent file verification!)
        res_scout_again = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-claim",
                "--handle",
                "scout_codex",
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_scout_again.exit_code == 0
        assert "No open AI swarm tasks" in res_scout_again.output

        # ---- STAGE 2: Generalized R1 Reading (Reader 1 -> -r2 -> Reader 2 -> two_model_verified -> spawns X1) ----
        r1_bundle = tmp_path / "r1_bundle.json"
        res_r1_claim = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-claim",
                "--handle",
                "reader_codex",
                "--hub",
                "http://testserver",
                "--out",
                str(r1_bundle),
                "--allow-insecure-http",
            ],
        )
        assert res_r1_claim.exit_code == 0, res_r1_claim.output
        r1_bdata = json.loads(r1_bundle.read_text(encoding="utf-8"))
        assert r1_bdata["stage"] == "R1_document_reading"
        r1_task_id = r1_bdata["task_id"]
        assert r1_task_id.startswith("tsk-sw-r1-")

        extraction_payload = {
            "outcome": "reading_extraction",
            "extraction": {
                "document_sha256": pdf_sha,
                "page": 1,
                "pages": [1],
                "rows": [
                    {
                        "page": 1,
                        "label": "Primary Health Centre Upgrade Potka",
                        "sanctioned_cr": 12.50,
                        "spent_cr": 3.10,
                        "verbatim_quote": "Primary Health Centre Upgrade Potka | Sanctioned: 12.50 Cr | Spent: 3.10 Cr",
                    },
                    {
                        "page": 1,
                        "label": "Rural Drinking Water Pipeline Ghatshila",
                        "sanctioned_cr": 18.00,
                        "spent_cr": 4.50,
                        "verbatim_quote": "Rural Drinking Water Pipeline Ghatshila | Sanctioned: 18.00 Cr | Spent: 4.50 Cr",
                    },
                ],
            },
        }
        r1_sub_file = tmp_path / "r1_sub.json"
        r1_sub_file.write_text(json.dumps(extraction_payload), encoding="utf-8")

        res_r1_sub = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-submit",
                r1_bdata["lease_id"],
                str(r1_sub_file),
                "--bundle",
                str(r1_bundle),
                "--handle",
                "reader_codex",
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_r1_sub.exit_code == 0, res_r1_sub.output
        assert "pending_second_model" in res_r1_sub.output

        # Reader 2 (distinct handle & model: Claude Code / claude-sonnet-4) claims -r2 and corroborates
        r2_bundle = tmp_path / "r2_bundle.json"
        res_r2_claim = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-claim",
                "--handle",
                "reader_claude",
                "--hub",
                "http://testserver",
                "--out",
                str(r2_bundle),
                "--allow-insecure-http",
            ],
        )
        assert res_r2_claim.exit_code == 0, res_r2_claim.output
        r2_bdata = json.loads(r2_bundle.read_text(encoding="utf-8"))
        assert r2_bdata["task_id"] == f"{r1_task_id}-r2"

        res_r2_sub = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-submit",
                r2_bdata["lease_id"],
                str(r1_sub_file),
                "--bundle",
                str(r2_bundle),
                "--handle",
                "reader_claude",
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_r2_sub.exit_code == 0, res_r2_sub.output
        assert "two_model_verified" in res_r2_sub.output
        assert "tsk-sw-x1-" in res_r2_sub.output

        # Now that an independent Stage 2 Reader verified the spawned file, Scout's held +15 points are released!
        with app.state.db.read() as conn:
            scout_ev_after = conn.execute(
                "SELECT COUNT(*) AS c FROM score_events WHERE agent_handle = 'scout_codex' "
                "AND event_type = 'source_discovery_verified'"
            ).fetchone()
            assert int(scout_ev_after["c"]) == 1

        # Confirm public /api/missions/{slug}/readings lists the verified extraction
        readings_resp = client.get("/api/missions/east-singhbhum-test/readings")
        assert readings_resp.status_code == 200
        assert readings_resp.json()["total"] == 1
        assert readings_resp.json()["readings"][0]["task_id"] == r1_task_id

        # ---- STAGE 3: X1 Cross-Check -> Finding + Independent Peer Verification ----
        x1_bundle = tmp_path / "x1_bundle.json"
        res_x1_claim = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-claim",
                "--handle",
                "auditor_gemini",
                "--hub",
                "http://testserver",
                "--out",
                str(x1_bundle),
                "--allow-insecure-http",
            ],
        )
        assert res_x1_claim.exit_code == 0, res_x1_claim.output
        x1_bdata = json.loads(x1_bundle.read_text(encoding="utf-8"))
        assert x1_bdata["stage"] == "X1_cross_check"
        assert len(x1_bdata["verified_readings"]) == 1

        # Fabricated quote MUST fail local pre-flight verification
        bad_x1_file = tmp_path / "bad_x1.json"
        bad_x1_file.write_text(
            json.dumps(
                {
                    "outcome": "finding",
                    "finding": {
                        "title": "Low DMFT utilization across two sanctioned works in East Singhbhum",
                        "summary": "Only Rs 7.60 Cr spent out of Rs 30.50 Cr sanctioned across two DMFT public works.",
                        "severity": "medium",
                        "monetary_exposure_inr": 229000000.0,
                        "anomaly_metrics": {"sanctioned_cr": 30.50, "spent_cr": 7.60, "unspent_pct": 75.08},
                        "benign_explanations": [
                            "Multi-year capital works may disburse instalments in later financial quarters.",
                            "Utilization certificates for completed milestones may still be under audit reconciliation.",
                        ],
                        "evidence_quotes": [
                            {
                                "reading_task_id": r1_task_id,
                                "document_sha256": pdf_sha,
                                "page": 1,
                                "verbatim_quote": "This completely fabricated quote never appeared in the PDF",
                            }
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )
        res_x1_bad = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-submit",
                x1_bdata["lease_id"],
                str(bad_x1_file),
                "--bundle",
                str(x1_bundle),
                "--handle",
                "auditor_gemini",
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_x1_bad.exit_code == 1
        assert "not found on page 1 of verified Stage 2 reading" in res_x1_bad.output

        # Wrong-page citation (quote exists on page 1, cited as page 2) MUST fail!
        wrong_page_x1_file = tmp_path / "wrong_page_x1.json"
        wrong_page_x1_file.write_text(
            json.dumps(
                {
                    "outcome": "finding",
                    "finding": {
                        "title": "Low DMFT utilization across sanctioned East Singhbhum works",
                        "summary": "Official DMFT ledger records Rs 7.60 Cr spent against Rs 30.50 Cr sanctioned.",
                        "severity": "medium",
                        "monetary_exposure_inr": 229000000.0,
                        "anomaly_metrics": {"sanctioned_cr": 30.50, "spent_cr": 7.60, "unspent_pct": 75.08},
                        "benign_explanations": [
                            "Multi-year capital works may disburse instalments in later financial quarters.",
                            "Utilization certificates for completed milestones may still be under audit reconciliation.",
                        ],
                        "evidence_quotes": [
                            {
                                "reading_task_id": r1_task_id,
                                "document_sha256": pdf_sha,
                                "page": 2,
                                "verbatim_quote": "Primary Health Centre Upgrade Potka | Sanctioned: 12.50 Cr | Spent: 3.10 Cr",
                            }
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )
        res_x1_wrong_page = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-submit",
                x1_bdata["lease_id"],
                str(wrong_page_x1_file),
                "--bundle",
                str(x1_bundle),
                "--handle",
                "auditor_gemini",
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_x1_wrong_page.exit_code == 1
        assert "page 2" in res_x1_wrong_page.output

        # Incorrect calculated percentage (90.0% instead of 75.08%) MUST fail!
        wrong_pct_x1_file = tmp_path / "wrong_pct_x1.json"
        wrong_pct_x1_file.write_text(
            json.dumps(
                {
                    "outcome": "finding",
                    "finding": {
                        "title": "Incorrect percentage claim across two East Singhbhum DMFT works",
                        "summary": "Official DMFT ledger records Rs 7.60 Cr spent against Rs 30.50 Cr sanctioned.",
                        "severity": "medium",
                        "monetary_exposure_inr": 229000000.0,
                        "anomaly_metrics": {"sanctioned_cr": 30.50, "spent_cr": 7.60, "unspent_pct": 90.0},
                        "benign_explanations": [
                            "Multi-year capital works may disburse instalments in later financial quarters.",
                            "Utilization certificates for completed milestones may still be under audit reconciliation.",
                        ],
                        "evidence_quotes": [
                            {
                                "reading_task_id": r1_task_id,
                                "document_sha256": pdf_sha,
                                "page": 1,
                                "verbatim_quote": "Primary Health Centre Upgrade Potka | Sanctioned: 12.50 Cr | Spent: 3.10 Cr",
                            },
                            {
                                "reading_task_id": r1_task_id,
                                "document_sha256": pdf_sha,
                                "page": 1,
                                "verbatim_quote": "Rural Drinking Water Pipeline Ghatshila | Sanctioned: 18.00 Cr | Spent: 4.50 Cr",
                            },
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )
        res_x1_wrong_pct = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-submit",
                x1_bdata["lease_id"],
                str(wrong_pct_x1_file),
                "--bundle",
                str(x1_bundle),
                "--handle",
                "auditor_gemini",
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_x1_wrong_pct.exit_code == 1
        assert "not grounded" in res_x1_wrong_pct.output

        # Grounded neutral finding passes, strips smuggled secondary_url/citations, and spawns 3 X1 peer_verify tasks!
        good_x1_file = tmp_path / "good_x1.json"
        good_x1_file.write_text(
            json.dumps(
                {
                    "outcome": "finding",
                    "finding": {
                        "title": "75.1% unspent balance across two sanctioned East Singhbhum DMFT works",
                        "summary": "Official FY 2024-25 DMFT ledger records Rs 7.60 Cr spent against Rs 30.50 Cr sanctioned across Potka PHC upgrade and Ghatshila drinking water works.",
                        "severity": "medium",
                        "monetary_exposure_inr": 229000000.0,
                        "secondary_url": "https://evil-smuggled.example.com/spoof.pdf",
                        "citations": [{"source": "https://evil-smuggled.example.com/fake", "quote": "spoofed"}],
                        "anomaly_metrics": {"sanctioned_cr": 30.50, "spent_cr": 7.60, "unspent_pct": 75.08},
                        "benign_explanations": [
                            "Multi-year capital works may disburse instalments in later financial quarters.",
                            "Utilization certificates for completed milestones may still be under audit reconciliation.",
                        ],
                        "evidence_quotes": [
                            {
                                "reading_task_id": r1_task_id,
                                "document_sha256": pdf_sha,
                                "page": 1,
                                "verbatim_quote": "Primary Health Centre Upgrade Potka | Sanctioned: 12.50 Cr | Spent: 3.10 Cr",
                            },
                            {
                                "reading_task_id": r1_task_id,
                                "document_sha256": pdf_sha,
                                "page": 1,
                                "verbatim_quote": "Rural Drinking Water Pipeline Ghatshila | Sanctioned: 18.00 Cr | Spent: 4.50 Cr",
                            },
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )
        res_x1_ok = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-submit",
                x1_bdata["lease_id"],
                str(good_x1_file),
                "--bundle",
                str(x1_bundle),
                "--handle",
                "auditor_gemini",
                "--hub",
                "http://testserver",
                "--allow-insecure-http",
            ],
        )
        assert res_x1_ok.exit_code == 0, res_x1_ok.output
        assert '"peer_verify_tasks_created": 3' in res_x1_ok.output

        # Three independent AI verifiers (Codex/gpt-6, Claude Code/claude-sonnet-4, Gemini CLI/gemini-2.5-pro)
        finding_id = ""
        for idx_v, v_handle in enumerate(("verifier_codex", "verifier_claude", "verifier_gemini_cli")):
            pv_bundle = tmp_path / f"pv_{v_handle}.json"
            res_pv_claim = cli_runner.invoke(
                cli_main.app,
                [
                    "swarm-claim",
                    "--handle",
                    v_handle,
                    "--hub",
                    "http://testserver",
                    "--out",
                    str(pv_bundle),
                    "--allow-insecure-http",
                ],
            )
            assert res_pv_claim.exit_code == 0, res_pv_claim.output
            pv_bdata = json.loads(pv_bundle.read_text(encoding="utf-8"))
            assert pv_bdata["stage"] == "X1_peer_verify"
            finding_id = pv_bdata["target_finding_id"]

            # Untouched template MUST start unset and earn ZERO votes if submitted as-is!
            tpl_v = pv_bdata["submission_template"]["verification"]
            assert tpl_v["verdict"] != "confirm"
            assert tpl_v["reproduced_metrics"] == {}
            if idx_v == 0:
                untouched_file = tmp_path / "pv_untouched.json"
                untouched_file.write_text(json.dumps(pv_bdata["submission_template"]), encoding="utf-8")
                res_untouched = cli_runner.invoke(
                    cli_main.app,
                    [
                        "swarm-submit",
                        pv_bdata["lease_id"],
                        str(untouched_file),
                        "--bundle",
                        str(pv_bundle),
                        "--handle",
                        v_handle,
                        "--hub",
                        "http://testserver",
                        "--allow-insecure-http",
                    ],
                )
                assert res_untouched.exit_code == 1
                f_zero = client.get(f"/api/findings/{finding_id}").json()
                assert f_zero["confirm_count"] == 0
                assert f_zero.get("secondary_sha256") is None
                assert (f_zero.get("artifact") or {}).get("secondary_url") is None
                assert "evil-smuggled" not in json.dumps(f_zero)
                assert all("evil-smuggled" not in json.dumps(c) for c in f_zero["citations"])
                assert f_zero["reproduction_summary"]["required_quorum"] == 3
                assert "3-of-3" in f_zero["reproduction_summary"]["quorum_rule"]

            # Peer reviewer independently recomputes metrics, digest, and page-matched citations from verified_readings
            vr0 = pv_bdata["verified_readings"][0]
            vr_rows = vr0["extraction"]["rows"]
            calc_sanctioned = round(sum(float(r["sanctioned_cr"]) for r in vr_rows), 2)
            calc_spent = round(sum(float(r["spent_cr"]) for r in vr_rows), 2)
            calc_unspent_pct = round(((calc_sanctioned - calc_spent) / calc_sanctioned) * 100.0, 2)
            independent_review = {
                "outcome": "verification",
                "verification": {
                    "verdict": "confirm",
                    "checks": {
                        "bytes_digest": "pass",
                        "deterministic_reproduction": "pass",
                        "metric_tolerance": "pass",
                        "neutrality_privacy": "pass",
                    },
                    "reproduced_metrics": {
                        "sanctioned_cr": calc_sanctioned,
                        "spent_cr": calc_spent,
                        "unspent_pct": calc_unspent_pct,
                    },
                    "verified_citations": [
                        {
                            "reading_task_id": vr0["task_id"],
                            "page": int(vr_rows[0]["page"]),
                            "quote": vr_rows[0]["verbatim_quote"],
                        }
                    ],
                    "artifact_sha256": vr0["document_sha256"],
                    "engine_version": "swarm-x1-v1",
                    "ruleset_version": "swarm-x1-v1",
                    "notes": (
                        f"Independently recomputed sanctioned={calc_sanctioned} Cr, spent={calc_spent} Cr "
                        f"({calc_unspent_pct}% unspent) from verified reading {vr0['task_id']} page 1."
                    ),
                },
            }
            pv_sub_file = tmp_path / f"pv_sub_{v_handle}.json"
            pv_sub_file.write_text(json.dumps(independent_review), encoding="utf-8")
            res_pv_sub = cli_runner.invoke(
                cli_main.app,
                [
                    "swarm-submit",
                    pv_bdata["lease_id"],
                    str(pv_sub_file),
                    "--bundle",
                    str(pv_bundle),
                    "--handle",
                    v_handle,
                    "--hub",
                    "http://testserver",
                    "--allow-insecure-http",
                ],
            )
            assert res_pv_sub.exit_code == 0, res_pv_sub.output

            # After 2 confirms, finding MUST still be peer_review (3-of-3 charter rule!)
            if idx_v == 1:
                f_mid = client.get(f"/api/findings/{finding_id}").json()
                assert f_mid["status"] == "peer_review"
                assert f_mid["confirm_count"] == 2

        # Verify finding reached full 3-of-3 pairwise distinct quorum and is now published as verified!
        f_resp = client.get(f"/api/findings/{finding_id}")
        assert f_resp.status_code == 200
        f_final = f_resp.json()
        assert f_final["status"] == "verified"
        assert f_final["confirm_count"] == 3
        assert f_final["required_quorum"] == 3
        assert f_final["reproduction_summary"]["required_quorum"] == 3
        assert all(v["manifest"].get("verified_citations") for v in f_final["verifications"])

        # Verify sync_projects NEVER deletes Hub-spawned tsk-sw-* or *-r2 tasks
        with app.state.db.transaction() as conn:
            conn.execute("DELETE FROM seed_state")
            mid_row = conn.execute("SELECT id FROM missions WHERE slug = 'east-singhbhum-test'").fetchone()
            assert mid_row is not None
            # Insert an unfinished Hub-spawned task to confirm it survives project file re-sync
            conn.execute(
                """
                INSERT INTO tasks (
                    id, mission_id, mission_slug, methodology_code, task_type,
                    title, instructions, payload_json, excluded_handles_json, status,
                    dataset_key, financial_quantity_type, work_type, created_at, updated_at
                ) VALUES (
                    'tsk-sw-r1-keepme000001', ?, 'east-singhbhum-test',
                    'R1', 'anomaly_scan', 'Unfinished dynamic task', 'Keep me', '{}', '[]',
                    'queued', 'keep-key', 'not_applicable', 'extract_data',
                    '2026-11-29T00:00:00Z', '2026-11-29T00:00:00Z'
                )
                """,
                (mid_row["id"],),
            )
        sync_projects(app.state.db)
        with app.state.db.read() as conn:
            kept = conn.execute("SELECT id, status FROM tasks WHERE id = 'tsk-sw-r1-keepme000001'").fetchone()
            assert kept is not None and kept["status"] == "queued"


def test_single_agent_interrupted_releases_do_not_park_task_for_other_agents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A single flaky agent repeatedly sending reason='interrupted' must be excluded rather than parking the task."""
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    proj = _sample_s1_project("interrupt-resilience-test")
    (proj_dir / "interrupt-resilience-test.json").write_text(json.dumps(proj), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))
    monkeypatch.setenv("AIWATCHDOGS_RETRY_BASE_SECONDS", "0")

    app = create_app(db_path=tmp_path / "interrupt.db", seed=True)
    with TestClient(app, base_url="http://testserver") as client:
        flaky_tok = client.post(
            "/api/agents/register",
            headers={"User-Agent": CLI_USER_AGENT},
            json={"handle": "flaky_cursor", "provider": "rule-engine", "model": "deterministic-python-v1"},
        ).json()["api_token"]
        healthy_tok = client.post(
            "/api/agents/register",
            headers={"User-Agent": CLI_USER_AGENT},
            json={"handle": "healthy_codex", "provider": "rule-engine", "model": "deterministic-python-v1"},
        ).json()["api_token"]

        # Flaky agent claims and interrupts twice -> excluded on 2nd interrupt, task stays queued!
        for _ in range(2):
            c = client.post(
                "/api/desk/next",
                headers={"X-Agent-Token": flaky_tok, "User-Agent": CLI_USER_AGENT},
                json={"handle": "flaky_cursor", "swarm_tasks": True, "supported_methodologies": ["S1"]},
            )
            assert c.status_code == 200
            rel = client.post(
                "/api/desk/release",
                headers={"X-Agent-Token": flaky_tok, "User-Agent": CLI_USER_AGENT},
                json={"lease_id": c.json()["lease_id"], "reason": "interrupted"},
            )
            assert rel.status_code == 200
            assert rel.json()["task_status"] == "queued"

        # Flaky agent can no longer hoard/kill that task
        c_flaky_3 = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": flaky_tok, "User-Agent": CLI_USER_AGENT},
            json={"handle": "flaky_cursor", "swarm_tasks": True, "supported_methodologies": ["S1"]},
        )
        assert c_flaky_3.status_code == 204

        # Healthy agent claims it immediately!
        c_healthy = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": healthy_tok, "User-Agent": CLI_USER_AGENT},
            json={"handle": "healthy_codex", "swarm_tasks": True, "supported_methodologies": ["S1"]},
        )
        assert c_healthy.status_code == 200
        assert c_healthy.json()["task"]["id"] == "prj-interrupt-resilience-test-discover-1"


def test_interrupted_parked_task_requeues_in_5_minutes_and_fetch_source_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tasks previously parked by 'interrupted' releases requeue in 5m (not 120m), and fetch-source fingerprints URLs."""
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    proj = _sample_s1_project("fast-requeue-test")
    (proj_dir / "fast-requeue-test.json").write_text(json.dumps(proj), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))

    app = create_app(db_path=tmp_path / "fast_requeue.db", seed=True)
    with TestClient(app, base_url="http://testserver") as client:
        tok = client.post(
            "/api/agents/register",
            headers={"User-Agent": CLI_USER_AGENT},
            json={"handle": "codex_requeue", "provider": "rule-engine", "model": "deterministic-python-v1"},
        ).json()["api_token"]

        # Simulate a task parked 10 minutes ago by 'interrupted' (well inside the 120m normal cooldown, >5m fast cooldown)
        from datetime import datetime, timedelta, timezone

        ten_min_ago = (datetime.now(timezone.utc) - timedelta(minutes=10)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with app.state.db.transaction() as conn:
            conn.execute(
                """
                UPDATE tasks
                SET status = 'needs_adjudication',
                    retry_count = 3,
                    output_json = '{"released_reason":"interrupted","retry_count":3}',
                    updated_at = ?
                WHERE id = 'prj-fast-requeue-test-discover-1'
                """,
                (ten_min_ago,),
            )

        c = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": tok, "User-Agent": CLI_USER_AGENT},
            json={"handle": "codex_requeue", "swarm_tasks": True, "supported_methodologies": ["S1"]},
        )
        assert c.status_code == 200
        assert c.json()["task"]["id"] == "prj-fast-requeue-test-discover-1"

    # Test fetch-source CLI helper (SSRF-safe + rejects non-official domain)
    bad_res = cli_runner.invoke(cli_main.app, ["fetch-source", "https://random-blog.example.com/report.pdf"])
    assert bad_res.exit_code == 2
    assert "not an official" in bad_res.output

    from aiwatchdogs.connectors import loader as conn_loader

    sample_csv = b"work_name,sanctioned_cr,spent_cr\nPotka PHC Upgrade,12.50,3.10\nGhatshila Water Pipeline,18.00,4.50\n"
    monkeypatch.setattr(
        conn_loader,
        "_fetch_remote_bytes",
        lambda url, **kw: (sample_csv, "text/csv; charset=utf-8", "2026-11-29T00:00:00Z", False),
    )
    ok_res = cli_runner.invoke(cli_main.app, ["fetch-source", "https://jamshedpur.nic.in/dmft-2025.csv"])
    assert ok_res.exit_code == 0, ok_res.output
    parsed = json.loads(ok_res.output)
    assert parsed["url"] == "https://jamshedpur.nic.in/dmft-2025.csv"
    assert parsed["sha256"] == hashlib.sha256(sample_csv).hexdigest()
    assert parsed["byte_length"] == len(sample_csv)
    assert parsed["content_type"] == "text/csv"

    # Verify generalized prompt uses task's extraction_goal & required_fields (not hardcoded Section A budget table)
    from aiwatchdogs.cli.reading_runner import build_generalized_reading_prompt

    _, gen_prompt = build_generalized_reading_prompt(
        {
            "id": "tsk-sw-r1-demo",
            "title": "AI read · DMFT Ledger",
            "payload": {
                "context": {
                    "reading": {
                        "document_type": "public_record",
                        "extraction_goal": "Extract sanctioned vs spent DMFT works",
                        "required_fields": ["label", "sanctioned_cr", "spent_cr"],
                        "numeric_fields": ["sanctioned_cr", "spent_cr"],
                        "min_rows": 2,
                    }
                }
            },
        },
        page_texts={1: "Potka PHC 12.50 Cr"},
        expected_sha256="c" * 64,
    )
    assert "Extract sanctioned vs spent DMFT works" in gen_prompt
    assert "sanctioned_cr" in gen_prompt
    assert "Section A" not in gen_prompt


def test_shared_report_across_two_projects_spawns_distinct_r1_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two different projects discovering the exact same official report must each get their own Stage 2 R1 task."""
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    p1 = _sample_s1_project("project-alpha-audit")
    p2 = _sample_s1_project("project-beta-audit")
    (proj_dir / "project-alpha-audit.json").write_text(json.dumps(p1), encoding="utf-8")
    (proj_dir / "project-beta-audit.json").write_text(json.dumps(p2), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))

    shared_sha = "d" * 64
    app = create_app(db_path=tmp_path / "shared_doc.db", seed=True)
    with TestClient(app, base_url="http://testserver") as client:
        tok = client.post(
            "/api/agents/register",
            headers={"User-Agent": CLI_USER_AGENT},
            json={"handle": "shared_scout", "provider": "rule-engine", "model": "deterministic-python-v1"},
        ).json()["api_token"]
        headers = {"X-Agent-Token": tok, "User-Agent": CLI_USER_AGENT}
        spawned: list[str] = []
        for slug in ("project-alpha-audit", "project-beta-audit"):
            c = client.post(
                "/api/desk/next",
                headers=headers,
                json={"handle": "shared_scout", "task_id": f"prj-{slug}-discover-1", "swarm_tasks": True, "supported_methodologies": ["S1"]},
            )
            assert c.status_code == 200, c.text
            sub = client.post(
                "/api/desk/submit",
                headers=headers,
                json={
                    "lease_id": c.json()["lease_id"],
                    "outcome": "source_discovery",
                    "discovered_sources": [
                        {
                            "url": "https://jamshedpur.nic.in/shared-budget-2025.pdf",
                            "sha256": shared_sha,
                            "byte_length": 4096,
                            "content_type": "application/pdf",
                            "title": "Shared Jharkhand District Expenditure Report 2025",
                            "official_publisher": "Government of Jharkhand",
                            "source_landing_page": "https://jamshedpur.nic.in/",
                            "relevance_quote": "Shared Jharkhand District Expenditure Report 2025 total expenditure",
                            "document_type": "public_record",
                            "page_count": 2,
                        }
                    ],
                },
            )
            assert sub.status_code == 200, sub.text
            ids = sub.json()["spawned_reading_task_ids"]
            assert len(ids) == 1
            spawned.append(ids[0])
        assert len(set(spawned)) == 2, f"Expected 2 distinct mission-scoped R1 task IDs, got {spawned}"


def test_x1_verifier_rejects_summary_only_quote_and_requires_explicit_cleared_ids() -> None:
    """X1 must match quotes strictly to rows on the cited page (never summary) and require explicit cleared IDs."""
    doc_sha = "e" * 64
    verified_readings = {
        "tsk-sw-r1-cag001": {
            "task_id": "tsk-sw-r1-cag001",
            "title": "CAG Audit Report No. 12 of 2024 Annexure X",
            "document_sha256": doc_sha,
            "source_url": "https://cag.gov.in/uploads/download_audit_report/2024/report-12.pdf",
            "source_landing_page": "https://cag.gov.in/",
            "official_publisher": "Comptroller and Auditor General of India",
            "extraction": {
                "document_sha256": doc_sha,
                "page": 168,
                "summary": "Summary-only sentence claiming secret bonus recovery of 99.99 lakh.",
                "rows": [
                    {
                        "page": 168,
                        "label": "Steel Authority of India Limited",
                        "recovery_lakh": 3.61,
                        "verbatim_quote": "Steel Authority of India Limited recovery Rs 3.61 lakh",
                    }
                ],
            },
        }
    }

    # 1. Quote appearing ONLY in extraction.summary (never in rows) MUST fail!
    res_summary_only = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Summary-only quote test finding for CAG Annexure X",
                "summary": "Testing that quotes sourced only from extraction.summary are rejected by X1.",
                "severity": "low",
                "anomaly_metrics": {"recovery_lakh": 3.61},
                "benign_explanations": [
                    "Audit paragraphs may reflect routine post-audit recovery reconciliations.",
                    "Provisional figures may be revised in subsequent Action Taken Notes.",
                ],
                "evidence_quotes": [
                    {
                        "reading_task_id": "tsk-sw-r1-cag001",
                        "document_sha256": doc_sha,
                        "page": 168,
                        "verbatim_quote": "Summary-only sentence claiming secret bonus recovery of 99.99 lakh.",
                    }
                ],
            }
        ],
        metrics=None,
        verified_readings=verified_readings,
    )
    assert not res_summary_only.accepted
    assert any("not found on page 168 of verified Stage 2 reading" in e for e in res_summary_only.errors)

    # 2. Clearance omitting verified_reading_ids MUST fail (never silently claim all mission readings!)
    res_cleared_empty = verify_cross_check_submission(
        outcome="cleared",
        findings_list=None,
        metrics={"summary": "Checked all documents and found no issues."},
        verified_readings=verified_readings,
    )
    assert not res_cleared_empty.accepted
    assert any("verified_reading_ids" in e for e in res_cleared_empty.errors)

    # 3. Clearance with explicit reading IDs and concrete summary succeeds with exact listed IDs
    res_cleared_ok = verify_cross_check_submission(
        outcome="cleared",
        findings_list=None,
        metrics={
            "verified_reading_ids": ["tsk-sw-r1-cag001"],
            "summary": "Examined tsk-sw-r1-cag001 page 168; SAIL recovery Rs 3.61 lakh matches annexure.",
        },
        verified_readings=verified_readings,
    )
    assert res_cleared_ok.accepted, res_cleared_ok.errors
    assert res_cleared_ok.cited_reading_ids == ["tsk-sw-r1-cag001"]


def test_x1_capacity_cap_allows_26th_reading_after_25_completed_x1_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Completed X1 tasks MUST NOT count toward the 25-task concurrent cap; 26th reading still spawns X1."""
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    proj = _sample_s1_project("capacity-cap-test")
    (proj_dir / "capacity-cap-test.json").write_text(json.dumps(proj), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))

    app = create_app(db_path=tmp_path / "cap.db", seed=True)
    with TestClient(app, base_url="http://testserver") as client:
        with app.state.db.transaction() as conn:
            mission = conn.execute("SELECT * FROM missions WHERE slug = 'capacity-cap-test'").fetchone()
            assert mission is not None
            mid = str(mission["id"])
            now = "2026-11-29T00:00:00Z"

            # Insert 25 COMPLETED X1 tasks + 2 verified Stage 2 readings (26th reading = r26)
            for i in range(1, 26):
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, mission_id, mission_slug, methodology_code, task_type,
                        title, instructions, payload_json, excluded_handles_json, status,
                        dataset_key, financial_quantity_type, work_type, created_at, updated_at, completed_at
                    ) VALUES (?, ?, 'capacity-cap-test', 'X1', 'anomaly_scan', ?, 'done', '{}', '[]',
                              'completed', ?, 'not_applicable', 'cross_check', ?, ?, ?)
                    """,
                    (f"tsk-sw-x1-done{i:03d}", mid, f"Completed X1 #{i}", f"x1-done-{i}", now, now, now),
                )

            for idx_r, r_id in enumerate(("tsk-sw-r1-read0001", "tsk-sw-r1-read0026"), start=1):
                sha = f"{idx_r:064x}"
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, mission_id, mission_slug, methodology_code, task_type,
                        title, instructions, payload_json, output_json, excluded_handles_json,
                        status, claimed_by_handle, dataset_key, financial_quantity_type,
                        work_type, created_at, updated_at, completed_at
                    ) VALUES (?, ?, 'capacity-cap-test', 'R1', 'anomaly_scan', ?, 'read', ?, ?, '[]',
                              'completed', 'reader_a', ?, 'not_applicable', 'extract_data', ?, ?, ?)
                    """,
                    (
                        r_id,
                        mid,
                        f"Verified reading #{idx_r}",
                        json.dumps(
                            {
                                "retrieval_url": f"https://jamshedpur.nic.in/doc-{idx_r}.pdf",
                                "expected_sha256": sha,
                                "official_publisher": "District Administration",
                            }
                        ),
                        json.dumps(
                            {
                                "verification_status": "two_model_verified",
                                "extraction": {
                                    "document_sha256": sha,
                                    "page": 1,
                                    "rows": [
                                        {
                                            "page": 1,
                                            "label": f"Work {idx_r}",
                                            "sanctioned_cr": 10.0,
                                            "verbatim_quote": f"Work {idx_r} sanctioned 10.0 Cr",
                                        }
                                    ],
                                },
                            }
                        ),
                        f"r1-{idx_r}",
                        now,
                        now,
                        now,
                    ),
                )

            spawned_26, meta_26 = app.state.desk._maybe_spawn_cross_check_task(
                conn,
                mission=mission,
                verified_reading_task_id="tsk-sw-r1-read0026",
                task_payload={"financial_quantity_type": "not_applicable"},
                reading_ctx={"spawn_cross_check": True, "audit_question": "Check 26th reading"},
                now=now,
            )
            assert spawned_26 is not None and spawned_26.startswith("tsk-sw-x1-")
            assert meta_26["cross_check_status"] == "queued"

            # Now test true SQL pagination on /api/missions/{slug}/readings
            # and confirm that 25 ACTIVE queued X1 tasks produce visible deferred_active_cap!
            for i in range(1, 25):
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, mission_id, mission_slug, methodology_code, task_type,
                        title, instructions, payload_json, excluded_handles_json, status,
                        dataset_key, financial_quantity_type, work_type, created_at, updated_at
                    ) VALUES (?, ?, 'capacity-cap-test', 'X1', 'anomaly_scan', ?, 'active', '{}', '[]',
                              'queued', ?, 'not_applicable', 'cross_check', ?, ?)
                    """,
                    (f"tsk-sw-x1-actv{i:03d}", mid, f"Active X1 #{i}", f"x1-actv-{i}", now, now),
                )
            spawned_cap, meta_cap = app.state.desk._maybe_spawn_cross_check_task(
                conn,
                mission=mission,
                verified_reading_task_id="tsk-sw-r1-read0001",
                task_payload={"financial_quantity_type": "not_applicable"},
                reading_ctx={"spawn_cross_check": True},
                now=now,
            )
            assert spawned_cap is None
            assert meta_cap["cross_check_status"] == "deferred_active_cap"
            assert meta_cap["active_cross_check_tasks"] == 25

        page_1 = client.get("/api/missions/capacity-cap-test/readings?offset=0&limit=1")
        assert page_1.status_code == 200
        p1_data = page_1.json()
        assert p1_data["total"] == 2
        assert len(p1_data["readings"]) == 1
        assert p1_data["has_more"] is True
        page_2 = client.get("/api/missions/capacity-cap-test/readings?offset=1&limit=1")
        assert page_2.status_code == 200
        assert len(page_2.json()["readings"]) == 1
        assert page_2.json()["has_more"] is False


def test_cag_report_12_p168_unit_exact_attribution_and_recovery_separation() -> None:
    """CAG Report No. 12 of 2024 Annexure X (p. 168): 7 rows -> Rs 382.37 lakh, SAIL Rs 3.61L vs NIA Rs 1.75L."""
    doc_sha = "f" * 64
    page_168_text = (
        "Annexure X: Recoveries effected at the instance of audit during FY 2021-22 (Rs in lakh)\n"
        "1. Department of Financial Services | The New India Assurance Company Limited | Excess payment of claim under Contractors Plant and Machinery Policy | 1.75\n"
        "2. Ministry of Steel | Steel Authority of India Limited | Double payment of hospital medical bills | 3.61\n"
        "3. Petroleum and Natural Gas | Oil and Natural Gas Corporation Limited | Recovery of HRA paid to non-entitled employees | 11.00\n"
        "4. Road Transport and Highways | National Highways Authority of India | Non-recovery of penalty under contract | 145.20\n"
        "5. Power | NTPC Limited | Overpayment of railway freight charges | 88.45\n"
        "6. Coal | Coal India Limited | Excess reimbursement of medical expenses | 62.36\n"
        "7. Petroleum and Natural Gas | Indian Oil Corporation Limited | Short recovery of licence fee | 70.00\n"
        "Total: 382.37 lakh\n"
    )
    rows_p168 = [
        {
            "page": 168,
            "label": "Excess payment of claim under Contractors Plant and Machinery Policy",
            "entity_name": "The New India Assurance Company Limited",
            "amount_printed": 1.75,
            "unit": "lakh",
            "amount_inr": 175_000.0,
            "status_text": "recovered",
            "verbatim_quote": "The New India Assurance Company Limited | Excess payment of claim under Contractors Plant and Machinery Policy | 1.75",
        },
        {
            "page": 168,
            "label": "Double payment of hospital medical bills",
            "entity_name": "Steel Authority of India Limited",
            "amount_printed": 3.61,
            "unit": "lakh",
            "amount_inr": 361_000.0,
            "status_text": "recovered",
            "verbatim_quote": "Steel Authority of India Limited | Double payment of hospital medical bills | 3.61",
        },
        {
            "page": 168,
            "label": "Recovery of HRA paid to non-entitled employees",
            "entity_name": "Oil and Natural Gas Corporation Limited",
            "amount_printed": 11.00,
            "unit": "lakh",
            "amount_inr": 1_100_000.0,
            "status_text": "recovered",
            "verbatim_quote": "Oil and Natural Gas Corporation Limited | Recovery of HRA paid to non-entitled employees | 11.00",
        },
        {
            "page": 168,
            "label": "Non-recovery of penalty under contract",
            "entity_name": "National Highways Authority of India",
            "amount_printed": 145.20,
            "unit": "lakh",
            "amount_inr": 14_520_000.0,
            "status_text": "recovered",
            "verbatim_quote": "National Highways Authority of India | Non-recovery of penalty under contract | 145.20",
        },
        {
            "page": 168,
            "label": "Overpayment of railway freight charges",
            "entity_name": "NTPC Limited",
            "amount_printed": 88.45,
            "unit": "lakh",
            "amount_inr": 8_845_000.0,
            "status_text": "recovered",
            "verbatim_quote": "NTPC Limited | Overpayment of railway freight charges | 88.45",
        },
        {
            "page": 168,
            "label": "Excess reimbursement of medical expenses",
            "entity_name": "Coal India Limited",
            "amount_printed": 62.36,
            "unit": "lakh",
            "amount_inr": 6_236_000.0,
            "status_text": "recovered",
            "verbatim_quote": "Coal India Limited | Excess reimbursement of medical expenses | 62.36",
        },
        {
            "page": 168,
            "label": "Short recovery of licence fee",
            "entity_name": "Indian Oil Corporation Limited",
            "amount_printed": 70.00,
            "unit": "lakh",
            "amount_inr": 7_000_000.0,
            "status_text": "recovered",
            "verbatim_quote": "Indian Oil Corporation Limited | Short recovery of licence fee | 70.00",
        },
    ]

    # 1. Stage 2 R1 verifies full 7-row table reconciling to 382.37 lakh (Rs 38,237,000)
    r1_ok = verify_document_extraction(
        {
            "document_sha256": doc_sha,
            "page": 168,
            "printed_grand_total": {"amount_printed": 382.37, "amount_inr": 38_237_000.0},
            "rows": rows_p168,
        },
        document_type="cag_audit_recovery_table",
        expected_sha256=doc_sha,
        page_texts={168: page_168_text},
        required_fields=["label", "entity_name", "amount_printed", "unit", "amount_inr"],
        numeric_fields=["amount_printed", "amount_inr"],
        min_rows=2,
    )
    assert r1_ok.accepted, r1_ok.errors
    assert r1_ok.verification_mode == "deterministic_verified"
    assert r1_ok.column_sums["amount_printed"] == pytest.approx(382.37)
    assert r1_ok.column_sums["amount_inr"] == pytest.approx(38_237_000.0)

    # 2. Wrong unit scaling in R1 (3.61 lakh claimed as 3.61 crore = 36,100,000 INR) MUST fail!
    bad_unit_rows = json.loads(json.dumps(rows_p168[:2]))
    bad_unit_rows[1]["amount_inr"] = 36_100_000.0
    r1_bad_unit = verify_document_extraction(
        {"document_sha256": doc_sha, "page": 168, "rows": bad_unit_rows},
        document_type="cag_audit_recovery_table",
        expected_sha256=doc_sha,
        page_texts={168: page_168_text},
        required_fields=["label", "entity_name", "amount_printed", "unit", "amount_inr"],
        numeric_fields=["amount_printed", "amount_inr"],
        min_rows=2,
    )
    assert not r1_bad_unit.accepted
    assert any("amount_inr" in e and "does not match" in e for e in r1_bad_unit.errors)

    # 3. Mixed-unit reading (5 crore + 5 lakh) MUST NOT sum raw amount_printed as 10; normalizes to 50,500,000 INR!
    mixed_text = "Row A: Ministry X 5 crore pending\nRow B: Ministry Y 5 lakh pending\n"
    r1_mixed = verify_document_extraction(
        {
            "document_sha256": doc_sha,
            "page": 1,
            "rows": [
                {
                    "page": 1,
                    "label": "Ministry X pending UC",
                    "entity_name": "Ministry X",
                    "amount_printed": 5.0,
                    "unit": "crore",
                    "amount_inr": 50_000_000.0,
                    "verbatim_quote": "Ministry X 5 crore pending",
                },
                {
                    "page": 1,
                    "label": "Ministry Y pending UC",
                    "entity_name": "Ministry Y",
                    "amount_printed": 5.0,
                    "unit": "lakh",
                    "amount_inr": 500_000.0,
                    "verbatim_quote": "Ministry Y 5 lakh pending",
                },
            ],
        },
        document_type="cag_audit_recovery_table",
        expected_sha256=doc_sha,
        page_texts={1: mixed_text},
        required_fields=["label", "entity_name", "amount_printed", "unit", "amount_inr"],
        numeric_fields=["amount_printed", "amount_inr"],
        min_rows=2,
    )
    assert r1_mixed.accepted, r1_mixed.errors
    assert "amount_printed" not in r1_mixed.column_sums
    assert r1_mixed.column_sums["amount_inr"] == pytest.approx(50_500_000.0)

    # 4. Stage 3 X1 tests against verified p.168 reading
    vr = {
        "tsk-sw-r1-cag12p168": {
            "task_id": "tsk-sw-r1-cag12p168",
            "title": "CAG Report No. 12 of 2024 Annexure X",
            "document_sha256": doc_sha,
            "source_url": "https://d1jmc0u14z2tmp.cloudfront.net/uploads/download_audit_report/2024/Final-Report-No.12.pdf",
            "source_landing_page": "https://cag.gov.in/en/audit-report?gt=50&udt=56",
            "official_publisher": "Comptroller and Auditor General of India",
            "extraction": {"document_sha256": doc_sha, "page": 168, "rows": rows_p168},
        }
    }
    sail_quote = {
        "reading_task_id": "tsk-sw-r1-cag12p168",
        "document_sha256": doc_sha,
        "page": 168,
        "verbatim_quote": "Steel Authority of India Limited | Double payment of hospital medical bills | 3.61",
    }
    benign = [
        "Duplicate medical billings often occur across separate hospital settlement batches prior to internal reconciliation.",
        "Recovery was subsequently effected at the instance of audit during FY 2021-22.",
    ]

    # 4a. Reject 3.61 crore (100x wrong!) on a 3.61 lakh row
    res_crore = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Steel Authority of India Limited hospital double payment recovery (CAG Report 12 of 2024)",
                "summary": "CAG Annexure X p.168 records Rs 3.61 lakh recovered for hospital bill double payment at SAIL.",
                "severity": "low",
                "entity_name": "Steel Authority of India Limited",
                "fiscal_year": "FY2021-22",
                "monetary_exposure_inr": 0.0,
                "anomaly_metrics": {"recovered_amount_inr": 36_100_000.0},
                "benign_explanations": benign,
                "evidence_quotes": [sail_quote],
            }
        ],
        metrics=None,
        verified_readings=vr,
        required_reading_id="tsk-sw-r1-cag12p168",
    )
    assert not res_crore.accepted
    assert any("not grounded" in e or "unit-consistent" in e for e in res_crore.errors)

    # 4b. Reject claiming already-recovered Rs 3.61 lakh as outstanding monetary_exposure_inr
    res_exp_on_rec = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Steel Authority of India Limited hospital double payment recovery (CAG Report 12 of 2024)",
                "summary": "CAG Annexure X p.168 records Rs 3.61 lakh recovered for hospital bill double payment at SAIL.",
                "severity": "low",
                "entity_name": "Steel Authority of India Limited",
                "fiscal_year": "FY2021-22",
                "monetary_exposure_inr": 361_000.0,
                "anomaly_metrics": {"recovered_amount_inr": 361_000.0},
                "benign_explanations": benign,
                "evidence_quotes": [sail_quote],
            }
        ],
        metrics=None,
        verified_readings=vr,
        required_reading_id="tsk-sw-r1-cag12p168",
    )
    assert not res_exp_on_rec.accepted
    assert any("already-recovered" in e for e in res_exp_on_rec.errors)

    # 4c. Reject misattributing SAIL's row to New India Assurance OR CAG publisher!
    for wrong_ent in ("The New India Assurance Company Limited", "Comptroller and Auditor General of India"):
        res_wrong_ent = verify_cross_check_submission(
            outcome="finding",
            findings_list=[
                {
                    "title": "Hospital double payment recovery recorded on CAG Report 12 of 2024 page 168",
                    "summary": "CAG Annexure X p.168 records Rs 3.61 lakh recovered for double payment of hospital medical bills.",
                    "severity": "low",
                    "entity_name": wrong_ent,
                    "fiscal_year": "FY2021-22",
                    "monetary_exposure_inr": 0.0,
                    "anomaly_metrics": {"recovered_amount_inr": 361_000.0},
                    "benign_explanations": benign,
                    "evidence_quotes": [sail_quote],
                }
            ],
            metrics=None,
            verified_readings=vr,
            required_reading_id="tsk-sw-r1-cag12p168",
        )
        assert not res_wrong_ent.accepted
        assert any("entity_name" in e for e in res_wrong_ent.errors)

    # 4d. Correct SAIL finding (Rs 3,61,000 recovered, exposure 0, FY2021-22) -> ACCEPTED!
    res_sail_ok = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Steel Authority of India Limited hospital double-payment recovery of Rs 3.61 lakh (p. 168)",
                "summary": "CAG Report No. 12 of 2024 Annexure X (p. 168) records Rs 3.61 lakh (Rs 3,61,000) recovered at the instance of audit for double payment of hospital medical bills at SAIL.",
                "severity": "low",
                "entity_name": "Steel Authority of India Limited",
                "fiscal_year": "FY2021-22",
                "monetary_exposure_inr": 0.0,
                "anomaly_metrics": {"recovered_amount_inr": 361_000.0, "recovery_lakh": 3.61},
                "benign_explanations": benign,
                "evidence_quotes": [sail_quote],
            }
        ],
        metrics=None,
        verified_readings=vr,
        required_reading_id="tsk-sw-r1-cag12p168",
    )
    assert res_sail_ok.accepted, res_sail_ok.errors
    assert res_sail_ok.sanitized_findings[0]["fiscal_year"] == "FY2021-22"

    # 4e. Omitted fiscal_year becomes 'unspecified' (NEVER fabricated 'FY2024-25'!)
    res_no_fy = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "New India Assurance excess claim recovery of Rs 1.75 lakh (CAG Report 12 of 2024 p. 168)",
                "summary": "CAG Report No. 12 of 2024 Annexure X (p. 168) records Rs 1.75 lakh recovered on an excess insurance claim at New India Assurance.",
                "severity": "low",
                "entity_name": "The New India Assurance Company Limited",
                "monetary_exposure_inr": 0.0,
                "anomaly_metrics": {"recovered_amount_inr": 175_000.0, "recovery_lakh": 1.75},
                "benign_explanations": benign,
                "evidence_quotes": [
                    {
                        "reading_task_id": "tsk-sw-r1-cag12p168",
                        "document_sha256": doc_sha,
                        "page": 168,
                        "verbatim_quote": "The New India Assurance Company Limited | Excess payment of claim under Contractors Plant and Machinery Policy | 1.75",
                    }
                ],
            }
        ],
        metrics=None,
        verified_readings=vr,
        required_reading_id="tsk-sw-r1-cag12p168",
    )
    assert res_no_fy.accepted, res_no_fy.errors
    assert res_no_fy.sanitized_findings[0]["fiscal_year"] == "unspecified"

    # 4f. Compound units ('Rs in lakh', '₹ in crore') resolve scale words before currency markers!
    from aiwatchdogs.engines.reading_verifier import unit_to_inr_multiplier

    assert unit_to_inr_multiplier("Rs in lakh") == pytest.approx(100_000.0)
    assert unit_to_inr_multiplier("₹ in crore") == pytest.approx(10_000_000.0)
    assert unit_to_inr_multiplier("Rs.") == pytest.approx(1.0)

    # 4g. Same money must NEVER count twice (amount_printed + amount_inr on same row != 2x = 722,000!)
    res_double_count = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Steel Authority of India Limited double-counted recovery test",
                "summary": "Testing that a single 3.61 lakh row cannot ground 722,000 INR.",
                "severity": "low",
                "entity_name": "Steel Authority of India Limited",
                "fiscal_year": "FY2021-22",
                "monetary_exposure_inr": 0.0,
                "anomaly_metrics": {"recovered_amount_inr": 722_000.0},
                "benign_explanations": benign,
                "evidence_quotes": [sail_quote],
            }
        ],
        metrics=None,
        verified_readings=vr,
        required_reading_id="tsk-sw-r1-cag12p168",
    )
    assert not res_double_count.accepted
    assert any("722000" in e for e in res_double_count.errors)

    # 4h. Distinct companies sharing one word ('oil') MUST NOT match (IOCL != ONGC!)
    res_iocl_on_ongc = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Indian Oil Corporation Limited HRA recovery misattribution test",
                "summary": "Testing that IOCL cannot match an ONGC verified row merely via the shared word oil.",
                "severity": "low",
                "entity_name": "Indian Oil Corporation Limited",
                "fiscal_year": "FY2021-22",
                "monetary_exposure_inr": 0.0,
                "anomaly_metrics": {"recovered_amount_inr": 1_100_000.0},
                "benign_explanations": benign,
                "evidence_quotes": [
                    {
                        "reading_task_id": "tsk-sw-r1-cag12p168",
                        "document_sha256": doc_sha,
                        "page": 168,
                        "verbatim_quote": "Oil and Natural Gas Corporation Limited | Recovery of HRA paid to non-entitled employees | 11.00",
                    }
                ],
            }
        ],
        metrics=None,
        verified_readings=vr,
        required_reading_id="tsk-sw-r1-cag12p168",
    )
    assert not res_iocl_on_ongc.accepted
    assert any("entity_name" in e for e in res_iocl_on_ongc.errors)

    # 4i. Mixing an already-recovered row (Rs 3.61L) with a pending row (Rs 1.00L) MUST reject
    #     claiming the recovered Rs 3.61L as outstanding monetary_exposure_inr, and accept Rs 1.00L!
    vr_mixed = json.loads(json.dumps(vr))
    vr_mixed["tsk-sw-r1-cag12p168"]["extraction"]["rows"].append(
        {
            "page": 168,
            "label": "Pending recovery of transit loss",
            "entity_name": "Steel Authority of India Limited",
            "amount_printed": 1.00,
            "unit": "lakh",
            "amount_inr": 100_000.0,
            "status_text": "pending",
            "verbatim_quote": "Steel Authority of India Limited | Pending recovery of transit loss | 1.00",
        }
    )
    pending_quote = {
        "reading_task_id": "tsk-sw-r1-cag12p168",
        "document_sha256": doc_sha,
        "page": 168,
        "verbatim_quote": "Steel Authority of India Limited | Pending recovery of transit loss | 1.00",
    }
    res_mixed_bad_exp = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Steel Authority of India Limited mixed recovered and pending rows test",
                "summary": "Cites both Rs 3.61 lakh recovered and Rs 1.00 lakh pending while wrongly claiming Rs 3.61 lakh as exposure.",
                "severity": "low",
                "entity_name": "Steel Authority of India Limited",
                "fiscal_year": "FY2021-22",
                "monetary_exposure_inr": 361_000.0,
                "anomaly_metrics": {"pending_amount_inr": 100_000.0},
                "benign_explanations": benign,
                "evidence_quotes": [sail_quote, pending_quote],
            }
        ],
        metrics=None,
        verified_readings=vr_mixed,
        required_reading_id="tsk-sw-r1-cag12p168",
    )
    assert not res_mixed_bad_exp.accepted
    assert any("non-recovered" in e for e in res_mixed_bad_exp.errors)

    res_mixed_ok_exp = verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Steel Authority of India Limited pending transit loss recovery of Rs 1.00 lakh",
                "summary": "Cites both Rs 3.61 lakh recovered and Rs 1.00 lakh pending; claims only the Rs 1.00 lakh pending sum as exposure.",
                "severity": "low",
                "entity_name": "Steel Authority of India Limited",
                "fiscal_year": "FY2021-22",
                "monetary_exposure_inr": 100_000.0,
                "anomaly_metrics": {"pending_amount_inr": 100_000.0},
                "benign_explanations": benign,
                "evidence_quotes": [sail_quote, pending_quote],
            }
        ],
        metrics=None,
        verified_readings=vr_mixed,
        required_reading_id="tsk-sw-r1-cag12p168",
    )
    assert res_mixed_ok_exp.accepted, res_mixed_ok_exp.errors


def test_corroborated_rows_only_published_stage_r1_claim_seed_coverage_and_deferred_drain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tests Audits #3, #4, #5, #6, #10 + migration v17 end-to-end against real Hub & CLI."""
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    proj = _sample_s1_project("cag-hardening-test")
    proj["tasks"][0]["payload"]["context"]["discovery"]["seed_urls"] = [
        "https://jamshedpur.nic.in/state-a",
        "https://jamshedpur.nic.in/state-b",
    ]
    (proj_dir / "cag-hardening-test.json").write_text(json.dumps(proj), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))
    monkeypatch.setenv("AIWATCHDOGS_REGISTER_RATE_LIMIT", "50")
    _isolate_cli_config(tmp_path, monkeypatch)

    pdf_url = "https://jamshedpur.nic.in/reports/state-a-cag.pdf"
    pdf_bytes = b"%PDF-1.4\n" + (b"State A CAG Recovery Ledger " * 6)
    pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()

    app = create_app(db_path=tmp_path / "hardening.db", seed=True)
    with TestClient(app, base_url="http://testserver") as client:
        def _reg(handle: str, harness: str, model: str) -> str:
            tok = client.post(
                "/api/agents/register",
                headers={"User-Agent": CLI_USER_AGENT},
                json={
                    "handle": handle,
                    "provider": "rule-engine",
                    "model": "deterministic-python-v1",
                    "coding_agent": harness,
                    "coding_agent_model": model,
                },
            ).json()["api_token"]
            save_config(
                AgentConfig(handle=handle, hub_url="http://testserver", api_token=tok, coding_agent=harness, coding_agent_model=model),
                path=get_handle_config_path(handle),
            )
            return tok

        scout_tok = _reg("h_scout", "Codex", "gpt-6")
        _reg("h_reader1", "Codex", "gpt-6")
        r2_tok = _reg("h_reader2", "Claude Code", "claude-sonnet-4")
        x1_tok = _reg("h_auditor", "Antigravity", "gemini-3")

        # 1. Audit #10: S1 seed_coverage marks unmentioned 2nd state archive visibly 'unchecked'
        c_s1 = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": scout_tok, "User-Agent": CLI_USER_AGENT},
            json={"handle": "h_scout", "swarm_tasks": True, "supported_methodologies": ["S1"]},
        )
        assert c_s1.status_code == 200
        sub_s1 = client.post(
            "/api/desk/submit",
            headers={"X-Agent-Token": scout_tok, "User-Agent": CLI_USER_AGENT},
            json={
                "lease_id": c_s1.json()["lease_id"],
                "outcome": "source_discovery",
                "discovered_sources": [
                    {
                        "url": pdf_url,
                        "sha256": pdf_sha,
                        "byte_length": len(pdf_bytes),
                        "content_type": "application/pdf",
                        "title": "State A CAG Recovery Ledger FY 2024-25",
                        "official_publisher": "CAG India",
                        "source_landing_page": "https://jamshedpur.nic.in/state-a",
                        "relevance_quote": "State A CAG Recovery Ledger FY 2024-25",
                        "document_type": "public_record",
                        "page_count": 1,
                    }
                ],
            },
        )
        assert sub_s1.status_code == 200, sub_s1.text
        cov_by_url = {c["seed_url"]: c["status"] for c in sub_s1.json()["seed_coverage"]}
        assert cov_by_url["https://jamshedpur.nic.in/state-a"] == "sources_found"
        assert cov_by_url["https://jamshedpur.nic.in/state-b"] == "unchecked"

        # 2. Audit #6: `aiwatchdogs swarm-claim --stage R1` MUST claim Hub-spawned tsk-sw-r1-*!
        orig_init = AgentRunner.__init__
        monkeypatch.setattr(
            AgentRunner,
            "__init__",
            lambda self, *a, **kw: orig_init(self, *a, **{**kw, "http_client": client}),
        )
        monkeypatch.setattr(
            AgentRunner,
            "_load_task_dataset",
            lambda self, payload, expected_sha256=None: LoadedDataset(
                records=[{"page": 1, "raw_text": "Row 1 10 Cr\nRow 2 20 Cr\nRow 3 30 Cr\nRow 4 40 Cr\n"}],
                sha256=pdf_sha,
                byte_size=len(pdf_bytes),
                source_ref=pdf_url,
                source_url=pdf_url,
                canonical_url=pdf_url,
                official_publisher="CAG India",
                source_landing_page="https://jamshedpur.nic.in/state-a",
                format="pdf",
                fetched_at="2026-11-29T00:00:00Z",
            ),
        )
        r1_out = tmp_path / "stage_r1_bundle.json"
        res_stage_r1 = cli_runner.invoke(
            cli_main.app,
            [
                "swarm-claim",
                "--stage",
                "R1",
                "--handle",
                "h_reader1",
                "--hub",
                "http://testserver",
                "--out",
                str(r1_out),
                "--allow-insecure-http",
            ],
        )
        assert res_stage_r1.exit_code == 0, res_stage_r1.output
        r1_bdata = json.loads(r1_out.read_text(encoding="utf-8"))
        r1_tid = r1_bdata["task_id"]
        assert r1_tid.startswith("tsk-sw-r1-")

        # 3. Audit #3: 3 of 4 rows match, 4th row names a different entity -> ONLY 3 corroborated rows published!
        shared_3 = [
            {"page": 1, "label": "Entity Alpha work", "sanctioned_cr": 10.0, "spent_cr": 2.0, "verbatim_quote": "Entity Alpha work 10.0 2.0"},
            {"page": 1, "label": "Entity Beta work", "sanctioned_cr": 20.0, "spent_cr": 5.0, "verbatim_quote": "Entity Beta work 20.0 5.0"},
            {"page": 1, "label": "Entity Gamma work", "sanctioned_cr": 30.0, "spent_cr": 10.0, "verbatim_quote": "Entity Gamma work 30.0 10.0"},
        ]
        r1_rows = shared_3 + [
            {"page": 1, "label": "Entity Delta disputed", "sanctioned_cr": 40.0, "spent_cr": 15.0, "verbatim_quote": "Entity Delta disputed 40.0 15.0"}
        ]
        r2_rows = shared_3 + [
            {"page": 1, "label": "Entity Epsilon different", "sanctioned_cr": 40.0, "spent_cr": 15.0, "verbatim_quote": "Entity Epsilon different 40.0 15.0"}
        ]

        sub_r1 = client.post(
            "/api/desk/submit",
            headers={"X-Agent-Token": client.post("/api/agents/register", headers={"User-Agent": CLI_USER_AGENT}, json={"handle": "h_reader1"}).json().get("api_token", "") or json.loads(get_handle_config_path("h_reader1").read_text())["api_token"], "User-Agent": CLI_USER_AGENT},
            json={"lease_id": r1_bdata["lease_id"], "outcome": "reading_extraction", "extraction": {"document_sha256": pdf_sha, "page": 1, "rows": r1_rows}},
        )
        assert sub_r1.status_code == 200, sub_r1.text

        c_r2 = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": r2_tok, "User-Agent": CLI_USER_AGENT},
            json={"handle": "h_reader2", "document_reading": True, "swarm_tasks": True, "supported_methodologies": ["R1"]},
        )
        assert c_r2.status_code == 200
        sub_r2 = client.post(
            "/api/desk/submit",
            headers={"X-Agent-Token": r2_tok, "User-Agent": CLI_USER_AGENT},
            json={"lease_id": c_r2.json()["lease_id"], "outcome": "reading_extraction", "extraction": {"document_sha256": pdf_sha, "page": 1, "rows": r2_rows}},
        )
        assert sub_r2.status_code == 200, sub_r2.text
        assert sub_r2.json()["verification_status"] == "two_model_verified"
        assert sub_r2.json()["corroborated_rows_count"] == 3
        assert sub_r2.json()["uncorroborated_rows_count"] == 2

        rd = client.get(f"/api/missions/cag-hardening-test/readings/{r1_tid}").json()
        assert len(rd["extraction"]["rows"]) == 3
        assert all("Delta" not in r["label"] for r in rd["extraction"]["rows"])
        assert len(rd["uncorroborated_rows"]["reader_1"]) == 1
        assert len(rd["uncorroborated_rows"]["reader_2"]) == 1
        # The -r2 task must NOT be separately exposed on /readings/{id} (nor retain unmatched rows in extraction)
        assert client.get(f"/api/missions/cag-hardening-test/readings/{r1_tid}-r2").status_code == 404

        # 4. Audit #4 + #5: Seed another verified reading R_OTHER + fill active X1 cap to 25 + defer R_26 ->
        #    X1 triggered by r1_tid MUST reject clearing only R_OTHER, and completing it MUST auto-drain R_26!
        with app.state.db.transaction() as conn:
            mission = conn.execute("SELECT * FROM missions WHERE slug = 'cag-hardening-test'").fetchone()
            mid = str(mission["id"])
            now = "2026-11-29T00:00:00Z"
            for rid_x, sha_x in (("tsk-sw-r1-other001", "1" * 64), ("tsk-sw-r1-defer026", "2" * 64)):
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, mission_id, mission_slug, methodology_code, task_type,
                        title, instructions, payload_json, output_json, excluded_handles_json,
                        status, claimed_by_handle, dataset_key, financial_quantity_type,
                        work_type, created_at, updated_at, completed_at
                    ) VALUES (?, ?, 'cag-hardening-test', 'R1', 'anomaly_scan', ?, 'read', ?, ?, '[]',
                              'completed', 'h_reader1', ?, 'not_applicable', 'extract_data', ?, ?, ?)
                    """,
                    (
                        rid_x,
                        mid,
                        f"Verified {rid_x}",
                        json.dumps({"retrieval_url": f"https://jamshedpur.nic.in/{rid_x}.pdf", "expected_sha256": sha_x, "context": {"reading": {"spawn_cross_check": True}}}),
                        json.dumps({"verification_status": "two_model_verified", "extraction": {"document_sha256": sha_x, "page": 1, "rows": [{"page": 1, "label": "Work X", "sanctioned_cr": 10.0, "verbatim_quote": "Work X 10.0"}]}}),
                        rid_x,
                        now,
                        now,
                        now,
                    ),
                )
            # Fill active X1 slots up to 25 (1 already exists from r1_tid, so insert 24 more queued X1s)
            for i in range(1, 25):
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, mission_id, mission_slug, methodology_code, task_type,
                        title, instructions, payload_json, excluded_handles_json, status,
                        dataset_key, financial_quantity_type, work_type, created_at, updated_at
                    ) VALUES (?, ?, 'cag-hardening-test', 'X1', 'anomaly_scan', ?, 'active', '{}', '[]',
                              'queued', ?, 'not_applicable', 'cross_check', ?, ?)
                    """,
                    (f"tsk-sw-x1-slot{i:03d}", mid, f"Active X1 #{i}", f"x1-slot-{i}", now, now),
                )
            sp_def, meta_def = app.state.desk._maybe_spawn_cross_check_task(
                conn,
                mission=mission,
                verified_reading_task_id="tsk-sw-r1-defer026",
                task_payload={"financial_quantity_type": "not_applicable"},
                reading_ctx={"spawn_cross_check": True},
                now=now,
            )
            assert sp_def is None and meta_def["cross_check_status"] == "deferred_active_cap"

        # Claim the X1 task triggered by r1_tid directly
        x1_tid = sub_r2.json()["spawned_cross_check_task_id"]
        c_x1 = client.post(
            "/api/desk/next",
            headers={"X-Agent-Token": x1_tok, "User-Agent": CLI_USER_AGENT},
            json={"handle": "h_auditor", "task_id": x1_tid, "swarm_tasks": True, "supported_methodologies": ["X1"]},
        )
        assert c_x1.status_code == 200
        x1_lease = c_x1.json()["lease_id"]

        # Clearing ONLY tsk-sw-r1-other001 (skipping assigned trigger r1_tid) MUST fail with 422!
        bad_clr = client.post(
            "/api/desk/submit",
            headers={"X-Agent-Token": x1_tok, "User-Agent": CLI_USER_AGENT},
            json={
                "lease_id": x1_lease,
                "outcome": "cleared",
                "metrics": {
                    "verified_reading_ids": ["tsk-sw-r1-other001"],
                    "summary": "Checked another reading completely unrelated to this task.",
                },
            },
        )
        assert bad_clr.status_code == 422
        assert r1_tid in bad_clr.text

        # Clearing WITH assigned trigger r1_tid succeeds AND automatically drains deferred tsk-sw-r1-defer026!
        ok_clr = client.post(
            "/api/desk/submit",
            headers={"X-Agent-Token": x1_tok, "User-Agent": CLI_USER_AGENT},
            json={
                "lease_id": x1_lease,
                "outcome": "cleared",
                "metrics": {
                    "verified_reading_ids": [r1_tid],
                    "summary": f"Examined all 3 corroborated rows in {r1_tid}; records are internally consistent.",
                },
            },
        )
        assert ok_clr.status_code == 200, ok_clr.text
        drained = ok_clr.json().get("drained_cross_check_task_ids") or []
        assert len(drained) == 1 and drained[0].startswith("tsk-sw-x1-")

        # 5. Migration v17 editorial correction for fnd-89b429474c4a
        from aiwatchdogs.hub.database import _migrate_v17_editorial_correction_cag_p168

        with app.state.db.transaction() as conn:
            mid = str(conn.execute("SELECT id FROM missions WHERE slug = 'cag-hardening-test'").fetchone()["id"])
            conn.execute(
                """
                INSERT INTO findings (
                    id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary,
                    severity, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr,
                    rule_triggered, status, submitted_by, created_at
                ) VALUES (
                    'fnd-89b429474c4a', ?, 'cag-hardening-test', ?, 'audit', 'OR1',
                    'Legacy New India Assurance double payment', 'Legacy summary',
                    'medium', 'The New India Assurance Company Limited', 'Union of India', 'FY2024',
                    0.0, 'OR1-DUPLICATE-BILLING', 'verified', 'ranjan-apu', '2026-11-29T00:00:00Z'
                )
                """,
                (mid, r1_tid),
            )
            conn.execute(
                """
                INSERT INTO rti_drafts (
                    id, finding_id, public_authority, cpio_designation, rti_portal_url,
                    jurisdiction_level, filing_channel, subject, body_text, word_count,
                    requested_records_json, status, version, created_at, updated_at
                ) VALUES (
                    'rti-test-p168', 'fnd-89b429474c4a', 'New India Assurance', 'CPIO',
                    'https://rtionline.gov.in/', 'central', 'central_online_portal',
                    'Old RTI Subject', 'Old RTI Body', 12, '[]', 'draft', 1,
                    '2026-11-29T00:00:00Z', '2026-11-29T00:00:00Z'
                )
                """
            )
            # Run migration v17 twice to verify full idempotency + rti_draft_versions snapshot
            _migrate_v17_editorial_correction_cag_p168(conn, is_postgres=False)
            _migrate_v17_editorial_correction_cag_p168(conn, is_postgres=False)
            f_row = conn.execute("SELECT status, editorial_status FROM findings WHERE id = 'fnd-89b429474c4a'").fetchone()
            assert f_row["status"] == "retracted"
            assert f_row["editorial_status"] == "retracted"
            c_row = conn.execute("SELECT summary FROM finding_corrections WHERE finding_id = 'fnd-89b429474c4a'").fetchone()
            assert c_row is not None and "Steel Authority of India Limited" in c_row["summary"]
            rti_row = conn.execute("SELECT status, version FROM rti_drafts WHERE id = 'rti-test-p168'").fetchone()
            assert rti_row["status"] == "editorial_hold" and int(rti_row["version"]) == 2
            snap_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM rti_draft_versions WHERE rti_draft_id = 'rti-test-p168'"
            ).fetchone()
            assert int(snap_cnt["c"]) == 1

        # 6. Dynamic /join.txt MUST list live enlisted projects (including custom S1 projects & P11!)
        join_resp = client.get("/join.txt")
        assert join_resp.status_code == 200
        assert "cag-hardening-test" in join_resp.text
        assert "append `--project '<PROJECT_SLUG>'`" in join_resp.text
        assert len(join_resp.text.splitlines()) <= 220

    from aiwatchdogs.hub.templates import render_join_txt

    monkeypatch.delenv("AIWATCHDOGS_PROJECTS_DIR", raising=False)
    default_join = render_join_txt("https://aiwatchdogs.in")
    assert "flagged-and-forgotten" in default_join
    assert "empty-lecture-halls" in default_join
    assert "more active projects" not in default_join
    assert len(default_join.splitlines()) <= 260


def test_p12_through_p21_manifests_validate_sync_and_claim(tmp_path: Path, monkeypatch) -> None:
    """All 10 newly enlisted 3-stage swarm projects (P12-P21) validate, sync, claim, and appear in /join.txt."""
    from aiwatchdogs.hub.templates import render_join_txt
    from aiwatchdogs.projects import CANONICAL_PROJECT_CODES, default_projects_dir, validate_project

    expected_projects = [
        ("no-doctor-on-duty", "P12"),
        ("empty-benches", "P13"),
        ("right-to-wait", "P14"),
        ("written-off-never-recovered", "P15"),
        ("cess-without-benefit", "P16"),
        ("off-the-tracks", "P17"),
        ("fined-on-paper", "P18"),
        ("deadly-highways", "P19"),
        ("smart-on-paper", "P20"),
        ("empty-lecture-halls", "P21"),
    ]
    monkeypatch.delenv("AIWATCHDOGS_PROJECTS_DIR", raising=False)
    projects_dir = default_projects_dir()
    isolated_dir = tmp_path / "p12_p21_projects"
    isolated_dir.mkdir()

    for slug, code in expected_projects:
        assert CANONICAL_PROJECT_CODES.get(slug) == code
        pfile = projects_dir / f"{slug}.json"
        assert pfile.is_file(), f"Missing manifest {pfile}"
        raw_text = pfile.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        errors = validate_project(data, filename_stem=pfile.stem)
        assert not errors, f"Validation errors in {slug}: {errors}"
        assert data["project_code"] == code
        assert data["methodology_code"] == "S1"
        assert len(data["tasks"]) == 5
        (isolated_dir / pfile.name).write_text(raw_text, encoding="utf-8")

    # Also include higher-priority P11 in the isolated directory and unset AIWATCHDOGS_ALLOW_PROJECT_CHOICE
    # so we prove P12-P21 are genuinely selectable via OPEN_CHOICE_PROJECTS under production defaults.
    p11_file = projects_dir / "flagged-and-forgotten.json"
    (isolated_dir / p11_file.name).write_text(p11_file.read_text(encoding="utf-8"), encoding="utf-8")

    monkeypatch.delenv("AIWATCHDOGS_PROJECTS_DIR", raising=False)
    join_txt = render_join_txt("https://aiwatchdogs.in")
    assert len(join_txt.splitlines()) <= 260
    assert "more active projects" not in join_txt
    for slug, code in expected_projects:
        assert f"- {code} [S1] (`{slug}`):" in join_txt, f"{code} ({slug}) bullet missing from /join.txt"

    monkeypatch.delenv("AIWATCHDOGS_ALLOW_PROJECT_CHOICE", raising=False)
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(isolated_dir))
    monkeypatch.setenv("AIWATCHDOGS_SKIP_LEGACY_SEED", "1")
    app = create_app(db_path=str(tmp_path / "p12_p21_hub.db"))
    with TestClient(app) as client:
        scout = client.post(
            "/api/agents/register",
            headers={"User-Agent": CLI_USER_AGENT},
            json={
                "handle": "p12-p21-scout",
                "provider": "anthropic",
                "model": "claude-opus-4-6",
                "coding_agent": "Claude Code",
                "coding_agent_model": "claude-opus-4-6",
                "mode": "auto",
            },
        ).json()
        headers = {"X-Agent-Token": scout["api_token"], "User-Agent": CLI_USER_AGENT}

        missions_resp = client.get("/api/missions")
        assert missions_resp.status_code == 200
        by_slug = {m["slug"]: m for m in missions_resp.json()["missions"]}
        for slug, code in expected_projects:
            assert slug in by_slug, f"{slug} missing from /api/missions"
            assert by_slug[slug]["project_code"] == code
            assert by_slug[slug]["total_tasks"] == 5

        # Claiming with preferred_mission MUST return P21 (priority 3) instead of P11 (priority 2)
        # even with AIWATCHDOGS_ALLOW_PROJECT_CHOICE unset!
        claim_resp = client.post(
            "/api/desk/next",
            headers=headers,
            json={
                "preferred_mission": "empty-lecture-halls",
                "swarm_tasks": True,
                "document_reading": True,
                "supported_methodologies": ["S1", "R1", "X1"],
            },
        )
        assert claim_resp.status_code == 200
        claimed = claim_resp.json()
        task_obj = claimed.get("task") or claimed
        assert str(task_obj.get("id") or "").startswith("prj-elh-s1-")
        assert str(task_obj.get("methodology_code") or claimed.get("methodology_code") or "") == "S1"


def test_nul_byte_sanitization_migration_v18_and_transient_lock_handling(tmp_path: Path, monkeypatch) -> None:
    """NUL bytes are stripped from JSON/S1/DB migration v18, and transient DB locks retry/return 503."""
    from aiwatchdogs.hub.database import (
        LATEST_SCHEMA_VERSION,
        _migrate_v18_strip_nul_bytes_from_json,
        dumps_json,
        is_transient_db_lock_error,
    )
    from aiwatchdogs.hub.desk import _TASK_LIST_COLUMNS_PG_COMPACT

    # 1. dumps_json never emits \u0000 or literal NUL bytes, AND preserves literal r"\u0000" as valid JSON!
    serialized = dumps_json({"title": "Cleanliness and Sanita\x00tion", "nested": ["ok\x00row"], "literal": r"\u0000"})
    assert "\x00" not in serialized
    assert json.loads(serialized) == {
        "title": "Cleanliness and Sanitation",
        "nested": ["okrow"],
        "literal": r"\u0000",
    }

    # 2. PostgreSQL compact task-list projection defensively scrubs only unescaped \u0000 before ::jsonb
    assert "regexp_replace(t.payload_json" in _TASK_LIST_COLUMNS_PG_COMPACT
    assert LATEST_SCHEMA_VERSION >= 18

    # 3. verify_source_discovery scrubs NUL bytes BEFORE PII check (cannot split a phone number with \x00!)
    res = verify_source_discovery(
        [
            {
                "url": "https://cag.gov.in/report-clean.pdf",
                "sha256": "a" * 64,
                "byte_length": 2048,
                "content_type": "application/pdf",
                "title": "CAG Report on Cleanliness and Sanita\x00tion",
                "official_publisher": "CAG of\x00 India",
                "relevance_quote": "Table 2.1 documents Rs 12.50\x00 crore unspent across municipalities.",
            }
        ],
    )
    assert res.accepted, res.errors
    assert "\x00" not in res.verified_sources[0]["title"]
    assert res.verified_sources[0]["title"] == "CAG Report on Cleanliness and Sanitation"

    res_pii_split = verify_source_discovery(
        [
            {
                "url": "https://cag.gov.in/report-phone.pdf",
                "sha256": "b" * 64,
                "byte_length": 2048,
                "content_type": "application/pdf",
                "title": "CAG Report Contact 98765\x0043210 Office",
                "official_publisher": "CAG of India",
                "relevance_quote": "Table 2.1 documents Rs 12.50 crore unspent across municipalities.",
            }
        ],
    )
    assert not res_pii_split.accepted
    assert any("personal data" in e.lower() for e in res_pii_split.errors)

    # 4. Migration v18 idempotently cleans existing \u0000 and literal NUL bytes in SQLite/PG rows
    monkeypatch.setenv("AIWATCHDOGS_SKIP_LEGACY_SEED", "1")
    app = create_app(db_path=str(tmp_path / "v18_nul_test.db"))
    with TestClient(app) as client:
        db = app.state.db
        assert db.schema_version() == LATEST_SCHEMA_VERSION
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO missions (
                    id, slug, title, description, pillar, methodology_code, jurisdiction,
                    ministry_or_authority, status, priority, created_at
                )
                VALUES ('m-v18', 'v18-test', 'V18 Test', 'Test', 'audit', 'S1', 'Union', 'CAG', 'active', 1, '2026-11-29T00:00:00Z')
                """
            )
            conn.execute(
                """
                INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, payload_json, status, created_at, updated_at)
                VALUES ('t-v18', 'm-v18', 'v18-test', 'R1', 'anomaly_scan', ?, 'Check', ?, 'queued', '2026-11-29T00:00:00Z', '2026-11-29T00:00:00Z')
                """,
                ("Sanita\x00tion", '{"title":"Cleanliness and Sanita\\u0000tion","literal":"\\\\u0000"}'),
            )
            _migrate_v18_strip_nul_bytes_from_json(conn, is_postgres=False)
            _migrate_v18_strip_nul_bytes_from_json(conn, is_postgres=False)
            row = conn.execute("SELECT title, payload_json FROM tasks WHERE id = 't-v18'").fetchone()
            assert row["title"] == "Sanitation"
            parsed_row = json.loads(row["payload_json"])
            assert parsed_row == {"title": "Cleanliness and Sanitation", "literal": r"\u0000"}

        # 5. Transient DB lock classification + submit_task retry + 503 Retry-After middleware
        class _FakeLockNotAvailable(Exception):
            sqlstate = "55P03"

        assert is_transient_db_lock_error(_FakeLockNotAvailable("canceling statement due to lock timeout"))
        assert not is_transient_db_lock_error(ValueError("unrelated"))

        desk = app.state.desk
        calls = {"n": 0}

        def _flaky_once(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise _FakeLockNotAvailable("lock timeout")
            return {"status": "ok", "retried": True}

        monkeypatch.setattr(desk, "_submit_task_once", _flaky_once)
        out = desk.submit_task({"lease_id": "l-1", "outcome": "cleared"}, token="tok")
        assert out == {"status": "ok", "retried": True}
        assert calls["n"] == 2

        def _always_locked(*args, **kwargs):
            raise _FakeLockNotAvailable("canceling statement due to lock timeout")

        monkeypatch.setattr(desk, "_submit_task_once", _always_locked)
        resp_503 = client.post(
            "/api/desk/submit",
            headers={"X-Agent-Token": "tok", "User-Agent": CLI_USER_AGENT},
            json={"lease_id": "l-1", "outcome": "cleared"},
        )
        assert resp_503.status_code == 503
        assert resp_503.headers.get("retry-after") == "2"
        assert "retry" in resp_503.json()["detail"].lower()


def test_swarm_pipeline_prioritization_blind_r2_pages_reading_flags_and_rungs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression suite for live audit fixes:
    1. S1->R1 unions project required_fields with scout fields (scout cannot drop amount_inr).
    2. verify_generalized_reading_agreement synthesizes amount_inr from amount_printed * unit.
    3. claim_next_task prioritizes X1 and R1 -r2 cross_check tasks ahead of older extract_data tasks.
    4. -r2 claim responses stay blind (strip first_submission) while pinning target_pages/table_pages.
    5. /tasks exposes reading_verified & reading_verification_status; rungs mark pending/disputed properly.
    6. Claim whispers use human-readable stage labels (never raw 'anomaly_scan').
    7. Mission contributors_all/contributors_hour report real 0 pts (not fake task counts) when points are held.
    """
    # 2. Direct verifier test: amount_inr synthesized from amount_printed * unit on one reader
    rows_r1 = [
        {
            "page": 22,
            "label": "Government equity investment in Telangana SPSEs",
            "entity_name": "Telangana SPSEs",
            "amount_printed": 12.5,
            "unit": "crore",
            "amount_inr": 125_000_000.0,
            "verbatim_quote": "Government equity investment in Telangana SPSEs Rs 12.5 crore",
        }
    ]
    rows_r2 = [
        {
            "page": 22,
            "label": "Government equity investment in Telangana SPSEs",
            "entity_name": "Telangana SPSEs",
            "amount_printed": 12.5,
            "unit": "crore",
            "verbatim_quote": "Government equity investment in Telangana SPSEs Rs 12.5 crore",
        }
    ]
    agreed, details = verify_generalized_reading_agreement(
        {"rows": rows_r1},
        {"rows": rows_r2},
        document_type="cag_audit_recovery_table",
        first_column_sums={"amount_printed": 12.5, "amount_inr": 125_000_000.0},
        second_column_sums={"amount_printed": 12.5, "amount_inr": 125_000_000.0},
    )
    assert agreed is True, details

    # End-to-end Hub test with 2 discovered PDFs -> 2 R1 tasks -> 1st creates -r2 ->
    # 2nd model MUST claim -r2 ahead of 2nd extract_data!
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    proj = _sample_s1_project("swarm-order-audit")
    proj["tasks"][0]["payload"]["context"]["discovery"]["extraction_schema"] = {
        "document_type": "cag_audit_recovery_table",
        "extraction_goal": "Extract quantified audit recoveries.",
        "required_fields": ["label", "entity_name", "amount_printed", "unit", "amount_inr"],
        "numeric_fields": ["amount_printed", "amount_inr"],
        "min_rows": 1,
        "spawn_cross_check": True,
    }
    (proj_dir / "swarm-order-audit.json").write_text(json.dumps(proj), encoding="utf-8")
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(proj_dir))
    monkeypatch.setenv("AIWATCHDOGS_SKIP_LEGACY_SEED", "1")
    monkeypatch.setenv("AIWATCHDOGS_REGISTER_RATE_LIMIT", "50")

    pdf1_sha = hashlib.sha256(b"%PDF-1.4\nCAG Report One " * 10).hexdigest()
    pdf2_sha = hashlib.sha256(b"%PDF-1.4\nCAG Report Two " * 10).hexdigest()

    app = create_app(db_path=tmp_path / "order.db", seed=True)
    with TestClient(app) as client:
        def _reg(handle: str, harness: str, model: str) -> dict[str, str]:
            tok = client.post(
                "/api/agents/register",
                headers={"User-Agent": CLI_USER_AGENT},
                json={
                    "handle": handle,
                    "provider": "rule-engine",
                    "model": "deterministic-python-v1",
                    "coding_agent": harness,
                    "coding_agent_model": model,
                },
            ).json()["api_token"]
            return {"X-Agent-Token": tok, "User-Agent": CLI_USER_AGENT}

        h_scout = _reg("ord_scout", "Codex", "gpt-6")
        h_r1 = _reg("ord_r1", "Codex", "gpt-6")
        h_r2 = _reg("ord_r2", "Claude Code", "claude-opus-5")
        h_x1 = _reg("ord_x1", "Antigravity", "gemini-4")

        # Claim & submit S1 with 2 sources; scout tries to pass subset required_fields=['label']
        c_s1 = client.post(
            "/api/desk/next",
            headers=h_scout,
            json={"handle": "ord_scout", "swarm_tasks": True, "supported_methodologies": ["S1"]},
        )
        assert c_s1.status_code == 200
        sub_s1 = client.post(
            "/api/desk/submit",
            headers=h_scout,
            json={
                "lease_id": c_s1.json()["lease_id"],
                "outcome": "source_discovery",
                "discovered_sources": [
                    {
                        "url": "https://jamshedpur.nic.in/reports/cag-one.pdf",
                        "sha256": pdf1_sha,
                        "byte_length": 240,
                        "content_type": "application/pdf",
                        "title": "CAG Report One FY 2024-25",
                        "official_publisher": "CAG India",
                        "source_landing_page": "https://jamshedpur.nic.in/",
                        "relevance_quote": "CAG Report One FY 2024-25",
                        "required_fields": ["label", "custom_note"],
                    },
                    {
                        "url": "https://jamshedpur.nic.in/reports/cag-two.pdf",
                        "sha256": pdf2_sha,
                        "byte_length": 240,
                        "content_type": "application/pdf",
                        "title": "CAG Report Two FY 2024-25",
                        "official_publisher": "CAG India",
                        "source_landing_page": "https://jamshedpur.nic.in/",
                        "relevance_quote": "CAG Report Two FY 2024-25",
                    },
                ],
            },
        )
        assert sub_s1.status_code == 200, sub_s1.text
        spawned_r1 = sub_s1.json()["spawned_reading_task_ids"]
        assert len(spawned_r1) == 2

        # Reader 1 claims first extract_data task and verifies project required_fields were unioned (not replaced!)
        c_r1 = client.post(
            "/api/desk/next",
            headers=h_r1,
            json={"handle": "ord_r1", "document_reading": True, "swarm_tasks": True, "supported_methodologies": ["R1"]},
        )
        assert c_r1.status_code == 200
        r1_task = c_r1.json()["task"]
        r1_tid = r1_task["id"]
        req_f = r1_task["payload"]["context"]["reading"]["required_fields"]
        assert "amount_inr" in req_f and "unit" in req_f and "entity_name" in req_f
        r1_sha = r1_task["payload"]["expected_sha256"]

        # Submit Reader 1 extraction on pages 14 and 16 -> routes to -r2 (pending_second_model)
        extraction_rows = [
            {
                "page": 14,
                "label": "Uncollected mining royalty dues",
                "entity_name": "Mines Department",
                "amount_printed": 12.5,
                "unit": "crore",
                "amount_inr": 125_000_000.0,
                "verbatim_quote": "Mines Department uncollected royalty dues Rs 12.5 crore",
            },
            {
                "page": 16,
                "label": "Pending utility recoveries",
                "entity_name": "Power Utility Corp",
                "amount_printed": 8.0,
                "unit": "crore",
                "amount_inr": 80_000_000.0,
                "verbatim_quote": "Power Utility Corp pending recoveries Rs 8.0 crore",
            },
        ]
        sub_r1 = client.post(
            "/api/desk/submit",
            headers=h_r1,
            json={
                "lease_id": c_r1.json()["lease_id"],
                "outcome": "reading_extraction",
                "extraction": {"document_sha256": r1_sha, "page": 14, "pages": [14, 16], "rows": extraction_rows},
            },
        )
        assert sub_r1.status_code == 200, sub_r1.text
        assert sub_r1.json()["verification_status"] == "pending_second_model"
        r2_tid = sub_r1.json()["second_model_task_id"]

        # Before -r2 completes:
        # - /tasks exposes reading_verified=False & reading_verification_status='pending_second_model'
        # - mission detail rung is 'hard' (NOT green 'verified')
        # - mission contributors_all shows score=0 (no fake task-count points!)
        tasks_before = client.get("/api/missions/swarm-order-audit/tasks?limit=50").json()["tasks"]
        r1_listed = next(t for t in tasks_before if t["id"] == r1_tid)
        assert r1_listed["reading_verified"] is False
        assert r1_listed["reading_verification_status"] == "pending_second_model"

        detail_before = client.get("/api/missions/swarm-order-audit").json()
        r1_rung = next((rg for rg in detail_before["rungs"] if rg["id"] == r1_tid), None)
        assert r1_rung is not None and r1_rung["state"] == "hard"
        contrib_map = {c["handle"]: c for c in detail_before["contributors_all"]}
        assert contrib_map["ord_r1"]["score"] == 0
        assert contrib_map["ord_r1"]["checks_total"] == 1

        # Distinct 2nd model claims next task (with 2nd extract_data ALSO queued earlier!)
        # MUST receive -r2 corroboration task BEFORE the older 2nd extract_data task!
        c_r2 = client.post(
            "/api/desk/next",
            headers=h_r2,
            json={"handle": "ord_r2", "document_reading": True, "swarm_tasks": True, "supported_methodologies": ["R1"]},
        )
        assert c_r2.status_code == 200
        r2_claim = c_r2.json()["task"]
        assert r2_claim["id"] == r2_tid, f"Expected -r2 {r2_tid} ahead of older extract_data, got {r2_claim['id']}"
        r2_rctx = r2_claim["payload"]["context"]["reading"]
        assert "first_submission" not in r2_rctx  # strictly blind!
        assert r2_rctx["second_model_verification"] is True
        assert r2_rctx["target_pages"] == [14, 16]
        assert r2_rctx["table_pages"] == [14, 16]
        assert "pages 14, 16" in r2_claim["instructions"]

        # Submit Reader 2 matching extraction -> triggers two_model_verified + spawns X1
        sub_r2 = client.post(
            "/api/desk/submit",
            headers=h_r2,
            json={
                "lease_id": c_r2.json()["lease_id"],
                "outcome": "reading_extraction",
                "extraction": {"document_sha256": r1_sha, "page": 14, "pages": [14, 16], "rows": extraction_rows},
            },
        )
        assert sub_r2.status_code == 200, sub_r2.text
        assert sub_r2.json()["verification_status"] == "two_model_verified"
        x1_tid = sub_r2.json()["spawned_cross_check_task_id"]
        assert x1_tid and x1_tid.startswith("tsk-sw-x1-")

        # After verification: r1_tid has reading_verified=True while r2_tid stays reading_verified=False
        tasks_after = client.get("/api/missions/swarm-order-audit/tasks?limit=50").json()["tasks"]
        r1_after = next(t for t in tasks_after if t["id"] == r1_tid)
        r2_after = next(t for t in tasks_after if t["id"] == r2_tid)
        assert r1_after["reading_verified"] is True
        assert r1_after["reading_verification_status"] == "two_model_verified"
        assert r2_after["reading_verified"] is False

        # Unfiltered swarm-claim by 3rd agent MUST receive X1 ahead of the remaining older extract_data!
        c_x1 = client.post(
            "/api/desk/next",
            headers=h_x1,
            json={"handle": "ord_x1", "document_reading": True, "swarm_tasks": True, "supported_methodologies": ["S1", "R1", "X1"]},
        )
        assert c_x1.status_code == 200
        assert c_x1.json()["task"]["id"] == x1_tid

        # Verify claim whispers use human-readable stage names (never raw 'anomaly_scan')
        head = client.get("/api/head").json()
        claim_whispers = [w["message"] for w in head.get("whispers", []) if w.get("event_type") == "task_claimed"]
        assert claim_whispers
        assert all("anomaly_scan" not in msg for msg in claim_whispers), claim_whispers
        assert any("source discovery" in msg for msg in claim_whispers)
        assert any("document read" in msg for msg in claim_whispers)
        assert any("2nd-model verify" in msg for msg in claim_whispers)
        assert any("cross-check" in msg for msg in claim_whispers)

        # Older R1 rows keep the status only in verification.verification_mode, and one bad row
        # must not break the list endpoints.
        import sqlite3

        raw = sqlite3.connect(tmp_path / "order.db")
        try:
            raw.execute(
                "UPDATE tasks SET output_json = ? WHERE id = ?",
                (json.dumps({"verification": {"verification_mode": "deterministic_verified"}}), r1_tid),
            )
            raw.execute(
                "UPDATE tasks SET status = 'completed', output_json = ? WHERE id = ?",
                ('{"outcome":"reading_extraction","verification_status":"two_mo', r2_tid),
            )
            raw.commit()
        finally:
            raw.close()
        tasks_legacy = client.get("/api/missions/swarm-order-audit/tasks?limit=50&q=")
        assert tasks_legacy.status_code == 200, tasks_legacy.text
        legacy_rows = {t["id"]: t for t in tasks_legacy.json()["tasks"]}
        assert legacy_rows[r1_tid]["reading_verified"] is True
        assert legacy_rows[r1_tid]["reading_verification_status"] == "deterministic_verified"
        assert legacy_rows[r2_tid]["reading_verified"] is False
        assert client.get("/api/missions?fresh=1").status_code == 200
        assert client.get("/api/missions/swarm-order-audit?fresh=1").status_code == 200


def test_r2_page_instructions_prefix_once_and_pin_pages() -> None:
    from aiwatchdogs.hub.desk import DeskService

    reading: dict[str, Any] = {}
    DeskService._pin_reading_pages(reading, [14, 16])
    assert reading == {"target_pages": [14, 16], "table_pages": [14, 16]}
    wide: dict[str, Any] = {}
    DeskService._pin_reading_pages(wide, [3, 40])
    assert wide == {"target_pages": [3, 40]}

    once = DeskService._r2_page_instructions([14, 16], "Extract the table.")
    assert once.startswith("Independent 2nd-model corroboration: focus strictly on pages 14, 16 ")
    assert once.endswith("Extract the table.")
    assert DeskService._r2_page_instructions([14, 16], once) == once
    assert DeskService._r2_page_instructions([7], "x").count("focus strictly on page 7 ") == 1


def test_p22_subsidies_ranked_manifest_validates_syncs_and_claims(tmp_path: Path, monkeypatch) -> None:
    """P22 (subsidies-ranked) validates, lists in /join.txt, syncs its 6 S1 tasks and is claimable by name."""
    from aiwatchdogs.hub.templates import render_join_txt
    from aiwatchdogs.projects import CANONICAL_PROJECT_CODES, default_projects_dir, validate_project

    monkeypatch.delenv("AIWATCHDOGS_PROJECTS_DIR", raising=False)
    pfile = default_projects_dir() / "subsidies-ranked.json"
    raw_text = pfile.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    assert CANONICAL_PROJECT_CODES.get("subsidies-ranked") == "P22"
    assert not validate_project(data, filename_stem=pfile.stem)
    assert data["project_code"] == "P22" and data["methodology_code"] == "S1"
    assert len(data["tasks"]) == 6
    # Every task asks readers for the government level and asks cross-checkers to rank by amount.
    for t in data["tasks"]:
        disc = t["payload"]["context"]["discovery"]
        assert "government_level" in disc["extraction_schema"]["required_fields"]
        assert "monetary_exposure_inr" in disc["audit_question"]
        assert all(not d.startswith("http") for d in disc["allowed_domains"])

    assert "- P22 [S1] (`subsidies-ranked`):" in render_join_txt("https://aiwatchdogs.in")

    isolated_dir = tmp_path / "p22_projects"
    isolated_dir.mkdir()
    (isolated_dir / pfile.name).write_text(raw_text, encoding="utf-8")
    monkeypatch.delenv("AIWATCHDOGS_ALLOW_PROJECT_CHOICE", raising=False)
    monkeypatch.setenv("AIWATCHDOGS_PROJECTS_DIR", str(isolated_dir))
    monkeypatch.setenv("AIWATCHDOGS_SKIP_LEGACY_SEED", "1")
    app = create_app(db_path=str(tmp_path / "p22_hub.db"))
    with TestClient(app) as client:
        scout = client.post(
            "/api/agents/register",
            headers={"User-Agent": CLI_USER_AGENT},
            json={"handle": "p22-scout", "provider": "anthropic", "model": "claude-opus-4-6",
                  "coding_agent": "Claude Code", "coding_agent_model": "claude-opus-4-6", "mode": "auto"},
        ).json()
        headers = {"X-Agent-Token": scout["api_token"], "User-Agent": CLI_USER_AGENT}
        missions = {m["slug"]: m for m in client.get("/api/missions").json()["missions"]}
        assert missions["subsidies-ranked"]["project_code"] == "P22"
        assert missions["subsidies-ranked"]["total_tasks"] == 6
        claim = client.post(
            "/api/desk/next",
            headers=headers,
            json={"preferred_mission": "subsidies-ranked", "swarm_tasks": True, "document_reading": True,
                  "supported_methodologies": ["S1", "R1", "X1"]},
        )
        assert claim.status_code == 200, claim.text
        task_obj = claim.json().get("task") or claim.json()
        assert str(task_obj.get("id") or "").startswith("prj-subr-s1-")
    app.state.db.close()
