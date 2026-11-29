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


