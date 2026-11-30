"""Regressions for the 30 November 2026 production PR audit.

1. Rate-limit buckets never store raw client IPs (visitor counter, dossier views, registration…).
2. The homepage's newest-findings card is newest first, whatever the status.
3. The project "Total verified figure" counts verified findings only, and one budget line once.
4. M6 attributes leads to the task's jurisdiction (e.g. Karnataka), not "Union of India".
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from test_engines import _create_minimal_pdf

from aiwatchdogs.connectors.loader import load_dataset
from aiwatchdogs.engines.registry import run_engine
from aiwatchdogs.hub.app import create_app
from aiwatchdogs.hub.database import Database
from aiwatchdogs.hub.desk import DeskService, verified_exposure_total
from aiwatchdogs.hub.sse import SSEBroker

RAW_IP = "203.0.113.77"


def test_rate_limit_buckets_never_store_raw_ips(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AIWATCHDOGS_SKIP_LEGACY_SEED", "1")
    monkeypatch.delenv("AIWATCHDOGS_DISABLE_RATE_LIMIT", raising=False)
    app = create_app(db_path=str(tmp_path / "hub.db"))
    headers = {"X-Real-IP": RAW_IP}
    with TestClient(app) as client:
        client.post("/api/visitors", headers=headers)
        client.post("/api/findings/fnd-missing/view", headers=headers)
        client.post("/api/findings/fnd-missing/vote", headers=headers, json={"vote": 1, "voter_id": "voter-123456"})
        with app.state.db.read() as conn:
            keys = [str(r["bucket_key"]) for r in conn.execute("SELECT bucket_key FROM rate_limit_buckets").fetchall()]
    assert keys, "the endpoints should have recorded rate-limit buckets"
    assert all(RAW_IP not in k for k in keys), keys
    assert any(k.startswith("visit:") for k in keys) and any(k.startswith("finding_view:") for k in keys)


def test_homepage_recent_findings_are_newest_first(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "head.db")
    db.init_schema()
    base = datetime(2026, 11, 28, tzinfo=UTC)
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, "
            "ministry_or_authority, status, priority, total_tasks, completed_tasks, created_at) "
            "VALUES ('m-h', 'm-h', 'Head', 'Desc', 'budget', 'P1', 'Union', 'MoF', 'active', 1, 1, 1, ?)",
            (base.isoformat(),),
        )
        rows = [("fnd-old-verified", "verified", base), ("fnd-new-review", "peer_review", base + timedelta(days=2))]
        for fid, status, when in rows:
            conn.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, title, summary, methodology_code, "
                "entity_name, jurisdiction, fiscal_year, severity, rule_triggered, submitted_by, status, created_at, verified_at) "
                "VALUES (?, 'm-h', 'm-h', 'budget', ?, 'Summary', 'P1', 'Entity', 'Union', '2025-26', 'medium', 'RULE', "
                "'auditor-1', ?, ?, ?)",
                (fid, f"Lead {fid}", status, when.isoformat(), when.isoformat() if status == "verified" else None),
            )
    head = DeskService(db, SSEBroker()).get_head()
    ids = [f["id"] for f in head["recent_findings"]]
    assert ids[:2] == ["fnd-new-review", "fnd-old-verified"]
    db.close()


def _f(status: str, amount: float, title: str, stage: str | None = None, entity: str = "Government of India") -> dict:
    metrics = {"budget_stage": stage, "label": "Fertiliser subsidy"} if stage else {}
    return {"status": status, "monetary_exposure_inr": amount, "title": title, "entity_name": entity,
            "fiscal_year": "2025-26", "anomaly_metrics": metrics}


def test_total_counts_verified_findings_and_each_budget_line_once() -> None:
    crore = 1e7
    findings = [
        # The audit's case: a ₹1 crore estimate and the ₹0.90 crore actual for the same line.
        _f("verified", 1.00 * crore, "Fertiliser subsidy: Budget Estimates", stage="Budget Estimates"),
        _f("verified", 0.90 * crore, "Fertiliser subsidy: Actuals", stage="Actuals"),
        # Not counted: still in review, disputed, cleared, retracted.
        _f("peer_review", 5 * crore, "In review"),
        _f("disputed", 5 * crore, "Disputed"),
        _f("cleared", 5 * crore, "Cleared"),
        _f("retracted", 5 * crore, "Retracted"),
        # An ordinary verified lead without a budget stage still counts in full.
        _f("verified", 2 * crore, "CAG para: excess payment"),
    ]
    assert verified_exposure_total(findings) == 0.90 * crore + 2 * crore

    # With only estimates, Revised beats Budget; a different government is a different line.
    staged = [
        _f("verified", 1.0 * crore, "Food subsidy", stage="Budget Estimates"),
        _f("verified", 1.2 * crore, "Food subsidy", stage="Revised Estimates"),
        _f("verified", 3.0 * crore, "Food subsidy", stage="Actuals", entity="Government of Kerala"),
    ]
    assert verified_exposure_total(staged) == 1.2 * crore + 3.0 * crore


def test_m6_uses_the_task_jurisdiction_for_state_reports(tmp_path: Path) -> None:
    pdf = tmp_path / "ka.pdf"
    _create_minimal_pdf(
        pdf,
        [
            ["Comptroller and Auditor General of India - Report No. 8 of 2024",
             "Performance Audit on Public Health Infrastructure and Management of Health Services"],
            ["3.2 Avoidable expenditure on procurement of drugs",
             "Audit observed avoidable expenditure of Rs. 12.40 crore on procurement of drugs at higher rates.",
             "The departmental ATN reply remained unresolved at audit close."],
        ],
    )
    ds = load_dataset(str(pdf), allow_local_files=True)
    res = run_engine("M6", ds.records, {"jurisdiction": "State:Karnataka"})
    assert res.leads, "the fixture should produce one quantified observation"
    assert all(lead.jurisdiction == "State:Karnataka" for lead in res.leads)

    # Without a task hint, a "Government of <State>" cover is recognised for any State.
    pdf2 = tmp_path / "ka2.pdf"
    _create_minimal_pdf(
        pdf2,
        [
            ["Comptroller and Auditor General of India - Report No. 8 of 2024", "Government of Karnataka"],
            ["3.2 Avoidable expenditure on procurement of drugs",
             "Audit observed avoidable expenditure of Rs. 12.40 crore on procurement of drugs at higher rates.",
             "The departmental ATN reply remained unresolved at audit close."],
        ],
    )
    res2 = run_engine("M6", load_dataset(str(pdf2), allow_local_files=True).records)
    assert res2.leads and all(lead.jurisdiction == "State:Karnataka" for lead in res2.leads)
