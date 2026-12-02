"""Tests for scripts/historical_reaudit.py and the committed #47 UB1/P1 audit artifacts."""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
AUDIT_DIR = REPO_ROOT / "audits" / "2026-12-02-ub1-p1"


def _load_reaudit() -> Any:
    script_path = REPO_ROOT / "scripts" / "historical_reaudit.py"
    mod_name = "_test_script_historical_reaudit"
    spec = importlib.util.spec_from_file_location(mod_name, script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_ub1_task(task_id: str, line_key: str) -> dict[str, Any]:
    return {
        "id": task_id,
        "payload": {
            "expected_sha256": "a" * 64,
            "retrieval_url": "https://example.invalid/est.pdf",
            "context": {
                "union_budget": {
                    "lines": [
                        {
                            "key": line_key,
                            "estimates": [{"number": line_key, "name": "Scheme A"}],
                        }
                    ]
                }
            },
        },
    }


def _make_ub1_finding(
    finding_id: str,
    task_id: str,
    line_key: str,
    fiscal_year: str,
    *,
    be: float,
    re: float,
    actual: float,
) -> dict[str, Any]:
    unspent = round(be - actual, 2)
    unspent_pct = round(unspent / be * 100, 2)
    return {
        "id": finding_id,
        "task_id": f"prj-{task_id}",
        "title": f"Scheme {task_id}",
        "fiscal_year": fiscal_year,
        "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
        "anomaly_metrics": {
            "line_key": line_key,
            "budget_estimate": be,
            "revised_estimate": re,
            "actual": actual,
            "unspent": unspent,
            "unspent_pct": unspent_pct,
        },
        "monetary_exposure_inr": unspent * 1e7,
        "source_locator": {},
        "ruleset_version": "UB1-2026.11-v1",
        "as_of_date": "2026-12-01",
    }


def test_compare_sorts_financial_changes_and_handles_missing_v2_reading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_reaudit()
    cache = tmp_path / "cache"
    baseline = tmp_path / "baseline"
    dest = tmp_path / "out"
    (cache / mod.V1).mkdir(parents=True)
    (cache / mod.V2).mkdir(parents=True)
    baseline.mkdir()

    # Deliberately return UB1 tasks in reverse task_id order plus one P1 task whose v2_reading is None.
    ub_tasks = [_make_ub1_task("ub-z", "2.01"), _make_ub1_task("ub-a", "1.01")]
    p1_tasks = [
        {
            "id": "p1-task",
            "payload": {
                "expected_sha256": "b" * 64,
                "retrieval_url": "https://example.invalid/p1.pdf",
                "context": {"budget_lines": []},
            },
        }
    ]
    monkeypatch.setattr(mod, "project_tasks", lambda code: ub_tasks if code == "UB1" else p1_tasks)
    monkeypatch.setattr(mod, "renamed_components", lambda *args, **kwargs: [])

    (cache / "tasks.json").write_text(json.dumps(["ub-a", "ub-z", "p1-task"]), encoding="utf-8")

    pub_rows = [
        _make_ub1_finding("fnd-z", "ub-z", "2.01", "FY2023-24", be=100.0, re=80.0, actual=60.0),
        _make_ub1_finding("fnd-a", "ub-a", "1.01", "FY2022-23", be=200.0, re=180.0, actual=140.0),
        {
            "id": "fnd-p1",
            "task_id": "prj-p1-task",
            "title": "Police head",
            "fiscal_year": "FY2025-26",
            "rule_triggered": "P1-RE-VS-BE>10%",
            "anomaly_metrics": {"line_key": "head-1", "be": 100.0, "re": 80.0, "pct_difference": -20.0},
            "monetary_exposure_inr": 20.0 * 1e7,
            "source_locator": {},
            "ruleset_version": "P1-2026.11-v1",
            "as_of_date": "2026-12-01",
            "printed_lines_sha256": mod.digest([]),
            "redacted_lines": [],
        },
    ]
    mod.write_lines(baseline / "published.jsonl", pub_rows)

    for tid, line_key, fy, be, re_val, act_v1, act_v2 in (
        ("ub-z", "2.01", "FY2023-24", 100.0, 80.0, 60.0, 70.0),
        ("ub-a", "1.01", "FY2022-23", 200.0, 180.0, 140.0, 150.0),
    ):
        for rev, act in ((mod.V1, act_v1), (mod.V2, act_v2)):
            lead = _make_ub1_finding(f"lead-{tid}", tid, line_key, fy, be=be, re=re_val, actual=act)
            lead["citations"] = []
            reading = {
                "key": line_key,
                "status": "read",
                "budget_estimate": be,
                "revised_estimate": re_val,
                "actual": act,
                "unspent": round(be - act, 2),
                "unspent_pct": round((be - act) / be * 100, 2),
            }
            mod.write_json(
                cache / rev / f"{tid}.json",
                {"readings": [reading], "audited_inr": be * 1e7, "unevaluable": 0, "leads": [lead]},
            )

    p1_v1_lead = {
        "title": "Police head",
        "fiscal_year": "FY2025-26",
        "rule_triggered": "P1-RE-VS-BE>10%",
        "anomaly_metrics": {"line_key": "head-1", "be": 100.0, "re": 80.0, "pct_difference": -20.0},
        "monetary_exposure_inr": 20.0 * 1e7,
        "citations": [],
    }
    p1_v2_lead = {
        **p1_v1_lead,
        "anomaly_metrics": {"line_key": "head-1", "be": 100.0, "re": 75.0, "pct_difference": -25.0},
        "monetary_exposure_inr": 25.0 * 1e7,
    }
    mod.write_json(cache / mod.V1 / "p1-task.json", {"readings": [], "audited_inr": 100.0 * 1e7, "unevaluable": 0, "leads": [p1_v1_lead]})
    mod.write_json(cache / mod.V2 / "p1-task.json", {"readings": [], "audited_inr": 100.0 * 1e7, "unevaluable": 0, "leads": [p1_v2_lead]})

    mod.compare(cache, dest, baseline)

    manifest = [json.loads(line) for line in (dest / "manifest.jsonl").read_text(encoding="utf-8").splitlines()]
    fin_rows = list(csv.DictReader((dest / "financial_changes.csv").read_text(encoding="utf-8").splitlines()))

    assert [r["task_id"] for r in manifest] == ["prj-p1-task", "prj-ub-a", "prj-ub-z"]
    assert [r["task_id"] for r in fin_rows] == ["prj-p1-task", "prj-ub-a", "prj-ub-z"]


def test_snapshot_records_unmatched_rebuilt_tasks_without_crashing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_reaudit()
    cache = tmp_path / "cache"
    dest_clean = tmp_path / "clean"
    dest_rebuilt = tmp_path / "rebuilt"
    cache.mkdir()
    (cache / "tasks.json").write_text(json.dumps(["ub-1"]), encoding="utf-8")

    task = _make_ub1_task("ub-1", "1.01")
    monkeypatch.setattr(mod, "project_tasks", lambda code: [task] if code == "UB1" else [])

    matched_row = {
        **_make_ub1_finding("fnd-1", "ub-1", "1.01", "FY2023-24", be=100.0, re=80.0, actual=60.0),
        "artifact_sha256": "a" * 64,
        "secondary_sha256": None,
        "status": "verified",
        "correction_count": 0,
    }
    rebuilt_row = {
        **matched_row,
        "id": "fnd-rebuilt",
        "task_id": "prj-ub-mgnrega-rebuilt",
    }

    monkeypatch.setattr(mod, "catalogue", lambda _c, code: [matched_row] if code == "UB1" else [])
    mod.snapshot(cache, dest_clean)
    clean_inv = json.loads((dest_clean / "inventory.json").read_text(encoding="utf-8"))
    assert "unmatched_task_findings" not in clean_inv["UB1"]
    assert clean_inv["UB1"]["public"] == 1

    monkeypatch.setattr(mod, "catalogue", lambda _c, code: [matched_row, rebuilt_row] if code == "UB1" else [])
    mod.snapshot(cache, dest_rebuilt)
    rebuilt_inv = json.loads((dest_rebuilt / "inventory.json").read_text(encoding="utf-8"))
    assert rebuilt_inv["UB1"]["public"] == 2
    assert rebuilt_inv["UB1"]["unmatched_task_findings"] == 1


def test_committed_audit_artifacts_internal_consistency() -> None:
    inv = json.loads((AUDIT_DIR / "inventory.json").read_text(encoding="utf-8"))
    assert inv["UB1"]["public"] == 8042
    assert inv["P1"]["public"] == 271

    manifest = [json.loads(line) for line in (AUDIT_DIR / "manifest.jsonl").read_text(encoding="utf-8").splitlines()]
    assert manifest == sorted(manifest, key=lambda r: (r["task_id"], r["line"], r["rule"], r["fiscal_year"]))

    fin_rows = list(csv.DictReader((AUDIT_DIR / "financial_changes.csv").read_text(encoding="utf-8").splitlines()))
    assert len(fin_rows) == 32
    assert len({r["task_id"] for r in fin_rows}) == 30
    assert [r["finding_id"] for r in fin_rows] == [
        r["finding_id"] for r in manifest if r["action"] in {"revise_figures", "below_threshold", "unevaluable"}
    ]

    for row in fin_rows:
        pbe = float(row["published_budget_estimate_crore"])
        pre = float(row["published_revised_estimate_crore"]) if row["published_revised_estimate_crore"] else None
        pact = float(row["published_actual_crore"]) if row["published_actual_crore"] else None
        ref = pact if pact is not None else (pre if pre is not None else 0.0)
        assert abs(round(pbe - ref, 2) - float(row["published_gap_crore"])) <= 0.02
        assert abs(round((pbe - ref) / pbe * 100, 2) - float(row["published_gap_pct"])) <= 0.02
        if row["action"] in {"revise_figures", "below_threshold"}:
            vbe = float(row["v2_budget_estimate_crore"])
            vre = float(row["v2_revised_estimate_crore"]) if row["v2_revised_estimate_crore"] else None
            vact = float(row["v2_actual_crore"]) if row["v2_actual_crore"] else None
            vref = vact if vact is not None else (vre if vre is not None else 0.0)
            vgap = float(row["v2_gap_crore"])
            vpct = float(row["v2_gap_pct"])
            assert abs(round(vbe - vref, 2) - vgap) <= 0.02
            assert abs(round((vbe - vref) / vbe * 100, 2) - vpct) <= 0.02
            if row["action"] == "below_threshold":
                assert vpct < 10.0 or vgap < 1.0
            else:
                assert vpct >= 10.0 and vgap >= 1.0
