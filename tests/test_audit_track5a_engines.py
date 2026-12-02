"""Regression tests for Track 5A (Core/Budget/Verifier Audit Engines).

Covers every finding in:
- R4-CRIT-04 / R4-MED-42 / R4-LOW-11: src/aiwatchdogs/engines/union_budget.py
- R4-CRIT-06 / R4-HIGH-24 / R4-LOW-11: src/aiwatchdogs/engines/police.py
- R4-CRIT-05 / R4-HIGH-37 / R4-MED-39: src/aiwatchdogs/engines/swarm_verifier.py
- R4-HIGH-36 / R2-L4 / R4-LOW-10 / R4-LOW-11: src/aiwatchdogs/engines/reading_verifier.py
- R4-HIGH-35 / R4-MED-41: src/aiwatchdogs/engines/reproduce_suite.py
- R4-HIGH-38 / R2-M8 / R4-LOW-11: src/aiwatchdogs/engines/registry.py
- R4-MED-35: src/aiwatchdogs/engines/one_road_two_bills.py
- R4-LOW-11: src/aiwatchdogs/engines/one_teacher_five_grades.py
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import pytest

from aiwatchdogs.engines import (
    one_road_two_bills as or1,
    one_teacher_five_grades as p5,
    police,
    reading_verifier as rv,
    registry,
    reproduce_suite,
    swarm_verifier as sv,
    union_budget as ub,
)

SHA_A = "a" * 64
SHA_B = "b" * 64
COMMIT_40 = "0123456789abcdef0123456789abcdef01234567"


# =============================================================================
# 1. union_budget.py (R4-CRIT-04 / R4-MED-42 / R4-LOW-11)
# =============================================================================


def test_ub1_split_segments_dotted_subline_two_rows_on_one_line() -> None:
    """R4-CRIT-04: Two SBE rows on one line with dotted sub-line numbers must not shift columns left."""
    line = (
        "12.02 First Scheme 1.00 2.00 3.00 4.00 5.00 6.00 7.00 8.00 9.00 10.00 11.00 12.00 "
        "12.03 Second Scheme 13.00 ... 13.00 14.00 ... 14.00 15.00 ... 15.00 16.00 ... 16.00"
    )
    segs = ub.split_segments(line)
    assert len(segs) == 2
    assert segs[0][0] == ["12.02", "First", "Scheme"]
    assert segs[0][1] == [
        "1.00", "2.00", "3.00", "4.00", "5.00", "6.00",
        "7.00", "8.00", "9.00", "10.00", "11.00", "12.00",
    ]
    assert segs[1][0] == ["12.03", "Second", "Scheme"]
    assert segs[1][1] == [
        "13.00", "...", "13.00", "14.00", "...", "14.00",
        "15.00", "...", "15.00", "16.00", "...", "16.00",
    ]

    # Label ending with a decimal figure right before 12 values + second dotted sub-row
    line_rate = (
        "12.02 Loan @ 7.50 1.00 ... 1.00 2.00 ... 2.00 3.00 ... 3.00 4.00 ... 4.00 "
        "12.03 Next Scheme 5.00 ... 5.00 6.00 ... 6.00 7.00 ... 7.00 8.00 ... 8.00"
    )
    segs_rate = ub.split_segments(line_rate)
    assert len(segs_rate) == 2
    assert segs_rate[0][0] == ["12.02", "Loan", "@", "7.50"]
    assert segs_rate[0][1] == ["1.00", "...", "1.00", "2.00", "...", "2.00", "3.00", "...", "3.00", "4.00", "...", "4.00"]
    assert segs_rate[1][0] == ["12.03", "Next", "Scheme"]

    # End-to-end parse_statement + numbered_lines preserves both 12.02 and 12.03 with exact columns
    stmt_text = "\n".join(
        [
            "Notes on Demands for Grants, 2020-2021 10",
            "MINISTRY OF HEALTH AND FAMILY WELFARE",
            "DEMAND NO. 42",
            "Department of Health and Family Welfare",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "12. Parent Programme",
            line,
            "Grand Total 14.00 2.00 16.00 18.00 5.00 20.00 22.00 8.00 24.00 26.00 11.00 28.00",
        ]
    )
    doc = ub.parse_statement({1: stmt_text})
    by_num = {r.number: r for r in ub.numbered_lines(doc)}
    assert "12.02" in by_num and "12.03" in by_num
    assert by_num["12.02"].values[ub.COL_ACTUAL] == 3.0
    assert by_num["12.02"].values[ub.COL_BUDGET_PREV] == 6.0
    assert by_num["12.02"].values[ub.COL_REVISED_PREV] == 9.0
    assert by_num["12.02"].values[ub.COL_BUDGET] == 12.0
    assert by_num["12.03"].values[ub.COL_BUDGET_PREV] == 14.0
    assert by_num["12.03"].values[ub.COL_BUDGET] == 16.0


def test_ub1_parse_statement_ignores_unit_headers_as_department() -> None:
    """R4-MED-42: Unit headers like '(In crores)' must never be captured as doc.department."""
    for unit_line in (
        "(In crores)",
        "(In ` crores)",
        "(In ₹ crores)",
        "(In Rs. crores)",
        "(Rs. in crores)",
        "(In crores of Rupees)",
        "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
    ):
        text = "\n".join(
            [
                "Notes on Demands for Grants, 2020-2021 15",
                "MINISTRY OF COAL",
                "DEMAND NO. 10",
                unit_line,
                "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
                "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
                "1. Secretariat 10.00 ... 10.00 12.00 ... 12.00 11.00 ... 11.00 13.00 ... 13.00",
                "Grand Total 10.00 ... 10.00 12.00 ... 12.00 11.00 ... 11.00 13.00 ... 13.00",
            ]
        )
        doc = ub.parse_statement({1: text})
        assert doc.department == "", f"Unit/header line {unit_line!r} leaked into department={doc.department!r}"


def test_ub1_document_matches_normalizes_demand_no_and_aligns_threshold_gt() -> None:
    """R4-MED-42 & R4-LOW-11: demand_no compares int/str cleanly, and >10% threshold matches operator."""
    doc = ub.SbeDocument(budget="2020-21", demand_no=62)
    assert ub._document_matches(doc, {"budget": "2020-21", "demand_no": 62})
    assert ub._document_matches(doc, {"budget": "2020-21", "demand_no": "62"})
    assert ub._document_matches(doc, {"budget": " 2020-21 ", "demand_no": " 62 "})
    assert not ub._document_matches(doc, {"budget": "2020-21", "demand_no": "63"})
    assert not ub._document_matches(doc, {"budget": "2020-21", "demand_no": True})
    assert not ub._document_matches(doc, {"budget": "2020-21", "demand_no": "not-a-number"})

    # Exact 10.0% shortfall vs 10.1% shortfall under default threshold_pct=10.0 (>10%)
    est_text = "\n".join(
        [
            "Notes on Demands for Grants, 2020-2021 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 62",
            "Department of Health",
            "(In ` crores)",
            "Actual 2018-2019 Budget 2019-2020 Revised 2019-2020 Budget 2020-2021",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Exact Boundary 80.00 ... 80.00 100.00 ... 100.00 90.00 ... 90.00 100.00 ... 100.00",
            "2. Above Boundary 80.00 ... 80.00 100.00 ... 100.00 89.90 ... 89.90 100.00 ... 100.00",
            "Grand Total 160.00 ... 160.00 200.00 ... 200.00 179.90 ... 179.90 200.00 ... 200.00",
        ]
    )
    act_text = "\n".join(
        [
            "Notes on Demands for Grants, 2021-2022 1",
            "MINISTRY OF HEALTH",
            "DEMAND NO. 62",
            "Department of Health",
            "(In ` crores)",
            "Actual 2019-2020 Budget 2020-2021 Revised 2020-2021 Budget 2021-2022",
            "Revenue Capital Total Revenue Capital Total Revenue Capital Total Revenue Capital Total",
            "1. Exact Boundary 90.00 ... 90.00 100.00 ... 100.00 100.00 ... 100.00 100.00 ... 100.00",
            "2. Above Boundary 89.90 ... 89.90 100.00 ... 100.00 100.00 ... 100.00 100.00 ... 100.00",
            "Grand Total 179.90 ... 179.90 200.00 ... 200.00 200.00 ... 200.00 200.00 ... 200.00",
        ]
    )
    spec = {
        "financial_year": "2019-20",
        "estimates_document": {"budget": "2020-21", "demand_no": "62"},
        "actuals_document": {"budget": "2021-22", "demand_no": "62"},
        "lines": [
            {"key": "1", "estimates": [{"number": "1", "name": "Exact Boundary"}], "actuals": [{"number": "1", "name": "Exact Boundary"}]},
            {"key": "2", "estimates": [{"number": "2", "name": "Above Boundary"}], "actuals": [{"number": "2", "name": "Above Boundary"}]},
        ],
    }
    leads, cleared, _, summary, _ = ub.run_ub1_union_budget_lines(
        [{"page": 1, "raw_text": est_text, "document": "primary"}, {"page": 1, "raw_text": act_text, "document": "secondary"}],
        {"union_budget": spec, "retrieval_url": "https://www.indiabudget.gov.in/a.pdf", "secondary_url": "https://www.indiabudget.gov.in/b.pdf"},
    )
    assert [l.anomaly_metrics["line_key"] for l in leads] == ["2"]
    assert leads[0].rule_triggered == "UB1-ACTUAL-BELOW-BE>10%"
    assert cleared == 1
    assert "by more than 10%" in summary

    # Revised-only path also clears exact 10.0% and flags >10.0%
    spec_re = {
        "financial_year": "2019-20",
        "estimates_document": {"budget": "2020-21", "demand_no": "62"},
        "lines": [
            {"key": "1", "estimates": [{"number": "1", "name": "Exact Boundary"}]},
            {"key": "2", "estimates": [{"number": "2", "name": "Above Boundary"}]},
        ],
    }
    leads_re, cleared_re, _, _, _ = ub.run_ub1_union_budget_lines(
        [{"page": 1, "raw_text": est_text, "document": "primary"}],
        {"union_budget": spec_re, "retrieval_url": "https://www.indiabudget.gov.in/a.pdf"},
    )
    assert [l.anomaly_metrics["line_key"] for l in leads_re] == ["2"]
    assert leads_re[0].rule_triggered == "UB1-RE-BELOW-BE>10%"
    assert cleared_re == 1


# =============================================================================
# 2. police.py (R4-CRIT-06 / R4-HIGH-24 / R4-LOW-11)
# =============================================================================


def test_p1_nil_token_three_dots_prevents_column_shift_and_threshold_gt() -> None:
    """R4-CRIT-06 & R4-LOW-11: Three-dot '...' nil tokens preserve column indices; >threshold aligns."""
    assert "..." in police._NIL_TOKENS
    nums = police._numbers_on_line("13.02 Delhi Police ... 111.18 111.18 ... 220.48 220.48 ... 242.53 242.53 ... 260.00 260.00")
    assert nums == [13.02, 0.0, 111.18, 111.18, 0.0, 220.48, 220.48, 0.0, 242.53, 242.53, 0.0, 260.0, 260.0]

    page = (
        "DEMAND NO. 51\n"
        "5. Exact Ten ... 100.00 100.00 ... 100.00 100.00 ... 110.00 110.00 ... 120.00 120.00\n"
        "6. Over Ten ... 100.00 100.00 ... 100.00 100.00 ... 110.10 110.10 ... 120.00 120.00\n"
    )
    ctx = {
        "jurisdiction": "NCT of Delhi",
        "retrieval_url": "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe51.pdf",
        "expected_sha256": SHA_A,
        "budget_lines": [
            {
                "key": "exact-10",
                "entity": "Delhi Police Exact",
                "label": "line 5",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"^5\.\s+Exact Ten\b", "values": {"actual": 2, "be": 5, "re": 8, "be_next": 11}}],
            },
            {
                "key": "over-10",
                "entity": "Delhi Police Over",
                "label": "line 6",
                "unit": "crore",
                "parts": [{"page": 1, "pattern": r"^6\.\s+Over Ten\b", "values": {"actual": 2, "be": 5, "re": 8, "be_next": 11}}],
            },
        ],
        "comparisons": [{"a": "re", "b": "be", "label": "RE vs BE", "threshold_pct": 10.0}],
    }
    leads, cleared, _, _, _ = police.run_p1_police_budget_heads([{"page": 1, "raw_text": page}], ctx)
    assert cleared == 1
    assert len(leads) == 1
    assert leads[0].anomaly_metrics["line_key"] == "over-10"
    assert leads[0].anomaly_metrics["be"] == 100.0
    assert leads[0].anomaly_metrics["re"] == 110.1
    assert leads[0].rule_triggered == "P1-RE-VS-BE>10%"
    assert "threshold >10%" in leads[0].summary


@pytest.mark.parametrize(
    "evil_pattern",
    [
        "a?" * 30 + "a" * 30,
        "a{1,2}" * 20 + "a" * 20 + "!",
        "(.)+(.)+(.)+(.)+X",
        "(a)+(a)+(a)+X",
        r"[\s\S]+[\w\W]+[\d\D]+[\s\S]+!$",
        r"[a-z]+[a-f]+!$",
        r"[a-z]+\w+!$",
        r"[0-9]+\d+!$",
        r"\w+\d+!$",
        r"\s+\D+\s+!$",
    ],
)
def test_p1_is_unsafe_regex_rejects_redos_bypasses(evil_pattern: str) -> None:
    """R4-HIGH-24: ReDoS bypasses via optional chains, parenthesized wildcards, and overlapping classes fail closed."""
    assert police._is_unsafe_regex(evil_pattern), f"Expected unsafe regex to be rejected: {evil_pattern!r}"
    t0 = time.monotonic()
    assert police._find_line({1: "a" * 60 + "!"}, 1, evil_pattern) is None
    assert (time.monotonic() - t0) < 0.05


def test_p1_is_unsafe_regex_preserves_legitimate_patterns() -> None:
    """R4-HIGH-24: All real P1 budget-line patterns remain accepted."""
    for safe_pat in (
        r"^\s*5\.\s*Delhi Police\s+\d",
        r"^1\.\s.*\.\.\s+\d+\s+\d+\s*$",
        r"^2055\s+\D+\s\d",
        r"4055-Capital Outlay on Police\s+[\d,]+$",
        r"^\S+ 2055\s+\d+\s+\d+\s+\d+\s+\d+\s*$",
        r"^12,63,59,87\s+[\d,]+\s+[\d,]+\s+\(Voted\)\s+[\d,]+$",
    ):
        assert not police._is_unsafe_regex(safe_pat), f"Legitimate pattern falsely rejected: {safe_pat!r}"


# =============================================================================
# 3. swarm_verifier.py (R4-CRIT-05 / R4-HIGH-37 / R4-MED-39)
# =============================================================================


def test_swarm_crit05_unit_scaling_for_budget_columns_and_exposure_normalization() -> None:
    """R4-CRIT-05: Standard budget columns on unit-tagged rows scale into inr_pool; exposure is normalized."""
    row_crore = {
        "page": 1,
        "label": "National Rural Road Programme",
        "entity_name": "Ministry of Rural Development",
        "unit": "crore",
        "be": 100.0,
        "re": 60.0,
        "actual": 55.0,
        "unspent_pct": 45.0,
        "schools_count": 12,
        "verbatim_quote": "National Rural Road Programme BE 100.00 RE 60.00 Actual 55.00",
    }
    gen_pool, inr_pool = sv._derive_grounded_metric_pools([row_crore])
    # Scaled values and pairwise differences (100-60=40 Cr = 4e8, 100-55=45 Cr = 4.5e8) MUST be in inr_pool
    assert sv._metric_grounded_in_pool(1_000_000_000.0, inr_pool)
    assert sv._metric_grounded_in_pool(600_000_000.0, inr_pool)
    assert sv._metric_grounded_in_pool(400_000_000.0, inr_pool)
    assert sv._metric_grounded_in_pool(450_000_000.0, inr_pool)
    # Non-monetary columns (unspent_pct, schools_count) must NOT be scaled by 1e7 into inr_pool
    assert not sv._metric_grounded_in_pool(120_000_000.0, inr_pool)
    assert sv._metric_grounded_in_pool(45.0, gen_pool)

    # Also test million & billion unit scaling
    _, inr_mn = sv._derive_grounded_metric_pools([{"unit": "Rs. in Millions", "sanctioned": 50.0, "spent": 30.0}])
    assert sv._metric_grounded_in_pool(20_000_000.0, inr_mn)
    _, inr_bn = sv._derive_grounded_metric_pools([{"unit": "INR billion", "allocation": 2.5, "released": 1.0}])
    assert sv._metric_grounded_in_pool(1_500_000_000.0, inr_bn)

    vr = {
        "tsk-r1-ub": {
            "task_id": "tsk-r1-ub",
            "document_sha256": SHA_A,
            "source_url": "https://www.indiabudget.gov.in/sbe.pdf",
            "extraction": {"document_sha256": SHA_A, "page": 1, "rows": [row_crore]},
        }
    }
    base_finding = {
        "title": "Unspent allocation of Rs 45 crore under National Rural Road Programme",
        "summary": "Official budget table shows BE Rs 100 crore against Actual Rs 55 crore (Rs 45 crore unspent).",
        "severity": "medium",
        "entity_name": "Ministry of Rural Development",
        "jurisdiction": "Union of India",
        "fiscal_year": "FY2024-25",
        "anomaly_metrics": {"unspent_inr": 450_000_000.0, "unspent_pct": 45.0},
        "benign_explanations": [
            "Delayed state-level approvals and tendering timelines.",
            "Pending utilization certificates from implementing divisions.",
        ],
        "evidence_quotes": [
            {
                "reading_task_id": "tsk-r1-ub",
                "document_sha256": SHA_A,
                "page": 1,
                "verbatim_quote": "National Rural Road Programme BE 100.00 RE 60.00 Actual 55.00",
            }
        ],
    }

    # Unscaled string "45" MUST be rejected
    bad_unscaled = {**base_finding, "monetary_exposure_inr": "45"}
    res_unscaled = sv.verify_cross_check_submission(
        outcome="finding", findings_list=[bad_unscaled], metrics=None, verified_readings=vr, required_reading_id="tsk-r1-ub"
    )
    assert not res_unscaled.accepted

    # Non-numeric / dash string MUST be rejected
    for bad_exp in ("-", "", "45 crore", "nil"):
        res_bad = sv.verify_cross_check_submission(
            outcome="finding",
            findings_list=[{**base_finding, "monetary_exposure_inr": bad_exp}],
            metrics=None,
            verified_readings=vr,
            required_reading_id="tsk-r1-ub",
        )
        assert not res_bad.accepted, f"Expected bad monetary_exposure_inr={bad_exp!r} to be rejected"

    # Scaled numeric INR string ("450,000,000") is accepted AND stored normalized as float (never raw string!)
    res_str_inr = sv.verify_cross_check_submission(
        outcome="finding",
        findings_list=[{**base_finding, "monetary_exposure_inr": "450,000,000"}],
        metrics=None,
        verified_readings=vr,
        required_reading_id="tsk-r1-ub",
    )
    assert res_str_inr.accepted, res_str_inr.errors
    assert isinstance(res_str_inr.sanitized_findings[0]["monetary_exposure_inr"], float)
    assert res_str_inr.sanitized_findings[0]["monetary_exposure_inr"] == pytest.approx(450_000_000.0)


def test_swarm_high37_reading_agreement_commas_symmetry_threshold_and_strings() -> None:
    """R4-HIGH-37: Comma totals, symmetric tolerance, live 0.75 threshold, blank & partial string rejection."""
    # 1. Comma-formatted totals parse without ValueError
    sub = {"rows": [{"page": 1, "label": "District Road A", "amount": 1234.50, "verbatim_quote": "District Road A 1,234.50"}]}
    agreed, details = sv.verify_generalized_reading_agreement(
        sub,
        sub,
        first_column_sums={"amount": "1,234.50"},  # type: ignore[dict-item]
        second_column_sums={"amount": "1,234.50"},  # type: ignore[dict-item]
    )
    assert agreed, details

    # 2. Symmetric/commutative tolerance: verify(R1, R2) == verify(R2, R1)
    r_a = {"rows": [{"page": 1, "label": "Boundary Row", "amount": 100.0}]}
    r_b = {"rows": [{"page": 1, "label": "Boundary Row", "amount": 101.005}]}
    ok_ab, _ = sv.verify_generalized_reading_agreement(
        r_a, r_b, first_column_sums={"amount": 100.0}, second_column_sums={"amount": 101.005}
    )
    ok_ba, _ = sv.verify_generalized_reading_agreement(
        r_b, r_a, first_column_sums={"amount": 101.005}, second_column_sums={"amount": 100.0}
    )
    assert ok_ab == ok_ba

    # 3. 0.75 field-consistency threshold is alive: 99/100 agreeing rows + 1 divergent row -> True (quarantines row 100)
    rows_1 = [{"page": 1, "label": f"Entity {i:03d}", "status": "Pending", "amount": 10.0} for i in range(100)]
    rows_2 = [dict(r) for r in rows_1]
    rows_2[99]["status"] = "Settled"
    ok_99, det_99 = sv.verify_generalized_reading_agreement(
        {"rows": rows_1},
        {"rows": rows_2},
        first_column_sums={"amount": 1000.0},
        second_column_sums={"amount": 1000.0},
    )
    assert ok_99, det_99
    assert det_99["consistent_rows"] == 99
    assert len(det_99["corroborated_rows"]) == 99
    assert len(det_99["uncorroborated_rows_r1"]) == 1
    assert len(det_99["uncorroborated_rows_r2"]) == 1
    assert det_99["partial_corroboration"] is True

    # 74/100 agreeing rows (< 0.75) MUST fail
    rows_2_bad = [dict(r) for r in rows_1]
    for i in range(26):
        rows_2_bad[i]["status"] = "Settled"
    ok_74, det_74 = sv.verify_generalized_reading_agreement(
        {"rows": rows_1},
        {"rows": rows_2_bad},
        first_column_sums={"amount": 1000.0},
        second_column_sums={"amount": 1000.0},
    )
    assert not ok_74
    assert det_74["consistent_rows"] == 74

    # 4. Blank vs non-blank string ("Pending" vs "" or None) MUST disagree
    ok_blank, _ = sv.verify_generalized_reading_agreement(
        {"rows": [{"page": 1, "label": "Item A", "status": "Pending", "amount": 10.0}]},
        {"rows": [{"page": 1, "label": "Item A", "status": "", "amount": 10.0}]},
    )
    assert not ok_blank

    ok_none, _ = sv.verify_generalized_reading_agreement(
        {"rows": [{"page": 1, "label": "Item A", "status": "Pending", "amount": 10.0}]},
        {"rows": [{"page": 1, "label": "Item A", "status": None, "amount": 10.0}]},
    )
    assert not ok_none

    # 5. "partially recovered" vs "recovered" MUST disagree
    ok_partial, _ = sv.verify_generalized_reading_agreement(
        {"rows": [{"page": 1, "label": "Item A", "status": "partially recovered", "amount": 10.0}]},
        {"rows": [{"page": 1, "label": "Item A", "status": "recovered", "amount": 10.0}]},
    )
    assert not ok_partial


def test_swarm_high37_row_is_purely_recovered_handles_negative_phrasings() -> None:
    """R4-HIGH-37: Negative/pending recovery phrasings must NOT be misclassified as purely recovered."""
    unrecovered_phrases = (
        "Amount could not be recovered from the contractor",
        "Rs 4.50 crore is yet to be recovered",
        "Balance amount remains to be recovered",
        "Royalty was not realised from the lessee",
        "Penalty amount not yet recovered",
        "Unrecovered excess payment",
        "Pending recovery of audit objection",
        "Partially recovered after audit",
        "Has not been recovered as of March 2025",
    )
    for phrase in unrecovered_phrases:
        assert not sv._row_is_purely_recovered({"status_text": phrase, "label": "Audit Para"}), phrase

    assert sv._row_is_purely_recovered({"status_text": "Recovered at the instance of audit", "label": "Para 1"})
    assert sv._row_is_purely_recovered({"status_text": "Recovery effected in FY 2023-24", "label": "Para 2"})


def test_swarm_high37_url_percent_traversal_and_github_repo_scoping() -> None:
    """R4-HIGH-37: Decode percent-encoded traversal and scope GitHub seed allowlists to owner/repo."""
    # Percent-encoded '..' traversal bypasses MUST be rejected even on allowlisted repo
    allowed_raw = sv.extract_allowed_domains(
        seed_urls=[f"https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/{COMMIT_40}/data.csv"]
    )
    assert allowed_raw == {"raw.githubusercontent.com/civicdatalab/assam-tenders-data"}

    for traversal_url in (
        f"https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/{COMMIT_40}/%2e%2e/main/payload.csv",
        f"https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/{COMMIT_40}/%252e%252e/main/payload.csv",
        f"https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/{COMMIT_40}/sub%2f..%2f..%2fmain/payload.csv",
        "https://cag.gov.in/reports/%2e%2e/secret.pdf",
    ):
        ok_tr, reason_tr = sv.is_official_public_record_url(traversal_url, extra_allowed_domains=allowed_raw)
        assert not ok_tr, f"Traversal URL unexpectedly allowed: {traversal_url}"
        assert ".." in reason_tr

    # Same repo pinned URL is accepted, third-party attacker repo on same host is REJECTED!
    ok_same, _ = sv.is_official_public_record_url(
        f"https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/{COMMIT_40}/other.csv",
        extra_allowed_domains=allowed_raw,
    )
    assert ok_same
    ok_attacker, _ = sv.is_official_public_record_url(
        f"https://raw.githubusercontent.com/attacker/evil-repo/{COMMIT_40}/payload.csv",
        extra_allowed_domains=allowed_raw,
    )
    assert not ok_attacker

    # github.com seed URL also scopes strictly to owner/repo
    allowed_gh = sv.extract_allowed_domains(
        seed_urls=["https://github.com/CivicDataLab/assam-tenders-data"]
    )
    ok_gh_same, _ = sv.is_official_public_record_url(
        f"https://github.com/CivicDataLab/assam-tenders-data/blob/{COMMIT_40}/file.csv?raw=1",
        extra_allowed_domains=allowed_gh,
    )
    assert ok_gh_same
    ok_gh_attacker, _ = sv.is_official_public_record_url(
        f"https://github.com/attacker/evil-repo/blob/{COMMIT_40}/file.csv?raw=1",
        extra_allowed_domains=allowed_gh,
    )
    assert not ok_gh_attacker


def test_swarm_med39_deterministic_inr_dashes_dup_benign_and_s1_checks() -> None:
    """R4-MED-39: Deterministic INR ordering, dash exclusion, duplicate benign rejection, honest S1 checks."""
    # 1. Dict key order must never change grounded metric pools
    row_a = {"sanctioned_cr": 10.0, "amount_printed": 5.0, "unit": "crore", "remarks": "-", "notes": "—"}
    row_b = {"notes": "—", "remarks": "-", "unit": "crore", "amount_printed": 5.0, "sanctioned_cr": 10.0}
    row_c = {"sanctioned_cr": 20.0, "amount_printed": 8.0, "unit": "crore", "remarks": "-"}
    gen_1, inr_1 = sv._derive_grounded_metric_pools([row_a, row_c])
    gen_2, inr_2 = sv._derive_grounded_metric_pools([row_b, row_c])
    assert gen_1 == gen_2
    assert inr_1 == inr_2

    # 2. Bare dashes "-" / "—" must not inject 0.0 into numeric pools
    gen_dash, inr_dash = sv._derive_grounded_metric_pools(
        [{"unit": "crore", "be": 50.0, "remarks": "-", "notes": "—", "status": ""}]
    )
    assert 0.0 not in inr_dash
    assert 0.0 not in gen_dash

    # 3. Duplicate benign_explanations (case/whitespace/punctuation variants) rejected
    vr = {
        "tsk-r1-dup": {
            "task_id": "tsk-r1-dup",
            "document_sha256": SHA_A,
            "source_url": "https://cag.gov.in/r.pdf",
            "extraction": {
                "document_sha256": SHA_A,
                "rows": [{"page": 1, "entity_name": "Alpha Corp", "label": "Alpha Corp works", "amount_inr": 10_000_000.0, "verbatim_quote": "Alpha Corp works Rs 1 crore"}],
            },
        }
    }
    res_dup_benign = sv.verify_cross_check_submission(
        outcome="finding",
        findings_list=[
            {
                "title": "Alpha Corp expenditure gap reported in CAG audit",
                "summary": "CAG audit reports Rs 1 crore expenditure gap at Alpha Corp for public review.",
                "severity": "medium",
                "entity_name": "Alpha Corp",
                "fiscal_year": "FY2024-25",
                "monetary_exposure_inr": 10_000_000.0,
                "anomaly_metrics": {"gap_inr": 10_000_000.0},
                "benign_explanations": [
                    "Timing difference in treasury accounting across quarters.",
                    "  timing   difference in treasury accounting across quarters!  ",
                ],
                "evidence_quotes": [
                    {"reading_task_id": "tsk-r1-dup", "document_sha256": SHA_A, "page": 1, "verbatim_quote": "Alpha Corp works Rs 1 crore"}
                ],
            }
        ],
        metrics=None,
        verified_readings=vr,
        required_reading_id="tsk-r1-dup",
    )
    assert not res_dup_benign.accepted
    assert res_dup_benign.checks["benign_explanations"] == "fail"

    # 4. S1 rejected on short title must NOT report all checks as "pass"
    res_s1_bad_title = sv.verify_source_discovery(
        [
            {
                "url": "https://cag.gov.in/reports/audit-2025.pdf",
                "sha256": SHA_A,
                "byte_length": 4096,
                "content_type": "application/pdf",
                "title": "Short",  # < 6 chars
                "official_publisher": "CAG of India",
                "relevance_quote": "Official CAG audit report for FY 2024-25",
            }
        ]
    )
    assert not res_s1_bad_title.accepted
    assert not all(v == "pass" for v in res_s1_bad_title.checks.values())
    assert res_s1_bad_title.checks["metadata_schema"] == "fail"


# =============================================================================
# 4. reading_verifier.py (R4-HIGH-36 / R2-L4 / R4-LOW-10 / R4-LOW-11)
# =============================================================================


def test_rv_millions_billions_and_no_accounting_cr_inflation() -> None:
    """R4-HIGH-36: Support million/billion scales and never confuse accounting 'Cr.'/'CR' with Crore."""
    assert rv.unit_to_inr_multiplier("Rs. in Millions") == pytest.approx(1_000_000.0)
    assert rv.unit_to_inr_multiplier("millions") == pytest.approx(1_000_000.0)
    assert rv.unit_to_inr_multiplier("INR billion") == pytest.approx(1_000_000_000.0)
    assert rv.unit_to_inr_multiplier("billions") == pytest.approx(1_000_000_000.0)

    # Accounting Credit "Cr." and Central Railway "(CR)" must NOT ground unit="crore"
    for ledger_page in (
        "Municipal Cash Book Account\nDr. 50,000 | Cr. 50,000 | Ward Repair Work\n",
        "Central Railway (CR) Station Maintenance Register\nPlatform Repair Work | Amount: 50,000\n",
        "Closing Account Statement\nWard Repair Work | Balance: 50,000 Cr.\n",
    ):
        assert 10_000_000.0 not in rv._extract_scale_multipliers_in_text(ledger_page), ledger_page
        res = rv.verify_document_extraction(
            {
                "document_sha256": SHA_A,
                "page": 1,
                "rows": [
                    {
                        "page": 1,
                        "label": "Repair Work",
                        "amount_printed": 50000.0,
                        "unit": "crore",
                        "amount_inr": 500_000_000_000.0,
                        "verbatim_quote": ledger_page.splitlines()[1],
                    }
                ],
            },
            document_type="public_record",
            expected_sha256=SHA_A,
            page_texts={1: ledger_page},
        )
        assert not res.accepted, f"Accounting Cr./CR falsely grounded unit='crore': {ledger_page}"

    # Genuine crore / million / billion contexts still ground cleanly
    assert 10_000_000.0 in rv._extract_scale_multipliers_in_text("Statement (Rs. in Cr.)")
    assert 10_000_000.0 in rv._extract_scale_multipliers_in_text("Expenditure Rs. 12.50 Cr.")
    assert 10_000_000.0 in rv._extract_scale_multipliers_in_text("Potka PHC | Sanctioned: 12.50 Cr")
    assert 1_000_000.0 in rv._extract_scale_multipliers_in_text("Statement (Rs. in Millions)")
    assert 1_000_000_000.0 in rv._extract_scale_multipliers_in_text("Summary (INR billion)")


def test_rv_tight_amount_inr_tolerance_rejects_half_percent_drift() -> None:
    """R4-HIGH-36: 0.5% drift on amount_inr vs amount_printed * unit fails; tiny rounding passes."""
    page_text = "State Capital Works (Rs. in Crore)\nHighway Project Alpha | Sanctioned: 1000.00\n"
    # 0.5% drift = Rs 5 crore error on a Rs 1,000 crore row -> MUST FAIL!
    res_drift = rv.verify_document_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [
                {
                    "page": 1,
                    "label": "Highway Project Alpha",
                    "amount_printed": 1000.0,
                    "unit": "crore",
                    "amount_inr": 10_050_000_000.0,  # +0.5%
                    "verbatim_quote": "Highway Project Alpha | Sanctioned: 1000.00",
                }
            ],
        },
        document_type="public_record",
        expected_sha256=SHA_A,
        page_texts={1: page_text},
    )
    assert not res_drift.accepted
    assert any("does not match" in e for e in res_drift.errors)

    # Exact / tiny rounding (1 rupee) -> PASSES!
    res_ok = rv.verify_document_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [
                {
                    "page": 1,
                    "label": "Highway Project Alpha",
                    "amount_printed": 1000.0,
                    "unit": "crore",
                    "amount_inr": 10_000_000_001.0,
                    "verbatim_quote": "Highway Project Alpha | Sanctioned: 1000.00",
                }
            ],
        },
        document_type="public_record",
        expected_sha256=SHA_A,
        page_texts={1: page_text},
    )
    assert res_ok.accepted, res_ok.errors


def test_rv_blocks_cross_line_mixing_for_short_lines_and_multiline_quotes() -> None:
    """R4-HIGH-36: Cross-line figure mixing blocked when cited line has fewer unique numbers or quote spans lines."""
    page_text = (
        "Statement of Budget Estimates (In Rs. Crore)\n"
        "Head BE RE Actual BE Next\n"
        "1.01 Primary Health Care 100.00 100.00 100.00 100.00\n"
        "1.02 Secondary Health Care 999.00 888.00 777.00 666.00\n"
    )
    # Bypass 1: line 1.01 only has 2 distinct numeric tokens ({1.01, 100.0}) < 4 row values -> MUST STILL REJECT!
    res_few = rv.verify_budget_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Head", "BE", "RE", "Actual", "BE Next"],
            "printed_grand_total": {"be": 100.0, "re": 999.0, "actual": 888.0, "be_next": 777.0},
            "rows": [
                {
                    "page": 1,
                    "label": "1.01 Primary Health Care",
                    "be": 100.0,
                    "re": 999.0,
                    "actual": 888.0,
                    "be_next": 777.0,
                    "verbatim_quote": "1.01 Primary Health Care 100.00",
                }
            ],
        },
        expected_sha256=SHA_A,
        page_texts={1: page_text},
    )
    assert not res_few.accepted
    assert any("cited line" in e for e in res_few.errors)

    # Bypass 2: multi-line quote spanning line 1.01 and line 1.02 (matching_lines == []) -> MUST REJECT!
    res_multi = rv.verify_budget_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Head", "BE", "RE", "Actual", "BE Next"],
            "printed_grand_total": {"be": 100.0, "re": 999.0, "actual": 100.0, "be_next": 666.0},
            "rows": [
                {
                    "page": 1,
                    "label": "1.01 Primary Health Care",
                    "be": 100.0,
                    "re": 999.0,
                    "actual": 100.0,
                    "be_next": 666.0,
                    "verbatim_quote": "100.00 1.02 Secondary Health Care 999.00",
                }
            ],
        },
        expected_sha256=SHA_A,
        page_texts={1: page_text},
    )
    assert not res_multi.accepted


def test_rv_headers_scan_dup_quotes_nul_sbe_comma_gt_string_amount_and_golden() -> None:
    """R4-HIGH-36 / R2-L4 / R4-LOW-10 / R4-LOW-11: Multiple reading_verifier edge-case fixes."""
    page_text = (
        "Statement of Budget Estimates (Rs. in Lakhs)\n"
        "Head BE RE\n"
        "1.01 Primary Care 500.00 400.00\n"
        "1.02 Secondary Care 500.00 400.00\n"
    )
    # 1. Punctuation-only column_headers rejected in BOTH verifiers
    res_punct_b = rv.verify_budget_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["!!!", "()"],
            "printed_grand_total": {"be": 500.0, "re": 400.0},
            "rows": [{"page": 1, "label": "1.01 Primary Care", "be": 500.0, "re": 400.0, "verbatim_quote": "1.01 Primary Care 500.00 400.00"}],
        },
        expected_sha256=SHA_A,
        page_texts={1: page_text},
    )
    assert not res_punct_b.accepted
    assert res_punct_b.checks["column_headers_anchored"] == "fail"

    res_punct_d = rv.verify_document_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["!!!", "()"],
            "rows": [{"page": 1, "label": "1.01 Primary Care", "be": 500.0, "verbatim_quote": "1.01 Primary Care 500.00"}],
        },
        document_type="public_record",
        expected_sha256=SHA_A,
        page_texts={1: page_text},
    )
    assert not res_punct_d.accepted
    assert res_punct_d.checks["column_headers_anchored"] == "fail"

    # 2. Duplicate quotes on scan pages (no text layer) MUST be rejected!
    res_scan_dup = rv.verify_budget_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Head", "BE", "RE"],
            "printed_grand_total": {"be": 1000.0, "re": 800.0},
            "rows": [
                {"page": 1, "label": "1.01 Primary Care", "be": 500.0, "re": 400.0, "verbatim_quote": "1.01 Primary Care 500.00 400.00"},
                {"page": 1, "label": "1.02 Secondary Care", "be": 500.0, "re": 400.0, "verbatim_quote": "1.01 Primary Care 500.00 400.00"},
            ],
        },
        expected_sha256=SHA_A,
        page_texts={},
    )
    assert not res_scan_dup.accepted
    assert any("duplicates verbatim_quote" in e for e in res_scan_dup.errors)

    # 3. NUL-only required_fields ("\x00\x00") in SBE mode MUST be rejected!
    res_nul_sbe = rv.verify_document_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "column_headers": ["Head", "BE", "RE"],
            "printed_grand_total": {"be": 500.0, "re": 400.0},
            "rows": [
                {
                    "page": 1,
                    "label": "1.01 Primary Care",
                    "department": "\x00\x00",
                    "be": 500.0,
                    "re": 400.0,
                    "verbatim_quote": "1.01 Primary Care 500.00 400.00",
                }
            ],
        },
        document_type="union_budget_sbe",
        expected_sha256=SHA_A,
        page_texts={1: page_text},
        required_fields=["department"],
    )
    assert not res_nul_sbe.accepted
    assert any("missing required field 'department'" in e for e in res_nul_sbe.errors)

    # 4. Comma-formatted expected_grand_total in verify_document_extraction parses cleanly without ValueError
    res_comma_gt = rv.verify_document_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "printed_grand_total": {"be": "1,000.00"},
            "rows": [
                {"page": 1, "label": "1.01 Primary Care", "be": 500.0, "verbatim_quote": "1.01 Primary Care 500.00"},
                {"page": 1, "label": "1.02 Secondary Care", "be": 500.0, "verbatim_quote": "1.02 Secondary Care 500.00"},
            ],
        },
        document_type="public_record",
        expected_sha256=SHA_A,
        page_texts={1: page_text},
        expected_grand_total={"be": "1,000.00"},  # type: ignore[dict-item]
    )
    assert res_comma_gt.accepted, res_comma_gt.errors
    assert res_comma_gt.checks["grand_total_anchor"] == "pass"

    # 5. Unit verification enforced even when numeric_fields is omitted and amount_printed is a string!
    res_str_amt_bad = rv.verify_document_extraction(
        {
            "document_sha256": SHA_A,
            "page": 1,
            "rows": [
                {
                    "page": 1,
                    "label": "1.01 Primary Care",
                    "amount_printed": "500.00",
                    "unit": "lakh",
                    "amount_inr": "999999999",  # wrong scaling!
                    "verbatim_quote": "1.01 Primary Care 500.00 400.00",
                }
            ],
        },
        document_type="public_record",
        expected_sha256=SHA_A,
        page_texts={1: page_text},
        numeric_fields=None,
    )
    assert not res_str_amt_bad.accepted
    assert any("does not match" in e for e in res_str_amt_bad.errors)

    # 6. Golden calibration edge cases: missing row must NOT match False/None/"" fields!
    checks_g: dict[str, str] = {}
    errs_g: list[str] = []
    acc = rv._evaluate_golden_calibration(
        rows=[{"label": "Row 1", "flag": True, "notes": ""}],
        golden_expected={
            "rows": [
                {"label": "Row 1", "flag": True, "notes": ""},
                {"label": "Row 2", "flag": False, "notes": ""},
            ]
        },
        min_golden_accuracy=0.9,
        abs_tolerance=0.05,
        rel_tolerance=0.001,
        checks=checks_g,
        errors=errs_g,
    )
    assert acc == pytest.approx(0.5)
    assert checks_g["golden_calibration"] == "fail"


# =============================================================================
# 5. reproduce_suite.py (R4-HIGH-35 / R4-MED-41)
# =============================================================================


def test_reproduce_suite_p5_live_logic_generalized_bundle_and_as_of_date(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4-HIGH-35 / R4-MED-41: P5 canonical fixture produces leads (uneval=0), non-SBE bundles dispatch, as_of_date preserved."""
    # 1. P5 canonical fixture exercises anomaly logic (leads > 0, uneval == 0)
    suite = reproduce_suite.run_deterministic_engine_suite(["P5"])
    p5_summary = suite["engines"]["P5"]
    assert p5_summary["leads_count"] >= 1
    assert p5_summary["unevaluable_count"] == 0

    # 2. Non-SBE pinned reading bundle dispatches to generalized verifier even without expected_grand_total
    pdir = tmp_path / "projects"
    pdir.mkdir()
    bundle_rel = "bundles/public_rec.json"
    bundle_path = pdir / bundle_rel
    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    bundle_bytes = json.dumps(
        {"pages": {"1": "District Audit Ledger (Rs. in Lakhs)\n1. Rural Road Work A 12.50 4.00\n"}}
    ).encode("utf-8")
    bundle_path.write_bytes(bundle_bytes)
    bundle_sha = hashlib.sha256(bundle_bytes).hexdigest()

    out_bundles = reproduce_suite.verify_pinned_reading_bundles(
        pdir,
        [
            {
                "slug": "gen-proj",
                "methodology_code": "R1",
                "tasks": [
                    {
                        "id": "tsk-gen-1",
                        "methodology_code": "R1",
                        "payload": {
                            "expected_sha256": SHA_A,
                            "context": {
                                "reading": {
                                    "document_type": "public_record",
                                    "page_texts_path": bundle_rel,
                                    "page_texts_sha256": bundle_sha,
                                    "required_fields": ["label", "amount_printed"],
                                    "min_rows": 2,
                                }
                            },
                        },
                    }
                ],
            }
        ],
    )
    assert out_bundles["errors"] == []
    assert out_bundles["bundles_verified"] == 1
    assert out_bundles["bundles"][0]["adversarial_one_row_rejected"] is True

    # 3. execute_live_pinned_tasks preserves task/context/nested as_of_date instead of overwriting
    seen_as_of: list[Any] = []

    class _FakeDS:
        sha256 = SHA_A
        records = [{"page": 1, "raw_text": "test"}]

    monkeypatch.setattr("aiwatchdogs.connectors.loader.load_dataset", lambda url, **kw: _FakeDS())

    def _fake_run(code: str, recs: Any, context: Any = None, as_of_date: Any = None) -> Any:
        seen_as_of.append(as_of_date)
        return reproduce_suite.EngineRunResult(
            methodology_code=code,
            records_scanned=len(recs),
            monetary_audited_inr=0.0,
            leads=[],
            cleared_count=1,
            unevaluable_count=0,
            script_hash=SHA_A,
            summary="ok",
            engine_version="2.0.0",
            ruleset_version="v1",
            as_of_date=as_of_date,
        )

    monkeypatch.setattr(reproduce_suite, "run_engine", _fake_run)
    reproduce_suite.execute_live_pinned_tasks(
        [
            {
                "slug": "p-live",
                "methodology_code": "P6",
                "tasks": [
                    {
                        "id": "t-ctx-date",
                        "methodology_code": "P6",
                        "payload": {
                            "retrieval_url": "https://sansad.in/a.json",
                            "expected_sha256": SHA_A,
                            "context": {"as_of_date": "2026-07-01"},
                        },
                    },
                    {
                        "id": "t-nested-date",
                        "methodology_code": "P6",
                        "payload": {
                            "retrieval_url": "https://sansad.in/b.json",
                            "expected_sha256": SHA_A,
                            "context": {"parliaments_to_do_list": {"as_of_date": "2026-08-15"}},
                        },
                    },
                    {
                        "id": "t-default-date",
                        "methodology_code": "P6",
                        "payload": {
                            "retrieval_url": "https://sansad.in/c.json",
                            "expected_sha256": SHA_A,
                            "context": {},
                        },
                    },
                ],
            }
        ],
        limit_per_project=5,
    )
    assert seen_as_of == ["2026-07-01", "2026-08-15", reproduce_suite.REPRODUCE_AS_OF_DATE]


# =============================================================================
# 6. registry.py (R4-HIGH-38 / R2-M8 / R4-LOW-11)
# =============================================================================


def test_registry_hash_parity_nested_as_of_date_and_tuple_set_config() -> None:
    """R4-HIGH-38 / R2-M8 / R4-LOW-11: Script hash parity, nested as_of_date, tuple/set configs, accurate counts."""
    # 1. Non-rule keys excluded identically by get_engine_script_hash and run_engine
    for k in ("max_pdf_chars", "digest_verified", "observed_sha256", "secondary_digest_verified"):
        assert k in registry._NON_RULE_CONTEXT_KEYS

    ctx = {
        "max_pdf_chars": 500_000,
        "digest_verified": True,
        "observed_sha256": SHA_A,
        "secondary_digest_verified": True,
        "parliaments_to_do_list": {
            "assurance_key": "ls-18-07-sq-544",
            "assurance_ref": "SQ-18/07/544",
            "house": "Lok Sabha",
            "house_code": "LS",
            "ministry": "Health",
            "recorded_status": "pending",
            "as_of_date": "2026-05-01",
        },
    }
    pre_hash = registry.get_engine_script_hash("P6", config=ctx)
    res = registry.run_engine(
        "P6",
        [{"assuNo": "SQ-18/07/544", "status": "PENDING", "date": "2026-01-01", "ministry": "Health", "subject": "Road"}],
        context=ctx,
    )
    assert res.script_hash == pre_hash
    # 2. Nested as_of_date propagates into BOTH EngineRunResult.as_of_date and fingerprint_manifest["as_of_date"]
    assert res.as_of_date == "2026-05-01"
    assert res.fingerprint_manifest["as_of_date"] == "2026-05-01"

    # 3. tuple/set config values are preserved deterministically (not dropped!)
    fp_t1 = registry.get_engine_fingerprint("M1", config={"tags": ("alpha", "beta"), "states": {"Assam", "Bihar"}})
    fp_t2 = registry.get_engine_fingerprint("M1", config={"tags": ("alpha", "beta"), "states": {"Bihar", "Assam"}})
    fp_t3 = registry.get_engine_fingerprint("M1", config={"tags": ("alpha", "gamma"), "states": {"Assam", "Bihar"}})
    assert fp_t1["effective_config"]["tags"] == ["alpha", "beta"]
    assert fp_t1["effective_config"]["states"] == ["Assam", "Bihar"]
    assert fp_t1["combined_hash"] == fp_t2["combined_hash"]
    assert fp_t1["combined_hash"] != fp_t3["combined_hash"]

    # 4. R2-M8: Docstring accurately documents 17 registered engines vs 19 total (including W1 & R1)
    assert len(registry._ENGINE_DISPATCH) == 17
    assert "17" in (registry.__doc__ or "")
    assert "W1" in (registry.__doc__ or "") and "R1" in (registry.__doc__ or "")
    assert "17" in (registry.run_engine.__doc__ or "")


# =============================================================================
# 7. one_road_two_bills.py (R4-MED-35)
# =============================================================================


@pytest.mark.parametrize(
    "evidence_phrase",
    [
        "double funding of Rs. 4.20 crore for the same road work",
        "Rs. 4.20 crore was claimed from both agencies for the same road work",
        "the same rural road project was funded twice amounting to Rs. 4.20 crore",
        "Rs. 4.20 crore was sanctioned twice for the same road stretch",
        "duplicate billing of Rs. 4.20 crore for the same road work",
    ],
)
def test_or1_cofunding_does_not_swallow_explicit_double_funding(evidence_phrase: str) -> None:
    """R4-MED-35: Co-funding language must NOT swallow explicit double funding / claimed-from-both evidence."""
    text = (
        "4.2 Road work overlap under co-funded scheme\n"
        f"Although the scheme follows a 60:40 cost-sharing pattern, Audit observed {evidence_phrase}."
    )
    ev = or1._evaluate_window(
        {1: text},
        {"key": "w1", "page": 1, "block_index": 0, "line_start": 0, "line_end": 2},
        min_amount_inr=0,
    )
    assert ev["status"] == "lead", ev
    assert ev["legitimate_cofunding_excluded"] is False
    assert ev["cofunding_language_present"] is True


# =============================================================================
# 8. one_teacher_five_grades.py (R4-LOW-11)
# =============================================================================


def test_p5_multiline_wrap_beyond_2_lines_and_non_int_table_pages_guard() -> None:
    """R4-LOW-11: Support 3+ line wrapped state names and guard int(table_pages) against non-integers."""
    page_22 = "\n".join(
        [
            "32",
            "Table 2.2: State wise highlights of the UDISE+ 2025-26 data: Schools, Enrolments and Teachers",
            "India/State/UT",
            "Schools with Single Teachers Enrolments in Single Teacher Schools",
            "India 1466682 247219766 10273020 24 7 169 5663 20667 100843 2912147",
            "Dadra and Nagar",
            "Haveli and",
            "Daman and Diu 345 123456 3456 36 10 358 0 0 12 300",
        ]
    )
    rows_22 = p5.extract_udise_table_rows(page_22, expected_cols=10)
    assert "india" in rows_22
    assert "dadra-nagar-haveli-daman-diu" in rows_22
    assert rows_22["dadra-nagar-haveli-daman-diu"][1] == [345, 123456, 3456, 36, 10, 358, 0, 0, 12, 300]

    # Non-integer table_pages values must NOT crash with ValueError/TypeError
    pages = {
        32: page_22,
        42: (
            "42\nTable 3.3: Number of schools by management and school category, 2025-26: Government\n"
            "Dadra and Nagar\nHaveli and\nDaman and Diu 300 200 50 10 10 5 5 5 5 5 5\n"
        ),
        54: (
            "54\nTable 4.3: Number of teachers by management and school category, 2025-26: Government\n"
            "Dadra and Nagar\nHaveli and\nDaman and Diu 1000 500 200 50 50 40 40 30 30 30 30\n"
        ),
        86: (
            "86\nTable 5.2: Enrolment of students by school management and level of school education, 2025-26: Government\n"
            "Dadra and Nagar\nHaveli and\nDaman and Diu 50000 1000 20000 15000 35000 10000 4000\n"
        ),
    }
    metrics = p5.extract_state_metrics_from_pages(
        pages,
        academic_year="2025-26",
        state_name="Dadra and Nagar Haveli and Daman and Diu",
        table_pages={
            "table_2_2": "not-an-int",  # type: ignore[dict-item]
            "table_3_3": True,  # type: ignore[dict-item]
            "table_4_3": [54],  # type: ignore[dict-item]
            "table_5_2": None,  # type: ignore[dict-item]
        },
    )
    assert metrics is not None
    assert metrics.total_schools == 345
    assert metrics.gov_primary_1_5_schools == 200
    assert metrics.gov_primary_1_5_teachers == 500
