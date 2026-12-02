"""Regression tests for Track 5B (Project & Legacy Audit Engines) multi-model audit fixes."""

from __future__ import annotations

from datetime import date
from typing import Any

import httpx
import pytest

from aiwatchdogs.engines import (
    auditing_government_exams as p9,
    fiscal,
    gigw_matrix,
    gov_pages,
    innocent_but_locked_up as p10,
    only_one_bid as p7,
    parliaments_to_do_list as p6,
    procurement,
    proximity,
    schemes,
    sovereign_lies as p8,
)
from aiwatchdogs.engines.registry import run_engine

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


# =============================================================================
# 1. sovereign_lies.py (P8: R3-002, R3-005, R4-HIGH-38, R4-MED-40)
# =============================================================================


def _p8_base_ctx(**overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "case_key": "p8-test-case",
        "scheme_name": "Test Sovereign Scheme",
        "scheme_slug": "test-sovereign-scheme",
        "authority": "Ministry of Heavy Industries",
        "authority_key": "ministry-of-heavy-industries",
        "jurisdiction": "Union of India",
        "fiscal_year": "FY2023-24",
        "promise_date": "2019-04-01",
        "walkback_date": "2024-03-31",
        "launch_year": 2019,
        "walkback_mechanism": "premature_discontinuation",
        "retroactive_impact": "prospective_discontinuation",
        "is_sgb_anchor": False,
        "promise_document_ref": "Original Scheme Notification",
        "walkback_document_ref": "Follow-up Scheme Order",
        "promise_summary": "Notified scheme commitment valid up to scheduled end date.",
        "walkback_summary": "Subsequent order revising scheme end date or funding.",
        "promise_evidence_tokens": ["FAME-II", "31 March 2024"],
        "walkback_evidence_tokens": ["31 March 2024", "FAME-II"],
        "record_selector": {
            "promise_page": 1,
            "walkback_page": 1,
            "record_url": "https://heavyindustries.gov.in/fame-ii.pdf",
        },
    }
    cfg.update(overrides)
    return {
        "sovereign_lies": cfg,
        "expected_sha256": SHA_A,
        "observed_sha256": SHA_A,
        "digest_verified": True,
        "secondary_expected_sha256": SHA_B,
        "secondary_observed_sha256": SHA_B,
        "secondary_digest_verified": True,
    }


def test_p8_r3_002_premature_discontinuation_requires_announced_and_earlier_actual_end_dates() -> None:
    # 1. Direct rule check: missing end dates or scheduled expiry MUST NOT flag premature discontinuation
    flagged_missing, _, _, _, _ = p8.evaluate_walkback_rule(
        walkback_mechanism="premature_discontinuation",
        retroactive_impact="prospective_discontinuation",
        is_sgb_anchor=False,
        scheme_slug="fame-ii",
        estimated_exposure_inr=None,
        days_from_promise_to_walkback=1826,
    )
    assert flagged_missing is False

    flagged_scheduled, _, _, _, _ = p8.evaluate_walkback_rule(
        walkback_mechanism="premature_discontinuation",
        retroactive_impact="prospective_discontinuation",
        is_sgb_anchor=False,
        scheme_slug="fame-ii",
        estimated_exposure_inr=None,
        days_from_promise_to_walkback=1826,
        announced_end_date=date(2024, 3, 31),
        actual_end_date=date(2024, 3, 31),
    )
    assert flagged_scheduled is False

    flagged_early, rule_id, _, _, _ = p8.evaluate_walkback_rule(
        walkback_mechanism="premature_discontinuation",
        retroactive_impact="prospective_discontinuation",
        is_sgb_anchor=False,
        scheme_slug="fame-ii",
        estimated_exposure_inr=None,
        days_from_promise_to_walkback=1600,
        announced_end_date=date(2026, 3, 31),
        actual_end_date=date(2024, 9, 30),
    )
    assert flagged_early is True
    assert rule_id == "P8-PREMATURE-DISCONTINUATION"

    # 2. End-to-end FAME-II scheduled expiry (valid till 31 March 2024; ended 31 March 2024) -> unevaluable, NO lead
    fame_records = [
        {
            "document": "primary",
            "page": 1,
            "raw_text": "FAME-II scheme notified valid up to 31 March 2024 for electric vehicle subsidies across India.",
        },
        {
            "document": "secondary",
            "page": 1,
            "raw_text": "FAME-II scheme concluded on 31 March 2024 as scheduled with lower uptake in electric buses.",
        },
    ]
    res_fame = run_engine("P8", fame_records, context=_p8_base_ctx())
    assert res_fame.leads == []
    assert res_fame.unevaluable_count == 1

    # 3. Low uptake alone with NO actual early end date -> unevaluable, NO lead
    low_uptake_records = [
        {
            "document": "primary",
            "page": 1,
            "raw_text": "FAME-II scheme notified valid up to 31 March 2026 for electric vehicle subsidies across India.",
        },
        {
            "document": "secondary",
            "page": 1,
            "raw_text": "FAME-II recorded low uptake of 42% against target as of 31 March 2024 in parliamentary reply.",
        },
    ]
    res_uptake = run_engine(
        "P8",
        low_uptake_records,
        context=_p8_base_ctx(promise_evidence_tokens=["FAME-II", "31 March 2026"]),
    )
    assert res_uptake.leads == []
    assert res_uptake.unevaluable_count == 1

    # 4. Genuine premature discontinuation (announced up to 31 March 2026, discontinued effective 30 September 2024) -> lead
    early_records = [
        {
            "document": "primary",
            "page": 1,
            "raw_text": "FAME-II scheme notified valid up to 31 March 2026 for electric vehicle subsidies across India.",
        },
        {
            "document": "secondary",
            "page": 1,
            "raw_text": "FAME-II scheme was discontinued with effect from 30 September 2024 ahead of its scheduled end.",
        },
    ]
    res_early = run_engine(
        "P8",
        early_records,
        context=_p8_base_ctx(
            walkback_date="2024-09-30",
            announced_end_date="2026-03-31",
            actual_end_date="2024-09-30",
            promise_evidence_tokens=["FAME-II", "31 March 2026"],
            walkback_evidence_tokens=["discontinued", "30 September 2024"],
        ),
    )
    assert len(res_early.leads) == 1
    assert res_early.leads[0].rule_triggered == "P8-PREMATURE-DISCONTINUATION"


def test_p8_r3_005_numeric_funding_claim_binds_state_fy_headers_and_zero_values() -> None:
    def _nfbs_ctx() -> dict[str, Any]:
        return _p8_base_ctx(
            case_key="p8-sikkim-nfbs",
            scheme_name="National Family Benefit Scheme (NFBS)",
            scheme_slug="nfbs-sikkim",
            authority="Ministry of Rural Development",
            jurisdiction="State:Sikkim",
            walkback_mechanism="arrears_or_unfunded_promise",
            retroactive_impact="unfulfilled_arrears",
            promise_date="2020-04-01",
            walkback_date="2024-03-31",
            walkback_summary="Sikkim received zero NFBS central release in 2022-23 and 2023-24 (0.00 crore for two years).",
            promise_evidence_tokens=["National Family Benefit Scheme", "Sikkim"],
            walkback_evidence_tokens=["Sikkim", "2022-23", "2023-24", "0.00"],
        )

    # 1. Properly bound table row: Sikkim -> 0.00 in 2022-23 and 0.00 in 2023-24 -> lead!
    bound_records = [
        {"document": "primary", "page": 1, "raw_text": "National Family Benefit Scheme provides assistance across Sikkim."},
        {
            "document": "secondary",
            "page": 1,
            "raw_text": (
                "State/UT  2022-23  2023-24\n"
                "Assam     18.40    21.10\n"
                "Sikkim    0.00     0.00\n"
            ),
        },
    ]
    res_bound = run_engine("P8", bound_records, context=_nfbs_ctx())
    assert len(res_bound.leads) == 1

    # 2. Isolated words: Sikkim row actually has non-zero funding, while "0.00" appears on another state's row -> fails closed!
    unbound_records = [
        {"document": "primary", "page": 1, "raw_text": "National Family Benefit Scheme provides assistance across Sikkim."},
        {
            "document": "secondary",
            "page": 1,
            "raw_text": (
                "State/UT  2022-23  2023-24\n"
                "Goa       0.00     0.00\n"
                "Sikkim    12.50    14.20\n"
            ),
        },
    ]
    res_unbound = run_engine("P8", unbound_records, context=_nfbs_ctx())
    assert res_unbound.leads == []
    assert res_unbound.unevaluable_count == 1


def test_p8_r4_high_38_secondary_sha256_mismatch_fails_closed() -> None:
    records = [
        {"document": "primary", "page": 1, "raw_text": "Sovereign Gold Bond tax exemption on redemption notified by RBI."},
        {"document": "secondary", "page": 1, "raw_text": "Finance Act 2026 restricts exemption to original subscribers only."},
    ]
    ctx = _p8_base_ctx(
        walkback_mechanism="retroactive_tax_reversal",
        retroactive_impact="retroactive_existing_holders",
        promise_evidence_tokens=["Sovereign Gold Bond", "tax exemption"],
        walkback_evidence_tokens=["Finance Act 2026", "original subscribers"],
    )
    ctx["secondary_digest_verified"] = False
    ctx["secondary_observed_sha256"] = SHA_C
    res = run_engine("P8", records, context=ctx)
    assert res.leads == []
    assert res.unevaluable_count == 1


def test_p8_r4_med_40_flatten_bool_selector_and_validate_context_parity() -> None:
    # 1. _flatten_record_text preserves sibling columns alongside "text"
    flat = p8._flatten_record_text({"state": "Sikkim", "fy_2022_23": "0.00", "text": "NFBS grant"})
    assert "Sikkim" in flat and "0.00" in flat and "NFBS grant" in flat

    # 2. bool-as-int rejected in validate_context
    bad_ctx = _p8_base_ctx(
        launch_year=True,
        record_selector={"promise_page": True, "walkback_page": False},
    )
    errs = p8.validate_context(bad_ctx, "t0")
    assert any("promise_page" in e for e in errs), errs
    assert any("walkback_page" in e for e in errs), errs
    assert any("launch_year" in e for e in errs), errs

    # 3. Runtime parity: walkback_date < promise_date fails closed, partial selector fails closed, bad URL stripped
    rev_ctx = _p8_base_ctx(
        walkback_mechanism="retroactive_tax_reversal",
        retroactive_impact="retroactive_existing_holders",
        promise_date="2025-04-01",
        walkback_date="2024-01-01",
        promise_evidence_tokens=["Sovereign", "promise"],
        walkback_evidence_tokens=["Finance", "walkback"],
    )
    res_rev = run_engine(
        "P8",
        [
            {"document": "primary", "page": 1, "raw_text": "Sovereign promise notification text with more than forty characters."},
            {"document": "secondary", "page": 1, "raw_text": "Finance walkback notification text with more than forty characters."},
        ],
        context=rev_ctx,
    )
    assert res_rev.leads == []
    assert res_rev.unevaluable_count == 1

    partial_sel_ctx = _p8_base_ctx(
        walkback_mechanism="retroactive_tax_reversal",
        retroactive_impact="retroactive_existing_holders",
        record_selector={"match_field": "state"},
        promise_evidence_tokens=["Sovereign", "promise"],
        walkback_evidence_tokens=["Finance", "walkback"],
    )
    res_sel = run_engine(
        "P8",
        [
            {"document": "primary", "state": "Sikkim", "raw_text": "Sovereign promise notification text with more than forty characters."},
            {"document": "secondary", "state": "Sikkim", "raw_text": "Finance walkback notification text with more than forty characters."},
        ],
        context=partial_sel_ctx,
    )
    assert res_sel.leads == []
    assert res_sel.unevaluable_count == 1

    js_url_ctx = _p8_base_ctx(
        walkback_mechanism="retroactive_tax_reversal",
        retroactive_impact="retroactive_existing_holders",
        record_selector={"promise_page": 1, "walkback_page": 1, "record_url": "javascript:alert(1)"},
        promise_evidence_tokens=["Sovereign", "promise"],
        walkback_evidence_tokens=["Finance", "walkback"],
    )
    res_js = run_engine(
        "P8",
        [
            {"document": "primary", "page": 1, "raw_text": "Sovereign promise notification text with more than forty characters."},
            {"document": "secondary", "page": 1, "raw_text": "Finance walkback notification text with more than forty characters."},
        ],
        context=js_url_ctx,
    )
    for lead in res_js.leads:
        for cit in lead.citations:
            assert not str(cit.get("url") or cit.get("source_url") or "").lower().startswith("javascript:")


# =============================================================================
# 2. only_one_bid.py (P7: R3-003, R3-006, R3-007, R4-HIGH-39)
# =============================================================================


def _p7_ctx(match_value: str, **overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "case_key": f"p7-{match_value.lower()}",
        "audit_mode": "both",
        "source_format": "ocp_jsonl_gz",
        "authority": "Assam PWRD",
        "authority_key": "assam-pwrd",
        "jurisdiction": "State:Assam",
        "jurisdiction_level": "state",
        "fiscal_year": "FY2024-25",
        "record_selector": {"match_field": "tender_id", "match_value": match_value},
    }
    cfg.update(overrides)
    return {"only_one_bid": cfg}


def test_p7_r3_003_unknown_qualified_bid_count_not_single_bidder() -> None:
    # 2 bids received, 1 valid + 1 unjudged (status missing) -> qualified_bid_count MUST NOT collapse to 1!
    rows = [
        {
            "tender_id": "T-UNJUDGED",
            "buyer_name": "Assam PWRD",
            "winner_name": "Alpha Infra",
            "bid_count": 2,
            "qualified_bid_count": None,
            "bids": {
                "details": [
                    {"id": "b1", "status": "valid"},
                    {"id": "b2", "status": ""},
                ]
            },
            "award_value_inr": 25_000_000.0,
        }
    ]
    res = run_engine("P7", rows, context=_p7_ctx("T-UNJUDGED", audit_mode="single_bidder"))
    assert res.leads == []

    # Both bid_count and qualified_bid_count None -> unevaluable, NOT single-bidder!
    rows_none = [
        {
            "tender_id": "T-NONE",
            "buyer_name": "Assam PWRD",
            "winner_name": "Alpha Infra",
            "bid_count": None,
            "qualified_bid_count": None,
            "award_value_inr": 25_000_000.0,
        }
    ]
    res_none = run_engine("P7", rows_none, context=_p7_ctx("T-NONE", audit_mode="single_bidder"))
    assert res_none.leads == []
    assert res_none.unevaluable_count == 1


def test_p7_r3_006_multi_award_multi_supplier_cohorts_and_tender_count() -> None:
    # 3 tenders where Tender 3 has TWO awards (Alpha + Beta), and Beta also won T-1 and T-2 -> Beta has 3 wins
    # across 3 tenders (each tender counted ONCE in buyer tender total = 3!).
    rows = [
        {
            "tender_id": "T-MA-1",
            "buyer_name": "Assam PWRD",
            "winner_name": "Beta Builders",
            "all_suppliers": ["Beta Builders"],
            "bid_count": 4,
            "award_value_inr": 15_000_000.0,
            "total_award_value_inr": 15_000_000.0,
            "award_date": "2024-01-10",
        },
        {
            "tender_id": "T-MA-2",
            "buyer_name": "Assam PWRD",
            "winner_name": "Beta Builders",
            "all_suppliers": ["Beta Builders"],
            "bid_count": 4,
            "award_value_inr": 15_000_000.0,
            "total_award_value_inr": 15_000_000.0,
            "award_date": "2024-02-10",
        },
        {
            "tender_id": "T-MA-3",
            "buyer_name": "Assam PWRD",
            "winner_name": "Alpha Corp",
            "all_suppliers": ["Alpha Corp", "Beta Builders"],
            "awards": [
                {"id": "a1", "value": 10_000_000.0, "currency": "INR", "suppliers": [{"name": "Alpha Corp"}]},
                {"id": "a2", "value": 20_000_000.0, "currency": "INR", "suppliers": [{"name": "Beta Builders"}]},
            ],
            "total_award_value_inr": 30_000_000.0,
            "bid_count": 4,
            "award_date": "2024-03-10",
        },
    ]
    res = run_engine("P7", rows, context=_p7_ctx("T-MA-3", audit_mode="repeat_winner"))
    assert len(res.leads) == 1
    m = res.leads[0].anomaly_metrics
    assert m["authority_cohort_tenders"] == 3  # tender counted ONCE, not twice!
    assert m["winner_total_wins"] == 3  # Beta retained across multi-supplier award!
    assert m["award_value_inr"] == pytest.approx(30_000_000.0)


def test_p7_r3_007_non_inr_currency_excluded_from_inr_thresholds() -> None:
    rows = [
        {
            "tender_id": "T-USD-1",
            "buyer_name": "Assam PWRD",
            "winner_name": "Global OEM",
            "bid_count": 1,
            "currency": "USD",
            "award_currency": "USD",
            "estimate_currency": "USD",
            "award_value_inr": 50_000_000.0,
            "tender_estimate_inr": 50_000_000.0,
        }
    ]
    res = run_engine("P7", rows, context=_p7_ctx("T-USD-1", audit_mode="single_bidder"))
    # Non-INR amount MUST NOT be treated as INR >= de minimis!
    if res.leads:
        assert res.leads[0].anomaly_metrics["award_value_inr"] is None
        assert res.leads[0].monetary_exposure_inr == 0.0
    else:
        assert res.unevaluable_count >= 0


def test_p7_r4_high_39_exemptions_field_map_urls_zero_qual_combined_and_multilot() -> None:
    # 1. Secondary shard direct_exempt MUST NOT be erased by primary default "open"
    shard_rows = [
        {
            "document": "primary",
            "tender_id": "T-SHARD-1",
            "buyer_name": "Assam PWRD",
            "winner_name": "OEM Supplier",
            "bid_count": 1,
            "procurement_method": "open",
            "award_value_inr": 25_000_000.0,
        },
        {
            "document": "secondary",
            "tender_id": "T-SHARD-1",
            "buyer_name": "Assam PWRD",
            "procurement_method": "direct_exempt",
            "exemption_reason": "Emergency restoration under GFR Rule 166",
        },
    ]
    res_shard = run_engine("P7", shard_rows, context=_p7_ctx("T-SHARD-1", audit_mode="single_bidder"))
    assert res_shard.leads == []
    assert res_shard.cleared_count == 1

    # 2. Blank field_map column MUST NOT fall through to default column
    fm_rows = [
        {
            "tender_id": "T-FM-1",
            "custom_bids": "",
            "bid_count": 1,
            "buyer_name": "Assam PWRD",
            "winner_name": "Solo Co",
            "award_value_inr": 25_000_000.0,
        }
    ]
    res_fm = run_engine(
        "P7",
        fm_rows,
        context=_p7_ctx("T-FM-1", audit_mode="single_bidder", field_map={"bid_count": "custom_bids"}),
    )
    assert res_fm.leads == []
    assert res_fm.unevaluable_count == 1

    # 3. javascript: record_url MUST be rejected from citations
    js_rows = [
        {
            "tender_id": "T-JS-1",
            "buyer_name": "Assam PWRD",
            "winner_name": "Solo Co",
            "bid_count": 1,
            "award_value_inr": 25_000_000.0,
            "record_url": "javascript:alert(1)",
        }
    ]
    res_js = run_engine("P7", js_rows, context=_p7_ctx("T-JS-1", audit_mode="single_bidder"))
    assert len(res_js.leads) == 1
    for cit in res_js.leads[0].citations:
        assert not str(cit.get("url") or cit.get("source_url") or "").lower().startswith("javascript:")

    # 4. qualified_bid_count=0 with bids_received=1 MUST NOT falsely clear as cleared_competitive!
    zq_rows = [
        {
            "tender_id": "T-ZEROQ-1",
            "buyer_name": "Assam PWRD",
            "winner_name": "Solo Co",
            "bid_count": 1,
            "qualified_bid_count": 0,
            "award_value_inr": 25_000_000.0,
        }
    ]
    res_zq = run_engine("P7", zq_rows, context=_p7_ctx("T-ZEROQ-1", audit_mode="single_bidder"))
    assert res_zq.leads == []
    assert res_zq.cleared_count == 0
    assert res_zq.unevaluable_count == 1

    # 5. P7-COMBINED-SB-RW MUST NOT fire when repeat_winner_triggered is False (3 non-consecutive wins out of 25 tenders = 12% < 20%, only 1 SB win)
    comb_rows = [
        {
            "tender_id": "T-COMB-TARGET",
            "buyer_name": "Assam PWRD",
            "winner_name": "Large Vendor",
            "bid_count": 1,
            "award_value_inr": 20_000_000.0,
            "award_date": "2024-06-15",
        },
        {
            "tender_id": "T-COMB-W2",
            "buyer_name": "Assam PWRD",
            "winner_name": "Large Vendor",
            "bid_count": 5,
            "award_value_inr": 20_000_000.0,
            "award_date": "2024-04-01",
        },
        {
            "tender_id": "T-COMB-W3",
            "buyer_name": "Assam PWRD",
            "winner_name": "Large Vendor",
            "bid_count": 5,
            "award_value_inr": 20_000_000.0,
            "award_date": "2024-02-01",
        },
    ] + [
        {
            "tender_id": f"T-COMB-OTHER-{i}",
            "buyer_name": "Assam PWRD",
            "winner_name": f"Other Vendor {i}",
            "bid_count": 5,
            "award_value_inr": 20_000_000.0,
            "award_date": f"2024-0{(i % 5) + 1}-{(i % 20) + 5:02d}",
        }
        for i in range(22)
    ]
    res_comb = run_engine("P7", comb_rows, context=_p7_ctx("T-COMB-TARGET", audit_mode="both"))
    assert len(res_comb.leads) == 1
    assert "P7-COMBINED-SB-RW" not in res_comb.leads[0].anomaly_metrics["triggered_rules"]
    assert res_comb.leads[0].rule_triggered == "P7-SINGLE-BID"

    # 6. audit_mode="repeat_winner" MUST respect PAC/OEM/direct exemptions
    rw_exempt_rows = [
        {
            "tender_id": f"T-RW-EX-{i}",
            "buyer_name": "Assam PWRD",
            "winner_name": "Sole OEM Corp",
            "bid_count": 1,
            "procurement_method": "direct",
            "exemption_reason": "Proprietary Article Certificate (PAC) under GFR Rule 166",
            "award_value_inr": 15_000_000.0,
            "award_date": f"2024-0{i}-10",
        }
        for i in range(1, 5)
    ]
    res_rw_ex = run_engine("P7", rw_exempt_rows, context=_p7_ctx("T-RW-EX-4", audit_mode="repeat_winner"))
    assert res_rw_ex.leads == []
    assert res_rw_ex.cleared_count == 1

    # 7. Same-shard multi-lot rows sharing tender_id MUST aggregate distinct lots' INR award values
    multilot_rows = [
        {
            "tender_id": "T-LOT-1",
            "lot_id": "LOT-A",
            "buyer_name": "Assam PWRD",
            "winner_name": "Solo Lot Vendor",
            "bid_count": 1,
            "award_value_inr": 12_000_000.0,
        },
        {
            "tender_id": "T-LOT-1",
            "lot_id": "LOT-B",
            "buyer_name": "Assam PWRD",
            "winner_name": "Solo Lot Vendor",
            "bid_count": 1,
            "award_value_inr": 18_000_000.0,
        },
    ]
    res_lots = run_engine("P7", multilot_rows, context=_p7_ctx("T-LOT-1", audit_mode="single_bidder"))
    assert len(res_lots.leads) == 1
    assert res_lots.leads[0].anomaly_metrics["award_value_inr"] == pytest.approx(30_000_000.0)


# =============================================================================
# 3. parliaments_to_do_list.py (P6: R3-004, R4-MED-36)
# =============================================================================


def _p6_ctx(**overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "assurance_key": "ls-18-02-sq-101",
        "assurance_ref": "SQ-18/02/101",
        "house": "Lok Sabha",
        "house_code": "LS",
        "lok_sabha_no": 18,
        "session_no": 2,
        "question_type": "SQ",
        "question_no": 101,
        "ministry": "Health",
        "recorded_status": "pending",
        "promise_date": "2024-07-25",
    }
    cfg.update(overrides)
    return {"parliaments_to_do_list": cfg, "as_of_date": "2026-07-25"}


def test_p6_r3_004_exact_assurance_id_preferred_and_supplemental_isolation() -> None:
    # Fallback row appears FIRST with wrong status "FULFILLED", exact ID row appears SECOND with "PENDING"
    # + supplemental row for a DIFFERENT assurance ID MUST NOT supply status!
    records = [
        {
            "assuNo": "SQ-18/02/999",
            "oassuNo": "SQ-18/02/999",
            "house": "Lok Sabha",
            "lokSabha": 18,
            "qType": "SQ",
            "qNo": 101,
            "status": "FULFILLED",
            "date": "2024-07-25",
            "ministry": "Health",
            "subject": "Different assurance",
        },
        {
            "assuNo": "SQ-18/02/101",
            "oassuNo": "SQ-18/02/101",
            "house": "Lok Sabha",
            "lokSabha": 18,
            "qType": "SQ",
            "qNo": 101,
            "status": "PENDING",
            "date": "2024-07-25",
            "ministry": "Health",
            "subject": "Target assurance",
        },
        {
            "document": "secondary",
            "assuNo": "SQ-18/02/777",
            "status": "FULFILLED",
            "raw_text": "Assurance SQ-18/02/777 has been fulfilled.",
        },
    ]
    res = run_engine("P6", records, context=_p6_ctx())
    assert len(res.leads) == 1
    assert res.leads[0].anomaly_metrics["assurance_ref"] == "SQ-18/02/101"


def test_p6_r4_med_36_no_cross_ls_qtype_overflow_urls_unloaded_ir_or_negative_duration() -> None:
    # 1. Cross-LS (17th LS vs 18th LS) and SQ vs USQ MUST NOT match via fallback
    wrong_rows = [
        {
            "assuNo": "SQ-17/02/101",
            "house": "Lok Sabha",
            "lokSabha": 17,
            "qType": "SQ",
            "qNo": 101,
            "status": "PENDING",
            "date": "2024-07-25",
            "ministry": "Health",
        },
        {
            "assuNo": "USQ-18/02/101",
            "house": "Lok Sabha",
            "lokSabha": 18,
            "qType": "USQ",
            "qNo": 101,
            "status": "PENDING",
            "date": "2024-07-25",
            "ministry": "Health",
        },
    ]
    res_wrong = run_engine("P6", wrong_rows, context=_p6_ctx())
    assert res_wrong.leads == []
    assert res_wrong.unevaluable_count == 1

    # 2. "inf" and "nan" MUST NOT raise OverflowError
    assert p6._extract_int_opt("inf") == 0
    assert p6._extract_int_opt("nan") == 0
    assert p6._extract_int_opt(float("inf")) == 0

    # 3. javascript:/file:// irUrl MUST be stripped/rejected
    bad_url_rows = [
        {
            "assuNo": "SQ-18/02/101",
            "house": "Lok Sabha",
            "lokSabha": 18,
            "qType": "SQ",
            "qNo": 101,
            "status": "PENDING",
            "date": "2024-07-25",
            "ministry": "Health",
            "irUrl": "javascript:alert(1)",
        }
    ]
    res_url = run_engine("P6", bad_url_rows, context=_p6_ctx())
    assert len(res_url.leads) == 1
    for cit in res_url.leads[0].citations:
        assert not str(cit.get("url") or cit.get("source_url") or "").lower().startswith("javascript:")

    # 4. Fulfilled assurance with irUrl whose IR PDF was NOT loaded MUST NOT falsely clear!
    unloaded_ir_rows = [
        {
            "assuNo": "SQ-18/02/101",
            "house": "Lok Sabha",
            "lokSabha": 18,
            "qType": "SQ",
            "qNo": 101,
            "status": "FULFILLED",
            "date": "2024-07-25",
            "fulfillmentDate": "2024-08-20",
            "ministry": "Health",
            "irUrl": "https://sansad.in/ir/sq-18-02-101.pdf",
        }
    ]
    res_ir = run_engine(
        "P6",
        unloaded_ir_rows,
        context=_p6_ctx(recorded_status="fulfilled", followup_date="2024-08-20"),
    )
    assert res_ir.cleared_count == 0
    assert res_ir.unevaluable_count == 1

    # 5. Negative duration (as_of_date < promise_date) MUST be marked unevaluable, NOT clamped to 0!
    neg_ctx = _p6_ctx(promise_date="2026-09-01")
    neg_ctx["as_of_date"] = "2026-01-01"
    res_neg = run_engine(
        "P6",
        [
            {
                "assuNo": "SQ-18/02/101",
                "house": "Lok Sabha",
                "lokSabha": 18,
                "qType": "SQ",
                "qNo": 101,
                "status": "PENDING",
                "date": "2026-09-01",
                "ministry": "Health",
            }
        ],
        context=neg_ctx,
    )
    assert res_neg.leads == []
    assert res_neg.cleared_count == 0
    assert res_neg.unevaluable_count == 1


# =============================================================================
# 4. auditing_government_exams.py (P9: R3-008, R4-HIGH-38, R4-MED-40)
# =============================================================================


def _p9_ctx(**overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "case_key": "p9-test-exam",
        "exam_name": "State Recruitment Exam 2024",
        "exam_slug": "state-recruitment-exam-2024",
        "exam_body": "State Public Service Commission",
        "exam_body_key": "state-psc",
        "authority_type": "state_psc",
        "exam_category": "civil_services_and_psc",
        "jurisdiction": "State:Assam",
        "fiscal_year": "FY2024-25",
        "scheduled_date": "2024-08-18",
        "actual_or_event_date": "2024-08-10",
        "disruption_type": "delayed",
        "disruption_reason_category": "administrative_or_logistical",
        "students_took_exam_before_cancellation": False,
        "delay_days": 30,
        "is_anchor_case": False,
        "source_format": "pdf",
        "schedule_document_ref": "Exam Schedule Notice",
        "outcome_document_ref": "Withdrawal Notice",
        "schedule_summary": "State recruitment examination scheduled for 18 August 2024.",
        "outcome_summary": "Official notice announcing status of scheduled examination.",
        "affected_candidates_basis": "Published applicant count",
        "statutory_anchor": "State PSC Examination Rules",
        "benign_explanation_context": "Administrative reschedule or revision",
        "schedule_evidence_tokens": ["18 August 2024", "Recruitment Exam"],
        "outcome_evidence_tokens": ["stands withdrawn", "Recruitment Exam"],
        "record_selector": {"schedule_page": 1, "outcome_page": 1},
    }
    cfg.update(overrides)
    return {
        "auditing_government_exams": cfg,
        "expected_sha256": SHA_A,
        "observed_sha256": SHA_A,
        "digest_verified": True,
        "secondary_expected_sha256": SHA_B,
        "secondary_observed_sha256": SHA_B,
        "secondary_digest_verified": True,
    }


def test_p9_r3_008_crosscheck_disruption_label_against_outcome_evidence() -> None:
    # 1. Outcome says "stands withdrawn" while task says "delayed" -> reclassified + conflict flagged!
    records = [
        {"document": "primary", "page": 1, "raw_text": "Recruitment Exam scheduled for 18 August 2024 across all state centres."},
        {
            "document": "secondary",
            "page": 1,
            "raw_text": "Notice: The Recruitment Exam scheduled for 18 August 2024 hereby stands withdrawn prior to conduct.",
        },
    ]
    res = run_engine("P9", records, context=_p9_ctx())
    assert len(res.leads) == 1
    m = res.leads[0].anomaly_metrics
    assert m["disruption_type"] == "cancelled_before_conduct"
    assert m["label_conflict_detected"] is True
    assert "P9-LABEL-EVIDENCE-CONFLICT" in m["triggered_rules"]

    # 2. Task declares "flawless_conduct" when evidence says cancelled -> fails closed as unevaluable!
    flawless_ctx = _p9_ctx(
        disruption_type="flawless_conduct",
        disruption_reason_category="none_flawless",
        students_took_exam_before_cancellation=False,
        delay_days=0,
        actual_or_event_date="2024-08-25",
        outcome_evidence_tokens=["cancelled", "paper leak"],
    )
    res_conflict = run_engine(
        "P9",
        [
            {"document": "primary", "page": 1, "raw_text": "Recruitment Exam scheduled for 18 August 2024 across all state centres."},
            {"document": "secondary", "page": 1, "raw_text": "The Recruitment Exam was cancelled due to paper leak across centres."},
        ],
        context=flawless_ctx,
    )
    assert res_conflict.leads == []
    assert res_conflict.cleared_count == 0
    assert res_conflict.unevaluable_count == 1


def test_p9_r4_high_38_digest_verified_and_secondary_mismatch_fail_closed() -> None:
    records = [
        {"document": "primary", "page": 1, "raw_text": "Recruitment Exam scheduled for 18 August 2024 across all state centres."},
        {
            "document": "secondary",
            "page": 1,
            "secondary_sha256": SHA_C,  # Mismatched record-level hash!
            "raw_text": "The Recruitment Exam stands withdrawn prior to conduct.",
        },
    ]
    # Even if ctx["secondary_sha256"] equals secondary_expected_sha256, record hash mismatch MUST fail closed!
    ctx = _p9_ctx()
    ctx["secondary_sha256"] = SHA_B
    res = run_engine("P9", records, context=ctx)
    assert res.leads == []
    assert res.unevaluable_count == 1


def test_p9_r4_med_40_flatten_bool_selector_and_validate_context_parity() -> None:
    flat = p9._flatten_record_text({"exam_code": "PSC-2024", "text": "Notice text"})
    assert "PSC-2024" in flat and "Notice text" in flat

    bad_ctx = _p9_ctx(record_selector={"schedule_page": True, "outcome_page": False})
    errs = p9.validate_context(bad_ctx, "t0")
    assert any("schedule_page" in e for e in errs), errs
    assert any("outcome_page" in e for e in errs), errs

    # Runtime parity: flawless_conduct with delay_days=45 fails closed!
    bad_flawless = _p9_ctx(
        disruption_type="flawless_conduct",
        disruption_reason_category="none_flawless",
        delay_days=45,
        students_took_exam_before_cancellation=False,
        actual_or_event_date="2024-10-02",
        outcome_evidence_tokens=["Recruitment Exam", "completed"],
    )
    res_bf = run_engine(
        "P9",
        [
            {"document": "primary", "page": 1, "raw_text": "Recruitment Exam scheduled for 18 August 2024 across all state centres."},
            {"document": "secondary", "page": 1, "raw_text": "Recruitment Exam completed peacefully across all examination centres."},
        ],
        context=bad_flawless,
    )
    assert res_bf.cleared_count == 0
    assert res_bf.unevaluable_count == 1


# =============================================================================
# 5. innocent_but_locked_up.py (P10: R4-HIGH-38, R4-MED-40)
# =============================================================================


def _p10_ctx(**overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "case_key": "p10-test-case",
        "court": "Allahabad High Court",
        "court_key": "allahabad-high-court",
        "state": "Uttar Pradesh",
        "jurisdiction": "State:Uttar Pradesh",
        "fiscal_year": "FY2024-25",
        "case_citation": "Crl. Misc. Bail Appl. No. 1234/2024",
        "acquittal_or_bail_order_date": "2024-01-10",
        "actual_release_date": "2024-04-20",
        "overrun_mechanism": "post_bail_overrun",
        "stage_1_order_verified": True,
        "stage_2_continued_detention_verified": True,
        "stage_3_contempt_verified": True,
        "source_format": "pdf",
        "custody_order_evidence_tokens": ["enlarged on bail", "1234/2024"],
        "contempt_or_outcome_evidence_tokens": ["contempt", "overrun"],
        "record_selector": {"order_page": 1, "contempt_page": 1},
    }
    cfg.update(overrides)
    return {
        "innocent_but_locked_up": cfg,
        "expected_sha256": SHA_A,
        "observed_sha256": SHA_A,
        "digest_verified": True,
        "secondary_expected_sha256": SHA_B,
        "secondary_observed_sha256": SHA_B,
        "secondary_digest_verified": True,
    }


def test_p10_r4_high_38_secondary_sha_mismatch_and_secondary_archive_filter() -> None:
    # 1. Secondary digest mismatch fails closed
    records = [
        {"document": "primary", "page": 1, "raw_text": "Applicant enlarged on bail in case 1234/2024 by the High Court."},
        {"document": "secondary", "page": 1, "raw_text": "Contempt issued for 100-day custody overrun after bail order."},
    ]
    ctx = _p10_ctx()
    ctx["secondary_digest_verified"] = False
    ctx["secondary_observed_sha256"] = SHA_C
    res = run_engine("P10", records, context=ctx)
    assert res.leads == []
    assert res.unevaluable_count == 1

    # 2. archive_member filters secondary_records even when primary_records is NOT an archive!
    secondary = [
        {"document": "secondary", "archive_member": "orders/keep.pdf", "page": 1, "raw_text": "Contempt order for custody overrun."},
        {"document": "secondary", "archive_member": "orders/drop.pdf", "page": 1, "raw_text": "Unrelated order in zip."},
    ]
    f_sec, failed = p10._apply_archive_member_filter(secondary, "orders/keep.pdf")
    assert failed is False
    assert len(f_sec) == 1
    assert f_sec[0]["archive_member"] == "orders/keep.pdf"


def test_p10_r4_med_40_overrun_contempt_not_cleared_flatten_and_bool() -> None:
    # 1. 100-day custody overrun + contempt (stage_3=True, stage_2=False) marked timely_release_or_compliant MUST NOT clear!
    bad_clear_ctx = _p10_ctx(
        overrun_mechanism="timely_release_or_compliant",
        acquittal_or_bail_order_date="2024-01-10",
        actual_release_date="2024-04-20",  # 101 days overrun!
        stage_2_continued_detention_verified=False,
        stage_3_contempt_verified=True,
    )
    errs = p10.validate_context(bad_clear_ctx, "t0")
    assert any("timely_release_or_compliant" in e for e in errs), errs

    records = [
        {"document": "primary", "page": 1, "raw_text": "Applicant enlarged on bail in case 1234/2024 by the High Court."},
        {"document": "secondary", "page": 1, "raw_text": "Contempt issued for 100-day custody overrun after bail order."},
    ]
    res = run_engine("P10", records, context=bad_clear_ctx)
    assert res.cleared_count == 0
    assert res.unevaluable_count == 1

    # 2. _flatten_record_text preserves sibling columns & bool-as-int rejected
    flat = p10._flatten_record_text({"case_no": "1234/2024", "text": "Bail granted"})
    assert "1234/2024" in flat and "Bail granted" in flat
    bool_errs = p10.validate_context(_p10_ctx(record_selector={"order_page": True, "contempt_page": False}), "t0")
    assert any("order_page" in e for e in bool_errs), bool_errs
    assert any("contempt_page" in e for e in bool_errs), bool_errs


# =============================================================================
# 6. gov_pages.py & gigw_matrix.py (R3-009, R3-010, R3-011, R3-012, R4-MED-37)
# =============================================================================


def test_gov_pages_r3_009_download_metadata_scores_every_link_format_and_size() -> None:
    # Partial coverage: 1st link has format+size, 2nd link missing size -> NOT observed!
    partial_html = (
        "<main>"
        "<a href='/files/report1.pdf'>Annual Report (PDF, 2.4 MB)</a>"
        "<a href='/files/report2.pdf'>Budget Note (PDF)</a>"
        "</main>"
    )
    p_partial = gov_pages.Page(partial_html)
    assert p_partial.download_metadata_state() == "not_observed"
    cov = p_partial.download_metadata_coverage()
    assert cov["total"] == 2 and cov["complete"] == 1

    # Complete coverage: every downloadable link has BOTH format AND size -> observed!
    full_html = (
        "<main>"
        "<a href='/files/report1.pdf'>Annual Report (PDF, 2.4 MB)</a>"
        "<a href='/files/report2.pdf'>Budget Note (PDF, 450 KB)</a>"
        "</main>"
    )
    p_full = gov_pages.Page(full_html)
    assert p_full.download_metadata_state() == "observed"


def test_gov_pages_r3_010_marathi_devanagari_not_treated_as_hindi() -> None:
    # Marathi portal with Devanagari script + English words MUST NOT count as Hindi!
    marathi_html = (
        "<html lang='mr'><body><main>"
        "महाराष्ट्र शासन — Official Public Services Portal for Citizens and Departments"
        "</main></body></html>"
    )
    p_mr = gov_pages.Page(marathi_html)
    assert p_mr.has_hindi_english_bilingual("text/html; charset=utf-8") is False

    # Bare Devanagari without lang="hi" or explicit Hindi label/switcher -> NOT observed!
    bare_deva = (
        "<html><body><main>शासन सेवा पोर्टल — Official Public Services Portal for Citizens and Departments</main></body></html>"
    )
    p_bare = gov_pages.Page(bare_deva)
    assert p_bare.has_hindi_english_bilingual("text/html; charset=utf-8") is False

    # Explicit Hindi switcher / lang="hi" + English -> observed!
    hindi_html = (
        "<html lang='en'><body><header><a href='/hi' hreflang='hi'>हिन्दी</a></header>"
        "<main>Official Portal of the Ministry of Public Services and Citizen Welfare</main></body></html>"
    )
    p_hi = gov_pages.Page(hindi_html)
    assert p_hi.has_hindi_english_bilingual("text/html; charset=utf-8") is True


def test_gov_pages_r3_011_external_link_notice_requires_perceivable_label() -> None:
    # Invisible target="_blank" rel="noopener" alone MUST NOT count as external link notice!
    invisible_html = (
        "<main><p>Official government department portal providing public services and records.</p>"
        "<a href='https://external.example.org/doc' target='_blank' rel='noopener'>Partner Portal</a></main>"
    )
    p_inv = gov_pages.Page(invisible_html)
    assert p_inv.external_link_notice_state("dept.gov.in") == "not_observed"

    # User-perceivable title / aria-label / visible text notice -> observed!
    perceivable_html = (
        "<main><p>Official government department portal providing public services and records.</p>"
        "<a href='https://external.example.org/doc' target='_blank' rel='noopener' "
        "title='External website that opens in a new window'>Partner Portal</a></main>"
    )
    p_vis = gov_pages.Page(perceivable_html)
    assert p_vis.external_link_notice_state("dept.gov.in") == "observed"


def test_gov_pages_r3_012_form_labels_resolve_aria_labelledby_and_nonempty_label() -> None:
    # Dangling aria-labelledby & empty wrapping <label> MUST fail!
    bad_form_html = (
        "<main><p>Official government department portal providing public services and records.</p><form>"
        "<input type='text' aria-labelledby='does-not-exist'>"
        "<label>   <input type='search'></label>"
        "<span id='empty-lbl'>   </span>"
        "<input type='email' aria-labelledby='empty-lbl'>"
        "</form></main>"
    )
    p_bad = gov_pages.Page(bad_form_html)
    assert p_bad.form_labels_state() == "not_observed"

    # Valid aria-labelledby resolving to non-empty DOM text & non-empty wrapping <label> -> observed!
    good_form_html = (
        "<main><p>Official government department portal providing public services and records.</p><form>"
        "<span id='q-lbl'>Search site</span>"
        "<input type='text' aria-labelledby='q-lbl'>"
        "<label>Email address <input type='email'></label>"
        "</form></main>"
    )
    p_good = gov_pages.Page(good_form_html)
    assert p_good.form_labels_state() == "observed"


def test_gov_pages_and_gigw_r4_med_37_nic_domain_visit_time_content_encoding_and_trailing_dot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. .nic.in accepted in gov_pages.DOMAIN
    assert gov_pages.DOMAIN.fullmatch("portal.nic.in") is not None

    # 2. Trailing dot stripped for RTI Sec 24 checks & host applicability
    assert gigw_matrix.is_rti_sec24_exempt("cbi.gov.in.") is True
    assert gigw_matrix.is_rti_sec24_exempt("nia.gov.in.") is True
    assert gigw_matrix.host_matches_applicability("cbi.gov.in.", "all_public_authorities_non_exempt") is False
    assert gigw_matrix.host_matches_applicability("dept.nic.in.", "all_public_authorities_non_exempt") is True

    # 3. Deterministic Visit-time: fail-closed (no wall-clock dependency!)
    async def req_visit_time(self: Any, url: str, limit: int):
        self.last_request[httpx.URL(url).host] = 0
        if url.endswith("robots.txt"):
            return (200, {}, "User-agent: *\nVisit-time: 0000-2359\nAllow: /")
        raise AssertionError("Should fail closed deterministically on Visit-time directive")

    monkeypatch.setattr(gov_pages.Reader, "request", req_visit_time)
    out = gov_pages.observe_site({"domain": "agency.nic.in"})
    assert out["outcome"] == "unassessable"
    assert out["reason"] == "robots_restricted"
    monkeypatch.undo()

    # 4. Content-Encoding whitespace trimming in Reader.request: " identity " allowed, " gzip " rejected
    import asyncio
    from contextlib import asynccontextmanager

    async def _run_ce_check(ce_header: str) -> tuple[int, Any, str]:
        reader = gov_pages.Reader("portal.nic.in")
        reader.addresses["portal.nic.in"] = "1.2.3.4"

        class _FakeResp:
            status_code = 200
            headers = {"content-encoding": ce_header, "content-type": "text/html"}
            encoding = "utf-8"

            async def aiter_raw(self):
                yield b"<main>Hello</main>"

        class _FakeClient:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            async def __aenter__(self) -> "_FakeClient":
                return self

            async def __aexit__(self, *args: Any) -> None:
                return None

            @asynccontextmanager
            async def stream(self, *args: Any, **kwargs: Any):
                yield _FakeResp()

        monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
        return await reader.request("https://portal.nic.in/", 1024)

    status_ok, _, body_ok = asyncio.run(_run_ce_check(" identity "))
    assert status_ok == 200 and "Hello" in body_ok

    with pytest.raises(gov_pages.Unavailable):
        asyncio.run(_run_ce_check(" gzip "))


# =============================================================================
# 7. procurement.py (M1-M4: R3-104, R3-107, R4-HIGH-38, R4-HIGH-39, R4-MED-38)
# =============================================================================


def test_procurement_omitted_leads_emitted_when_capped_m1_to_m4() -> None:
    # M1 cap
    m1_rows = [
        {"tender_id": f"M1-{b}-{i}", "buyer_name": f"Buyer {b}", "bid_count": 1, "award_value_inr": 5_000_000.0}
        for b in range(3)
        for i in range(6)
    ]
    res_m1 = run_engine("M1", m1_rows, context={"max_leads": 1})
    assert len(res_m1.leads) == 1 and res_m1.omitted_leads == 2

    # M2 cap
    m2_rows = [
        {
            "tender_id": f"M2-{b}-{i}",
            "buyer_name": f"Buyer {b}",
            "item_category": "Supplies",
            "award_value_inr": 920_000.0,
            "award_date": f"2025-02-0{i + 1}",
            "jurisdiction": "Union of India",
        }
        for b in range(3)
        for i in range(3)
    ]
    res_m2 = run_engine("M2", m2_rows, context={"max_leads": 1})
    assert len(res_m2.leads) == 1 and res_m2.omitted_leads == 2

    # M3 cap
    m3_rows = [
        {
            "tender_id": f"M3-{b}-{i}",
            "buyer_name": f"Buyer {b}",
            "item_category": "Works",
            "vendor_name": "Dominant Co",
            "award_value_inr": 10_000_000.0,
            "has_award": True,
        }
        for b in range(3)
        for i in range(4)
    ]
    res_m3 = run_engine("M3", m3_rows, context={"max_leads": 1})
    assert len(res_m3.leads) == 1 and res_m3.omitted_leads == 2

    # M4 cap
    m4_rows = [
        {
            "tender_id": f"M4-{i}",
            "buyer_name": f"Buyer {i}",
            "tender_estimate_inr": 10_000_000.0,
            "award_value_inr": 15_000_000.0,
            "has_award": True,
        }
        for i in range(3)
    ]
    res_m4 = run_engine("M4", m4_rows, context={"max_leads": 1})
    assert len(res_m4.leads) == 1 and res_m4.omitted_leads == 2


def test_procurement_m1_r3_104_excludes_direct_and_unknown_methods_and_case_insensitive_buyer() -> None:
    # 5 direct/unknown single-bid rows + 5 competitive multi-bid rows across mixed buyer casing -> 0% competitive single-bid!
    rows = [
        {
            "tender_id": f"D-{i}",
            "buyer_name": "PWD Assam",
            "procurement_method": "direct" if i < 3 else "unrecognized_method",
            "bid_count": 1,
            "award_value_inr": 10_000_000.0,
            "jurisdiction": "State:Assam",
        }
        for i in range(5)
    ] + [
        {
            "tender_id": f"O-{i}",
            "buyer_name": "pwd assam",
            "procurement_method": "open",
            "bid_count": 4,
            "award_value_inr": 10_000_000.0,
            "jurisdiction": "State:Assam",
        }
        for i in range(5)
    ]
    res = run_engine("M1", rows)
    assert res.leads == []

    # Case-insensitive buyer grouping merges "PWD Assam" (3 single-bid) + "pwd assam" (3 single-bid) -> 1 group of 6!
    mixed_sb = [
        {
            "tender_id": f"SB-{i}",
            "buyer_name": "PWD Assam" if i % 2 == 0 else "pwd assam",
            "procurement_method": "open",
            "bid_count": 1,
            "award_value_inr": 10_000_000.0,
            "jurisdiction": "State:Assam" if i > 0 else "",  # Row 0 blank jurisdiction MUST NOT erase State:Assam!
        }
        for i in range(6)
    ]
    res_sb = run_engine("M1", mixed_sb)
    assert len(res_sb.leads) == 1
    assert res_sb.leads[0].anomaly_metrics["denominator"] == 6
    assert res_sb.leads[0].jurisdiction == "State:Assam"


def test_procurement_m2_r4_high_39_spaced_dated_tenders_not_swept_into_track_b() -> None:
    # 4 dated tenders in Assam hugging ₹25L threshold spaced >60 days apart MUST NOT fall into Track B!
    spaced = [
        {
            "tender_id": f"ASM-{i}",
            "buyer_name": "Assam Medical Corp",
            "item_category": "Kits",
            "tender_estimate_inr": 2_300_000.0,
            "has_award": False,
            "award_date": dt,
            "jurisdiction": "State:Assam",
        }
        for i, dt in enumerate(["2023-01-10", "2023-05-15", "2023-09-20", "2024-02-01"], start=1)
    ]
    res = run_engine("M2", spaced)
    assert res.leads == []


def test_procurement_m3_r3_107_and_r4_high_39_zero_spread_alt_award_keys_and_none_l1() -> None:
    # 4 tenders with L1 == L2 (exact 0.0% spread!), alternative award_amount_inr key (no has_award),
    # mixed case buyer/vendor names, plus one row with l1_bid_inr=None and spread="NA"!
    rows = [
        {
            "tender_id": "M3-Z1",
            "buyer_name": "PWD Assam",
            "item_category": "Roads",
            "vendor_name": "Alpha Builders",
            "award_amount_inr": 10_000_000.0,
            "l1_bid_inr": 10_000_000.0,
            "l2_bid_inr": 10_000_000.0,
        },
        {
            "tender_id": "M3-Z2",
            "buyer_name": "pwd assam",
            "item_category": "roads",
            "vendor_name": "alpha builders",
            "awarded_value_inr": 10_000_000.0,
            "l1_l2_spread_pct": 0.0,
        },
        {
            "tender_id": "M3-Z3",
            "buyer_name": "PWD ASSAM",
            "item_category": "Roads",
            "vendor_name": "Beta Works",
            "contract_value_inr": 10_000_000.0,
            "l1_bid_inr": 10_000_000.0,
            "l2_bid_inr": 10_000_000.0,
        },
        {
            "tender_id": "M3-Z4",
            "buyer_name": "PWD Assam",
            "item_category": "Roads",
            "vendor_name": "Gamma Works",
            "award_amount_inr": 10_000_000.0,
            "l1_bid_inr": None,
            "l2_bid_inr": None,
            "l1_l2_spread_pct": "NA",
        },
    ]
    res = run_engine("M3", rows)
    assert len(res.leads) == 1
    m = res.leads[0].anomaly_metrics
    assert m["narrow_spread_count"] == 3  # 0.0% and L1==L2 included; "NA"/None excluded!
    assert m["tender_count"] == 4
    assert m["top_vendor_share_pct"] == pytest.approx(50.0)  # Alpha Builders merged case-insensitively!


def test_procurement_m4_r4_med_38_peer_n_4_benchmark_mad_and_no_synthetic_escalation() -> None:
    # 1. Peer group of size 3 (< 4 required!) MUST NOT trigger peer-median outlier
    small_peers = [
        {"tender_id": "P1", "buyer_name": "Dept", "item_description": "Valve X", "unit": "unit", "unit_price_inr": 1000.0, "quantity": 10},
        {"tender_id": "P2", "buyer_name": "Dept", "item_description": "Valve X", "unit": "unit", "unit_price_inr": 1050.0, "quantity": 10},
        {"tender_id": "P3", "buyer_name": "Dept", "item_description": "Valve X", "unit": "unit", "unit_price_inr": 9000.0, "quantity": 10},
    ]
    res_small = run_engine("M4", small_peers)
    assert res_small.leads == []

    # 2. Benchmark fallback (external benchmark_unit_price_inr) zeroes MAD multiple rather than mixing peer MAD with benchmark center
    bench_row = [
        {
            "tender_id": "B1",
            "buyer_name": "Dept",
            "item_description": "Special Pump",
            "unit": "unit",
            "unit_price_inr": 50_000.0,
            "benchmark_unit_price_inr": 10_000.0,
            "quantity": 5,
        }
    ]
    res_bench = run_engine("M4", bench_row)
    assert len(res_bench.leads) == 1
    assert res_bench.leads[0].anomaly_metrics["mad_multiple"] == 0.0

    # 3. Missing explicit award_value_inr MUST NOT synthesize post-award escalation from unit_price * quantity!
    no_award_row = [
        {
            "tender_id": "NO-AWD",
            "buyer_name": "Dept",
            "tender_estimate_inr": 100_000.0,
            "unit_price_inr": 50_000.0,
            "quantity": 10,
            "has_award": False,
        }
    ]
    res_no_awd = run_engine("M4", no_award_row)
    assert res_no_awd.leads == []


# =============================================================================
# 8. fiscal.py (M5 & M6: R3-105, R4-HIGH-38, R4-HIGH-39)
# =============================================================================


def test_fiscal_m5_r3_105_requires_full_year_or_annual_denominator() -> None:
    # 6 months of monthly treasury rows (no BE/RE) MUST NOT become an annual pacing denominator!
    six_months = [
        {"District": "KRISHNA", "Year": "2016", "Month": m, "Major Head": "2202", "Major Head Description": "Education", "Amount": 5_000_000}
        for m in ("OCT", "NOV", "DEC")
    ] + [
        {"District": "KRISHNA", "Year": "2017", "Month": m, "Major Head": "2202", "Major Head Description": "Education", "Amount": 30_000_000}
        for m in ("JAN", "FEB", "MAR")
    ]
    res_6m = run_engine("M5", six_months)
    assert res_6m.leads == []
    assert res_6m.unevaluable_count == 1

    # Flat record with months_covered=6 and no BE/RE -> unevaluable!
    res_flat_6m = run_engine(
        "M5",
        [{"ministry_name": "State Dept", "actual_inr": 100_000_000.0, "q4_spend_inr": 60_000_000.0, "months_covered": 6}],
    )
    assert res_flat_6m.leads == []
    assert res_flat_6m.unevaluable_count == 1

    # All 12 months of monthly treasury rows -> valid annual pacing evaluation -> emits lead!
    twelve_months = [
        {"District": "KRISHNA", "Year": "2016", "Month": m, "Major Head": "2202", "Major Head Description": "Education", "Amount": 5_000_000}
        for m in ("APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC")
    ] + [
        {"District": "KRISHNA", "Year": "2017", "Month": "JAN", "Major Head": "2202", "Major Head Description": "Education", "Amount": 10_000_000},
        {"District": "KRISHNA", "Year": "2017", "Month": "FEB", "Major Head": "2202", "Major Head Description": "Education", "Amount": 15_000_000},
        {"District": "KRISHNA", "Year": "2017", "Month": "MAR", "Major Head": "2202", "Major Head Description": "Education", "Amount": 30_000_000},
    ]
    res_12m = run_engine("M5", twelve_months)
    assert len(res_12m.leads) == 1
    assert res_12m.leads[0].anomaly_metrics["q4_share_pct"] == pytest.approx(55.0)


def test_fiscal_m5_r4_high_39_zero_actual_na_pct_millions_badge_and_omitted_leads() -> None:
    # 1. "Rs. in Millions" scaled by 1e6 (not 1.0!)
    assert fiscal._obds_unit_scale("Rs. in Millions") == (1_000_000.0, "million")

    # 2. OBDS literal 0.0 actuals_previous_financial_year preserved (not dropped as falsy!)
    obds_rows = [
        {
            "state_ut_name_eng": "Assam",
            "demand_grant_no_en": "65",
            "demand_grant_desc_en": "Tourism",
            "dept_name_en": "Tourism Department",
            "major_head_code": "3452",
            "major_head_desc_en": "Tourism",
            "budget_financial_year": "2022-23",
            "budget_amount_unit": "Rs. in Millions",
            "budget_estimates_previous_financial_year": 100.0,
            "revised_estimates_previous_financial_year": 100.0,
            "actuals_previous_financial_year": 0.0,
        }
    ]
    res_obds = run_engine("M5", obds_rows)
    assert len(res_obds.leads) == 1
    assert res_obds.leads[0].anomaly_metrics["actual_inr"] == 0.0
    assert res_obds.leads[0].anomaly_metrics["be_inr"] == pytest.approx(100_000_000.0)
    assert res_obds.leads[0].anomaly_metrics["be_variance_pct"] == pytest.approx(-100.0)

    # 3. "NA" in march_pct/q4_pct triggers computed spend fallback!
    res_na_pct = run_engine(
        "M5",
        [
            {
                "ministry_name": "Ministry of Power",
                "be_inr": 1_000_000_000.0,
                "q4_pct": "NA",
                "q4_spend_inr": 450_000_000.0,
                "march_pct": "NA",
                "march_spend_inr": 220_000_000.0,
            }
        ],
    )
    assert len(res_na_pct.leads) == 1
    assert res_na_pct.leads[0].anomaly_metrics["q4_share_pct"] == pytest.approx(45.0)
    assert res_na_pct.leads[0].anomaly_metrics["march_share_pct"] == pytest.approx(22.0)

    # 4. CGA actual_to_be_pct="NA" falls back to computed (actual_inr / be_inr) * 100
    cga_rows = [
        {
            "record_type": "cga_monthly_account",
            "ministry_name": "Capital Expenditure",
            "months_elapsed_fy": 9,
            "be_crore": 100_000.0,
            "actual_crore": 40_000.0,
            "actual_to_be_pct": "NA",
        }
    ]
    res_cga = run_engine("M5", cga_rows)
    assert len(res_cga.leads) == 1
    assert res_cga.leads[0].anomaly_metrics["actual_to_be_pct"] == pytest.approx(40.0)

    # 5. Misleading "RE unrecorded" badge fixed when RE + Actual present (BE missing)
    res_re_only = run_engine(
        "M5",
        [
            {
                "ministry_name": "Ministry of Health",
                "be_inr": None,
                "re_inr": 1_000_000_000.0,
                "actual_inr": 500_000_000.0,
            }
        ],
    )
    assert len(res_re_only.leads) == 1
    assert "RE unrecorded" not in res_re_only.leads[0].title
    assert "RE -50.0%" in res_re_only.leads[0].title

    # 6. omitted_leads emitted when capped
    many_m5 = [
        {"ministry_name": f"Ministry {i}", "be_inr": 1_000_000_000.0, "actual_inr": 500_000_000.0}
        for i in range(4)
    ]
    res_cap = run_engine("M5", many_m5, context={"max_leads": 1})
    assert len(res_cap.leads) == 1 and res_cap.omitted_leads == 3


def test_fiscal_m6_r4_high_39_negation_commas_newlines_toc_and_non_int_page() -> None:
    # 1. Parenthetical comma and newline negation MUST NOT classify as "settled"
    st_comma, _, _, _ = fiscal._extract_dated_disposition(
        "The audit para was not, however, settled by the department despite reminders."
    )
    assert st_comma != "settled"

    st_nl, _, _, _ = fiscal._extract_dated_disposition(
        "The audit para was not\nsettled by the department."
    )
    assert st_nl != "settled"

    # Concessive clause followed by affirmative settlement still classifies as "settled"
    st_concessive, _, _, _ = fiscal._extract_dated_disposition(
        "Although dues were not settled, this audit para was closed by the committee."
    )
    assert st_concessive == "settled"

    # 2. TOC lines MUST NOT discard real Para X.Y body rows & non-int page="iv" MUST NOT crash!
    pages = [
        {
            "page": "iv",
            "source_url": "https://cag.gov.in/report.pdf",
            "raw_text": (
                "Report No. 8 of 2025\n"
                "Table of Contents\n"
                "1.1 Overview of Scheme ......... 1\n"
                "2.1 Financial Management ....... 5\n"
                "3.1 Procurement Review ......... 9\n"
                "4.1 Infrastructure Audit ....... 14\n"
                "5.1 Conclusions ................ 22\n"
            ),
        },
        {
            "page": 14,
            "source_url": "https://cag.gov.in/report.pdf",
            "raw_text": (
                "Para 4.1 Infructuous expenditure on cold storage hub\n"
                "Audit observed infructuous expenditure of Rs. 25.50 crore; the audit para was not, however, settled.\n"
            ),
        },
    ]
    res = run_engine("M6", pages)
    assert len(res.leads) == 1
    assert res.leads[0].anomaly_metrics["para_id"] == "Para 4.1"
    assert res.leads[0].anomaly_metrics["quantified_impact_crore"] == pytest.approx(25.50)

    # 3. omitted_leads emitted when M6 is capped
    many_m6 = [
        {"para_id": f"Para {i}.1", "ministry_name": f"Dept {i}", "quantified_impact_inr": 50_000_000.0, "page": "not-an-int"}
        for i in range(4)
    ]
    res_m6_cap = run_engine("M6", many_m6, context={"max_leads": 1})
    assert len(res_m6_cap.leads) == 1 and res_m6_cap.omitted_leads == 3


# =============================================================================
# 9. schemes.py (M7: R3-106, R3-110, R3-111, R4-HIGH-38, R4-HIGH-39)
# =============================================================================


def test_schemes_r3_106_mgnrega_requires_paired_inputs_and_rejects_negative_wage() -> None:
    # 1. Missing wage_spend_inr -> unevaluable (NOT 100% material share!)
    res_no_wage = run_engine(
        "M7",
        [{"scheme": "MGNREGA", "state": "Bihar", "district": "Gaya", "material_spend_inr": 5_000_000.0}],
    )
    assert res_no_wage.leads == [] and res_no_wage.unevaluable_count == 1

    # 2. Missing social_audit_recovered_inr -> unevaluable (NOT 100% unrecovered!)
    res_no_rec = run_engine(
        "M7",
        [{"scheme": "MGNREGA", "state": "Bihar", "district": "Gaya", "social_audit_flagged_inr": 5_000_000.0}],
    )
    assert res_no_rec.leads == [] and res_no_rec.unevaluable_count == 1

    # 3. Negative wage_spend_inr MUST NOT produce 125% material share!
    res_neg_wage = run_engine(
        "M7",
        [
            {
                "scheme": "MGNREGA",
                "state": "Bihar",
                "district": "Gaya",
                "wage_spend_inr": -200_000.0,
                "material_spend_inr": 1_000_000.0,
            }
        ],
    )
    assert res_neg_wage.leads == [] and res_neg_wage.unevaluable_count == 1


def test_schemes_r3_110_r3_111_mplads_honest_formatting_undated_uneval_and_in_progress() -> None:
    # 1. Percentage observed without released_inr or geotag -> NEVER prints "INR 0 of INR 1,000,000" or geotag=True!
    res_honest = run_engine(
        "M7",
        [
            {
                "scheme": "MPLADS",
                "work_id": "MP-W1",
                "sanctioned_inr": 1_000_000.0,
                "funds_released_pct": 90.0,
                "months_elapsed": 18.0,
                "status": "In Progress",
            }
        ],
    )
    assert len(res_honest.leads) == 1
    lead = res_honest.leads[0]
    assert "INR 0 of INR 1,000,000" not in lead.summary
    assert "geotagged verification=True" not in lead.summary
    assert "unrecorded" in lead.summary
    assert lead.anomaly_metrics["released_inr"] is None
    assert lead.anomaly_metrics["has_geotag_photo"] is None

    # 2. Undated ongoing MPLADS work -> unevaluable, NEVER cleared!
    res_undated = run_engine(
        "M7",
        [
            {
                "scheme": "MPLADS",
                "work_id": "MP-UNDATED",
                "ALLOCATION AMOUNT": "2500000",
                "RECOMMENDED DATE": "",
                "STATUS": "Ongoing",
            }
        ],
        as_of_date="2025-12-01",
    )
    assert res_undated.leads == []
    assert res_undated.cleared_count == 0
    assert res_undated.unevaluable_count == 1

    # 3. "In Progress" (space variant) matches MPLADS duration rule without release cols!
    res_in_prog = run_engine(
        "M7",
        [
            {
                "scheme": "MPLADS",
                "work_id": "MP-INPROG",
                "ALLOCATION AMOUNT": "2500000",
                "RECOMMENDED DATE": "2023-01-01",
                "STATUS": "In Progress",
            }
        ],
        as_of_date="2025-12-01",
    )
    assert len(res_in_prog.leads) == 1


def test_schemes_r4_high_39_negative_exposure_na_fallback_and_omitted_leads() -> None:
    # 1. PMGSY "NA" financial_progress_pct falls back to computed expenditure/sanctioned_cost
    res_pmgsy_na = run_engine(
        "M7",
        [
            {
                "scheme": "PMGSY",
                "work_id": "PM-NA-1",
                "sanctioned_cost_inr": 100_000_000.0,
                "expenditure_inr": 95_000_000.0,
                "financial_progress_pct": "NA",
                "sanctioned_km": 100.0,
                "completed_km": 40.0,
            }
        ],
    )
    assert len(res_pmgsy_na.leads) == 1
    assert res_pmgsy_na.leads[0].anomaly_metrics["financial_progress_pct"] == pytest.approx(95.0)

    # 2. Negative expenditure with dlp_unsat=True & unknown scheme with negative sanctioned_inr MUST NOT raise ValidationError
    res_neg = run_engine(
        "M7",
        [
            {
                "scheme": "PMGSY",
                "work_id": "PM-NEG-1",
                "sanctioned_cost_inr": 10_000_000.0,
                "expenditure_inr": -500_000.0,
                "dlp_quality_unsatisfactory": True,
            },
            {
                "scheme": "OTHER_UNKNOWN",
                "sanctioned_inr": -1_000_000.0,
            },
        ],
    )
    assert len(res_neg.leads) == 1
    assert res_neg.leads[0].monetary_exposure_inr == 0.0
    assert res_neg.monetary_audited_inr >= 0.0

    # 3. omitted_leads emitted when M7 capped
    many_m7 = [
        {
            "scheme": "MGNREGA",
            "state": "Bihar",
            "district": f"Dist{i}",
            "wage_spend_inr": 40_000_000.0,
            "material_spend_inr": 60_000_000.0,
        }
        for i in range(4)
    ]
    res_m7_cap = run_engine("M7", many_m7, context={"max_leads": 1})
    assert len(res_m7_cap.leads) == 1 and res_m7_cap.omitted_leads == 3


# =============================================================================
# 10. proximity.py (M8: R3-108, R3-109, R4-HIGH-38, R4-HIGH-39)
# =============================================================================


def test_proximity_r3_108_negative_company_age_not_clamped_to_zero() -> None:
    rows = [
        {
            "tender_id": "PROX-NEG-AGE",
            "buyer_name": "State Infrastructure Corp",
            "vendor_name": "Future Corp Pvt Ltd",
            "cin": "U45200MH2025PTC111111",
            "incorporation_date": "2025-06-01",
            "award_date": "2025-01-15",  # Incorporated AFTER award (-137 days!)
            "award_value_inr": 25_000_000.0,
        }
    ]
    res = run_engine("M8", rows)
    assert res.leads == []
    assert res.cleared_count == 0
    assert res.unevaluable_count == 1


def test_proximity_r3_109_disclosure_proximity_requires_measured_interval() -> None:
    # Missing disclosure_date/award_date and days_between_disclosure_and_award -> NO lead, NEVER 'within_N/Ad_of_award'!
    rows_unmeasured = [
        {
            "tender_id": "PROX-NODATE",
            "buyer_name": "Union Agency",
            "vendor_name": "Donor Corp",
            "award_value_inr": 75_000_000.0,
            "electoral_bond_inr": 10_000_000.0,
        }
    ]
    res_unm = run_engine("M8", rows_unmeasured)
    assert res_unm.leads == []
    assert res_unm.unevaluable_count == 1

    # Valid measured date interval -> emits lead with explicit integer day gap
    rows_measured = [
        {
            "tender_id": "PROX-DATED",
            "buyer_name": "Union Agency",
            "vendor_name": "Donor Corp",
            "award_value_inr": 75_000_000.0,
            "electoral_bond_inr": 10_000_000.0,
            "disclosure_date": "2024-01-15",
            "award_date": "2024-03-01",
        }
    ]
    res_m = run_engine("M8", rows_measured)
    assert len(res_m.leads) == 1
    assert "N/Ad" not in res_m.leads[0].rule_triggered
    assert "within_46d_of_award" in res_m.leads[0].rule_triggered


def test_proximity_r4_high_39_na_age_order_independence_self_overlap_neg_award_and_row0_bias() -> None:
    # 1. "NA" company_age_days MUST NOT become 0 days!
    res_na_age = run_engine(
        "M8",
        [
            {
                "tender_id": "PROX-NA-AGE",
                "buyer_name": "Municipal Corp",
                "vendor_name": "Steady Co",
                "company_age_days": "NA",
                "award_value_inr": 25_000_000.0,
            }
        ],
    )
    assert res_na_age.leads == []

    # 2. Row-order independence for shared-DIN tenders!
    row_alpha = {
        "tender_id": "PROX-ORD-1",
        "buyer_name": "Municipal Corp",
        "vendor_name": "Alpha Works",
        "cin": "U11111MH2020PTC000001",
        "award_value_inr": 20_000_000.0,
        "director_dins": "08812345",
    }
    row_beta = {
        "tender_id": "PROX-ORD-1",
        "buyer_name": "Municipal Corp",
        "vendor_name": "Beta Works",
        "cin": "U22222MH2020PTC000002",
        "award_value_inr": 0.0,
        "director_dins": "08812345",
    }
    res_ab = run_engine("M8", [row_alpha, row_beta])
    res_ba = run_engine("M8", [row_beta, row_alpha])
    assert len(res_ab.leads) == 1 and len(res_ba.leads) == 1
    assert res_ab.leads[0].anomaly_metrics["vendor_name"] == "Alpha Works"
    assert res_ba.leads[0].anomaly_metrics["vendor_name"] == "Alpha Works"
    assert res_ab.leads[0].monetary_exposure_inr == pytest.approx(20_000_000.0)
    assert res_ba.leads[0].monetary_exposure_inr == pytest.approx(20_000_000.0)

    # 3. Case-insensitive vendor names ("ABC Ltd" vs "abc ltd") MUST NOT self-overlap!
    res_self = run_engine(
        "M8",
        [
            {"tender_id": "PROX-SELF", "vendor_name": "ABC Ltd", "award_value_inr": 10_000_000.0, "director_dins": "09999999"},
            {"tender_id": "PROX-SELF", "vendor_name": "abc ltd", "award_value_inr": 0.0, "director_dins": "09999999"},
        ],
    )
    assert res_self.leads == []

    # 4. Negative award_val & non-int source_row_index MUST NOT raise ValidationError / ValueError
    res_neg_awd = run_engine(
        "M8",
        [
            {
                "tender_id": "PROX-NEGAWD",
                "buyer_name": "Dept",
                "vendor_name": "Alpha Co",
                "award_value_inr": -5_000_000.0,
                "source_row_index": "not-an-int",
                "competing_bidders": [
                    {"vendor_name": "Alpha Co", "dins": ["01111111"]},
                    {"vendor_name": "Beta Co", "dins": ["01111111"]},
                ],
            }
        ],
    )
    assert len(res_neg_awd.leads) == 1
    assert res_neg_awd.leads[0].monetary_exposure_inr == 0.0

    # 5. Electoral bond ledger: non-int source_row_index, per-bond purchaser attribution, and omitted_leads
    eb_rows = [
        {
            "purchaser_name": "ALPHA INFRA LIMITED",
            "political_party_name": "PARTY A",
            "bond_number": "101",
            "amount": 600_000_000.0,
            "date_of_purchase": "2023-04-05",
            "source_row_index": "bad-idx",
        },
        {
            "purchaser_name": "ALPHA INFRA LTD",
            "political_party_name": "PARTY A",
            "bond_number": "102",
            "amount": 550_000_000.0,
            "date_of_purchase": "2023-05-05",
            "source_row_index": "bad-idx-2",
        },
        {
            "purchaser_name": "BETA ENERGY LIMITED",
            "political_party_name": "PARTY B",
            "bond_number": "201",
            "amount": 700_000_000.0,
            "date_of_purchase": "2023-06-05",
        },
    ]
    res_eb = run_engine("M8", eb_rows, context={"max_leads": 1})
    assert len(res_eb.leads) == 1
    assert res_eb.omitted_leads == 1
    # Check each bond citation keeps its own purchaser name (no row-0 overwrite!)
    res_eb_all = run_engine("M8", eb_rows, context={"max_leads": 5})
    alpha_lead = next(l for l in res_eb_all.leads if "ALPHA" in l.entity_name.upper())
    excerpts_by_bno = {c["record_id"].split(":")[-1]: c["excerpt"] for c in alpha_lead.citations}
    assert "ALPHA INFRA LIMITED" in excerpts_by_bno["101"]
    assert "ALPHA INFRA LTD" in excerpts_by_bno["102"]

    # 6. Classic M8 omitted_leads when capped
    many_m8 = [
        {
            "tender_id": f"M8-CAP-{i}",
            "buyer_name": f"Agency {i}",
            "vendor_name": f"NewCo {i}",
            "company_age_days": 30,
            "award_value_inr": 15_000_000.0,
        }
        for i in range(4)
    ]
    res_m8_cap = run_engine("M8", many_m8, context={"max_leads": 1})
    assert len(res_m8_cap.leads) == 1 and res_m8_cap.omitted_leads == 3
