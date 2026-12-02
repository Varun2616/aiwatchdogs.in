"""Deterministic Indian welfare & infrastructure scheme verification engine (M7: PMGSY, MPLADS, MGNREGA)."""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any

from aiwatchdogs.core.models import AuditLeadCandidate

_INR_CRORE = 10_000_000.0
_INR_LAKH = 100_000.0

_NEUTRAL_REPLACE_RE = re.compile(
    r"\b(?:scam(?:s|med|mer|mers)?|corrupt(?:ed|ing|ly|ion)?|brib(?:e|es|ed|ing|ery)|"
    r"fraud(?:s|ulent|ulently|ster|sters)?|kickback(?:s)?|guilty|stolen|rigged|"
    r"crook(?:s|ed)?|loot(?:s|ed|ing|er|ers)?|embezzl(?:e|es|ed|ing|ement))\b",
    re.IGNORECASE,
)


def _neutralize_text(text: str) -> str:
    return _NEUTRAL_REPLACE_RE.sub("compliance-review", text)


def _to_float(value: Any, default: float = 0.0) -> float:
    val = _to_float_opt(value)
    return val if val is not None else default


def _to_float_opt(value: Any) -> float | None:
    import math
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        parsed = float(value)
        return parsed if math.isfinite(parsed) else None
    text = str(value).strip().replace(",", "").replace("₹", "").replace("INR", "").strip()
    if not text or text.lower() in {"--", "-", "na", "n/a", "null", "none"}:
        return None
    try:
        parsed = float(text)
    except ValueError:
        return None
    return parsed if math.isfinite(parsed) else None


def _first_num_opt(rec: dict[str, Any], *keys: str) -> float | None:
    for key in keys:
        val = _to_float_opt(rec.get(key))
        if val is not None:
            return val
    return None


def _first_num(rec: dict[str, Any], *keys: str, default: float = 0.0) -> float:
    val = _first_num_opt(rec, *keys)
    return val if val is not None else default


def _safe_int(value: Any, default: int = 0) -> int:
    import math
    val = _to_float(value, float(default))
    if not math.isfinite(val):
        return default
    try:
        return int(round(val))
    except OverflowError:
        return default


def _to_bool(value: Any, default: bool = True) -> bool:
    opt = _to_bool_opt(value)
    return opt if opt is not None else default


def _to_bool_opt(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text or text in {"na", "n/a", "null", "none", "unrecorded", "unknown", "--", "-"}:
        return None
    if text in {"1", "true", "yes", "y"}:
        return True
    if text in {"0", "false", "no", "n"}:
        return False
    return None


def _norm_str(value: Any, fallback: str = "") -> str:
    text = str(value).strip() if value is not None else ""
    return text if text else fallback


def _fmt_jurisdiction(val: Any, fallback: str = "Union of India") -> str:
    text = _norm_str(val)
    if not text:
        return fallback
    if text.startswith(("State:", "UT:", "Union")):
        return text
    return f"State:{text.title()}"


def _parse_date(value: Any) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    raw = str(value).strip().split("T", 1)[0]
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d-%b-%Y", "%d/%b/%Y"):
        try:
            return datetime.strptime(raw, fmt).date()
        except ValueError:
            continue
    return None


def _detect_scheme(rec: dict[str, Any]) -> str:
    explicit = _norm_str(rec.get("scheme") or rec.get("scheme_type")).upper()
    if explicit in {"PMGSY", "MPLADS", "MGNREGA"}:
        return explicit
    if any(
        k in rec and str(rec.get(k) or "").strip()
        for k in (
            "sanctioned_km",
            "completed_km",
            "dpr_cost_inr",
            "COST_OF_WORKS_SANCTIONED",
            "EXPENDITURE_OCCURED",
            "PMGSY_SCHEME",
            "LENGTH_OF_ROAD_WORK_SANCTIONED",
        )
    ):
        return "PMGSY"
    if any(
        k in rec and str(rec.get(k) or "").strip()
        for k in (
            "wage_spend_inr",
            "material_spend_inr",
            "social_audit_flagged_inr",
            "Wages(Rs. In Lakhs)",
            "Material and skilled Wages(Rs. In Lakhs)",
            "Total Exp(Rs. in Lakhs.)",
        )
    ):
        return "MGNREGA"
    if any(
        k in rec and str(rec.get(k) or "").strip()
        for k in (
            "months_elapsed",
            "has_geotag_photo",
            "constituency",
            "CONSTITUENCY",
            "ALLOCATION AMOUNT",
            "RECOMMENDED DATE",
            "IDA",
        )
    ):
        return "MPLADS"
    return "UNKNOWN"


def _eval_pmgsy(idx: int, rec: dict[str, Any]) -> tuple[AuditLeadCandidate | None, float, bool]:
    """Evaluate a PMGSY record preserving missing physical progress (None, never 0) and identifier provenance."""
    used_ommas_crore = False
    if _to_float_opt(rec.get("sanctioned_cost_inr")) is not None or _to_float_opt(rec.get("sanctioned_inr")) is not None:
        sanctioned_cost = _first_num(rec, "sanctioned_cost_inr", "sanctioned_inr")
    else:
        sanctioned_cost = _to_float(rec.get("COST_OF_WORKS_SANCTIONED", 0)) * _INR_CRORE
        used_ommas_crore = rec.get("COST_OF_WORKS_SANCTIONED") not in (None, "")

    if _to_float_opt(rec.get("expenditure_inr")) is not None or _to_float_opt(rec.get("released_inr")) is not None:
        expenditure = _first_num(rec, "expenditure_inr", "released_inr")
    else:
        expenditure = _to_float(rec.get("EXPENDITURE_OCCURED", 0)) * _INR_CRORE
        if rec.get("EXPENDITURE_OCCURED") not in (None, ""):
            used_ommas_crore = True

    dpr_cost = _first_num(rec, "dpr_cost_inr", default=sanctioned_cost)
    awarded_cost = _first_num(rec, "awarded_cost_inr", default=sanctioned_cost)

    sanctioned_km = _first_num_opt(rec, "sanctioned_km", "LENGTH_OF_ROAD_WORK_SANCTIONED")
    # Strictly preserve missing completed_km as None — NEVER default missing physical progress to 0!
    completed_km = _first_num_opt(rec, "completed_km", "LENGTH_OF_ROAD_WORK_COMPLETED")
    delay_months = _to_float(rec.get("delay_months", 0))
    dlp_unsat = _to_bool(rec.get("dlp_quality_unsatisfactory"), False)

    audited = max(sanctioned_cost, expenditure, dpr_cost, 0.0)

    explicit_fin_pct = _to_float_opt(rec.get("financial_progress_pct"))
    if explicit_fin_pct is not None:
        fin_pct: float | None = explicit_fin_pct
    elif sanctioned_cost > 0 and expenditure >= 0:
        fin_pct = (expenditure / sanctioned_cost) * 100.0
    else:
        fin_pct = None
    explicit_phys_pct = _to_float_opt(rec.get("physical_progress_pct"))
    if explicit_phys_pct is not None:
        phys_pct: float | None = explicit_phys_pct
    elif sanctioned_km is not None and sanctioned_km > 0 and completed_km is not None and completed_km >= 0:
        phys_pct = (completed_km / sanctioned_km) * 100.0
    else:
        phys_pct = None

    physical_progress_observed = phys_pct is not None
    low_bid_discount_pct = ((dpr_cost - awarded_cost) / dpr_cost * 100.0) if (dpr_cost > 0 and awarded_cost > 0) else 0.0

    triggers: list[str] = []
    if fin_pct is not None and phys_pct is not None and fin_pct >= 90.0 and phys_pct < 70.0:
        triggers.append(
            f"financial_expenditure_vs_sanctioned={fin_pct:.1f}% (>=90%) vs completed_road_km_vs_sanctioned={phys_pct:.1f}% (<70%)"
        )
    if low_bid_discount_pct > 25.0 and delay_months >= 6:
        triggers.append(f"low_bid={low_bid_discount_pct:.1f}%_below_DPR_with_{delay_months:.0f}m_delay")
    if dlp_unsat:
        triggers.append("NQM/SQM_DLP_quality_unsatisfactory")

    if not triggers:
        # Missing physical progress with sanctioned road length is unevaluable, not cleared!
        unevaluable = (not physical_progress_observed) and (sanctioned_km is not None and sanctioned_km > 0)
        return None, audited, unevaluable

    state_raw = _norm_str(rec.get("STATE_NAME") or rec.get("state"))
    district_raw = _norm_str(rec.get("DISTRICT_NAME") or rec.get("district"))
    pmgsy_phase = _norm_str(rec.get("PMGSY_SCHEME"), "PMGSY")

    explicit_id = _norm_str(rec.get("work_id") or rec.get("package_id"))
    is_fallback_identifier = not bool(explicit_id)
    if explicit_id:
        work_id = explicit_id
        identifier_source = "explicit_source_id"
        aggregate_level = "package_work"
    elif district_raw:
        work_id = f"{pmgsy_phase}-{district_raw.replace(' ', '_')}"
        identifier_source = "synthetic_fallback_phase_district"
        aggregate_level = "district_phase_aggregate"
    else:
        work_id = f"PMGSY-{idx + 1}"
        identifier_source = "synthetic_fallback_row_index"
        aggregate_level = "district_phase_aggregate"

    financial_unit = "INR (converted from OMMAS INR Crore)" if used_ommas_crore else "INR"
    physical_unit = "kilometres (km)"

    default_entity = (
        f"SRRDA {district_raw.title()} ({pmgsy_phase}, {state_raw.title()})"
        if district_raw and state_raw
        else "State Rural Roads Development Agency"
    )
    entity = _neutralize_text(_norm_str(rec.get("entity_name") or rec.get("implementing_agency"), default_entity))
    jurisdiction = _fmt_jurisdiction(rec.get("jurisdiction") or state_raw)
    fiscal_year = _norm_str(rec.get("fiscal_year"), "Cumulative OMMAS")

    gap_fraction = (
        max(0.0, min(1.0, (fin_pct - phys_pct) / 100.0))
        if (fin_pct is not None and phys_pct is not None)
        else 0.0
    )
    exposure = max(0.0, expenditure * gap_fraction, expenditure * 0.25 if dlp_unsat else 0.0)
    severity = "critical" if (fin_pct is not None and phys_pct is not None and fin_pct >= 95.0 and phys_pct < 50.0) else (
        "high" if len(triggers) >= 2 or exposure >= 10_000_000 else "medium"
    )

    row_num = _safe_int(rec.get("source_row_index"), idx + 1) or (idx + 1)
    safe_work_id = _neutralize_text(work_id)
    scope_desc = (
        f"district-phase aggregate (synthetic fallback ID '{safe_work_id}' built from phase+district)"
        if is_fallback_identifier
        else f"road work package '{safe_work_id}'"
    )
    phys_clause = (
        f"{phys_pct:.1f}% physical road length completed ({completed_km:.2f} km of {sanctioned_km:.2f} km)"
        if (phys_pct is not None and completed_km is not None and sanctioned_km is not None)
        else (
            f"{phys_pct:.1f}% physical progress reported"
            if phys_pct is not None
            else "physical completion unrecorded in source row"
        )
    )
    fin_clause = (
        f"{fin_pct:.1f}% cumulative expenditure vs sanctioned cost "
        f"(INR {expenditure:,.0f} of INR {sanctioned_cost:,.0f}; unit: {financial_unit})"
        if fin_pct is not None
        else f"cumulative expenditure INR {expenditure:,.0f} (sanctioned cost unrecorded)"
    )

    return (
        AuditLeadCandidate(
            title=(
                f"PMGSY Physical-Financial Gap Lead ({fin_pct:.0f}% Expended vs {phys_pct:.0f}% Road km) — {safe_work_id}"
                if (fin_pct is not None and phys_pct is not None)
                else f"PMGSY Scheme Verification Lead — {safe_work_id}"
            ),
            summary=(
                f"Public record anomaly on PMGSY {scope_desc} under {entity} ({jurisdiction}, {fiscal_year}): "
                f"OMMAS aggregate shows {fin_clause} against {phys_clause} (unit: {physical_unit}). "
                f"Dated package-level sanction, bridge/cross-drainage, and measurement records are required "
                f"before inferring loss or contractor performance. Indicators: {'; '.join(triggers)}."
            ),
            methodology_code="M7",
            entity_name=entity,
            jurisdiction=jurisdiction,
            fiscal_year=fiscal_year,
            fiscal_year_start=fiscal_year,
            fiscal_year_end=fiscal_year,
            source_locator=f"row={row_num}",
            amount_type="cumulative_scheme_expenditure_vs_sanctioned_cost",
            monetary_exposure_inr=round(exposure, 2),
            severity=severity,
            anomaly_metrics={
                "scheme": "PMGSY",
                "work_id": work_id,
                "aggregate_level": aggregate_level,
                "is_fallback_identifier": is_fallback_identifier,
                "identifier_source": identifier_source,
                "financial_unit": financial_unit,
                "physical_unit": physical_unit,
                "sanctioned_cost_inr": round(sanctioned_cost, 2),
                "expenditure_inr": round(expenditure, 2),
                "financial_progress_pct": round(fin_pct, 2) if fin_pct is not None else None,
                "sanctioned_km": sanctioned_km,
                "completed_km": completed_km,
                "physical_progress_pct": round(phys_pct, 2) if phys_pct is not None else None,
                "physical_progress_observed": physical_progress_observed,
                "low_bid_discount_pct": round(low_bid_discount_pct, 2),
                "delay_months": delay_months,
                "dlp_quality_unsatisfactory": dlp_unsat,
                "amount_type": "cumulative_scheme_expenditure_vs_sanctioned_cost",
            },
            rule_triggered="PMGSY OMMAS Progress & Quality Rules (" + "; ".join(triggers) + ")",
            citations=[
                {
                    "record_id": work_id,
                    "work_id": work_id,
                    "row_id": row_num,
                    "source_url": _norm_str(rec.get("source_url"), "https://ommas.nic.in"),
                    "excerpt": (
                        f"PMGSY {work_id} ({aggregate_level}, {entity}): "
                        f"fin={f'{fin_pct:.1f}%' if fin_pct is not None else 'N/A'}, "
                        f"phys={f'{phys_pct:.1f}%' if phys_pct is not None else 'unrecorded'} "
                        f"({completed_km if completed_km is not None else 'N/A'}/{sanctioned_km if sanctioned_km is not None else 'N/A'} km)"
                    ),
                }
            ],
            benign_explanations=[
                "Physical completion data on OMMAS can lag behind actual site progress while final Measurement Book entries await online verification.",
                "Upfront cross-drainage structures, bridges, revised sanctions, or hill-cutting sub-works can legitimately absorb a high share of district-phase outlay before final road surfacing km are logged.",
                "Forest clearance, utility shifting, or monsoon damage can pause final road surfacing despite earlier material procurement disbursements.",
            ],
            suggested_authority=entity,
        ),
        audited,
        False,
    )


def _eval_mplads(
    idx: int,
    rec: dict[str, Any],
    as_of_override: date | None = None,
) -> tuple[AuditLeadCandidate | None, float, bool]:
    """Evaluate an MPLADS work deterministically — NEVER calls date.today()."""
    sanctioned_opt = _first_num_opt(rec, "sanctioned_inr", "sanctioned_cost_inr", "ALLOCATION AMOUNT")
    released_opt = _first_num_opt(rec, "released_inr", "expenditure_inr")
    explicit_rel_pct = _to_float_opt(rec.get("funds_released_pct"))

    sanctioned = sanctioned_opt if sanctioned_opt is not None else 0.0
    released = released_opt if released_opt is not None else 0.0
    has_release_col = (released_opt is not None) or (explicit_rel_pct is not None)
    audited = max(sanctioned, released, 0.0)

    released_pct: float | None
    if explicit_rel_pct is not None:
        released_pct = explicit_rel_pct
    elif released_opt is not None and sanctioned_opt is not None and sanctioned_opt > 0 and released_opt >= 0:
        released_pct = (released_opt / sanctioned_opt) * 100.0
    else:
        released_pct = None

    status_raw = _norm_str(rec.get("work_status") or rec.get("status") or rec.get("STATUS"), "in_progress").lower()
    status_norm = re.sub(r"[\s\-]+", "_", status_raw).strip("_")
    geotag_opt = _to_bool_opt(rec.get("has_geotag_photo"))
    has_geotag_col = geotag_opt is not None

    if status_norm in {"unsanctioned", "rejected", "cancelled", "canceled", ""}:
        return None, audited, False

    is_completed_status = status_norm in {"completed", "complete", "finished"}
    is_ongoing_status = status_norm in {"ongoing", "sanctioned", "in_progress", "under_execution", "work_in_progress"}

    explicit_elapsed = _to_float_opt(rec.get("months_elapsed"))
    s_dt = _parse_date(rec.get("sanction_date") or rec.get("RECOMMENDED DATE"))
    effective_as_of = as_of_override or _parse_date(rec.get("as_of_date")) or _parse_date(rec.get("snapshot_date"))

    # Strictly deterministic: NEVER fall back to date.today()!
    months_elapsed: float | None
    if explicit_elapsed is not None and explicit_elapsed >= 0:
        months_elapsed = explicit_elapsed
    elif s_dt is not None and effective_as_of is not None and effective_as_of >= s_dt:
        months_elapsed = (effective_as_of - s_dt).days / 30.44
    else:
        months_elapsed = None

    triggers: list[str] = []
    if has_release_col:
        if (
            not is_completed_status
            and months_elapsed is not None
            and months_elapsed > 12.0
            and released_pct is not None
            and released_pct >= 80.0
        ):
            triggers.append(
                f"incomplete_after_{months_elapsed:.1f}m (>12m)_with_{released_pct:.1f}%_released (>=80%)"
            )
        if geotag_opt is False and released_pct is not None and released_pct >= 80.0:
            triggers.append(f"missing_geotag_photo_with_{released_pct:.1f}%_released")
    else:
        if is_ongoing_status and months_elapsed is not None and months_elapsed > 12.0 and sanctioned > 0:
            triggers.append(
                f"status={status_raw}_exceeding_12m_guideline ({months_elapsed:.1f}m since recommendation as of {effective_as_of.isoformat() if effective_as_of else 'recorded'})"
            )

    if not triggers:
        # Undated or missing-as_of_date ongoing/incomplete works are unevaluable for duration rules, NEVER cleared!
        unevaluable = (
            months_elapsed is None
            and (is_ongoing_status or (has_release_col and not is_completed_status))
        )
        return None, audited, unevaluable

    work_text = _norm_str(rec.get("WORK"))
    extracted_wid = work_text.split(" - ", 1)[0].strip() if " - " in work_text and not work_text.startswith("NA") else ""
    explicit_wid = _norm_str(rec.get("work_id") or extracted_wid)
    work_id = explicit_wid or f"MPLADS-{idx + 1}"
    constituency = _norm_str(rec.get("CONSTITUENCY") or rec.get("constituency"))
    ida = _norm_str(rec.get("IDA"))
    entity = _neutralize_text(
        _norm_str(
            rec.get("entity_name")
            or rec.get("implementing_agency")
            or rec.get("district_authority")
            or ida
            or (f"MPLADS Nodal Authority — {constituency.title()}" if constituency else ""),
            "District MPLADS Nodal Authority",
        )
    )
    jurisdiction = _fmt_jurisdiction(rec.get("jurisdiction") or rec.get("state") or rec.get("STATE"))
    fiscal_year = _norm_str(rec.get("fiscal_year"), "MPLADS Registry")
    exposure = max(
        0.0,
        released_opt if (released_opt is not None and released_opt > 0) else (sanctioned_opt if sanctioned_opt is not None else 0.0),
    )

    severity = "high" if (len(triggers) >= 2 or (months_elapsed or 0.0) >= 24.0 or exposure >= 5_000_000.0) else "medium"
    as_of_iso = effective_as_of.isoformat() if effective_as_of else None
    elapsed_str = f"{months_elapsed:.1f} months" if months_elapsed is not None else "elapsed duration unrecorded"
    geotag_str = (
        f"geotagged verification={geotag_opt}"
        if has_geotag_col
        else "geotagged verification status unrecorded"
    )

    if has_release_col:
        if released_pct is not None and released_opt is not None and sanctioned_opt is not None:
            funds_clause = (
                f"{released_pct:.1f}% of sanctioned funds (INR {released_opt:,.0f} of INR {sanctioned_opt:,.0f}) "
                f"have been released"
            )
        elif released_pct is not None and sanctioned_opt is not None:
            funds_clause = (
                f"{released_pct:.1f}% of sanctioned funds (sanctioned INR {sanctioned_opt:,.0f}; "
                f"released amount unrecorded) have been released"
            )
        elif released_pct is not None:
            funds_clause = (
                f"{released_pct:.1f}% of sanctioned funds (sanctioned and released amounts unrecorded) "
                f"have been released"
            )
        elif released_opt is not None:
            funds_clause = (
                f"INR {released_opt:,.0f} has been released (sanctioned amount and release share unrecorded)"
            )
        else:
            funds_clause = "release figures partially unrecorded"
        detail_clause = (
            f"{funds_clause}; status is '{status_raw}' ({elapsed_str}, as_of_date={as_of_iso or 'unrecorded'}) "
            f"with {geotag_str}."
        )
    else:
        detail_clause = (
            f"allocated outlay INR {sanctioned:,.0f} remains in '{status_raw}' status after "
            f"{elapsed_str} since recommendation (as_of_date={as_of_iso or 'unrecorded'}; "
            f"portal extract omits disbursement/geotag fields)."
        )

    row_num = _safe_int(rec.get("source_row_index"), idx + 1) or (idx + 1)
    allocated_excerpt = f"INR {sanctioned_opt:,.0f}" if sanctioned_opt is not None else "unrecorded"

    return (
        AuditLeadCandidate(
            title=(
                f"MPLADS Asset Verification Lead: Delayed Work ({months_elapsed:.0f}m) — {work_id}"
                if months_elapsed is not None
                else f"MPLADS Asset Verification Lead — {work_id}"
            ),
            summary=(
                f"Public record anomaly on MPLADS work {work_id} under {entity} ({jurisdiction}, "
                f"{fiscal_year}): {detail_clause} Indicators: {'; '.join(triggers)}."
            ),
            methodology_code="M7",
            entity_name=entity,
            jurisdiction=jurisdiction,
            fiscal_year=fiscal_year,
            fiscal_year_start=fiscal_year,
            fiscal_year_end=fiscal_year,
            source_locator=f"row={row_num}",
            amount_type="scheme_allocated_or_released_outlay",
            monetary_exposure_inr=round(exposure, 2),
            severity=severity,
            anomaly_metrics={
                "scheme": "MPLADS",
                "work_id": work_id,
                "is_fallback_identifier": not bool(explicit_wid),
                "identifier_source": "explicit_source_id" if explicit_wid else "synthetic_fallback_row_index",
                "sanctioned_inr": round(sanctioned_opt, 2) if sanctioned_opt is not None else None,
                "released_inr": round(released_opt, 2) if released_opt is not None else None,
                "funds_released_pct": round(released_pct, 2) if released_pct is not None else None,
                "months_elapsed": round(months_elapsed, 1) if months_elapsed is not None else None,
                "as_of_date": as_of_iso,
                "work_status": status_raw,
                "has_geotag_photo": geotag_opt,
                "amount_type": "scheme_allocated_or_released_outlay",
            },
            rule_triggered="MPLADS e-SAKSHI Guidelines (>12m completion limit & asset verification: " + "; ".join(triggers) + ")",
            citations=[
                {
                    "record_id": work_id,
                    "work_id": work_id,
                    "row_id": row_num,
                    "source_url": _norm_str(rec.get("source_url"), "https://mplads.mospi.gov.in"),
                    "excerpt": (
                        f"MPLADS {work_id} ({entity}): status={status_raw}, "
                        f"elapsed={f'{months_elapsed:.1f}m' if months_elapsed is not None else 'N/A'} "
                        f"(as_of={as_of_iso or 'N/A'}), allocated={allocated_excerpt}"
                    ),
                }
            ],
            benign_explanations=[
                "Physical work may be substantially finished on the ground while the Implementing Agency awaits final inspection and e-SAKSHI portal status/photo update.",
                "Model Code of Conduct periods, municipal land/NOC clearances, or adverse weather can extend execution past the standard 12-month guideline.",
                "Allocated funds may remain parked in the District Nodal Account pending final Utilization Certificate verification or tendering completion.",
            ],
            suggested_authority=entity,
        ),
        audited,
        False,
    )


def _eval_mgnrega(idx: int, rec: dict[str, Any]) -> tuple[AuditLeadCandidate | None, float, bool]:
    used_lakh_unit = False
    wage_opt = _to_float_opt(rec.get("wage_spend_inr"))
    if wage_opt is None:
        w_lakh = _to_float_opt(rec.get("Wages(Rs. In Lakhs)"))
        if w_lakh is not None:
            wage_opt = w_lakh * _INR_LAKH
            used_lakh_unit = True

    material_opt = _to_float_opt(rec.get("material_spend_inr"))
    if material_opt is None:
        m_lakh = _to_float_opt(rec.get("Material and skilled Wages(Rs. In Lakhs)"))
        if m_lakh is not None:
            material_opt = m_lakh * _INR_LAKH
            used_lakh_unit = True

    total_exp_lakh_opt = _to_float_opt(rec.get("Total Exp(Rs. in Lakhs.)"))
    total_exp_lakh_inr = (total_exp_lakh_opt * _INR_LAKH) if total_exp_lakh_opt is not None else 0.0
    sa_flagged_opt = _to_float_opt(rec.get("social_audit_flagged_inr"))
    sa_recovered_opt = _to_float_opt(rec.get("social_audit_recovered_inr"))

    # Require BOTH inputs for each pair and reject negative spends/amounts (R3-106, R4-HIGH-39).
    wm_negative = (wage_opt is not None and wage_opt < 0) or (material_opt is not None and material_opt < 0)
    wm_partial = (wage_opt is not None) != (material_opt is not None)
    can_eval_ratio = (
        wage_opt is not None
        and material_opt is not None
        and not wm_negative
        and (wage_opt + material_opt) > 0
    )

    sa_negative = (sa_flagged_opt is not None and sa_flagged_opt < 0) or (
        sa_recovered_opt is not None and sa_recovered_opt < 0
    )
    sa_partial = (sa_flagged_opt is not None) != (sa_recovered_opt is not None)
    can_eval_sa = (
        sa_flagged_opt is not None
        and sa_recovered_opt is not None
        and not sa_negative
    )

    total_wm = (wage_opt + material_opt) if can_eval_ratio else 0.0
    audited = max(
        total_wm,
        total_exp_lakh_inr if total_exp_lakh_inr > 0 else 0.0,
        sa_flagged_opt if (sa_flagged_opt is not None and sa_flagged_opt > 0) else 0.0,
        max(wage_opt or 0.0, 0.0) + max(material_opt or 0.0, 0.0),
        0.0,
    )

    material_share_pct: float | None = (
        (material_opt / total_wm * 100.0) if (can_eval_ratio and material_opt is not None) else None
    )
    unrecovered: float | None = (
        max(0.0, sa_flagged_opt - sa_recovered_opt)
        if (can_eval_sa and sa_flagged_opt is not None and sa_recovered_opt is not None)
        else None
    )
    unrecovered_pct: float | None = (
        (unrecovered / sa_flagged_opt * 100.0)
        if (can_eval_sa and unrecovered is not None and sa_flagged_opt is not None and sa_flagged_opt > 0)
        else (0.0 if can_eval_sa else None)
    )

    triggers: list[str] = []
    has_ratio_breach = can_eval_ratio and material_share_pct is not None and material_share_pct > 40.0
    if has_ratio_breach and material_share_pct is not None:
        triggers.append(f"material_ratio={material_share_pct:.1f}% > 40% statutory ceiling (60:40 breach)")

    has_sa_breach = (
        can_eval_sa
        and sa_flagged_opt is not None
        and sa_flagged_opt > 0
        and unrecovered is not None
        and unrecovered_pct is not None
        and unrecovered >= 100_000.0
        and unrecovered_pct >= 50.0
    )
    if has_sa_breach and unrecovered is not None and unrecovered_pct is not None:
        triggers.append(
            f"unrecovered_R9.2_social_audit=INR {unrecovered:,.0f} ({unrecovered_pct:.1f}% pending)"
        )

    if not triggers:
        # Missing paired inputs or invalid negative spends must remain unevaluable, never cleared!
        unevaluable = (
            (not can_eval_ratio and not can_eval_sa)
            or wm_partial
            or wm_negative
            or sa_partial
            or sa_negative
        )
        return None, audited, unevaluable

    state_raw = _norm_str(rec.get("state_name") or rec.get("state"))
    district_raw = _norm_str(rec.get("district_name") or rec.get("district"))
    explicit_wid = _norm_str(rec.get("work_id") or rec.get("block_code"))
    default_wid = (
        f"MGNREGA-{state_raw[:3].upper()}-{district_raw.replace(' ', '_')}"
        if district_raw and state_raw
        else f"MGNREGA-{idx + 1}"
    )
    work_id = explicit_wid or default_wid
    default_entity = (
        f"{district_raw.title()} District MGNREGA ({state_raw.title()})"
        if district_raw and state_raw
        else "MGNREGA Programme Officer"
    )
    entity = _neutralize_text(
        _norm_str(rec.get("entity_name") or rec.get("gram_panchayat") or rec.get("block_name"), default_entity)
    )
    jurisdiction = _fmt_jurisdiction(rec.get("jurisdiction") or state_raw)
    fiscal_year = _norm_str(rec.get("fiscal_year"), "MGNREGA MIS")

    excess_material = (
        max(0.0, material_opt - 0.40 * total_wm)
        if (has_ratio_breach and material_opt is not None)
        else 0.0
    )
    sa_unrecovered_for_exposure = unrecovered if (has_sa_breach and unrecovered is not None) else 0.0
    exposure = max(0.0, excess_material + sa_unrecovered_for_exposure)
    severity = (
        "critical"
        if (
            (material_share_pct is not None and material_share_pct >= 55.0)
            or (unrecovered is not None and unrecovered >= 5_000_000.0)
            or exposure >= 100_000_000.0
        )
        else ("high" if len(triggers) >= 2 or exposure >= 10_000_000.0 else "medium")
    )
    row_num = _safe_int(rec.get("source_row_index"), idx + 1) or (idx + 1)

    if has_ratio_breach and has_sa_breach and material_share_pct is not None:
        lead_title = f"MGNREGA Compliance Lead: 60:40 Ratio ({material_share_pct:.1f}% Material) & R9.2 Social Audit — {entity}"
    elif has_ratio_breach and material_share_pct is not None:
        lead_title = f"MGNREGA Compliance Lead: 60:40 Ratio ({material_share_pct:.1f}% Material) — {entity}"
    else:
        lead_title = (
            f"MGNREGA Compliance Lead: R9.2 Social Audit Unrecovered Outlay "
            f"({unrecovered_pct if unrecovered_pct is not None else 0.0:.0f}% Pending) — {entity}"
        )

    ratio_clause = (
        f"material expenditure share is {material_share_pct:.1f}% "
        f"(wage INR {wage_opt:,.0f}, material INR {material_opt:,.0f}; excess above 40% ceiling INR {excess_material:,.0f})"
        if (can_eval_ratio and material_share_pct is not None and wage_opt is not None and material_opt is not None)
        else "wage/material expenditure ratio unrecorded"
    )
    sa_clause = (
        f"unrecovered R9.2 Social Audit flagged outlay stands at INR {unrecovered:,.0f} of INR {sa_flagged_opt:,.0f}"
        if (can_eval_sa and unrecovered is not None and sa_flagged_opt is not None)
        else "R9.2 Social Audit recovery status unrecorded"
    )
    excerpt_ratio = (
        f"material={material_share_pct:.1f}% (wage INR {wage_opt:,.0f}, mat INR {material_opt:,.0f})"
        if (can_eval_ratio and material_share_pct is not None and wage_opt is not None and material_opt is not None)
        else f"social_audit_unrecovered=INR {unrecovered:,.0f} of INR {sa_flagged_opt:,.0f}"
        if (can_eval_sa and unrecovered is not None and sa_flagged_opt is not None)
        else "MGNREGA indicators"
    )

    return (
        AuditLeadCandidate(
            title=lead_title,
            summary=(
                f"Public record anomaly in MGNREGA expenditure & social audit records for {entity} "
                f"({jurisdiction}, {fiscal_year}): {ratio_clause}; {sa_clause}. "
                f"Indicators: {'; '.join(triggers)}."
            ),
            methodology_code="M7",
            entity_name=entity,
            jurisdiction=jurisdiction,
            fiscal_year=fiscal_year,
            fiscal_year_start=fiscal_year,
            fiscal_year_end=fiscal_year,
            source_locator=f"row={row_num}",
            amount_type="scheme_wage_and_material_expenditure",
            monetary_exposure_inr=round(exposure, 2),
            severity=severity,
            anomaly_metrics={
                "scheme": "MGNREGA",
                "work_id": work_id,
                "aggregate_level": "block_or_gp" if explicit_wid else "district_aggregate",
                "is_fallback_identifier": not bool(explicit_wid),
                "identifier_source": "explicit_source_id" if explicit_wid else "synthetic_fallback_state_district",
                "financial_unit": "INR (converted from MIS Rs. In Lakhs)" if used_lakh_unit else "INR",
                "wage_spend_inr": round(wage_opt, 2) if (can_eval_ratio and wage_opt is not None) else None,
                "material_spend_inr": round(material_opt, 2) if (can_eval_ratio and material_opt is not None) else None,
                "material_share_pct": round(material_share_pct, 2) if material_share_pct is not None else None,
                "wage_share_pct": round(100.0 - material_share_pct, 2) if material_share_pct is not None else None,
                "excess_material_inr": round(excess_material, 2) if can_eval_ratio else None,
                "social_audit_flagged_inr": round(sa_flagged_opt, 2) if (can_eval_sa and sa_flagged_opt is not None) else None,
                "social_audit_recovered_inr": round(sa_recovered_opt, 2) if (can_eval_sa and sa_recovered_opt is not None) else None,
                "social_audit_unrecovered_inr": round(unrecovered, 2) if unrecovered is not None else None,
                "unrecovered_pct": round(unrecovered_pct, 2) if unrecovered_pct is not None else None,
                "amount_type": "scheme_wage_and_material_expenditure",
            },
            rule_triggered="MGNREGA Sec 22 / Schedule II (60:40 Ratio) & Sec 17 R9.2 Social Audit (" + "; ".join(triggers) + ")",
            citations=[
                {
                    "record_id": work_id,
                    "work_id": work_id,
                    "row_id": row_num,
                    "source_url": _norm_str(rec.get("source_url"), "https://nrega.nic.in"),
                    "excerpt": f"MGNREGA {entity}: {excerpt_ratio}",
                }
            ],
            benign_explanations=[
                "Under MGNREGA rules, the 60:40 wage-to-material ratio is formally reconciled at the District level across the full fiscal year rather than at a single interim snapshot.",
                "Spikes in recorded material share can occur when delayed central wage tranches are pending release while prior material bills are cleared.",
                "Social audit recovery proceedings or durable-asset convergence works may be actively undergoing reconciliation through departmental hearings.",
            ],
            suggested_authority=entity,
        ),
        audited,
        False,
    )


def run_m7_welfare_schemes(
    records: list[dict[str, Any]],
    context: dict[str, Any] | None = None,
) -> tuple[list[AuditLeadCandidate], int, float, str, dict[str, Any]]:
    """M7: Unified deterministic verification for PMGSY, MPLADS, and MGNREGA records."""
    ctx = context or {}
    as_of_override = _parse_date(ctx.get("as_of_date"))

    leads: list[AuditLeadCandidate] = []
    cleared_count = 0
    unevaluable_count = 0
    total_audited = 0.0

    for idx, rec in enumerate(records):
        scheme = _detect_scheme(rec)
        lead: AuditLeadCandidate | None = None
        audited = 0.0
        unevaluable = False
        if scheme == "PMGSY":
            lead, audited, unevaluable = _eval_pmgsy(idx, rec)
        elif scheme == "MPLADS":
            lead, audited, unevaluable = _eval_mplads(idx, rec, as_of_override=as_of_override)
        elif scheme == "MGNREGA":
            lead, audited, unevaluable = _eval_mgnrega(idx, rec)
        else:
            audited = max(0.0, _first_num(rec, "sanctioned_inr", "expenditure_inr", default=0.0))
            unevaluable = True

        total_audited += max(0.0, audited)
        if lead is not None:
            leads.append(lead)
        elif unevaluable:
            unevaluable_count += 1
        else:
            cleared_count += 1

    sorted_leads = sorted(
        leads,
        key=lambda item: (-float(item.monetary_exposure_inr), item.entity_name, item.title),
    )
    total_detected = len(sorted_leads)
    max_leads = int(ctx.get("max_leads", 5))
    top_leads = sorted_leads[:max_leads] if (max_leads > 0 and total_detected > max_leads) else sorted_leads
    omitted_leads = max(0, total_detected - len(top_leads))

    lead_note = (
        f"top {len(top_leads)} of {total_detected} verification lead(s)"
        if total_detected > len(top_leads)
        else f"{len(top_leads)} verification lead(s)"
    )
    summary_text = (
        f"M7 scanned {len(records)} PMGSY/MPLADS/MGNREGA scheme records "
        f"(INR {total_audited:,.0f} audited): {lead_note}, {cleared_count} cleared record(s), "
        f"{unevaluable_count} unevaluable record(s)."
    )
    return (
        top_leads,
        cleared_count,
        round(total_audited, 2),
        summary_text,
        {
            "unevaluable_count": unevaluable_count,
            "omitted_leads": omitted_leads,
            "as_of_date": as_of_override.isoformat() if as_of_override else None,
            "amount_type": "scheme_outlay_and_expenditure",
        },
    )
