//! Deterministic Indian welfare & infrastructure scheme verification engine (M7: PMGSY, MPLADS, MGNREGA).
//!
//! - **PMGSY**: Financial vs road-km physical progress verification, preserving missing physical progress as `None`
//!   and marking aggregate/fallback identifiers explicitly.
//! - **MPLADS**: Deterministic works duration check using explicit `as_of_date` (never wall clock), honest formatting
//!   for independently observed percentages/amounts/geotag status, space/hyphen status matching, undated ongoing works -> `unevaluable`.
//! - **MGNREGA**: Requires BOTH paired inputs (`wage_spend` & `material_spend`; `flagged_amount` & `recovered_amount`),
//!   rejects negative spends/amounts (marking `unevaluable`), clamps negative exposure/audited amounts `>= 0.0`.

use std::sync::LazyLock;

use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::numbers::{to_float_opt_strict as to_float_opt, to_int_opt};
use aiwatchdogs_core::safety::sanitize_external_neutrality_text;
use chrono::{Datelike, Months, NaiveDate};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_engine_output, first_non_blank_value, parse_portal_date as parse_date,
    validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

fn safe_citation_url(val: Option<&Value>, default_portal: &str) -> Option<String> {
    let raw = val_to_clean_str(val);
    if !raw.is_empty() {
        if let Some(valid) = validate_safe_citation_url(&raw) {
            return Some(valid);
        }
    }
    validate_safe_citation_url(default_portal)
}

fn resolve_max_leads(ctx: &Context, default_cap: usize) -> usize {
    let default_clamped = default_cap.clamp(1, 50);
    ctx.get("max_leads")
        .and_then(|v| match v {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        })
        .filter(|&v| v > 0)
        .map(|v| v.clamp(1, 50) as usize)
        .unwrap_or(default_clamped)
}

const INR_CRORE: f64 = 10_000_000.0;
const INR_LAKH: f64 = 100_000.0;

static STATUS_SEP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\s\-]+").expect("valid static regex"));

fn neutralize_text(text: &str) -> String {
    sanitize_external_neutrality_text(text)
}

fn round_dp(val: f64, dp: i32) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let factor = 10_f64.powi(dp);
    let scaled = val * factor;
    if !scaled.is_finite() {
        return val;
    }
    let r = scaled.round() / factor;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

fn format_commas_0(val: f64) -> String {
    let v = if val.is_finite() { val.round() } else { 0.0 };
    let neg = v < 0.0;
    let abs_v = v.abs();
    let s = if abs_v >= 1e38 {
        format!("{abs_v:.0}")
    } else {
        (abs_v as u128).to_string()
    };
    let grouped = insert_thousands_commas(&s);
    if neg && abs_v > 0.0 {
        format!("-{grouped}")
    } else {
        grouped
    }
}

fn insert_thousands_commas(digits: &str) -> String {
    let len = digits.len();
    if len <= 3 {
        return digits.to_string();
    }
    let mut out = String::with_capacity(len + len / 3);
    let rem = len % 3;
    if rem > 0 {
        out.push_str(&digits[..rem]);
    }
    let mut i = rem;
    while i < len {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&digits[i..i + 3]);
        i += 3;
    }
    out
}

fn title_case(s: &str) -> String {
    s.split_whitespace()
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut out = first.to_uppercase().to_string();
                    out.push_str(&chars.as_str().to_lowercase());
                    out
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn safe_int(val: Option<&Value>, default: i64) -> i64 {
    to_int_opt(val).unwrap_or(default)
}

fn to_bool_opt(val: Option<&Value>) -> Option<bool> {
    let v = val?;
    match v {
        Value::Bool(b) => Some(*b),
        Value::Null => None,
        Value::Number(n) => {
            if n.as_i64() == Some(1) {
                Some(true)
            } else if n.as_i64() == Some(0) {
                Some(false)
            } else {
                None
            }
        }
        Value::String(s) => {
            let low = s.trim().to_lowercase();
            if low.is_empty()
                || matches!(
                    low.as_str(),
                    "na" | "n/a" | "null" | "none" | "unrecorded" | "unknown" | "--" | "-"
                )
            {
                None
            } else if matches!(low.as_str(), "1" | "true" | "yes" | "y") {
                Some(true)
            } else if matches!(low.as_str(), "0" | "false" | "no" | "n") {
                Some(false)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn val_to_clean_str(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Bool(b)) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string().trim().to_string(),
    }
}

fn norm_str(val: Option<&Value>, fallback: &str) -> String {
    let s = val_to_clean_str(val);
    if s.is_empty() {
        fallback.to_string()
    } else {
        s
    }
}

fn first_nonempty_str(rec: &Record, keys: &[&str], fallback: &str) -> String {
    for key in keys {
        let s = val_to_clean_str(rec.get(*key));
        if !s.is_empty() {
            return s;
        }
    }
    fallback.to_string()
}

fn fmt_jurisdiction(val: Option<&Value>, fallback: &str) -> String {
    let text = val_to_clean_str(val);
    if text.is_empty() {
        return fallback.to_string();
    }
    if text.starts_with("State:") || text.starts_with("UT:") || text.starts_with("Union") {
        return text;
    }
    format!("State:{}", title_case(&text))
}

fn has_nonempty_key(rec: &Record, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| !val_to_clean_str(rec.get(*k)).is_empty())
}

fn detect_scheme(rec: &Record) -> &'static str {
    let explicit = first_nonempty_str(rec, &["scheme", "scheme_type"], "").to_uppercase();
    match explicit.as_str() {
        "PMGSY" => return "PMGSY",
        "MPLADS" => return "MPLADS",
        "MGNREGA" => return "MGNREGA",
        _ => {}
    }
    if has_nonempty_key(
        rec,
        &[
            "sanctioned_km",
            "completed_km",
            "dpr_cost_inr",
            "COST_OF_WORKS_SANCTIONED",
            "EXPENDITURE_OCCURED",
            "PMGSY_SCHEME",
            "LENGTH_OF_ROAD_WORK_SANCTIONED",
        ],
    ) {
        return "PMGSY";
    }
    if has_nonempty_key(
        rec,
        &[
            "wage_spend_inr",
            "material_spend_inr",
            "social_audit_flagged_inr",
            "Wages(Rs. In Lakhs)",
            "Material and skilled Wages(Rs. In Lakhs)",
            "Total Exp(Rs. in Lakhs.)",
        ],
    ) {
        return "MGNREGA";
    }
    if has_nonempty_key(
        rec,
        &[
            "months_elapsed",
            "has_geotag_photo",
            "constituency",
            "CONSTITUENCY",
            "ALLOCATION AMOUNT",
            "RECOMMENDED DATE",
            "IDA",
        ],
    ) {
        return "MPLADS";
    }
    "UNKNOWN"
}

fn row_num_for(rec: &Record, idx: usize) -> i64 {
    let r = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
    if r > 0 {
        r
    } else {
        (idx + 1) as i64
    }
}

// Absent fields (including explicit NA/N/A/- placeholders) can use the
// documented fallback. Invalid fields cannot.
fn nonnegative_input(rec: &Record, keys: &[&str]) -> Result<Option<f64>, ()> {
    first_non_blank_value(rec, keys)
        .filter(|value| {
            !value.as_str().is_some_and(|s| {
                let t = s.trim();
                t.eq_ignore_ascii_case("NA")
                    || t.eq_ignore_ascii_case("N/A")
                    || matches!(t, "-" | "--")
            })
        })
        .map(|value| to_float_opt(Some(value)).filter(|v| *v >= 0.0).ok_or(()))
        .transpose()
}

// Keep a published share when it is the only evidence. With both amounts,
// use their ratio, allowing display rounding only on the same side of the rule.
fn progress_share(
    reported: Option<f64>,
    part: Option<f64>,
    total: Option<f64>,
    threshold: f64,
) -> Option<f64> {
    if total == Some(0.0) {
        return None;
    }
    if part == Some(0.0) && total.is_none() {
        return reported.filter(|&value| value.abs() < 1e-9);
    }
    let Some((part, total)) = part.zip(total) else {
        return reported;
    };
    let pct = (part / total) * 100.0;
    if !pct.is_finite() {
        return None;
    }
    if let Some(value) = reported {
        let agrees = (0..=8).any(|dp| (round_dp(pct, dp) - value).abs() < 1e-9)
            || (value - pct).abs() < 1e-9;
        if !agrees || (value + 1e-9 >= threshold) != (pct + 1e-9 >= threshold) {
            return None;
        }
    }
    Some(pct)
}

// A portal export can include the same amount in rupees and in a scaled
// column. Check agreement to the paisa before selecting a representation.
fn scheme_amount(
    rec: &Record,
    rupee_keys: &[&str],
    scaled_key: &str,
    unit: f64,
) -> Result<(Option<f64>, bool), ()> {
    let rupees = nonnegative_input(rec, rupee_keys)?;
    let scaled = nonnegative_input(rec, &[scaled_key])?.map(|v| v * unit);
    if scaled.is_some_and(|v| !v.is_finite())
        || rupees
            .zip(scaled)
            .is_some_and(|(a, b)| round_dp(a, 2) != round_dp(b, 2))
    {
        return Err(());
    }
    Ok((rupees.or(scaled), rupees.is_none() && scaled.is_some()))
}

fn eval_pmgsy(idx: usize, rec: &Record) -> (Option<AuditLead>, f64, bool) {
    let sanction = scheme_amount(
        rec,
        &["sanctioned_cost_inr", "sanctioned_inr"],
        "COST_OF_WORKS_SANCTIONED",
        INR_CRORE,
    );
    let spending = scheme_amount(
        rec,
        &["expenditure_inr", "released_inr"],
        "EXPENDITURE_OCCURED",
        INR_CRORE,
    );
    let (sanctioned_opt, sanction_crore) = sanction.unwrap_or_default();
    let (expenditure_opt, spending_crore) = spending.unwrap_or_default();
    let used_ommas_crore = sanction_crore || spending_crore;
    let sanctioned_cost = sanctioned_opt.unwrap_or(0.0);
    let expenditure = expenditure_opt.unwrap_or(0.0);

    let dpr_input = nonnegative_input(rec, &["dpr_cost_inr"]).and_then(|v| {
        if v == Some(0.0) {
            Err(())
        } else {
            Ok(v)
        }
    });
    let awarded_input = nonnegative_input(rec, &["awarded_cost_inr"]).and_then(|v| {
        if v == Some(0.0) {
            Err(())
        } else {
            Ok(v)
        }
    });
    let delay_input = nonnegative_input(rec, &["delay_months"]);
    let low_bid_invalid = dpr_input.is_err() || awarded_input.is_err() || delay_input.is_err();
    let dpr_cost = dpr_input.ok().flatten();
    let awarded_cost = awarded_input.ok().flatten();

    let length = nonnegative_input(rec, &["sanctioned_km", "LENGTH_OF_ROAD_WORK_SANCTIONED"]);
    let done = nonnegative_input(rec, &["completed_km", "LENGTH_OF_ROAD_WORK_COMPLETED"]);
    let sanctioned_km = length.unwrap_or_default();
    let completed_km = done.unwrap_or_default();
    let delay_months = delay_input.ok().flatten();
    let quality = to_bool_opt(rec.get("dlp_quality_unsatisfactory"));
    let dlp_unsat = quality == Some(true);

    let fin_reported = nonnegative_input(rec, &["financial_progress_pct"]);
    let fin_pct = match (sanction, spending, fin_reported) {
        (Ok(_), Ok(_), Ok(reported)) => {
            progress_share(reported, expenditure_opt, sanctioned_opt, 90.0)
        }
        _ => None,
    };
    let phys_pct = match (
        length,
        done,
        nonnegative_input(rec, &["physical_progress_pct"]),
    ) {
        (Ok(_), Ok(_), Ok(reported)) => progress_share(reported, completed_km, sanctioned_km, 70.0),
        _ => None,
    };

    let physical_progress_observed = phys_pct.is_some();
    let progress_evaluated = fin_pct.is_some() && phys_pct.is_some();
    let low_bid_discount_pct = dpr_cost
        .zip(awarded_cost)
        .map(|(dpr, award)| ((dpr - award) / dpr) * 100.0)
        .filter(|d| d.is_finite());
    let reviewed_dpr = if low_bid_discount_pct.is_some() && delay_months.is_some() {
        dpr_cost.unwrap_or_default()
    } else {
        0.0
    };
    // DLP exposure and coverage may only use expenditure that did not fail financial reconciliation.
    let dlp_expenditure = if spending.is_ok()
        && (fin_pct.is_some()
            || (sanction.is_ok()
                && sanctioned_opt.is_none()
                && fin_reported.is_ok_and(|v| v.is_none())))
    {
        expenditure
    } else {
        0.0
    };
    let progress_audited = if progress_evaluated {
        sanctioned_cost.max(expenditure)
    } else {
        0.0
    };
    let dlp_audited = if dlp_unsat { dlp_expenditure } else { 0.0 };
    let audited = clamp_nonneg_finite(progress_audited.max(reviewed_dpr).max(dlp_audited));

    let mut triggers: Vec<String> = Vec::new();
    let mut gap_fired = false;
    let mut low_bid_delay_fired = false;
    if let (Some(fp), Some(pp)) = (fin_pct, phys_pct) {
        if fp + 1e-9 >= 90.0 && pp + 1e-9 < 70.0 {
            gap_fired = true;
            triggers.push(format!(
                "financial_expenditure_vs_sanctioned={fp:.1}% (>=90%) vs completed_road_km_vs_sanctioned={pp:.1}% (<70%)"
            ));
        }
    }
    let mut extra_evidence = String::new();
    if let Some((discount, delay)) = low_bid_discount_pct
        .zip(delay_months)
        .filter(|(discount, delay)| *discount > 25.0 + 1e-9 && *delay >= 6.0)
    {
        low_bid_delay_fired = true;
        triggers.push(format!(
            "low_bid={discount:.1}%_below_DPR_with_{delay}m_delay"
        ));
        extra_evidence.push_str(&format!(
            ", award {discount:.1}% below DPR, delay {delay} months"
        ));
    }
    if dlp_unsat {
        triggers.push("NQM/SQM_DLP_quality_unsatisfactory".to_string());
        extra_evidence.push_str(", DLP quality unsatisfactory");
    }

    if triggers.is_empty() {
        let unevaluable = fin_pct.is_none() || phys_pct.is_none() || low_bid_invalid;
        return (None, audited, unevaluable);
    }

    let state_raw = first_nonempty_str(rec, &["STATE_NAME", "state"], "");
    let district_raw = first_nonempty_str(rec, &["DISTRICT_NAME", "district"], "");
    let pmgsy_phase = norm_str(rec.get("PMGSY_SCHEME"), "PMGSY");

    let explicit_id = first_nonempty_str(rec, &["work_id", "package_id"], "");
    let is_fallback_identifier = explicit_id.is_empty();
    let (raw_work_id, identifier_source, aggregate_level) = if !explicit_id.is_empty() {
        (explicit_id, "explicit_source_id", "package_work")
    } else if !district_raw.is_empty() {
        (
            format!("{pmgsy_phase}-{}", district_raw.replace(' ', "_")),
            "synthetic_fallback_phase_district",
            "district_phase_aggregate",
        )
    } else {
        (
            format!("PMGSY-{}", idx + 1),
            "synthetic_fallback_row_index",
            "district_phase_aggregate",
        )
    };
    let work_id = neutralize_text(&raw_work_id);

    let financial_unit = if used_ommas_crore {
        "INR (converted from OMMAS INR Crore)"
    } else {
        "INR"
    };
    let physical_unit = "kilometres (km)";

    let default_entity = if !district_raw.is_empty() && !state_raw.is_empty() {
        format!(
            "SRRDA {} ({pmgsy_phase}, {})",
            title_case(&district_raw),
            title_case(&state_raw)
        )
    } else {
        "State Rural Roads Development Agency".to_string()
    };
    let entity = neutralize_text(&first_nonempty_str(
        rec,
        &["entity_name", "implementing_agency"],
        &default_entity,
    ));
    let jur_val = rec
        .get("jurisdiction")
        .filter(|v| !val_to_clean_str(Some(v)).is_empty());
    let jurisdiction = if jur_val.is_some() {
        fmt_jurisdiction(jur_val, "Union of India")
    } else if !state_raw.is_empty() {
        fmt_jurisdiction(Some(&Value::String(state_raw.clone())), "Union of India")
    } else {
        "Union of India".to_string()
    };
    let fiscal_year = norm_str(rec.get("fiscal_year"), "Cumulative OMMAS");

    let gap_fraction = match (fin_pct, phys_pct) {
        (Some(fp), Some(pp)) if gap_fired => ((fp - pp) / 100.0).clamp(0.0, 1.0),
        _ => 0.0,
    };
    let exposure = clamp_nonneg_finite(
        (expenditure * gap_fraction)
            .max(if dlp_unsat {
                dlp_expenditure * 0.25
            } else {
                0.0
            })
            .max(0.0),
    );
    let severity =
        if fin_pct.is_some_and(|f| f + 1e-9 >= 95.0) && phys_pct.is_some_and(|p| p + 1e-9 < 50.0) {
            Severity::Critical
        } else if triggers.len() >= 2 || exposure >= 10_000_000.0 {
            Severity::High
        } else {
            Severity::Medium
        };

    let row_num = row_num_for(rec, idx);
    let safe_work_id = neutralize_text(&work_id);
    let scope_desc = if is_fallback_identifier {
        format!("district-phase aggregate (synthetic fallback ID '{safe_work_id}' built from phase+district)")
    } else {
        format!("road work package '{safe_work_id}'")
    };
    let phys_clause = match (phys_pct, completed_km, sanctioned_km) {
        (Some(pp), Some(ckm), Some(skm)) => {
            format!("{pp:.1}% physical road length completed ({ckm:.2} km of {skm:.2} km)")
        }
        (Some(pp), _, _) => format!("{pp:.1}% physical progress reported"),
        (None, Some(_), Some(_)) => "physical progress figures cannot be reconciled".to_string(),
        _ => "physical completion unrecorded in source row".to_string(),
    };
    let fin_clause = if sanction.is_err() || spending.is_err() || fin_reported.is_err() {
        "financial progress figures cannot be reconciled".to_string()
    } else {
        match (fin_pct, expenditure_opt, sanctioned_opt) {
            (Some(fp), Some(exp), Some(sanc)) => format!(
                "{fp:.1}% cumulative expenditure vs sanctioned cost (INR {} of INR {}; unit: {financial_unit})",
                format_commas_0(exp),
                format_commas_0(sanc)
            ),
            (Some(fp), Some(exp), None) => format!(
                "{fp:.1}% financial progress reported (cumulative expenditure INR {}; sanctioned cost unrecorded; unit: {financial_unit})",
                format_commas_0(exp)
            ),
            (Some(fp), None, Some(sanc)) => format!(
                "{fp:.1}% financial progress reported (sanctioned cost INR {}; cumulative expenditure unrecorded; unit: {financial_unit})",
                format_commas_0(sanc)
            ),
            (Some(fp), None, None) => format!(
                "{fp:.1}% financial progress reported (cumulative expenditure and sanctioned cost unrecorded)"
            ),
            (None, Some(_), Some(_)) => "financial progress figures cannot be reconciled".to_string(),
            (None, Some(exp), None) => format!(
                "cumulative expenditure INR {} (sanctioned cost unrecorded)",
                format_commas_0(exp)
            ),
            (None, None, Some(sanc)) => format!(
                "cumulative expenditure unrecorded (sanctioned cost INR {}; unit: {financial_unit})",
                format_commas_0(sanc)
            ),
            (None, None, None) => {
                "cumulative expenditure and sanctioned cost unrecorded in source row".to_string()
            }
        }
    };

    let title = if gap_fired {
        match (fin_pct, phys_pct) {
            (Some(fp), Some(pp)) => format!(
                "PMGSY Physical-Financial Gap Lead ({fp:.0}% Expended vs {pp:.0}% Road km) — {safe_work_id}"
            ),
            _ => format!("PMGSY Scheme Verification Lead — {safe_work_id}"),
        }
    } else if dlp_unsat && !low_bid_delay_fired {
        format!("PMGSY DLP Quality Verification Lead — {safe_work_id}")
    } else if low_bid_delay_fired && !dlp_unsat {
        format!("PMGSY Low-Bid Delay Verification Lead — {safe_work_id}")
    } else {
        format!("PMGSY Scheme Verification Lead — {safe_work_id}")
    };

    let mut metrics = Map::new();
    metrics.insert("scheme".into(), json!("PMGSY"));
    metrics.insert("work_id".into(), json!(work_id));
    metrics.insert("aggregate_level".into(), json!(aggregate_level));
    metrics.insert(
        "is_fallback_identifier".into(),
        json!(is_fallback_identifier),
    );
    metrics.insert("identifier_source".into(), json!(identifier_source));
    metrics.insert("financial_unit".into(), json!(financial_unit));
    metrics.insert("physical_unit".into(), json!(physical_unit));
    metrics.insert(
        "sanctioned_cost_inr".into(),
        sanctioned_opt
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "expenditure_inr".into(),
        expenditure_opt
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "financial_progress_pct".into(),
        fin_pct
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert("sanctioned_km".into(), json!(sanctioned_km));
    metrics.insert("completed_km".into(), json!(completed_km));
    metrics.insert(
        "physical_progress_pct".into(),
        phys_pct
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "physical_progress_observed".into(),
        json!(physical_progress_observed),
    );
    metrics.insert("dpr_cost_inr".into(), json!(dpr_cost));
    metrics.insert("awarded_cost_inr".into(), json!(awarded_cost));
    metrics.insert(
        "low_bid_discount_pct".into(),
        json!(low_bid_discount_pct.map(|v| round_dp(v, 2))),
    );
    metrics.insert("delay_months".into(), json!(delay_months));
    metrics.insert("dlp_quality_unsatisfactory".into(), json!(quality));
    metrics.insert(
        "amount_type".into(),
        json!("cumulative_scheme_expenditure_vs_sanctioned_cost"),
    );

    let mut cit_extra = Map::new();
    cit_extra.insert("record_id".into(), json!(work_id));
    cit_extra.insert("work_id".into(), json!(work_id));
    cit_extra.insert("row_id".into(), json!(row_num));

    let fin_ex = fin_pct
        .map(|f| format!("{f:.1}%"))
        .unwrap_or_else(|| "N/A".to_string());
    let phys_ex = phys_pct
        .map(|p| format!("{p:.1}%"))
        .unwrap_or_else(|| "unrecorded".to_string());
    let ckm_ex = completed_km
        .map(|v| v.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    let skm_ex = sanctioned_km
        .map(|v| v.to_string())
        .unwrap_or_else(|| "N/A".to_string());

    let safe_jurisdiction = neutralize_text(&jurisdiction);
    let safe_fiscal_year = neutralize_text(&fiscal_year);

    let lead = AuditLead {
        title,
        summary: format!(
            "Public record anomaly on PMGSY {scope_desc} under {entity} ({safe_jurisdiction}, {safe_fiscal_year}): OMMAS aggregate shows {fin_clause} against {phys_clause} (unit: {physical_unit}). Dated package-level sanction, bridge/cross-drainage, and measurement records are required before inferring loss or contractor performance. Indicators: {}.",
            triggers.join("; ")
        ),
        methodology_code: "M7".to_string(),
        entity_name: entity.clone(),
        jurisdiction: safe_jurisdiction,
        fiscal_year: safe_fiscal_year.clone(),
        fiscal_year_start: Some(safe_fiscal_year.clone()),
        fiscal_year_end: Some(safe_fiscal_year),
        source_locator: Some(format!("row={row_num}")),
        amount_type: Some("cumulative_scheme_expenditure_vs_sanctioned_cost".to_string()),
        monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure, 2)),
        severity,
        anomaly_metrics: metrics,
        rule_triggered: format!(
            "PMGSY OMMAS Progress & Quality Rules ({})",
            triggers.join("; ")
        ),
        citations: vec![Citation {
            source_url: safe_citation_url(rec.get("source_url"), "https://ommas.nic.in"),
            excerpt: Some(format!(
                "PMGSY {work_id} ({aggregate_level}, {entity}): fin={fin_ex}, phys={phys_ex} ({ckm_ex}/{skm_ex} km){extra_evidence}"
            )),
            extra: cit_extra,
            ..Default::default()
        }],
        benign_explanations: vec![
            "Physical completion data on OMMAS can lag behind actual site progress while final Measurement Book entries await online verification.".to_string(),
            "Upfront cross-drainage structures, bridges, revised sanctions, or hill-cutting sub-works can legitimately absorb a high share of district-phase outlay before final road surfacing km are logged.".to_string(),
            "Forest clearance, utility shifting, or monsoon damage can pause final road surfacing despite earlier material procurement disbursements.".to_string(),
        ],
        suggested_authority: entity,
        ..Default::default()
    };

    (Some(lead), audited, false)
}

// Whole months use anniversaries of the original date. Chrono clamps an
// anniversary to the last day of a shorter month, including leap-day starts.
fn elapsed_calendar_months(start: NaiveDate, end: NaiveDate) -> Option<f64> {
    if end < start {
        return None;
    }
    let mut whole =
        u32::try_from((end.year() - start.year()) * 12 + end.month() as i32 - start.month() as i32)
            .ok()?;
    if start.checked_add_months(Months::new(whole))? > end {
        whole = whole.checked_sub(1)?;
    }
    let anchor = start.checked_add_months(Months::new(whole))?;
    if anchor == end {
        return Some(f64::from(whole));
    }
    let next = start.checked_add_months(Months::new(whole + 1))?;
    Some(f64::from(whole) + (end - anchor).num_days() as f64 / (next - anchor).num_days() as f64)
}

fn eval_mplads(
    idx: usize,
    rec: &Record,
    as_of_override: Option<NaiveDate>,
) -> (Option<AuditLead>, f64, bool) {
    let status_raw =
        first_nonempty_str(rec, &["work_status", "status", "STATUS"], "").to_lowercase();
    let safe_status = neutralize_text(&status_raw);
    let status_norm = STATUS_SEP_RE
        .replace_all(&status_raw, "_")
        .trim_matches('_')
        .to_string();
    let geotag_opt = to_bool_opt(rec.get("has_geotag_photo"));
    let has_geotag_col = geotag_opt.is_some();

    if matches!(
        status_norm.as_str(),
        "unsanctioned" | "rejected" | "cancelled" | "canceled"
    ) {
        // A rejected or cancelled proposal contributes no eligible outlay.
        return (None, 0.0, false);
    }

    let is_completed_status = matches!(
        status_norm.as_str(),
        "completed"
            | "complete"
            | "finished"
            | "work_completed"
            | "work_complete"
            | "work_finished"
    );
    let is_ongoing_status = matches!(
        status_norm.as_str(),
        "ongoing"
            | "sanctioned"
            | "in_progress"
            | "under_execution"
            | "work_in_progress"
            | "not_started"
            | "work_not_started"
            | "incomplete"
            | "not_completed"
            | "under_construction"
            | "stalled"
    ) || status_norm.starts_with("stalled_");
    if !is_completed_status && !is_ongoing_status {
        return (None, 0.0, true);
    }

    let (Ok(sanctioned_opt), Ok(released_opt), Ok(explicit_rel_pct)) = (
        nonnegative_input(
            rec,
            &["sanctioned_inr", "sanctioned_cost_inr", "ALLOCATION AMOUNT"],
        ),
        nonnegative_input(rec, &["released_inr", "expenditure_inr"]),
        nonnegative_input(rec, &["funds_released_pct"]),
    ) else {
        return (None, 0.0, true);
    };
    let sanctioned = sanctioned_opt.unwrap_or(0.0);
    let audited = sanctioned.max(released_opt.unwrap_or(0.0));
    let has_release_col = released_opt.is_some() || explicit_rel_pct.is_some();
    let released_pct = progress_share(explicit_rel_pct, released_opt, sanctioned_opt, 80.0);
    if has_release_col && released_pct.is_none() {
        return (None, 0.0, true);
    }

    let explicit_elapsed = first_non_blank_value(rec, &["months_elapsed"])
        .map(|v| to_float_opt(Some(v)).filter(|ee| *ee >= 0.0));
    let (start, date_basis) = if let Some(value) = first_non_blank_value(rec, &["sanction_date"]) {
        (parse_date(Some(value)), "sanction_date")
    } else {
        (parse_date(rec.get("RECOMMENDED DATE")), "recommended_date")
    };
    let effective_as_of = as_of_override.or_else(|| {
        if let Some(value) = first_non_blank_value(rec, &["as_of_date"]) {
            parse_date(Some(value))
        } else {
            parse_date(rec.get("snapshot_date"))
        }
    });

    // Strictly deterministic: NEVER fall back to wall clock!
    // Completed works must not compute stale `as_of_date - sanction_date` as `months_elapsed` (ENG-27).
    let (months_elapsed, basis) = if let Some(ee) = explicit_elapsed {
        (ee, "months_elapsed")
    } else if is_completed_status {
        (None, date_basis)
    } else {
        (
            start
                .zip(effective_as_of)
                .and_then(|(start, end)| elapsed_calendar_months(start, end))
                .map(|elapsed| round_dp(elapsed, 2)),
            date_basis,
        )
    };
    let duration_label = match basis {
        "sanction_date" => "since sanction",
        "recommended_date" => "since recommendation",
        _ => "as reported",
    };

    let mut triggers: Vec<String> = Vec::new();
    let mut delay_fired = false;
    let mut missing_geotag_fired = false;
    if has_release_col {
        if let (true, Some(me), Some(rp)) = (is_ongoing_status, months_elapsed, released_pct) {
            if me > 12.0 && rp + 1e-9 >= 80.0 {
                delay_fired = true;
                triggers.push(format!(
                    "incomplete_after_{me}m (>12m)_with_{rp:.1}%_released (>=80%)"
                ));
            }
        }
        if geotag_opt == Some(false) {
            if let Some(rp) = released_pct {
                if rp + 1e-9 >= 80.0 {
                    missing_geotag_fired = true;
                    triggers.push(format!("missing_geotag_photo_with_{rp:.1}%_released"));
                }
            }
        }
    } else if is_ongoing_status {
        if let Some(me) = months_elapsed {
            if me > 12.0 && sanctioned > 0.0 {
                delay_fired = true;
                let asof_s = effective_as_of
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or_else(|| "unrecorded".to_string());
                triggers.push(format!(
                    "status={safe_status}_exceeding_12m_guideline ({me}m {duration_label} as of {asof_s})"
                ));
            }
        }
    }

    if triggers.is_empty() {
        let unevaluable = is_ongoing_status
            && (months_elapsed.is_none() || (!has_release_col && sanctioned <= 0.0));
        return (None, audited, unevaluable);
    }

    let work_text = norm_str(rec.get("WORK"), "");
    let extracted_wid = if let Some((left, _)) = work_text.split_once(" - ") {
        let left_trimmed = left.trim();
        if !left_trimmed.is_empty()
            && !matches!(
                left_trimmed.to_ascii_uppercase().as_str(),
                "NA" | "N/A" | "NONE" | "NULL"
            )
        {
            left_trimmed.to_string()
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    let explicit_wid = {
        let w = norm_str(rec.get("work_id"), "");
        if !w.is_empty() {
            w
        } else {
            extracted_wid
        }
    };
    let work_id = neutralize_text(&if !explicit_wid.is_empty() {
        explicit_wid.clone()
    } else {
        format!("MPLADS-{}", idx + 1)
    });
    let constituency = first_nonempty_str(rec, &["CONSTITUENCY", "constituency"], "");
    let ida = norm_str(rec.get("IDA"), "");
    let default_entity = if !ida.is_empty() {
        ida
    } else if !constituency.is_empty() {
        format!("MPLADS Nodal Authority — {}", title_case(&constituency))
    } else {
        "District MPLADS Nodal Authority".to_string()
    };
    let entity = neutralize_text(&first_nonempty_str(
        rec,
        &["entity_name", "implementing_agency", "district_authority"],
        &default_entity,
    ));
    let jur_source = rec
        .get("jurisdiction")
        .filter(|v| !val_to_clean_str(Some(v)).is_empty())
        .or_else(|| {
            rec.get("state")
                .filter(|v| !val_to_clean_str(Some(v)).is_empty())
        })
        .or_else(|| {
            rec.get("STATE")
                .filter(|v| !val_to_clean_str(Some(v)).is_empty())
        });
    let jurisdiction = fmt_jurisdiction(jur_source, "Union of India");
    let fiscal_year = norm_str(rec.get("fiscal_year"), "MPLADS Registry");

    let exposure = clamp_nonneg_finite(
        released_opt
            .filter(|&v| v > 0.0)
            .or(sanctioned_opt)
            .unwrap_or(0.0)
            .max(0.0),
    );
    let severity = if triggers.len() >= 2
        || (delay_fired && months_elapsed.unwrap_or(0.0) >= 24.0)
        || exposure >= 5_000_000.0
    {
        Severity::High
    } else {
        Severity::Medium
    };
    let as_of_iso = effective_as_of.map(|d| d.format("%Y-%m-%d").to_string());
    let elapsed_str = months_elapsed
        .map(|m| format!("{m} months {duration_label}"))
        .unwrap_or_else(|| "elapsed duration unrecorded".to_string());
    let geotag_str = if has_geotag_col {
        let g = if geotag_opt == Some(true) {
            "True"
        } else {
            "False"
        };
        format!("geotagged verification={g}")
    } else {
        "geotagged verification status unrecorded".to_string()
    };

    let detail_clause = if has_release_col {
        let funds_clause = match (released_pct, released_opt, sanctioned_opt) {
            (Some(rp), Some(ro), Some(so)) => format!(
                "{rp:.1}% of sanctioned funds (INR {} of INR {}) have been released",
                format_commas_0(ro),
                format_commas_0(so)
            ),
            (Some(rp), None, Some(so)) => format!(
                "{rp:.1}% of sanctioned funds (sanctioned INR {}; released amount unrecorded) have been released",
                format_commas_0(so)
            ),
            (Some(rp), None, None) => format!(
                "{rp:.1}% of sanctioned funds (sanctioned and released amounts unrecorded) have been released"
            ),
            (None, Some(ro), _) => format!(
                "INR {} has been released (sanctioned amount and release share unrecorded)",
                format_commas_0(ro)
            ),
            (Some(rp), Some(ro), None) => format!(
                "{rp:.1}% of sanctioned funds (released INR {}; sanctioned amount unrecorded) have been released",
                format_commas_0(ro)
            ),
            (None, None, _) => "release figures partially unrecorded".to_string(),
        };
        format!(
            "{funds_clause}; status is '{safe_status}' ({elapsed_str}, as_of_date={}) with {geotag_str}.",
            as_of_iso.as_deref().unwrap_or("unrecorded")
        )
    } else {
        format!(
            "allocated outlay INR {} remains in '{safe_status}' status after {elapsed_str} (as_of_date={}; portal extract omits disbursement/geotag fields).",
            format_commas_0(sanctioned),
            as_of_iso.as_deref().unwrap_or("unrecorded")
        )
    };

    let row_num = row_num_for(rec, idx);
    let allocated_excerpt = sanctioned_opt
        .map(|s| format!("INR {}", format_commas_0(s)))
        .unwrap_or_else(|| "unrecorded".to_string());

    let title = match (delay_fired, missing_geotag_fired, months_elapsed) {
        (true, _, Some(me)) => {
            format!("MPLADS Asset Verification Lead: Delayed Work ({me}m) — {work_id}")
        }
        (false, true, _) => {
            format!("MPLADS Asset Verification Lead: Missing Geotag Photo — {work_id}")
        }
        _ => format!("MPLADS Asset Verification Lead — {work_id}"),
    };

    let mut metrics = Map::new();
    metrics.insert("scheme".into(), json!("MPLADS"));
    metrics.insert("work_id".into(), json!(work_id));
    metrics.insert(
        "is_fallback_identifier".into(),
        json!(explicit_wid.is_empty()),
    );
    metrics.insert(
        "identifier_source".into(),
        json!(if !explicit_wid.is_empty() {
            "explicit_source_id"
        } else {
            "synthetic_fallback_row_index"
        }),
    );
    metrics.insert(
        "sanctioned_inr".into(),
        sanctioned_opt
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "released_inr".into(),
        released_opt
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "funds_released_pct".into(),
        released_pct
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert("months_elapsed".into(), json!(months_elapsed));
    metrics.insert("elapsed_basis".into(), json!(months_elapsed.map(|_| basis)));
    if months_elapsed.is_some() && explicit_elapsed.is_none() {
        metrics.insert(
            "elapsed_start_date".into(),
            json!(start.map(|d| d.to_string())),
        );
    }
    metrics.insert("as_of_date".into(), json!(as_of_iso));
    metrics.insert("work_status".into(), json!(safe_status));
    metrics.insert("has_geotag_photo".into(), json!(geotag_opt));
    metrics.insert(
        "amount_type".into(),
        json!("scheme_allocated_or_released_outlay"),
    );

    let mut cit_extra = Map::new();
    cit_extra.insert("record_id".into(), json!(work_id));
    cit_extra.insert("work_id".into(), json!(work_id));
    cit_extra.insert("row_id".into(), json!(row_num));

    let me_ex = months_elapsed
        .map(|m| format!("{m}m ({basis})"))
        .unwrap_or_else(|| "N/A".to_string());

    let safe_jurisdiction = neutralize_text(&jurisdiction);
    let safe_fiscal_year = neutralize_text(&fiscal_year);

    let lead = AuditLead {
        title,
        summary: format!(
            "Public record anomaly on MPLADS work {work_id} under {entity} ({safe_jurisdiction}, {safe_fiscal_year}): {detail_clause} Indicators: {}.",
            triggers.join("; ")
        ),
        methodology_code: "M7".to_string(),
        entity_name: entity.clone(),
        jurisdiction: safe_jurisdiction,
        fiscal_year: safe_fiscal_year.clone(),
        fiscal_year_start: Some(safe_fiscal_year.clone()),
        fiscal_year_end: Some(safe_fiscal_year),
        source_locator: Some(format!("row={row_num}")),
        amount_type: Some("scheme_allocated_or_released_outlay".to_string()),
        monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure, 2)),
        severity,
        anomaly_metrics: metrics,
        rule_triggered: format!(
            "MPLADS e-SAKSHI Guidelines (>12m completion limit & asset verification: {})",
            triggers.join("; ")
        ),
        citations: vec![Citation {
            source_url: safe_citation_url(rec.get("source_url"), "https://mplads.mospi.gov.in"),
            excerpt: Some(format!(
                "MPLADS {work_id} ({entity}): status={safe_status}, elapsed={me_ex} (as_of={}), allocated={allocated_excerpt}",
                as_of_iso.as_deref().unwrap_or("N/A")
            )),
            extra: cit_extra,
            ..Default::default()
        }],
        benign_explanations: vec![
            "Physical work may be substantially finished on the ground while the Implementing Agency awaits final inspection and e-SAKSHI portal status/photo update.".to_string(),
            "Model Code of Conduct periods, municipal land/NOC clearances, or adverse weather can extend execution past the standard 12-month guideline.".to_string(),
            "Allocated funds may remain parked in the District Nodal Account pending final Utilization Certificate verification or tendering completion.".to_string(),
        ],
        suggested_authority: entity,
        ..Default::default()
    };

    (Some(lead), audited, false)
}

fn eval_mgnrega(idx: usize, rec: &Record) -> (Option<AuditLead>, f64, bool) {
    let wages = scheme_amount(rec, &["wage_spend_inr"], "Wages(Rs. In Lakhs)", INR_LAKH);
    let materials = scheme_amount(
        rec,
        &["material_spend_inr"],
        "Material and skilled Wages(Rs. In Lakhs)",
        INR_LAKH,
    );
    let (wage_opt, wage_lakh) = wages.unwrap_or_default();
    let (material_opt, material_lakh) = materials.unwrap_or_default();
    let used_lakh_unit = wage_lakh || material_lakh;
    let total_exp_lakh_inr = to_float_opt(rec.get("Total Exp(Rs. in Lakhs.)"))
        .map(|v| v * INR_LAKH)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);
    let flagged_input = nonnegative_input(rec, &["social_audit_flagged_inr"]);
    let recovered_input = nonnegative_input(rec, &["social_audit_recovered_inr"]);
    let sa_flagged_opt = flagged_input.unwrap_or_default();
    let sa_recovered_opt = recovered_input.unwrap_or_default();

    let ratio_supplied =
        wages.is_err() || materials.is_err() || wage_opt.is_some() || material_opt.is_some();
    let sa_supplied = flagged_input.is_err()
        || recovered_input.is_err()
        || sa_flagged_opt.is_some()
        || sa_recovered_opt.is_some();
    let can_eval_ratio = matches!(
        (wage_opt, material_opt),
        (Some(w), Some(m)) if (w + m).is_finite() && (w + m) > 0.0
    );
    let can_eval_sa = matches!((sa_flagged_opt, sa_recovered_opt), (Some(f), Some(r)) if r <= f);

    let total_wm = if can_eval_ratio {
        wage_opt.unwrap_or(0.0) + material_opt.unwrap_or(0.0)
    } else {
        0.0
    };
    // A social-audit signal can survive an incomplete wage/material pair and
    // vice versa. Only use the outlay supporting an evaluable check. When both
    // are present, keep one coverage amount for the record.
    let expenditure = if can_eval_ratio {
        total_wm.max(total_exp_lakh_inr)
    } else {
        0.0
    };
    let flagged = sa_flagged_opt.filter(|_| can_eval_sa).unwrap_or(0.0);
    let audited = expenditure.max(flagged);

    let material_share_pct: Option<f64> = if can_eval_ratio {
        material_opt
            .map(|m| (m / total_wm) * 100.0)
            .filter(|v| v.is_finite())
    } else {
        None
    };
    let unrecovered: Option<f64> = if can_eval_sa {
        match (sa_flagged_opt, sa_recovered_opt) {
            (Some(f), Some(r)) => {
                let diff = (f - r).max(0.0);
                diff.is_finite().then_some(diff)
            }
            _ => None,
        }
    } else {
        None
    };
    let unrecovered_pct: Option<f64> = if can_eval_sa {
        match (unrecovered, sa_flagged_opt) {
            (Some(u), Some(f)) if f > 0.0 => {
                let pct = (u / f) * 100.0;
                pct.is_finite().then_some(pct)
            }
            _ => Some(0.0),
        }
    } else {
        None
    };

    let mut triggers: Vec<String> = Vec::new();
    let has_ratio_breach = can_eval_ratio && material_share_pct.is_some_and(|p| p > 40.0 + 1e-9);
    if has_ratio_breach {
        if let Some(mp) = material_share_pct {
            triggers.push(format!(
                "material_ratio={mp:.1}% > 40% statutory ceiling (60:40 breach)"
            ));
        }
    }

    let has_sa_breach = can_eval_sa
        && sa_flagged_opt.is_some_and(|f| f > 0.0)
        && unrecovered.is_some_and(|u| u + 1e-9 >= 100_000.0)
        && unrecovered_pct.is_some_and(|up| up + 1e-9 >= 50.0);
    if has_sa_breach {
        if let (Some(u), Some(up)) = (unrecovered, unrecovered_pct) {
            triggers.push(format!(
                "unrecovered_R9.2_social_audit=INR {} ({up:.1}% pending)",
                format_commas_0(u)
            ));
        }
    }

    if triggers.is_empty() {
        let unevaluable = (!can_eval_ratio && !can_eval_sa)
            || (ratio_supplied && !can_eval_ratio)
            || (sa_supplied && !can_eval_sa);
        return (None, audited, unevaluable);
    }

    let state_raw = first_nonempty_str(rec, &["state_name", "state"], "");
    let district_raw = first_nonempty_str(rec, &["district_name", "district"], "");
    let explicit_wid = first_nonempty_str(rec, &["work_id", "block_code"], "");
    let default_wid = if !district_raw.is_empty() && !state_raw.is_empty() {
        let st_pfx: String = state_raw.chars().take(3).collect::<String>().to_uppercase();
        format!("MGNREGA-{st_pfx}-{}", district_raw.replace(' ', "_"))
    } else {
        format!("MGNREGA-{}", idx + 1)
    };
    let work_id = neutralize_text(&if !explicit_wid.is_empty() {
        explicit_wid.clone()
    } else {
        default_wid
    });
    let default_entity = if !district_raw.is_empty() && !state_raw.is_empty() {
        format!(
            "{} District MGNREGA ({})",
            title_case(&district_raw),
            title_case(&state_raw)
        )
    } else {
        "MGNREGA Programme Officer".to_string()
    };
    let entity = neutralize_text(&first_nonempty_str(
        rec,
        &["entity_name", "gram_panchayat", "block_name"],
        &default_entity,
    ));
    let jur_source = rec
        .get("jurisdiction")
        .filter(|v| !val_to_clean_str(Some(v)).is_empty());
    let jurisdiction = if jur_source.is_some() {
        fmt_jurisdiction(jur_source, "Union of India")
    } else if !state_raw.is_empty() {
        fmt_jurisdiction(Some(&Value::String(state_raw.clone())), "Union of India")
    } else {
        "Union of India".to_string()
    };
    let fiscal_year = norm_str(rec.get("fiscal_year"), "MGNREGA MIS");

    let excess_material = if has_ratio_breach {
        (material_opt.unwrap_or(0.0) - 0.40 * total_wm).max(0.0)
    } else {
        0.0
    };
    let sa_unrecovered_for_exposure = if has_sa_breach {
        unrecovered.unwrap_or(0.0)
    } else {
        0.0
    };
    let exposure = clamp_nonneg_finite((excess_material + sa_unrecovered_for_exposure).max(0.0));
    let severity = if (has_ratio_breach && material_share_pct.is_some_and(|p| p >= 55.0))
        || (has_sa_breach && unrecovered.is_some_and(|u| u >= 5_000_000.0))
        || exposure >= 100_000_000.0
    {
        Severity::Critical
    } else if triggers.len() >= 2 || exposure >= 10_000_000.0 {
        Severity::High
    } else {
        Severity::Medium
    };

    let row_num = row_num_for(rec, idx);
    let lead_title = if has_ratio_breach && has_sa_breach {
        format!(
            "MGNREGA Compliance Lead: 60:40 Ratio ({:.1}% Material) & R9.2 Social Audit — {entity}",
            material_share_pct.unwrap_or(0.0)
        )
    } else if has_ratio_breach {
        format!(
            "MGNREGA Compliance Lead: 60:40 Ratio ({:.1}% Material) — {entity}",
            material_share_pct.unwrap_or(0.0)
        )
    } else {
        format!(
            "MGNREGA Compliance Lead: R9.2 Social Audit Unrecovered Outlay ({:.0}% Pending) — {entity}",
            unrecovered_pct.unwrap_or(0.0)
        )
    };

    let ratio_clause = match (can_eval_ratio, material_share_pct, wage_opt, material_opt) {
        (true, Some(mp), Some(w), Some(m)) => format!(
            "material expenditure share is {mp:.1}% (wage INR {}, material INR {}; excess above 40% ceiling INR {})",
            format_commas_0(w),
            format_commas_0(m),
            format_commas_0(excess_material)
        ),
        _ => "wage/material expenditure ratio unrecorded".to_string(),
    };
    let sa_clause = match (can_eval_sa, unrecovered, sa_flagged_opt) {
        (true, Some(u), Some(f)) => format!(
            "unrecovered R9.2 Social Audit flagged outlay stands at INR {} of INR {}",
            format_commas_0(u),
            format_commas_0(f)
        ),
        _ => "R9.2 Social Audit recovery status unrecorded".to_string(),
    };
    let mut evidence = Vec::new();
    if let (true, Some(mp), Some(w), Some(m)) =
        (has_ratio_breach, material_share_pct, wage_opt, material_opt)
    {
        evidence.push(format!(
            "material={mp:.1}% (wage INR {}, mat INR {})",
            format_commas_0(w),
            format_commas_0(m)
        ));
    }
    if let (true, Some(u), Some(f)) = (has_sa_breach, unrecovered, sa_flagged_opt) {
        evidence.push(format!(
            "social_audit_unrecovered=INR {} of INR {}",
            format_commas_0(u),
            format_commas_0(f)
        ));
    }
    let excerpt = evidence.join(", ");

    let mut metrics = Map::new();
    metrics.insert("scheme".into(), json!("MGNREGA"));
    metrics.insert("work_id".into(), json!(work_id));
    metrics.insert(
        "aggregate_level".into(),
        json!(if !explicit_wid.is_empty() {
            "block_or_gp"
        } else {
            "district_aggregate"
        }),
    );
    metrics.insert(
        "is_fallback_identifier".into(),
        json!(explicit_wid.is_empty()),
    );
    metrics.insert(
        "identifier_source".into(),
        json!(if !explicit_wid.is_empty() {
            "explicit_source_id"
        } else {
            "synthetic_fallback_state_district"
        }),
    );
    metrics.insert(
        "financial_unit".into(),
        json!(if used_lakh_unit {
            "INR (converted from MIS Rs. In Lakhs)"
        } else {
            "INR"
        }),
    );
    metrics.insert(
        "wage_spend_inr".into(),
        if can_eval_ratio {
            wage_opt
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        },
    );
    metrics.insert(
        "material_spend_inr".into(),
        if can_eval_ratio {
            material_opt
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        },
    );
    metrics.insert(
        "material_share_pct".into(),
        material_share_pct
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "wage_share_pct".into(),
        material_share_pct
            .map(|v| json!(round_dp(100.0 - v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "excess_material_inr".into(),
        if can_eval_ratio {
            json!(round_dp(excess_material, 2))
        } else {
            Value::Null
        },
    );
    metrics.insert(
        "social_audit_flagged_inr".into(),
        if can_eval_sa {
            sa_flagged_opt
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        },
    );
    metrics.insert(
        "social_audit_recovered_inr".into(),
        if can_eval_sa {
            sa_recovered_opt
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        },
    );
    metrics.insert(
        "social_audit_unrecovered_inr".into(),
        unrecovered
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "unrecovered_pct".into(),
        unrecovered_pct
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "amount_type".into(),
        json!("scheme_wage_and_material_expenditure"),
    );

    let mut cit_extra = Map::new();
    cit_extra.insert("record_id".into(), json!(work_id));
    cit_extra.insert("work_id".into(), json!(work_id));
    cit_extra.insert("row_id".into(), json!(row_num));

    let safe_jurisdiction = neutralize_text(&jurisdiction);
    let safe_fiscal_year = neutralize_text(&fiscal_year);

    let lead = AuditLead {
        title: lead_title,
        summary: format!(
            "Public record anomaly in MGNREGA expenditure & social audit records for {entity} ({safe_jurisdiction}, {safe_fiscal_year}): {ratio_clause}; {sa_clause}. Indicators: {}.",
            triggers.join("; ")
        ),
        methodology_code: "M7".to_string(),
        entity_name: entity.clone(),
        jurisdiction: safe_jurisdiction,
        fiscal_year: safe_fiscal_year.clone(),
        fiscal_year_start: Some(safe_fiscal_year.clone()),
        fiscal_year_end: Some(safe_fiscal_year),
        source_locator: Some(format!("row={row_num}")),
        amount_type: Some("scheme_wage_and_material_expenditure".to_string()),
        monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure, 2)),
        severity,
        anomaly_metrics: metrics,
        rule_triggered: format!(
            "MGNREGA Sec 22 / Schedule II (60:40 Ratio) & Sec 17 R9.2 Social Audit ({})",
            triggers.join("; ")
        ),
        citations: vec![Citation {
            source_url: safe_citation_url(rec.get("source_url"), "https://nrega.nic.in"),
            excerpt: Some(format!("MGNREGA {entity}: {excerpt}")),
            extra: cit_extra,
            ..Default::default()
        }],
        benign_explanations: vec![
            "Under MGNREGA rules, the 60:40 wage-to-material ratio is formally reconciled at the District level across the full fiscal year rather than at a single interim snapshot.".to_string(),
            "Spikes in recorded material share can occur when delayed central wage tranches are pending release while prior material bills are cleared.".to_string(),
            "Social audit recovery proceedings or durable-asset convergence works may be actively undergoing reconciliation through departmental hearings.".to_string(),
        ],
        suggested_authority: entity,
        ..Default::default()
    };

    (Some(lead), audited, false)
}

/// M7: Unified deterministic verification for PMGSY, MPLADS, and MGNREGA records.
pub fn run_m7(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) =
        digest_gate_failure_engine_output("M7", records, ctx, "scheme_outlay_and_expenditure")
    {
        return Ok(fail);
    }

    let as_of_override = parse_date(ctx.get("as_of_date"));

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_count: usize = 0;
    let mut unevaluable_count: usize = 0;
    let mut total_audited = 0.0_f64;

    for (idx, rec) in records.iter().enumerate() {
        let scheme = detect_scheme(rec);
        let (lead, audited, unevaluable) = match scheme {
            "PMGSY" => eval_pmgsy(idx, rec),
            "MPLADS" => eval_mplads(idx, rec, as_of_override),
            "MGNREGA" => eval_mgnrega(idx, rec),
            _ => (None, 0.0, true),
        };
        if unevaluable {
            unevaluable_count += 1;
            continue;
        }
        let clean_audited = clamp_nonneg_finite(audited);
        if (total_audited + clean_audited).is_finite() {
            total_audited += clean_audited;
        }
        if let Some(l) = lead {
            leads.push(l);
        } else {
            cleared_count += 1;
        }
    }

    if records.is_empty() {
        unevaluable_count = 1;
    }

    leads.sort_by(|a, b| {
        b.monetary_exposure_inr
            .total_cmp(&a.monetary_exposure_inr)
            .then_with(|| a.entity_name.cmp(&b.entity_name))
            .then_with(|| a.title.cmp(&b.title))
    });
    let total_detected = leads.len();
    let max_leads = resolve_max_leads(ctx, 5);
    if total_detected > max_leads {
        leads.truncate(max_leads);
    }
    let omitted_leads = total_detected.saturating_sub(leads.len());

    let lead_note = if total_detected > leads.len() {
        format!(
            "top {} of {} verification lead(s)",
            leads.len(),
            total_detected
        )
    } else {
        format!("{} verification lead(s)", leads.len())
    };
    let summary_text = format!(
        "M7 scanned {} PMGSY/MPLADS/MGNREGA scheme records (INR {} audited): {lead_note}, {cleared_count} cleared record(s), {unevaluable_count} unevaluable record(s).",
        records.len(),
        format_commas_0(total_audited)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert(
        "as_of_date".into(),
        json!(as_of_override.map(|d| d.format("%Y-%m-%d").to_string())),
    );
    engine_meta.insert("amount_type".into(), json!("scheme_outlay_and_expenditure"));

    Ok(EngineOutput {
        leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: clamp_nonneg_finite(round_dp(total_audited, 2)),
        omitted_leads,
        amount_type: "scheme_outlay_and_expenditure".to_string(),
        engine_meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(val: Value) -> Record {
        val.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn mplads_checks_release_evidence_before_either_indicator() {
        let run = |extra: Value| {
            let mut row = rec(
                json!({"scheme":"MPLADS","work_status":"ongoing","sanctioned_inr":1_000_000,
                "months_elapsed":18,"has_geotag_photo":false,"funds_released_pct":90}),
            );
            row.extend(rec(extra));
            run_m7(&[row], &Context::new()).unwrap()
        };
        for fields in [
            json!({"released_inr":-10}),
            json!({"sanctioned_inr":0}),
            json!({"released_inr":100_000}),
            json!({"funds_released_pct":80,"released_inr":799_999}),
            json!({"released_inr":"pending"}),
            json!({"funds_released_pct":"invalid"}),
            json!({"funds_released_pct":null,"released_inr":"unavailable"}),
        ] {
            let out = run(fields.clone());
            assert_eq!(
                (out.leads.len(), out.cleared_count, out.unevaluable_count),
                (0, 0, 1),
                "{fields}"
            );
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
        for extra in [
            json!({"released_inr":900_000}),
            json!({"released_inr":null}),
            json!({"released_inr":899_995}),
        ] {
            let out = run(extra);
            assert_eq!(out.leads.len(), 1);
            assert!(out.leads[0].rule_triggered.contains("missing_geotag"));
        }
    }

    #[test]
    fn mplads_delays_need_an_identifiable_unfinished_status() {
        let run = |status: &str| {
            run_m7(
                &[rec(json!({"scheme":"MPLADS","work_status":status,
            "funds_released_pct":95, "months_elapsed":18}))],
                &Context::new(),
            )
            .unwrap()
        };
        for status in [
            "recommended",
            "status unavailable",
            "in review",
            "n/a",
            "data pending",
        ] {
            let out = run(status);
            assert_eq!((out.leads.len(), out.unevaluable_count), (0, 1), "{status}");
        }
        for status in ["work completed", "Completed", "finished"] {
            assert_eq!(run(status).cleared_count, 1, "{status}");
        }
        for status in [
            "Not Started",
            "In-Progress",
            "work in progress",
            "stalled pending inspection",
            "incomplete",
        ] {
            assert_eq!(run(status).leads.len(), 1, "{status}");
        }
    }

    #[test]
    fn mplads_delay_starts_after_the_calendar_anniversary() {
        let run = |start: &str, as_of: &str, released: Option<f64>| {
            let row = rec(
                json!({"scheme":"MPLADS","work_id":"A1","work_status":"in progress",
                "sanctioned_inr":1_000_000, "sanction_date":start, "as_of_date":as_of,
                "funds_released_pct":released}),
            );
            run_m7(&[row], &Context::new()).unwrap()
        };
        for released in [None, Some(80.0)] {
            for (start, anniversary, following) in [
                ("2023-04-01", "2024-04-01", "2024-04-02"),
                ("2024-02-29", "2025-02-28", "2025-03-01"),
                ("2023-02-28T18:30:00Z", "2024-03-01", "2024-03-02"),
            ] {
                let at = run(start, anniversary, released);
                assert_eq!((at.cleared_count, at.leads.len()), (1, 0), "{start}");
                let later = run(start, following, released);
                assert_eq!(later.leads.len(), 1);
                let lead = &later.leads[0];
                assert!(lead.anomaly_metrics["months_elapsed"].as_f64().unwrap() > 12.0);
                assert_eq!(lead.anomaly_metrics["elapsed_basis"], "sanction_date");
                assert!(!lead.summary.contains("since recommendation"));
                assert!(lead.citations[0]
                    .excerpt
                    .as_deref()
                    .unwrap()
                    .contains("sanction_date"));
            }
            assert_eq!(
                run("2025-04-01", "2024-04-01", released).unevaluable_count,
                1
            );
        }
    }

    #[test]
    fn mplads_delay_differentiates_reported_duration_and_recommendation_date() {
        for (extra, expected) in [
            (json!({"months_elapsed":18}), "months_elapsed"),
            (
                json!({"RECOMMENDED DATE":"31/01/2024","as_of_date":"28/02/2025"}),
                "recommended_date",
            ),
        ] {
            let mut row =
                rec(json!({"scheme":"MPLADS","work_status":"ongoing","sanctioned_inr":1_000_000}));
            row.extend(rec(extra));
            let out = run_m7(&[row], &Context::new()).unwrap();
            let lead = &out.leads[0];
            assert_eq!(lead.anomaly_metrics["elapsed_basis"], expected);
            assert_eq!(
                lead.summary.contains("since recommendation"),
                expected == "recommended_date"
            );
        }
    }

    #[test]
    fn pmgsy_reconciles_reported_progress_with_amounts_and_lengths() {
        let run = |fields: Value| {
            let mut row = rec(json!({"scheme":"PMGSY","sanctioned_cost_inr":10_000_000,
                "expenditure_inr":9_400_000,"financial_progress_pct":94,
                "sanctioned_km":50,"completed_km":25,"physical_progress_pct":50}));
            row.extend(rec(fields));
            run_m7(&[row], &Context::new()).unwrap()
        };
        for bad in [
            json!({"financial_progress_pct":40}),
            json!({"completed_km":49}),
            json!({"financial_progress_pct":90,"expenditure_inr":8_999_999}),
            json!({"physical_progress_pct":70,"completed_km":34.99}),
            json!({"sanctioned_km":0}),
            json!({"completed_km":-2}),
            json!({"financial_progress_pct":"pending"}),
            json!({"COST_OF_WORKS_SANCTIONED":100}),
            json!({"EXPENDITURE_OCCURED":1e305}),
        ] {
            let out = run(bad.clone());
            assert_eq!(
                (out.leads.len(), out.cleared_count, out.unevaluable_count),
                (0, 0, 1),
                "{bad}"
            );
            assert_eq!(out.monetary_audited_inr, 0.0);
        }

        let ok = run(
            json!({"COST_OF_WORKS_SANCTIONED":1,"EXPENDITURE_OCCURED":0.94,"completed_km":25.2}),
        );
        assert_eq!(ok.leads.len(), 1);
        assert_eq!(ok.leads[0].anomaly_metrics["physical_progress_pct"], 50.4);

        let independent =
            run(json!({"physical_progress_pct":10,"dlp_quality_unsatisfactory":true}));
        let lead = &independent.leads[0];
        assert!(lead.title.contains("DLP Quality"));
        assert!(lead.anomaly_metrics["physical_progress_pct"].is_null());
        assert_eq!(lead.monetary_exposure_inr, 2_350_000.0);
    }

    #[test]
    fn pmgsy_low_bid_requires_the_printed_dpr_and_award_costs() {
        let rows = [
            rec(json!({"scheme":"PMGSY","sanctioned_cost_inr":7_000_000,
                "dpr_cost_inr":10_000_000,"delay_months":8})),
            rec(json!({"scheme":"PMGSY","sanctioned_cost_inr":10_000_000,
                "awarded_cost_inr":7_000_000,"delay_months":8})),
        ];
        let out = run_m7(&rows, &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 0);
        assert_eq!(out.unevaluable_count, 2);
        assert_eq!(out.monetary_audited_inr, 0.0);

        let out = run_m7(
            &[rec(json!({"scheme":"PMGSY","dpr_cost_inr":10_000_000,
            "awarded_cost_inr":7_000_000,"delay_months":6,
            "expenditure_inr":6_000_000,"physical_progress_pct":25,"financial_progress_pct":60}))],
            &Context::new(),
        )
        .unwrap();
        let lead = &out.leads[0];
        assert!(lead.title.contains("Low-Bid"));
        assert_eq!(lead.monetary_exposure_inr, 0.0);
        assert_eq!(lead.anomaly_metrics["low_bid_discount_pct"], 30.0);
        assert_eq!(lead.anomaly_metrics["dpr_cost_inr"], 10_000_000.0);
        assert_eq!(lead.anomaly_metrics["awarded_cost_inr"], 7_000_000.0);
        assert!(lead.anomaly_metrics["dlp_quality_unsatisfactory"].is_null());
        let excerpt = lead.citations[0].excerpt.as_deref().unwrap();
        assert!(
            excerpt.contains("DPR") && excerpt.contains("30.0%") && excerpt.contains("6 months"),
            "{excerpt}"
        );
    }

    #[test]
    fn pmgsy_evidence_separates_quality_from_a_non_triggering_progress_gap() {
        let out=run_m7(&[rec(json!({"scheme":"PMGSY","work_id":"q1","sanctioned_cost_inr":10_000_000,
            "expenditure_inr":8_000_000,"physical_progress_pct":10,"dlp_quality_unsatisfactory":true}))],
            &Context::new()).unwrap();
        let lead = &out.leads[0];
        assert_eq!(lead.monetary_exposure_inr, 2_000_000.0);
        assert!(lead.anomaly_metrics["low_bid_discount_pct"].is_null());
        assert!(lead.anomaly_metrics["delay_months"].is_null());
        assert!(lead.citations[0]
            .excerpt
            .as_deref()
            .unwrap()
            .contains("unsatisfactory"));
    }

    #[test]
    fn coverage_counts_only_evaluated_scheme_outlays() {
        let rows = [
            rec(json!({"scheme":"OTHER", "expenditure_inr":81_000_000})),
            rec(
                json!({"scheme":"PMGSY", "sanctioned_cost_inr":60_000_000, "expenditure_inr":55_000_000}),
            ),
            rec(json!({"scheme":"MPLADS", "work_status":"ongoing", "sanctioned_inr":50_000_000})),
            rec(json!({"scheme":"MGNREGA", "wage_spend_inr":40_000_000})),
            rec(
                json!({"scheme":"MPLADS", "work_status":"unsanctioned", "sanctioned_inr":30_000_000}),
            ),
            rec(
                json!({"scheme":"PMGSY", "sanctioned_cost_inr":2_000_000, "expenditure_inr":1_200_000, "physical_progress_pct":75}),
            ),
            rec(
                json!({"scheme":"MGNREGA", "wage_spend_inr":450_000, "material_spend_inr":550_000}),
            ),
        ];
        let out = run_m7(&rows, &Context::new()).unwrap();
        assert_eq!(
            (out.leads.len(), out.cleared_count, out.unevaluable_count),
            (1, 2, 4)
        );
        assert_eq!(out.monetary_audited_inr, 3_000_000.0);
    }

    #[test]
    fn coverage_does_not_borrow_partial_totals_from_a_different_mgnrega_check() {
        let rows = [
            rec(
                json!({"scheme":"MGNREGA","social_audit_flagged_inr":500_000,"social_audit_recovered_inr":40_000,
                "wage_spend_inr":30_000_000,"Total Exp(Rs. in Lakhs.)":500}),
            ),
            rec(
                json!({"scheme":"MGNREGA","wage_spend_inr":400_000,"material_spend_inr":600_000,
                "social_audit_flagged_inr":20_000_000}),
            ),
        ];
        let out = run_m7(&rows, &Context::from_iter([("max_leads".into(), json!(1))])).unwrap();
        assert_eq!(
            (out.leads.len(), out.omitted_leads, out.unevaluable_count),
            (1, 1, 0)
        );
        assert_eq!(out.monetary_audited_inr, 1_500_000.0);
    }

    #[test]
    fn mgnrega_rejects_inconsistent_units_and_unmatched_recoveries() {
        for fields in [
            json!({"wage_spend_inr":500_000,"Wages(Rs. In Lakhs)":50,"material_spend_inr":500_000}),
            json!({"social_audit_flagged_inr":200_000,"social_audit_recovered_inr":300_000}),
            json!({"social_audit_flagged_inr":"invalid","social_audit_recovered_inr":"invalid",
                "wage_spend_inr":600_000,"material_spend_inr":400_000}),
            json!({"wage_spend_inr":1e308,"material_spend_inr":1e308,
                "social_audit_flagged_inr":200_000,"social_audit_recovered_inr":200_000}),
        ] {
            let out = run_m7(&[rec(fields.clone())], &Context::new()).unwrap();
            assert_eq!(
                (out.leads.len(), out.cleared_count, out.unevaluable_count),
                (0, 0, 1),
                "{fields}"
            );
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
        let out = run_m7(
            &[rec(
                json!({"scheme":"MGNREGA","wage_spend_inr":500_000,"Wages(Rs. In Lakhs)":5,
            "Material and skilled Wages(Rs. In Lakhs)":5,"social_audit_flagged_inr":3_000_000,
            "social_audit_recovered_inr":4_000_000}),
            )],
            &Context::new(),
        )
        .unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.monetary_audited_inr, 1_000_000.0);
        assert!(out.leads[0].anomaly_metrics["social_audit_unrecovered_inr"].is_null());
    }

    #[test]
    fn mgnrega_citation_covers_each_triggering_check() {
        for (material, pending) in [(400_000, 100_000), (600_000, 100_000), (600_000, 50_000)] {
            let row = rec(
                json!({"scheme":"MGNREGA","wage_spend_inr":1_000_000-material,"material_spend_inr":material,
                "social_audit_flagged_inr":200_000,"social_audit_recovered_inr":200_000-pending}),
            );
            let out = run_m7(&[row], &Context::new()).unwrap();
            let excerpt = out.leads[0].citations[0].excerpt.as_deref().unwrap();
            assert_eq!(
                excerpt.contains("social_audit_unrecovered=INR 100,000 of INR 200,000"),
                pending >= 100_000,
                "{excerpt}"
            );
            assert_eq!(
                excerpt.contains("material="),
                material > 400_000,
                "{excerpt}"
            );
        }
    }

    #[test]
    fn mgnrega_requires_paired_inputs_and_rejects_negative_wage_spend() {
        let records = vec![
            // Missing material_spend -> unevaluable (never defaulted to 0!)
            rec(json!({"scheme": "MGNREGA", "wage_spend_inr": 1_000_000.0})),
            // Missing social_audit_recovered_inr -> unevaluable!
            rec(json!({"scheme": "MGNREGA", "social_audit_flagged_inr": 500_000.0})),
            // Negative wage_spend_inr -> unevaluable & audited clamped >= 0!
            rec(
                json!({"scheme": "MGNREGA", "wage_spend_inr": -50_000.0, "material_spend_inr": 100_000.0}),
            ),
            // Valid 60:40 breach (55% material)
            rec(
                json!({"scheme": "MGNREGA", "entity_name": "Block A", "wage_spend_inr": 450_000.0, "material_spend_inr": 550_000.0}),
            ),
        ];
        let out = run_m7(&records, &Context::new()).expect("m7 mgnrega");
        assert_eq!(out.unevaluable_count, 3);
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].entity_name, "Block A");
        assert!(out.monetary_audited_inr >= 0.0);
        assert!(out.leads[0].monetary_exposure_inr >= 0.0);
    }

    #[test]
    fn mplads_handles_space_hyphen_status_undated_unevaluable_and_honest_formatting() {
        let records = vec![
            // Undated "in progress" (with space) -> unevaluable!
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-1",
                "work_status": "in progress",
                "sanctioned_inr": 2_000_000.0
            })),
            // Percentage-only released with no amounts and no geotag -> honest summary (no fake INR 0 or geotag=True)
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-2",
                "work_status": "in-progress",
                "funds_released_pct": 90.0,
                "months_elapsed": 18.0
            })),
        ];
        let out = run_m7(&records, &Context::new()).expect("m7 mplads");
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(out.leads.len(), 1);
        let summary = &out.leads[0].summary;
        assert!(
            summary.contains("sanctioned and released amounts unrecorded"),
            "must not invent INR 0: {summary}"
        );
        assert!(
            summary.contains("geotagged verification status unrecorded"),
            "must not invent geotag=True: {summary}"
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("has_geotag_photo"),
            Some(&Value::Null)
        );
    }

    #[test]
    fn m7_emits_omitted_leads_when_capped() {
        let mut recs = Vec::new();
        for i in 0..7 {
            recs.push(rec(json!({
                "scheme": "MGNREGA",
                "entity_name": format!("Block {i}"),
                "wage_spend_inr": 400_000.0,
                "material_spend_inr": 600_000.0 + (i as f64) * 100_000.0
            })));
        }
        let mut ctx = Context::new();
        ctx.insert("max_leads".into(), json!(3));
        let out = run_m7(&recs, &ctx).expect("m7 cap");
        assert_eq!(out.leads.len(), 3);
        assert_eq!(out.omitted_leads, 4);
        assert_eq!(out.engine_meta.get("omitted_leads"), Some(&json!(4)));
    }

    #[test]
    fn f024_f064_mplads_missing_status_unevaluable_and_title_matches_triggered_rule() {
        // F024: Missing or blank work_status/status -> unevaluable (NEVER defaulted to in_progress / cleared!)
        let missing_status_records = vec![
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-NO-STATUS",
                "sanctioned_inr": 1_000_000.0,
                "months_elapsed": 18.0
            })),
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-BLANK-STATUS",
                "work_status": "   ",
                "sanctioned_inr": 1_000_000.0,
                "released_inr": 900_000.0,
                "has_geotag_photo": false
            })),
        ];
        let out_f024 = run_m7(&missing_status_records, &Context::new()).expect("m7 f024");
        assert!(out_f024.leads.is_empty());
        assert_eq!(out_f024.cleared_count, 0);
        assert_eq!(out_f024.unevaluable_count, 2);

        // F064: When only missing geotag fires (months_elapsed <= 12), title must say "Missing Geotag Photo",
        // NOT "Delayed Work (6m)". When delay > 12m fires, title says "Delayed Work (15m)".
        let title_records = vec![
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-GEOTAG-ONLY",
                "work_status": "in_progress",
                "sanctioned_inr": 1_000_000.0,
                "released_inr": 900_000.0,
                "months_elapsed": 6.0,
                "has_geotag_photo": false
            })),
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-DELAYED",
                "work_status": "in_progress",
                "sanctioned_inr": 2_000_000.0,
                "released_inr": 1_700_000.0,
                "months_elapsed": 15.0,
                "has_geotag_photo": true
            })),
        ];
        let out_f064 = run_m7(&title_records, &Context::new()).expect("m7 f064");
        assert_eq!(out_f064.leads.len(), 2);
        let delayed_lead = out_f064
            .leads
            .iter()
            .find(|l| l.title.contains("MP-DELAYED"))
            .expect("delayed lead");
        assert!(
            delayed_lead.title.contains("Delayed Work (15m)"),
            "expected Delayed Work title: {}",
            delayed_lead.title
        );
        let geotag_lead = out_f064
            .leads
            .iter()
            .find(|l| l.title.contains("MP-GEOTAG-ONLY"))
            .expect("geotag lead");
        assert!(
            geotag_lead.title.contains("Missing Geotag Photo"),
            "expected Missing Geotag Photo title: {}",
            geotag_lead.title
        );
        assert!(
            !geotag_lead.title.contains("Delayed Work"),
            "must NOT mislabel 6m non-delayed work as Delayed Work: {}",
            geotag_lead.title
        );
    }

    #[test]
    fn ec16_ec18_pmgsy_and_mplads_missing_fields_unevaluable_and_neutrality() {
        let records = vec![
            // PMGSY missing financial cols -> unevaluable
            rec(json!({
                "scheme": "PMGSY",
                "work_id": "PM-NO-FIN",
                "sanctioned_km": 10.0,
                "completed_km": 10.0
            })),
            // PMGSY missing road km cols -> unevaluable
            rec(json!({
                "scheme": "PMGSY",
                "work_id": "PM-NO-KM",
                "sanctioned_cost_inr": 10_000_000.0,
                "expenditure_inr": 5_000_000.0
            })),
            // MPLADS non-ongoing non-completed status without release cols -> unevaluable
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-REC",
                "work_status": "recommended",
                "sanctioned_inr": 1_000_000.0
            })),
            // MPLADS ongoing with released_inr but missing sanctioned_inr -> unevaluable
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-NOSANC",
                "work_status": "in_progress",
                "released_inr": 900_000.0,
                "months_elapsed": 15.0
            })),
        ];
        let out = run_m7(&records, &Context::new()).expect("m7 ec16");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 4);

        // EC-18: PMGSY work_id with siphoning neutralized in citation
        let neut_rec = vec![rec(json!({
            "scheme": "PMGSY",
            "work_id": "PKG-SIPHONING-01",
            "entity_name": "Rural Works Division",
            "sanctioned_cost_inr": 10_000_000.0,
            "expenditure_inr": 9_500_000.0,
            "sanctioned_km": 10.0,
            "completed_km": 2.0
        }))];
        let out_n = run_m7(&neut_rec, &Context::new()).expect("m7 ec18");
        assert_eq!(out_n.leads.len(), 1);
        let ex = out_n.leads[0].citations[0].excerpt.as_deref().unwrap_or("");
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(ex).is_empty());
    }

    #[test]
    fn audit_26_and_31_pmgsy_missing_expenditure_unevaluable_and_honest_title() {
        // #26: Missing/"NA" expenditure must NOT default to 0.0 (fin_pct=0%), must be unevaluable
        let na_exp = vec![rec(json!({
            "scheme": "PMGSY",
            "work_id": "PM-NA-EXP",
            "sanctioned_cost_inr": 10_000_000.0,
            "expenditure_inr": "NA",
            "sanctioned_km": 10.0,
            "completed_km": 10.0
        }))];
        let out_na = run_m7(&na_exp, &Context::new()).expect("m7 #26 na");
        assert!(out_na.leads.is_empty());
        assert_eq!(out_na.cleared_count, 0);
        assert_eq!(out_na.unevaluable_count, 1);

        // #26 + #31: DLP-only lead with missing expenditure must NOT fabricate "INR 0" or "Physical-Financial Gap Lead"
        let dlp_na = vec![rec(json!({
            "scheme": "PMGSY",
            "work_id": "PM-DLP-NA",
            "sanctioned_cost_inr": 10_000_000.0,
            "expenditure_inr": "NA",
            "sanctioned_km": 10.0,
            "completed_km": 10.0,
            "dlp_quality_unsatisfactory": true
        }))];
        let out_dlp =
            crate::run_engine("M7", &dlp_na, &Context::new()).expect("run_engine M7 #26/#31");
        assert_eq!(out_dlp.leads.len(), 1);
        assert!(!out_dlp.leads[0].summary.contains("INR 0"));
        assert!(out_dlp.leads[0]
            .summary
            .contains("cumulative expenditure unrecorded"));
        assert_eq!(
            out_dlp.leads[0].anomaly_metrics.get("expenditure_inr"),
            Some(&Value::Null)
        );
        assert_eq!(
            out_dlp.leads[0]
                .anomaly_metrics
                .get("financial_progress_pct"),
            Some(&Value::Null)
        );
        assert!(!out_dlp.leads[0]
            .title
            .contains("Physical-Financial Gap Lead"));
        assert!(out_dlp.leads[0]
            .title
            .contains("DLP Quality Verification Lead"));

        // #31: 100%-complete road flagged solely for DLP quality or low-bid delay must NOT be titled Physical-Financial Gap Lead
        let non_gap = vec![
            rec(json!({
                "scheme": "PMGSY",
                "work_id": "PM-DLP-100",
                "sanctioned_cost_inr": 10_000_000.0,
                "expenditure_inr": 10_000_000.0,
                "sanctioned_km": 10.0,
                "completed_km": 10.0,
                "dlp_quality_unsatisfactory": true
            })),
            rec(json!({
                "scheme": "PMGSY",
                "work_id": "PM-LOWBID-100",
                "sanctioned_cost_inr": 10_000_000.0,
                "expenditure_inr": 10_000_000.0,
                "dpr_cost_inr": 10_000_000.0,
                "awarded_cost_inr": 7_000_000.0,
                "delay_months": 8.0,
                "sanctioned_km": 10.0,
                "completed_km": 10.0
            })),
        ];
        let out_ng = crate::run_engine("M7", &non_gap, &Context::new()).expect("run_engine M7 #31");
        assert_eq!(out_ng.leads.len(), 2);
        for lead in &out_ng.leads {
            assert!(
                !lead.title.contains("Physical-Financial Gap Lead"),
                "must not mislabel non-gap lead: {}",
                lead.title
            );
        }
    }

    #[test]
    fn audit_27_and_12_mgnrega_non_breaching_sa_severity_and_neutrality() {
        // #27: Minor 42% material breach (excess 20L -> Medium) paired with 90%-recovered social audit
        // (unrecovered = 5M, 10% < 50%, has_sa_breach = false) must NOT escalate to Critical!
        let ratio_plus_ok_sa = vec![rec(json!({
            "scheme": "MGNREGA",
            "work_id": "MGN-FRAUD-AUDIT-01",
            "entity_name": "Anti-Corruption Block Office",
            "wage_spend_inr": 58_000_000.0,
            "material_spend_inr": 42_000_000.0,
            "social_audit_flagged_inr": 50_000_000.0,
            "social_audit_recovered_inr": 45_000_000.0,
            "jurisdiction": "Anti-Corruption State",
            "fiscal_year": "FY-THEFT-2024"
        }))];
        let out = crate::run_engine("M7", &ratio_plus_ok_sa, &Context::new())
            .expect("run_engine M7 must pass neutrality lint on MGNREGA work_id");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].severity,
            Severity::Medium,
            "non-breaching 10% social-audit unrecovered amount must not escalate severity to Critical"
        );
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(
            out.leads[0].anomaly_metrics["work_id"]
                .as_str()
                .unwrap_or("")
        )
        .is_empty());

        // #12: MPLADS status_raw containing a forbidden term must pass run_engine neutrality lint
        let mplads_toxic = vec![rec(json!({
            "scheme": "MPLADS",
            "work_id": "MP-SCAM-01",
            "work_status": "stalled pending anti-corruption fraud inquiry",
            "sanctioned_inr": 2_000_000.0,
            "released_inr": 1_800_000.0,
            "months_elapsed": 18.0,
            "has_geotag_photo": false
        }))];
        let out_mp = crate::run_engine("M7", &mplads_toxic, &Context::new())
            .expect("run_engine M7 must pass neutrality lint on MPLADS status_raw");
        assert_eq!(out_mp.leads.len(), 1);
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(
            out_mp.leads[0].anomaly_metrics["work_status"]
                .as_str()
                .unwrap_or("")
        )
        .is_empty());
    }

    #[test]
    fn vb_hardening_m7_urls_ist_dates_epsilons_overflow_neg_pct_na_prefix_max_leads_and_empty() {
        // VB-L74: empty records -> unevaluable_count = 1
        let empty_out = run_m7(&[], &Context::new()).expect("m7 empty");
        assert_eq!(empty_out.unevaluable_count, 1);

        // VB-M112: midnight IST timestamp in UTC shifts to 2024-04-01 IST
        assert_eq!(
            parse_date(Some(&json!("2024-03-31T18:30:00.000Z"))),
            NaiveDate::from_ymd_opt(2024, 4, 1)
        );

        // VB-M113: exact 60:40 MGNREGA (0.28 / (0.42 + 0.28) = 40.00000000000001%) must CLEAR,
        // exact 90% PMGSY (6.3 / 7.0 = 89.99999999999999%) must FLAG,
        // negative explicit percentages must be unevaluable,
        // overflowing crore/lakh scaling must be unevaluable,
        // NAGPUR-01 / NALANDA-12 work IDs must NOT be rejected, NA / N/A must be rejected,
        // VB-H58: unsafe source_url falls back to portal default,
        // VB-H62: null sanction_date falls back to RECOMMENDED DATE.
        let records = vec![
            // Exact 60:40 MGNREGA -> must CLEAR
            rec(json!({
                "scheme": "MGNREGA",
                "entity_name": "Exact 60-40 Block",
                "wage_spend_inr": 0.42,
                "material_spend_inr": 0.28
            })),
            // Exact 90% PMGSY (6.3/7.0) with hostile URL + hostile jurisdiction/FY -> must FLAG with safe portal URL
            rec(json!({
                "scheme": "PMGSY",
                "work_id": "PM-90",
                "sanctioned_cost_inr": 7.0,
                "expenditure_inr": 6.3,
                "sanctioned_km": 10.0,
                "completed_km": 5.0,
                "jurisdiction": "Fraud State",
                "fiscal_year": "FY-Bribery-2024",
                "source_url": "javascript:alert(1)"
            })),
            // Negative explicit percentage -> unevaluable (must NOT fire gap lead)
            rec(json!({
                "scheme": "PMGSY",
                "work_id": "PM-NEG-PCT",
                "financial_progress_pct": 95.0,
                "physical_progress_pct": -10.0
            })),
            // Overflowing MGNREGA lakh -> unevaluable
            rec(json!({
                "scheme": "MGNREGA",
                "Wages(Rs. In Lakhs)": 1e305,
                "Material and skilled Wages(Rs. In Lakhs)": 10.0
            })),
            // MPLADS with NAGPUR-01 work prefix, null sanction_date falling back to RECOMMENDED DATE, and hostile URL
            rec(json!({
                "scheme": "MPLADS",
                "WORK": "NAGPUR-01 - Community Hall",
                "work_status": "in_progress",
                "sanctioned_inr": 2_000_000.0,
                "sanction_date": null,
                "RECOMMENDED DATE": "2023-03-31T18:30:00.000Z",
                "source_url": "http://169.254.169.254/latest/meta-data"
            })),
            // MPLADS with exact "NA - Road" placeholder must fall back to synthetic ID
            rec(json!({
                "scheme": "MPLADS",
                "WORK": "NA - Road",
                "work_status": "in_progress",
                "sanctioned_inr": 2_000_000.0,
                "months_elapsed": 18.0
            })),
            // MPLADS with negative explicit funds_released_pct -> unevaluable
            rec(json!({
                "scheme": "MPLADS",
                "work_id": "MP-NEG-REL",
                "work_status": "completed",
                "funds_released_pct": -5.0
            })),
        ];
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-05-01"));
        let out = crate::run_engine("M7", &records, &ctx).expect("run_engine M7 hardening");
        assert_eq!(out.cleared_count, 1, "exact 60:40 MGNREGA must clear");
        assert_eq!(
            out.unevaluable_count, 3,
            "neg PMGSY, overflow MGNREGA, neg MPLADS"
        );
        assert_eq!(out.leads.len(), 3);

        // VB-M102: direct run_m7 clamps max_leads <= 0 to default cap (5) and > 50 to 50
        let mut ctx_zero = ctx.clone();
        ctx_zero.insert("max_leads".into(), json!(0));
        assert_eq!(resolve_max_leads(&ctx_zero, 5), 5);
        let mut ctx_huge = ctx.clone();
        ctx_huge.insert("max_leads".into(), json!(999));
        assert_eq!(resolve_max_leads(&ctx_huge, 5), 50);
        let out_direct_zero = run_m7(&records, &ctx_zero).expect("direct run_m7 max_leads=0");
        assert_eq!(out_direct_zero.leads.len(), 3);

        let pm90 = out
            .leads
            .iter()
            .find(|l| l.anomaly_metrics["work_id"] == json!("PM-90"))
            .expect("exact 90% PMGSY lead");
        assert_eq!(
            pm90.citations[0].source_url.as_deref(),
            Some("https://ommas.nic.in/")
        );
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(&pm90.jurisdiction).is_empty());
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(&pm90.fiscal_year).is_empty());

        let nagpur = out
            .leads
            .iter()
            .find(|l| l.anomaly_metrics["work_id"] == json!("NAGPUR-01"))
            .expect("NAGPUR-01 work_id must be preserved");
        assert_eq!(
            nagpur.citations[0].source_url.as_deref(),
            Some("https://mplads.mospi.gov.in/")
        );

        let na_fallback = out
            .leads
            .iter()
            .find(|l| l.anomaly_metrics["work_id"] == json!("MPLADS-6"))
            .expect("NA placeholder must fall back to synthetic MPLADS-6");
        assert_eq!(
            na_fallback.anomaly_metrics["is_fallback_identifier"],
            json!(true)
        );
    }

    #[test]
    fn vb2_m34_l10_l17_mplads_negative_release_and_float_bounds_and_digest_gate() {
        // VB2-AWD-M34: completed MPLADS work with negative released_inr or sanctioned_inr <= 0
        // and has_geotag_photo: false must be unevaluable, not cleared.
        let rec_neg: Record = serde_json::from_value(json!({
            "scheme": "MPLADS",
            "work_status": "completed",
            "sanctioned_inr": 1_000_000,
            "released_inr": -500_000,
            "has_geotag_photo": false
        }))
        .unwrap();
        let rec_zero_sanc: Record = serde_json::from_value(json!({
            "scheme": "MPLADS",
            "work_status": "completed",
            "sanctioned_inr": 0,
            "released_inr": 900_000,
            "has_geotag_photo": false
        }))
        .unwrap();
        let out = run_m7(&[rec_neg.clone(), rec_zero_sanc], &Context::new()).unwrap();
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 2);

        // VB2-AWD-L17: extreme floats must not overflow round_dp to Inf or saturate u128 in format_commas_0
        assert!(round_dp(1e307, 2).is_finite());
        assert_eq!(round_dp(1e307, 2), 1e307);
        let big_fmt = format_commas_0(1e40);
        assert!(
            !big_fmt.starts_with("340,282,366"),
            "format_commas_0(1e40) must not saturate to u128::MAX, got {big_fmt}"
        );

        // VB2-AWD-L10: direct run_m7 enforces internal digest gate
        let mut bad_ctx = Context::new();
        bad_ctx.insert("digest_verified".into(), json!(false));
        let bad_out = run_m7(&[rec_neg], &bad_ctx).unwrap();
        assert!(bad_out.leads.is_empty());
        assert_eq!(bad_out.unevaluable_count, 1);
        assert_eq!(bad_out.engine_meta["verdict"], json!("unevaluable"));
    }

    #[test]
    fn pmgsy_scopes_coverage_rejects_corrupt_low_bid_and_zero_part_shares() {
        // 1. Low-bid-only lead must not borrow unevaluated sanctioned_cost into monetary_audited_inr.
        let low_bid_only = rec(json!({
            "scheme": "PMGSY",
            "work_id": "PMGSY-LB-1",
            "sanctioned_cost_inr": 50_000_000.0,
            "dpr_cost_inr": 10_000_000.0,
            "awarded_cost_inr": 7_000_000.0,
            "delay_months": 8
        }));
        let out = run_m7(&[low_bid_only], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.monetary_audited_inr, 10_000_000.0);

        // 2. DLP lead with irreconcilable financial progress must not use unreconciled outlay/exposure.
        let dlp_bad_fin = rec(json!({
            "scheme": "PMGSY",
            "work_id": "PMGSY-DLP-1",
            "sanctioned_cost_inr": 10_000_000.0,
            "expenditure_inr": 9_400_000.0,
            "financial_progress_pct": 40.0,
            "dlp_quality_unsatisfactory": true
        }));
        let out_dlp = run_m7(&[dlp_bad_fin], &Context::new()).unwrap();
        assert_eq!(out_dlp.leads.len(), 1);
        assert_eq!(out_dlp.monetary_audited_inr, 0.0);
        assert_eq!(out_dlp.leads[0].monetary_exposure_inr, 0.0);
        assert!(out_dlp.leads[0].summary.contains("cannot be reconciled"));

        // 3. Unit-conflicting sanction with valid expenditure must say irreconcilable, not unrecorded.
        let dlp_bad_sanc = rec(json!({
            "scheme": "PMGSY",
            "work_id": "PMGSY-DLP-2",
            "sanctioned_cost_inr": 10_000_000.0,
            "COST_OF_WORKS_SANCTIONED": 100.0,
            "expenditure_inr": 5_000_000.0,
            "dlp_quality_unsatisfactory": true
        }));
        let out_sanc = run_m7(&[dlp_bad_sanc], &Context::new()).unwrap();
        assert_eq!(out_sanc.leads.len(), 1);
        assert!(out_sanc.leads[0].summary.contains("cannot be reconciled"));
        assert!(!out_sanc.leads[0]
            .summary
            .contains("sanctioned cost unrecorded"));

        // 4. Negative or malformed low-bid fields must mark row unevaluable rather than cleared.
        let corrupt_delay = rec(json!({
            "scheme": "PMGSY",
            "work_id": "PMGSY-BAD-DELAY",
            "sanctioned_cost_inr": 10_000_000.0,
            "expenditure_inr": 5_000_000.0,
            "sanctioned_km": 10.0,
            "completed_km": 8.0,
            "delay_months": -8
        }));
        let out_corrupt = run_m7(&[corrupt_delay], &Context::new()).unwrap();
        assert_eq!(out_corrupt.unevaluable_count, 1);
        assert_eq!(out_corrupt.cleared_count, 0);

        // 5. progress_share rejects positive reported percentages when part == 0 and total is absent.
        assert_eq!(progress_share(Some(90.0), Some(0.0), None, 80.0), None);
        assert_eq!(progress_share(Some(0.0), Some(0.0), None, 80.0), Some(0.0));
        let mplads_zero_rel = rec(json!({
            "scheme": "MPLADS",
            "work_id": "MP-ZERO-1",
            "work_status": "ongoing",
            "released_inr": 0.0,
            "funds_released_pct": 90.0,
            "months_elapsed": 18
        }));
        let out_mp = run_m7(&[mplads_zero_rel], &Context::new()).unwrap();
        assert_eq!(out_mp.unevaluable_count, 1);
        assert!(out_mp.leads.is_empty());

        // 6. eval_mplads does not fall back past malformed months_elapsed or as_of_date strings.
        let mplads_bad_elapsed = rec(json!({
            "scheme": "MPLADS",
            "work_id": "MP-BAD-ELAPSED",
            "work_status": "ongoing",
            "sanctioned_inr": 1_000_000.0,
            "released_inr": 900_000.0,
            "months_elapsed": "pending",
            "sanction_date": "2023-01-01",
            "as_of_date": "2025-01-01"
        }));
        let out_bad_elapsed = run_m7(&[mplads_bad_elapsed], &Context::new()).unwrap();
        assert!(out_bad_elapsed.leads.is_empty());
        assert_eq!(out_bad_elapsed.unevaluable_count, 1);
    }

    #[test]
    fn eng27_completed_mplads_work_does_not_escalate_to_high_on_stale_months_elapsed() {
        let completed_missing_geotag = rec(json!({
            "scheme": "MPLADS",
            "work_id": "MP-DONE-2020",
            "work_status": "completed",
            "sanction_date": "2020-01-01",
            "sanctioned_inr": 1_000_000.0,
            "released_inr": 900_000.0,
            "has_geotag_photo": false
        }));
        let mut ctx = Context::new();
        ctx.insert("as_of_date".into(), json!("2025-01-01"));
        let out = run_m7(&[completed_missing_geotag], &ctx).unwrap();
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(lead.severity, Severity::Medium);
        assert_eq!(lead.anomaly_metrics["months_elapsed"], Value::Null);
        assert_eq!(lead.anomaly_metrics["elapsed_basis"], Value::Null);
        assert!(!lead.summary.contains("60 months"));

        // Even with explicit months_elapsed >= 24, a completed work (delay_fired == false) must stay Medium when exposure < 5M.
        let completed_explicit_me = rec(json!({
            "scheme": "MPLADS",
            "work_id": "MP-DONE-EXP",
            "work_status": "completed",
            "months_elapsed": 30.0,
            "sanctioned_inr": 1_000_000.0,
            "released_inr": 900_000.0,
            "has_geotag_photo": false
        }));
        let out_exp = run_m7(&[completed_explicit_me], &ctx).unwrap();
        assert_eq!(out_exp.leads.len(), 1);
        assert_eq!(out_exp.leads[0].severity, Severity::Medium);

        // Ongoing work with delay_fired == true and >= 24 months MUST still escalate to High.
        let ongoing_delayed = rec(json!({
            "scheme": "MPLADS",
            "work_id": "MP-ONGOING-2020",
            "work_status": "ongoing",
            "sanction_date": "2020-01-01",
            "sanctioned_inr": 1_000_000.0,
            "released_inr": 900_000.0,
            "has_geotag_photo": true
        }));
        let out_ongoing = run_m7(&[ongoing_delayed], &ctx).unwrap();
        assert_eq!(out_ongoing.leads.len(), 1);
        assert_eq!(out_ongoing.leads[0].severity, Severity::High);
    }
}
