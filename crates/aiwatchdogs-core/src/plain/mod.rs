//! Plain-language headlines, briefs, and structured explanations for public findings.
//!
//! Deterministic — built solely from stored finding fields, never calling an LLM or the network.
//! Enforces strict character limits (`HEADLINE_MAX = 110`, `BRIEF_MAX = 260`) and full
//! BNS Sec 356 neutrality compliance across every methodology renderer (`UB1`, `P1`, `P5`,
//! `P6`, `P7`, `P8`, `P9`, `P10`, `OR1`, and generic fallback for `M1–M8`, `W1`, `S1`, `R1`, `X1`).

pub mod cleared;
pub mod common;
pub mod or1;
pub mod p1;
pub mod p10;
pub mod p5;
pub mod p6;
pub mod p7;
pub mod p8;
pub mod p9;
pub mod ub1;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::plain::common::{
    char_len, clean_str, clean_val, clip, fmt_days_f64, fmt_inr_f64, fmt_pct_f64, generic, metrics,
    num, round_to, BRIEF_MAX, HEADLINE_MAX,
};
use crate::safety::{contains_pii, scan_forbidden_terms, scrub_pii};

const MAX_HEADLINE_EXPOSURE_INR: f64 = 1e15;
const MAX_HEADLINE_PCT_DIFF: f64 = 100_000.0;

/// Reader-facing headline (`<= 110` chars) and one-line brief (`<= 260` chars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainBrief {
    pub headline: String,
    pub brief: String,
}

/// Full plain-language explanation returned by [`render_plain_finding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainExplanation {
    pub headline: String,
    pub brief: String,
    pub detail: String,
    pub headline_metric: Option<String>,
    pub caution: Option<String>,
}

fn dispatch_writer(code: &str, finding: &Value) -> (String, String) {
    match code {
        "P1" => p1::render(finding),
        "P5" => p5::render(finding),
        "P6" => p6::render(finding),
        "P7" => p7::render(finding),
        "P8" => p8::render(finding),
        "P9" => p9::render(finding),
        "P10" => p10::render(finding),
        "UB1" => ub1::render(finding),
        "OR1" => or1::render(finding),
        _ => (String::new(), String::new()),
    }
}

fn finalize_brief(raw_brief: &str) -> String {
    let mut brief = clean_str(raw_brief);
    if brief.is_empty() {
        return brief;
    }
    if char_len(&brief) > BRIEF_MAX {
        brief = clip(&brief, BRIEF_MAX);
    } else if !brief.ends_with(['.', '…', '!', '?']) {
        if char_len(&brief) >= BRIEF_MAX {
            brief = clip(&brief, BRIEF_MAX - 1);
            if !brief.is_empty() && !brief.ends_with(['.', '…', '!', '?']) {
                brief.push('.');
            }
        } else {
            brief.push('.');
        }
    }
    brief
}

fn extract_headline_metric(finding: &Value) -> Option<String> {
    let m_opt = metrics(finding);
    let exposure_allowed = m_opt.is_none_or(|m| {
        !m.get("amount_disclosed")
            .is_some_and(|v| v.as_bool() != Some(true))
            && !m
                .get("compensation_inr_verified")
                .is_some_and(|v| v.as_bool() != Some(true))
    });
    if exposure_allowed {
        if let Some(v) = num(finding.get("monetary_exposure_inr"))
            .filter(|&v| v > 0.0 && v <= MAX_HEADLINE_EXPOSURE_INR)
        {
            let inr = fmt_inr_f64(v);
            if !inr.is_empty() {
                return Some(inr);
            }
        }
    }
    let m = m_opt?;
    let code = clean_val(finding.get("methodology_code")).to_ascii_uppercase();
    let p6_status = if code == "P6" || m.contains_key("recorded_status") {
        Some(p6::resolved_status(finding, m))
    } else {
        None
    };
    let overrun_verified = m
        .get("stage_2_continued_detention_verified")
        .and_then(Value::as_bool)
        == Some(true)
        && !m
            .get("overrun_days_verified")
            .is_some_and(|v| v.as_bool() != Some(true));
    for key in [
        "overrun_days",
        "delay_days",
        "days_elapsed",
        "fulfillment_days",
    ] {
        if key == "overrun_days" && !overrun_verified {
            continue;
        }
        if let Some(st) = p6_status {
            match key {
                "days_elapsed" if st != "pending" => continue,
                "fulfillment_days"
                    if !matches!(st, "partly_implemented" | "dropped" | "fully_implemented") =>
                {
                    continue;
                }
                _ => {}
            }
        }
        if let Some(v) = num(m.get(key)) {
            if matches!(key, "days_elapsed" | "fulfillment_days") && v.fract() != 0.0 {
                continue;
            }
            let rounded = v.round();
            if rounded.is_finite() && (1.0..=1_000_000.0).contains(&rounded) {
                let d = fmt_days_f64(rounded);
                if !d.is_empty() {
                    return Some(d);
                }
            }
        }
    }
    if let Some(v) = num(m.get("pct_difference")) {
        if v.is_finite() && v != 0.0 && v.abs() <= MAX_HEADLINE_PCT_DIFF {
            let abs = v.abs();
            let rounded = round_to(abs, if abs < 100.0 { 1 } else { 0 });
            if rounded.is_finite() && rounded > 0.0 {
                let p = fmt_pct_f64(v);
                if !p.is_empty() {
                    return Some(if v < 0.0 { format!("-{p}") } else { p });
                }
            }
        }
    }
    for key in [
        "unspent_pct",
        "revised_cut_pct",
        "single_teacher_share_pct",
        "winner_share_by_count_pct",
    ] {
        if let Some(v) = num(m.get(key)) {
            if v.is_finite() && v > 0.0 && v <= 100.0 {
                let rounded = round_to(v, if v < 100.0 { 1 } else { 0 });
                if rounded.is_finite() && rounded > 0.0 {
                    let p = fmt_pct_f64(v);
                    if !p.is_empty() {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

fn methodology_caution(code: &str) -> Option<String> {
    let note = match code {
        "OR1" => {
            "This is a deterministic match on published CAG report wording, not a conclusion about any specific payment."
        }
        "P7" => {
            "Single-bid or repeat-winner counts reflect portal records and may have lawful explanations such as OEM/proprietary procurement or emergency sanctions."
        }
        "P9" => {
            "Examination schedule changes reflect official notices and may stem from judicial review, weather, calendar clashes, or administrative precautions."
        }
        "P10" => {
            "Custody and release observations summarize published court orders and oversight records without alleging individual misconduct."
        }
        _ => {
            "Public record divergence observed from official documents; lawful administrative explanations may apply."
        }
    };
    Some(note.to_string())
}

fn plain_brief_internal(finding: &Value) -> (PlainBrief, bool) {
    if !finding.is_object() {
        return (
            PlainBrief {
                headline: "Public record observation".to_string(),
                brief: String::new(),
            },
            false,
        );
    }
    let code = clean_val(finding.get("methodology_code")).to_ascii_uppercase();
    let (mut headline, mut brief) = if cleared::is_cleared_record(finding) {
        cleared::render(finding)
    } else {
        dispatch_writer(&code, finding)
    };
    headline = scrub_pii(&headline);
    brief = scrub_pii(&brief);
    if !clean_str(&headline).is_empty()
        && !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty()
    {
        headline.clear();
        brief.clear();
    }
    let mut suppress_raw_summary =
        !clean_str(&headline).is_empty() || matches!(code.as_str(), "P9" | "P10");
    if clean_str(&headline).is_empty() {
        if code == "P9" {
            headline = "Public examination schedule notice".to_string();
            brief.clear();
            suppress_raw_summary = true;
        } else if code == "P10" {
            headline = "Official record on custody and release".to_string();
            brief.clear();
            suppress_raw_summary = true;
        } else {
            let (gh_raw, gb_raw) = generic(finding);
            let gh = scrub_pii(&gh_raw);
            let gb = scrub_pii(&gb_raw);
            headline = if scan_forbidden_terms(&gh).is_empty() {
                gh
            } else {
                "Public record observation".to_string()
            };
            brief = if scan_forbidden_terms(&gb).is_empty() {
                gb
            } else {
                suppress_raw_summary = true;
                String::new()
            };
        }
    }
    let mut final_headline = clip(&headline, HEADLINE_MAX);
    for _ in 0..8 {
        let scrubbed = scrub_pii(&final_headline);
        let next = if char_len(&scrubbed) > HEADLINE_MAX {
            clip(&scrubbed, HEADLINE_MAX)
        } else {
            scrubbed
        };
        if next == final_headline {
            break;
        }
        final_headline = next;
    }
    if final_headline.is_empty()
        || contains_pii(&final_headline)
        || !scan_forbidden_terms(&final_headline).is_empty()
    {
        final_headline = "Public record observation".to_string();
    }
    let mut final_brief = finalize_brief(&brief);
    for _ in 0..8 {
        let scrubbed = scrub_pii(&final_brief);
        let next = if char_len(&scrubbed) > BRIEF_MAX {
            finalize_brief(&scrubbed)
        } else {
            scrubbed
        };
        if next == final_brief {
            break;
        }
        final_brief = next;
    }
    if !final_brief.is_empty()
        && (contains_pii(&final_brief) || !scan_forbidden_terms(&final_brief).is_empty())
    {
        final_brief.clear();
        suppress_raw_summary = true;
    }
    (
        PlainBrief {
            headline: final_headline,
            brief: final_brief,
        },
        suppress_raw_summary,
    )
}

/// Render `PlainBrief { headline, brief }` matching Python's `plain_brief(finding)`.
pub fn plain_brief(finding: &Value) -> PlainBrief {
    plain_brief_internal(finding).0
}

/// Render a full [`PlainExplanation`] for a serialized finding JSON value.
///
/// Guarantees `brief.chars().count() <= 260`, `headline.chars().count() <= 110`,
/// and zero BNS Sec 356 forbidden terms.
pub fn render_plain_finding(finding: &Value) -> PlainExplanation {
    let (pb, suppress_raw_summary) = plain_brief_internal(finding);
    let code = if finding.is_object() {
        clean_val(finding.get("methodology_code")).to_ascii_uppercase()
    } else {
        String::new()
    };

    let raw_summary = scrub_pii(&clean_val(finding.get("summary")));
    let detail = if !pb.brief.is_empty() {
        pb.brief.clone()
    } else if !suppress_raw_summary
        && !raw_summary.is_empty()
        && scan_forbidden_terms(&raw_summary).is_empty()
    {
        raw_summary
    } else {
        pb.headline.clone()
    };

    PlainExplanation {
        headline: pb.headline,
        brief: pb.brief,
        detail,
        headline_metric: extract_headline_metric(finding),
        caution: methodology_caution(&code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn p8_preserves_lakh_crore_pin_codes_and_backticks() {
        let cag_finding = json!({
            "methodology_code": "P8",
            "rule_triggered": "P8-ARREARS-OR-UNFUNDED-PROMISE",
            "monetary_exposure_inr": 1.5e12,
            "anomaly_metrics": {
                "scheme_name": "Union CAG Audit — State Finances Audit",
                "revised_metric": "CAG finding: ₹1.5 lakh crore",
                "metric_unit": "CAG audited outlay / delivery variance",
                "state_or_ut": "Maharashtra",
                "walkback_summary": "CAG Audit Finding (p.12): Unpaid liabilities stood at ₹1.5 lakh crore."
            }
        });
        let (head, brief) = p8::render(&cag_finding);
        assert!(head.contains("₹1.5 lakh crore"), "head={head}");
        assert!(
            !head.replace("₹1.5 lakh crore", "").contains("₹1.5 lakh "),
            "head={head}"
        );
        assert!(!brief.is_empty());

        assert!(p8::tidy("PIN 110001").contains("110001"));
        assert!(!p8::tidy("PIN 110001").contains("1,10,001"));
        assert!(p8::tidy("Notification No. 123456").contains("123456"));
        assert!(!p8::tidy("Field `scheme_code` updated").contains('₹'));
    }

    #[test]
    fn ub1_and_p1_avoid_rounding_contradictions_and_word_cut_underflow() {
        assert_eq!(
            ub1::word_cut("National Rural Employment Guarantee Scheme", 0),
            ""
        );
        assert_eq!(
            ub1::word_cut("National Rural Employment Guarantee Scheme", -10),
            ""
        );

        let ub_finding = json!({
            "methodology_code": "UB1",
            "entity_name": "Rural Roads (Ministry of Rural Development)",
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
            "anomaly_metrics": {
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 100.4,
                "actual": 100.0,
                "unspent": 0.4,
                "unspent_pct": 0.4,
                "actual_printed": true
            }
        });
        let (_, ub_brief) = ub1::render(&ub_finding);
        assert!(ub_brief.contains("₹100.4 crore"), "got {ub_brief}");
        assert!(ub_brief.contains("₹40 lakh"), "got {ub_brief}");

        let p1_finding = json!({
            "methodology_code": "P1",
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "monetary_exposure_inr": 4_000_000.0,
            "rule_triggered": "P1-RE-VS-BE>10%",
            "anomaly_metrics": {
                "line_key": "goa-police-4055",
                "compare": "re_vs_be",
                "re": 100.4,
                "be": 100.0,
                "unit": "crore",
                "pct_difference": 0.4
            },
            "summary": ""
        });
        let (_, p1_brief) = p1::render(&p1_finding);
        assert!(p1_brief.contains("₹100 crore"), "got {p1_brief}");
        assert!(p1_brief.contains("₹100.4 crore"), "got {p1_brief}");
        assert!(p1_brief.contains("₹40 lakh"), "got {p1_brief}");
    }

    #[test]
    fn p9_preserves_multi_group_parens_and_enforces_caution_on_special() {
        assert_eq!(
            p9::unwrap_outer_parens("(Prelims) and (Mains)"),
            "(Prelims) and (Mains)"
        );
        assert_eq!(
            p9::unwrap_outer_parens("(Single Wrapper)"),
            "Single Wrapper"
        );

        let caution_special = json!({
            "methodology_code": "P9",
            "rule_triggered": "P9-DELAYED",
            "entity_name": "CBSE",
            "anomaly_metrics": {
                "authority": "Central Board of Secondary Education (CBSE)",
                "exam_name": "CBSE Board Examination Affiliation Action — Alleged Cheating Region",
                "cycle_or_stage": "Disaffiliated over alleged mass cheating and scam",
                "disruption_type": "delayed"
            }
        });
        let (head, brief) = p9::render(&caution_special);
        let combined = format!("{head} {brief}").to_lowercase();
        assert!(!combined.contains("cheating"), "got {combined}");
        assert!(!combined.contains("scam"), "got {combined}");
    }

    #[test]
    fn p10_preserves_state_and_central_jail_and_guards_caution() {
        assert_eq!(
            p10::clean_prison_name("State and Central Jail"),
            "State and Central Jail"
        );
        assert_eq!(
            p10::clean_prison_name("Central Prison, Rongyek and to the Jail Authority fo"),
            "Central Prison, Rongyek"
        );

        let doc_caution = json!({
            "methodology_code": "P10",
            "rule_triggered": "P10-STATUTORY-UNLAWFUL-DETENTION",
            "entity_name": "NHRC",
            "anomaly_metrics": {
                "portal_category": "nhrc_shrc",
                "acquittal_court": "NHRC",
                "acquittal_order_type": "institutional_compliance_review",
                "case_title": "NHRC Report: Alleged Illegal Detention and Unlawful Custody"
            }
        });
        let (head, _) = p10::render(&doc_caution);
        let low = head.to_lowercase();
        assert!(!low.contains("illegal"), "got {head}");
        assert!(!low.contains("alleged"), "got {head}");
        assert!(!low.contains("unlawful"), "got {head}");
    }

    #[test]
    fn p7_guards_unbounded_shares_and_masks_opc() {
        let finding = json!({
            "methodology_code": "P7",
            "rule_triggered": "P7-REPEAT-WINNER",
            "entity_name": "Public Works Department",
            "jurisdiction": "State:Assam",
            "monetary_exposure_inr": 5_000_000.0,
            "anomaly_metrics": {
                "signal_category": "repeat_winner_concentration",
                "triggered_rules": ["P7-REPEAT-WINNER", "P7-HIGH-AWARD-COUNT-SHARE", "P7-HIGH-AWARD-VALUE-SHARE"],
                "winner_name": "RAMESH KUMAR OPC PRIVATE LIMITED",
                "winner_total_wins": 5,
                "winner_share_by_count_pct": 500.0,
                "winner_share_by_value_pct": 500.0
            }
        });
        let (head, brief) = p7::render(&finding);
        let combined = format!("{head} {brief}");
        assert!(!combined.contains("500%"), "got {combined}");
        assert!(
            !combined.to_lowercase().contains("ramesh"),
            "got {combined}"
        );
    }

    #[test]
    fn dispatcher_handles_non_objects_generic_fallback_and_strict_brief_max() {
        assert_eq!(
            plain_brief(&Value::Null),
            PlainBrief {
                headline: "Public record observation".into(),
                brief: String::new()
            }
        );
        assert_eq!(
            plain_brief(&json!("not an object")),
            PlainBrief {
                headline: "Public record observation".into(),
                brief: String::new()
            }
        );

        let long_summary = "a".repeat(BRIEF_MAX);
        let expl = render_plain_finding(&json!({
            "methodology_code": "M1",
            "title": "Procurement Pattern Lead: Single-bid contract observation",
            "summary": long_summary,
            "monetary_exposure_inr": 25_000_000.0
        }));
        assert!(char_len(&expl.headline) <= HEADLINE_MAX);
        assert!(char_len(&expl.brief) <= BRIEF_MAX);
        assert_eq!(expl.headline_metric.as_deref(), Some("₹2.5 crore"));
        assert!(expl.caution.is_some());

        // Exact-length finalize_brief never exceeds BRIEF_MAX when adding '.'
        let exact = finalize_brief(&"x".repeat(BRIEF_MAX));
        assert!(char_len(&exact) <= BRIEF_MAX);
    }

    #[test]
    fn p5_p6_and_or1_render_cleanly() {
        let p5_finding = json!({
            "methodology_code": "P5",
            "jurisdiction": "State:Assam",
            "fiscal_year": "FY2023-24",
            "rule_triggered": "P5-CONCENTRATION-OVERCROWDING",
            "anomaly_metrics": {
                "state_name": "Assam",
                "triggered_rules": ["single_teacher_share_ge_10pct", "students_per_single_teacher_gt_30"],
                "single_teacher_schools": 3500,
                "total_schools": 25000,
                "single_teacher_share_pct": 14.0,
                "single_teacher_enrolments": 122500,
                "students_per_single_teacher": 35.0
            }
        });
        let pb5 = plain_brief(&p5_finding);
        assert!(pb5.headline.contains("Assam"));
        assert!(pb5.brief.contains("UDISE+"));

        let p6_finding = json!({
            "methodology_code": "P6",
            "entity_name": "Ministry of Railways",
            "rule_triggered": "P6-OVERDUE-PENDING",
            "anomaly_metrics": {
                "house": "Lok Sabha",
                "subject": "ELECTRIFICATION OF RAIL ROUTES",
                "recorded_status": "pending",
                "days_elapsed": 450,
                "promise_date": "2024-02-01",
                "as_of_date": "2025-04-26",
                "extensions_count": 2
            }
        });
        let pb6 = plain_brief(&p6_finding);
        assert!(pb6.headline.contains("Lok Sabha"));
        assert!(pb6.brief.contains("twice"));

        let or1_finding = json!({
            "methodology_code": "OR1",
            "entity_name": "Union Government (Railways)",
            "rule_triggered": "OR1-DUPLICATE-BILLING",
            "monetary_exposure_inr": 1_500_000.0,
            "anomaly_metrics": {
                "report_no": "Report No. 12 of 2024",
                "page": 42,
                "para_number": "3.2.1",
                "matched_signals": ["double payment", "same invoice"],
                "agencies_mentioned": ["Ministry of Railways"]
            }
        });
        let pb_or1 = plain_brief(&or1_finding);
        assert!(pb_or1.headline.contains("double payment"));
        assert!(pb_or1.brief.contains("not a finding about any one payment"));
    }

    #[test]
    fn wave1_plain_regressions_co09_co13_co17_co18_co19_co22_ve07() {
        // CO-09: multi-byte UTF-8 in P9 authority/exam names must never panic
        let p9_utf8 = json!({
            "methodology_code": "P9",
            "rule_triggered": "P9-POSTPONED",
            "anomaly_metrics": {
                "authority": "परीक्षा Board (₹TEST)",
                "exam_name": "परीक्षा — Recruitment Examination 2025",
                "disruption_type": "postponed",
                "delay_days": 14
            }
        });
        let (h9, _) = p9::render(&p9_utf8);
        assert!(!h9.is_empty());

        // CO-13: extract_headline_metric gates unverified overrun_days, bounds shares, keeps sign
        let unverified_overrun = json!({
            "methodology_code": "P10",
            "anomaly_metrics": {
                "overrun_days": 45,
                "stage_2_continued_detention_verified": false
            }
        });
        assert_eq!(
            render_plain_finding(&unverified_overrun).headline_metric,
            None
        );

        let verified_overrun = json!({
            "methodology_code": "P10",
            "anomaly_metrics": {
                "overrun_days": 45,
                "stage_2_continued_detention_verified": true,
                "overrun_days_verified": true
            }
        });
        assert_eq!(
            render_plain_finding(&verified_overrun)
                .headline_metric
                .as_deref(),
            Some("45 days")
        );

        let invalid_share = json!({
            "methodology_code": "P7",
            "anomaly_metrics": {
                "winner_share_by_count_pct": 500.0
            }
        });
        assert_eq!(render_plain_finding(&invalid_share).headline_metric, None);

        let neg_diff = json!({
            "methodology_code": "P1",
            "anomaly_metrics": {
                "pct_difference": -35.0
            }
        });
        assert_eq!(
            render_plain_finding(&neg_diff).headline_metric.as_deref(),
            Some("-35%")
        );

        // CO-17: P9 tainted who drops who; P10 caution-rejected headline never leaks via generic()
        let p9_tainted_who = json!({
            "methodology_code": "P9",
            "rule_triggered": "P9-POSTPONED",
            "anomaly_metrics": {
                "authority": "Anti-Cheating Examination Board",
                "exam_name": "Paper Leak Investigation Exam",
                "disruption_type": "postponed",
                "delay_days": 10
            }
        });
        let pb_p9 = plain_brief(&p9_tainted_who);
        assert!(
            !pb_p9.headline.to_lowercase().contains("cheating")
                && !pb_p9.headline.to_lowercase().contains("leak"),
            "CO-17 P9 leaked caution term: {:?}",
            pb_p9
        );

        let p10_caution = json!({
            "methodology_code": "P10",
            "title": "Custodial death and illegal detention complaint",
            "summary": "Unfiltered raw summary alleging arrest misconduct.",
            "anomaly_metrics": {
                "acquittal_court": "High Court of Allahabad",
                "acquittal_order_type": "bail_release_order",
                "case_title": "Alleged Illegal Detention and Murder Trial"
            }
        });
        let pb_p10 = plain_brief(&p10_caution);
        let p10_low = format!("{} {}", pb_p10.headline, pb_p10.brief).to_lowercase();
        assert!(
            !p10_low.contains("illegal detention"),
            "CO-17 leaked via generic(): {pb_p10:?}"
        );
        assert!(
            !p10_low.contains("custodial death"),
            "CO-17 leaked via generic(): {pb_p10:?}"
        );

        // CO-18: p8::tidy must not corrupt FIRs/DPRs/ATRs into FI₹/DP₹/AT₹
        assert_eq!(
            p8::tidy("FIRs 120, DPRs 2024, ATRs 15, Rs. 500, INR 200"),
            "FIRs 120, DPRs 2024, ATRs 15, ₹500, ₹200"
        );

        // CO-19: first_sentence skips Govt., No., Dr., Rs. abbreviations
        assert_eq!(
            common::first_sentence(
                "Govt. Order No. 42 by Dr. Rao approved Rs. 5 crore. Balance remains unspent."
            ),
            "Govt. Order No. 42 by Dr. Rao approved Rs. 5 crore."
        );

        // CO-22: fmt_inr_f64 suppresses sub-rupee values instead of printing ₹0
        assert_eq!(common::fmt_inr_f64(0.4), "");

        // VE-07: P5-CONCENTRATION-UNDERSTAFFING fallback populates SHARE and GOV signals
        let p5_under = json!({
            "methodology_code": "P5",
            "rule_triggered": "P5-CONCENTRATION-UNDERSTAFFING",
            "anomaly_metrics": {
                "state_name": "Jharkhand",
                "academic_year": "2023-24",
                "single_teacher_schools": 5000,
                "total_schools": 35000,
                "single_teacher_share_pct": 14.3,
                "gov_primary_1_5_schools": 20000,
                "gov_primary_1_5_teachers": 36000,
                "gov_primary_teachers_per_school": 1.8
            }
        });
        let (h5, b5) = p5::render(&p5_under);
        assert!(h5.contains("14.3%"), "VE-07 P5 headline={h5:?}");
        assert!(
            b5.contains("1.8 teachers each"),
            "VE-07 P5 brief missing GOV sentence: {b5:?}"
        );
    }

    #[test]
    fn audit08_09_10_20_23_plain_regressions() {
        // #8: P10 cleared brief must NOT fall back to unfiltered finding["summary"] in detail
        let p10_cleared = json!({
            "methodology_code": "P10",
            "title": "Custody order",
            "summary": "Unfiltered raw summary alleging arrest misconduct and unlawful detention.",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "bail_release_order",
                "acquittal_court": "High Court of Allahabad",
                "prison_name": "Illegal Detention Cell Jail"
            }
        });
        let expl10 = render_plain_finding(&p10_cleared);
        assert!(
            expl10.brief.is_empty(),
            "expected cleared brief, got {:?}",
            expl10.brief
        );
        assert_eq!(expl10.detail, expl10.headline);
        assert!(!expl10.detail.to_ascii_lowercase().contains("unlawful"));
        assert!(!expl10.detail.to_ascii_lowercase().contains("arrest"));

        // #8: P9 cleared brief must NOT fall back to unfiltered finding["summary"] in detail
        let p9_cleared = json!({
            "methodology_code": "P9",
            "rule_triggered": "P9-POSTPONED",
            "summary": "Raw summary alleging paper leak and cheating arrest.",
            "anomaly_metrics": {
                "authority": "Anti-Cheating Examination Board",
                "exam_name": "Paper Leak Recruitment Exam",
                "disruption_type": "postponed",
                "delay_days": 10
            }
        });
        let expl9 = render_plain_finding(&p9_cleared);
        assert!(!expl9.detail.to_ascii_lowercase().contains("cheating"));
        assert!(!expl9.detail.to_ascii_lowercase().contains("leak"));
        assert!(!expl9.detail.to_ascii_lowercase().contains("arrest"));

        // #9: Long court name in P10 must NOT return ("", "") and fall back to generic()
        let p10_long_court = json!({
            "methodology_code": "P10",
            "title": "Custodial death and alleged unlawful detention",
            "summary": "Unverified 208 days overrun in alleged illegal custody.",
            "anomaly_metrics": {
                "portal_category": "court_portal",
                "acquittal_order_type": "bail_release_order",
                "acquittal_court": "Special Court of the Additional District and Sessions Judge-cum-Special Judge (SC/ST Act), Muzaffarpur",
                "overrun_days": 208,
                "stage_2_continued_detention_verified": false
            }
        });
        let expl_long = render_plain_finding(&p10_long_court);
        let low_long = format!(
            "{} {} {}",
            expl_long.headline, expl_long.brief, expl_long.detail
        )
        .to_ascii_lowercase();
        assert!(!expl_long.headline.is_empty());
        assert!(!low_long.contains("custodial death"), "got {expl_long:?}");
        assert!(!low_long.contains("unlawful"), "got {expl_long:?}");
        assert!(!low_long.contains("illegal"), "got {expl_long:?}");
        assert!(!low_long.contains("208"), "got {expl_long:?}");

        // #10: P6-FOLLOWUP-GAP with missing_followup_reference + fulfillment_days must not fabricate statement laid
        let p6_missing = json!({
            "methodology_code": "P6",
            "entity_name": "Ministry of Finance",
            "rule_triggered": "P6-FOLLOWUP-GAP",
            "anomaly_metrics": {
                "house": "Lok Sabha",
                "subject": "PUBLIC SECTOR BANK COMPLIANCE",
                "recorded_status": "fully_implemented",
                "followup_date": "2024-03-20",
                "fulfillment_days": 50,
                "norm_days": 90,
                "followup_text_status": "missing_followup_reference"
            }
        });
        let (h6, b6) = p6::render(&p6_missing);
        assert!(
            h6.contains("missing") || h6.contains("no follow-up"),
            "h6={h6:?}"
        );
        assert!(!b6.contains("in a statement laid on"), "b6={b6:?}");
        assert!(
            b6.contains("no linked follow-up reference") && b6.contains("after 50 days"),
            "b6={b6:?}"
        );

        // #10: P6 fulfillment_days=0 / days_elapsed=0 must not render "0 days"
        let p6_zero = json!({
            "methodology_code": "P6",
            "entity_name": "Ministry of Finance",
            "rule_triggered": "P6-OVERDUE-PENDING",
            "anomaly_metrics": {
                "house": "Lok Sabha",
                "subject": "DIGITAL AUDIT",
                "recorded_status": "pending",
                "days_elapsed": 0
            }
        });
        let (h6z, b6z) = p6::render(&p6_zero);
        assert!(
            !format!("{h6z} {b6z}").contains("0 days"),
            "got {h6z:?} / {b6z:?}"
        );

        // #20: clipping a statutory exemption phrase must not leak a forbidden term
        let long_title = format!(
            "{} under the Prevention of Corruption Act, 1988",
            "Routine procurement review record ".repeat(3).trim()
        );
        assert!(scan_forbidden_terms(&long_title).is_empty());
        assert!(char_len(&long_title) > HEADLINE_MAX);
        let pb_clip = plain_brief(&json!({
            "methodology_code": "M1",
            "title": long_title,
            "summary": format!(
                "{} under the Prevention of Corruption Act, 1988.",
                "Routine review observation ".repeat(9).trim()
            )
        }));
        assert!(
            scan_forbidden_terms(&pb_clip.headline).is_empty(),
            "clipped headline leaked forbidden term: {:?}",
            pb_clip.headline
        );
        assert!(
            scan_forbidden_terms(&pb_clip.brief).is_empty(),
            "clipped brief leaked forbidden term: {:?}",
            pb_clip.brief
        );

        // #23: sub-unit fractional days/pct and huge floats must never emit "0 days", "0%", "-0%"
        assert_eq!(
            render_plain_finding(&json!({
                "methodology_code": "P9",
                "anomaly_metrics": {"delay_days": 0.4}
            }))
            .headline_metric,
            None
        );
        assert_eq!(
            render_plain_finding(&json!({
                "methodology_code": "P9",
                "anomaly_metrics": {"delay_days": 1e30}
            }))
            .headline_metric,
            None
        );
        assert_eq!(
            render_plain_finding(&json!({
                "methodology_code": "P1",
                "anomaly_metrics": {"pct_difference": -0.01}
            }))
            .headline_metric,
            None
        );
        assert_eq!(
            render_plain_finding(&json!({
                "methodology_code": "UB1",
                "anomaly_metrics": {"unspent_pct": 0.01}
            }))
            .headline_metric,
            None
        );
        let ub_tiny = json!({
            "methodology_code": "UB1",
            "entity_name": "Rural Roads (Ministry of Rural Development)",
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
            "anomaly_metrics": {
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 100.0,
                "actual": 99.99,
                "unspent": 0.01,
                "unspent_pct": 0.01,
                "actual_printed": true
            }
        });
        let (uh, ub) = ub1::render(&ub_tiny);
        assert!(!format!("{uh} {ub}").contains("0%"), "got {uh:?} / {ub:?}");

        let p9_frac = json!({
            "methodology_code": "P9",
            "rule_triggered": "P9-POSTPONED",
            "anomaly_metrics": {
                "authority": "UPSC",
                "exam_name": "Civil Services Examination 2025",
                "disruption_type": "postponed",
                "delay_days": 0.4
            }
        });
        let (h9f, b9f) = p9::render(&p9_frac);
        assert!(
            !format!("{h9f} {b9f}").contains("0 days"),
            "got {h9f:?} / {b9f:?}"
        );
    }

    #[test]
    fn stack01_vb_m56_l35_l36_plain_pii_clip_p9_indian_group_and_extreme_floats() {
        // VB-M56: render_plain_finding scrubs PII across headline/brief/detail
        let pii_finding = json!({
            "methodology_code": "M1",
            "title": "Contact rahul.sharma@gmail.com phone 9876543210",
            "summary": "Citizen PAN ABCDE1234F phone 9876543210 reported.",
            "entity_name": "Dept 9876543210",
            "jurisdiction": "Union of India"
        });
        let rendered = render_plain_finding(&pii_finding);
        for s in [&rendered.headline, &rendered.brief, &rendered.detail] {
            assert!(!s.contains("9876543210"), "VB-M56 leaked phone: {s:?}");
            assert!(!s.contains("ABCDE1234F"), "VB-M56 leaked PAN: {s:?}");
            assert!(
                !s.contains("rahul.sharma@gmail.com"),
                "VB-M56 leaked email: {s:?}"
            );
        }

        // VB-M56: clip must not bisect [REDACTED_*] tokens
        let with_tok = "Alpha beta [REDACTED_PHONE] gamma delta";
        let clipped = clip(with_tok, 18);
        assert!(
            !clipped.contains("[REDACTED") || clipped.contains("[REDACTED_PHONE]"),
            "VB-M56 bisected redaction token: {clipped:?}"
        );

        // VB-M56: p9::exam_label must not emit REDACTED_PHONE as exam title
        let p9_redacted = json!({
            "methodology_code": "P9",
            "rule_triggered": "P9-POSTPONED",
            "anomaly_metrics": {
                "authority": "SSC",
                "exam_name": "Notice [REDACTED_PHONE] Combined Graduate Level Examination",
                "disruption_type": "postponed",
                "delay_days": 30
            }
        });
        let (h9, b9) = p9::render(&p9_redacted);
        assert!(
            !h9.contains("REDACTED_PHONE") && !b9.contains("REDACTED_PHONE"),
            "VB-M56 p9 emitted REDACTED_PHONE: h={h9:?}, b={b9:?}"
        );

        // VB-L35: indian_group handles multi-byte UTF-8 safely and preserves leading '-'
        assert_eq!(common::indian_group("अ12"), "अ12");
        assert_eq!(common::indian_group("-1234"), "-1,234");
        assert_eq!(common::indian_group("-123456"), "-1,23,456");

        // VB-L36: p8 & ub1 must never emit broken "₹ crore" on extreme floats
        let ub_extreme = json!({
            "methodology_code": "UB1",
            "entity_name": "Extreme Scheme",
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
            "anomaly_metrics": {
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 1e307,
                "actual": 1.0,
                "unspent": 1e307,
                "unspent_pct": 99.0,
                "actual_printed": true
            }
        });
        let (uh, ub) = ub1::render(&ub_extreme);
        assert!(
            !uh.contains("₹ crore") && !ub.contains("₹ crore"),
            "VB-L36 ub1 emitted broken currency: h={uh:?}, b={ub:?}"
        );

        let p8_extreme = json!({
            "methodology_code": "P8",
            "rule_triggered": "P8-ARREARS-OR-UNFUNDED-PROMISE",
            "anomaly_metrics": {
                "scheme_name": "CAG Audit — Extreme",
                "metric_unit": "CAG audited",
                "revised_metric": format!("₹{} crore", "9".repeat(308))
            }
        });
        let (p8h, p8b) = p8::render(&p8_extreme);
        assert!(
            !p8h.contains("₹ crore") && !p8b.contains("₹ crore"),
            "VB-L36 p8 emitted broken currency: h={p8h:?}, b={p8b:?}"
        );
    }

    #[test]
    fn wave2_vb2_awd_l11_plain_brief_preserves_char_bounds_after_post_clip_scrub() {
        // Construct a title whose clipped 110-char boundary slices off the 11th digit of a trailing
        // phone number, causing post-clip scrub_pii to expand it to `[REDACTED_PHONE]`.
        let headline_title = format!("{}-98765432101", "a".repeat(98));
        let brief_summary = format!("{}-98765432101", "b".repeat(248));
        let finding = json!({
            "methodology_code": "M1",
            "title": headline_title,
            "summary": brief_summary,
        });
        let pb = plain_brief(&finding);
        assert!(
            char_len(&pb.headline) <= HEADLINE_MAX,
            "VB2-AWD-L11 headline exceeded {HEADLINE_MAX} chars ({}): {:?}",
            char_len(&pb.headline),
            pb.headline
        );
        assert!(
            !contains_pii(&pb.headline),
            "VB2-AWD-L11 headline leaked PII: {:?}",
            pb.headline
        );
        assert!(
            char_len(&pb.brief) <= BRIEF_MAX,
            "VB2-AWD-L11 brief exceeded {BRIEF_MAX} chars ({}): {:?}",
            char_len(&pb.brief),
            pb.brief
        );
        assert!(
            !contains_pii(&pb.brief),
            "VB2-AWD-L11 brief leaked PII: {:?}",
            pb.brief
        );
    }

    #[test]
    fn plain01_p9_p10_never_fallback_to_generic_on_empty_writer() {
        let p10_empty_fields = json!({
            "methodology_code": "P10",
            "title": "Custodial death and alleged unlawful detention",
            "summary": "Unverified 208 days overrun in alleged illegal custody.",
            "anomaly_metrics": {
                "overrun_days": 208,
                "stage_2_continued_detention_verified": false
            }
        });
        let expl10 = render_plain_finding(&p10_empty_fields);
        assert_eq!(expl10.headline, "Official record on custody and release");
        assert!(expl10.brief.is_empty());
        assert_eq!(expl10.detail, "Official record on custody and release");
        let combined10 =
            format!("{} {} {}", expl10.headline, expl10.brief, expl10.detail).to_ascii_lowercase();
        for forbidden in ["unlawful", "illegal", "alleged", "custodial death", "208"] {
            assert!(
                !combined10.contains(forbidden),
                "PLAIN-01 P10 leaked {forbidden:?}: {expl10:?}"
            );
        }

        let p9_empty_metrics = json!({
            "methodology_code": "P9",
            "title": "Alleged paper leak and cheating arrest during recruitment test",
            "summary": "Unfiltered summary alleging mass cheating and arrest.",
            "anomaly_metrics": {}
        });
        let expl9 = render_plain_finding(&p9_empty_metrics);
        assert_eq!(expl9.headline, "Public examination schedule notice");
        assert!(expl9.brief.is_empty());
        assert_eq!(expl9.detail, "Public examination schedule notice");
        let combined9 =
            format!("{} {} {}", expl9.headline, expl9.brief, expl9.detail).to_ascii_lowercase();
        for forbidden in ["cheating", "leak", "arrest", "alleged"] {
            assert!(
                !combined9.contains(forbidden),
                "PLAIN-01 P9 leaked {forbidden:?}: {expl9:?}"
            );
        }
    }

    #[test]
    fn plain02_p6_headline_metric_matches_recorded_status_and_integer_days() {
        let pimp = json!({
            "methodology_code": "P6",
            "monetary_exposure_inr": 0.0,
            "rule_triggered": "P6-PARTLY-IMPLEMENTED",
            "anomaly_metrics": {
                "house": "Lok Sabha",
                "subject": "RAIL ROUTES",
                "recorded_status": "PIMP",
                "days_elapsed": 997,
                "fulfillment_days": 11,
                "followup_text_status": "statement_ref_only"
            }
        });
        let expl_pimp = render_plain_finding(&pimp);
        assert!(expl_pimp.headline.contains("11 days"), "{expl_pimp:?}");
        assert_eq!(expl_pimp.headline_metric.as_deref(), Some("11 days"));

        // Same-day fulfillment (fulfillment_days: 0) must not fall back to days_elapsed
        let fimp_same_day = json!({
            "methodology_code": "P6",
            "monetary_exposure_inr": 0.0,
            "rule_triggered": "P6-FOLLOWUP-GAP",
            "anomaly_metrics": {
                "house": "Lok Sabha",
                "subject": "RAIL ROUTES",
                "recorded_status": "FIMP",
                "days_elapsed": 997,
                "fulfillment_days": 0
            }
        });
        assert_eq!(render_plain_finding(&fimp_same_day).headline_metric, None);

        // Pending with null days_elapsed must not fall through to fulfillment_days
        let pending_null = json!({
            "methodology_code": "P6",
            "anomaly_metrics": {
                "house": "Lok Sabha",
                "subject": "RAIL ROUTES",
                "recorded_status": "pending",
                "days_elapsed": null,
                "fulfillment_days": 5
            }
        });
        assert_eq!(render_plain_finding(&pending_null).headline_metric, None);

        // Pending with valid integer days_elapsed uses days_elapsed
        let pending_ok = json!({
            "methodology_code": "P6",
            "anomaly_metrics": {
                "house": "Lok Sabha",
                "subject": "RAIL ROUTES",
                "recorded_status": "pending",
                "days_elapsed": 450,
                "fulfillment_days": 5
            }
        });
        assert_eq!(
            render_plain_finding(&pending_ok).headline_metric.as_deref(),
            Some("450 days")
        );

        // Unknown P6 status suppresses both durations; fractional days are rejected
        let unknown_p6 = json!({
            "methodology_code": "P6",
            "anomaly_metrics": {
                "recorded_status": "NOT PENDING",
                "days_elapsed": 997,
                "fulfillment_days": 11
            }
        });
        assert_eq!(render_plain_finding(&unknown_p6).headline_metric, None);

        let frac_p6 = json!({
            "methodology_code": "P6",
            "anomaly_metrics": {
                "recorded_status": "PIMP",
                "fulfillment_days": 5.7
            }
        });
        assert_eq!(render_plain_finding(&frac_p6).headline_metric, None);
    }

    #[test]
    fn plain03_headline_metric_enforces_verification_gates_and_upper_bounds() {
        for bad in [
            json!(false),
            json!(null),
            json!("false"),
            json!(0),
            json!("true"),
        ] {
            let or1 = json!({
                "methodology_code": "OR1",
                "monetary_exposure_inr": 1_500_000.0,
                "anomaly_metrics": {
                    "amount_disclosed": bad,
                    "amount_inr": 1_500_000.0
                }
            });
            assert_eq!(
                render_plain_finding(&or1).headline_metric,
                None,
                "PLAIN-03 OR1 leaked amount for amount_disclosed={bad:?}"
            );

            let p10_comp = json!({
                "methodology_code": "P10",
                "monetary_exposure_inr": 200_000.0,
                "anomaly_metrics": {
                    "compensation_inr": 200_000.0,
                    "compensation_inr_verified": bad
                }
            });
            assert_eq!(
                render_plain_finding(&p10_comp).headline_metric,
                None,
                "PLAIN-03 P10 leaked compensation for compensation_inr_verified={bad:?}"
            );

            let p10_overrun = json!({
                "methodology_code": "P10",
                "anomaly_metrics": {
                    "overrun_days": 45,
                    "stage_2_continued_detention_verified": true,
                    "overrun_days_verified": bad
                }
            });
            assert_eq!(
                render_plain_finding(&p10_overrun).headline_metric,
                None,
                "PLAIN-03 P10 leaked overrun for overrun_days_verified={bad:?}"
            );
        }

        // Disclosed OR1 amount renders cleanly
        let or1_ok = json!({
            "methodology_code": "OR1",
            "monetary_exposure_inr": 1_500_000.0,
            "anomaly_metrics": {
                "amount_disclosed": true,
                "amount_inr": 1_500_000.0
            }
        });
        assert_eq!(
            render_plain_finding(&or1_ok).headline_metric.as_deref(),
            Some("₹15 lakh")
        );

        // Huge exposure and huge pct_difference are bounded
        assert_eq!(
            render_plain_finding(&json!({
                "methodology_code": "P1",
                "monetary_exposure_inr": 1e30
            }))
            .headline_metric,
            None
        );
        assert_eq!(
            render_plain_finding(&json!({
                "methodology_code": "P1",
                "anomaly_metrics": { "pct_difference": 1e30 }
            }))
            .headline_metric,
            None
        );
    }

    #[test]
    fn plain04_and_plain12_p9_long_authority_templated_and_empty_special_counts() {
        // PLAIN-04: 37-char authority under partial_reexam_or_glitch + templated=true must not return ("", "") or leak title/summary
        let p9_long_auth = json!({
            "methodology_code": "P9",
            "title": "Alleged paper leak and cheating arrest during recruitment test",
            "summary": "Unfiltered summary alleging mass cheating and arrest.",
            "anomaly_metrics": {
                "authority": "Tamil Nadu Teachers Recruitment Board",
                "exam_name": "Notice regarding re-test",
                "cycle_or_stage": "Physical Measurement / Screening Test (2025)",
                "disruption_type": "partial_reexam_or_glitch",
                "outcome_summary": "Official notice issued for partial re-test."
            }
        });
        let (h9, _) = p9::render(&p9_long_auth);
        assert!(
            !h9.is_empty(),
            "PLAIN-04 p9::render returned empty headline"
        );
        assert!(char_len(&h9) <= HEADLINE_MAX, "h9 too long: {h9:?}");
        let expl = render_plain_finding(&p9_long_auth);
        let low = format!("{} {} {}", expl.headline, expl.brief, expl.detail).to_ascii_lowercase();
        for forbidden in ["alleged", "paper leak", "cheating", "arrest"] {
            assert!(
                !low.contains(forbidden),
                "PLAIN-04 leaked {forbidden:?}: {expl:?}"
            );
        }

        // PLAIN-12: comma-only or >308-digit counts in p9::special must not interpolate blank gaps
        let p9_comma_only = json!({
            "methodology_code": "P9",
            "anomaly_metrics": {
                "exam_name": "AIIMS Delhi",
                "cycle_or_stage": "2024 (, Vacant of , Sanctioned Posts)",
                "disruption_type": "delayed"
            }
        });
        let (hc, bc) = p9::render(&p9_comma_only);
        assert!(
            !hc.contains("  ") && !bc.contains("  "),
            "PLAIN-12 blank gap interpolated: h={hc:?}, b={bc:?}"
        );
        assert!(
            !hc.contains("had  of") && !bc.contains("lists  of"),
            "PLAIN-12 empty count_str interpolated: h={hc:?}, b={bc:?}"
        );

        let p9_huge_digits = json!({
            "methodology_code": "P9",
            "anomaly_metrics": {
                "exam_name": "AIIMS Delhi",
                "cycle_or_stage": format!("2024 ({} Vacant of {} Sanctioned Posts)", "9".repeat(310), "9".repeat(310)),
                "disruption_type": "delayed"
            }
        });
        let (hh, bh) = p9::render(&p9_huge_digits);
        assert!(
            !hh.contains("had  of") && !bh.contains("lists  of"),
            "PLAIN-12 overflow count_str interpolated blank: h={hh:?}, b={bh:?}"
        );
    }

    #[test]
    fn plain08_ub1_revised_precision_small_crore_and_infinity_guard() {
        // Revised estimate preserves exact precision alongside budget & actual (no RE < Actual inversion)
        let ub_re = json!({
            "methodology_code": "UB1",
            "entity_name": "Rural Roads (Ministry of Rural Development)",
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
            "anomaly_metrics": {
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 200.6,
                "revised_estimate": 200.4,
                "actual": 200.1,
                "actual_printed": true
            }
        });
        let (_, b_re) = ub1::render(&ub_re);
        assert!(
            b_re.contains("₹200.4 crore"),
            "PLAIN-08 rounded RE below actual: {b_re:?}"
        );
        assert!(
            !b_re.contains("revised to ₹200 crore"),
            "PLAIN-08 inverted RE < Actual: {b_re:?}"
        );

        // Small-crore delta (0.02 - 0.012 = 0.008 -> 40%, ₹80,000) is not distorted to 50% / ₹1 lakh
        let ub_small = json!({
            "methodology_code": "UB1",
            "entity_name": "Pilot Scheme (Ministry of Finance)",
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
            "anomaly_metrics": {
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 0.02,
                "actual": 0.012,
                "actual_printed": true
            }
        });
        let (hs, bs) = ub1::render(&ub_small);
        assert!(hs.contains("40%"), "PLAIN-08 distorted small pct: {hs:?}");
        assert!(
            bs.contains("₹2 lakh") && bs.contains("₹1.2 lakh") && bs.contains("₹80,000"),
            "bs={bs:?}"
        );

        // Sub-0.005 crore gap (0.01 - 0.006 = 0.004 -> 40%) is preserved, not dropped to 0.0
        let ub_tiny_gap = json!({
            "methodology_code": "UB1",
            "entity_name": "Pilot Scheme (Ministry of Finance)",
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
            "anomaly_metrics": {
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 0.01,
                "actual": 0.006,
                "actual_printed": true
            }
        });
        let (ht, bt) = ub1::render(&ub_tiny_gap);
        assert!(
            ht.contains("40%"),
            "PLAIN-08 dropped sub-0.005 crore gap: {ht:?}"
        );
        assert!(bt.contains("₹40,000"), "bt={bt:?}");

        // Extreme float 1e307 must fail closed instead of propagating Infinity
        let ub_overflow = json!({
            "methodology_code": "UB1",
            "entity_name": "Extreme Scheme",
            "jurisdiction": "Union of India",
            "fiscal_year": "FY2024-25",
            "rule_triggered": "UB1-ACTUAL-BELOW-BE>10%",
            "anomaly_metrics": {
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 1e307,
                "actual": 1.0,
                "actual_printed": true
            }
        });
        assert_eq!(ub1::render(&ub_overflow), (String::new(), String::new()));
    }

    #[test]
    fn plain09_p5_and_p7_suppress_zero_rounded_counts_and_percentages() {
        let p5_tiny_share = json!({
            "methodology_code": "P5",
            "jurisdiction": "UT:Delhi",
            "anomaly_metrics": {
                "state_name": "Delhi",
                "triggered_rules": ["students_per_single_teacher_gt_30"],
                "single_teacher_schools": 1,
                "total_schools": 10000,
                "single_teacher_share_pct": 0.01,
                "students_per_single_teacher": 45.0
            }
        });
        let (h5, b5) = p5::render(&p5_tiny_share);
        assert!(!h5.is_empty());
        assert!(
            !format!("{h5} {b5}").contains("0%"),
            "PLAIN-09 P5 emitted 0%: h={h5:?}, b={b5:?}"
        );

        let p5_frac_schools = json!({
            "methodology_code": "P5",
            "jurisdiction": "State:Assam",
            "anomaly_metrics": {
                "state_name": "Assam",
                "single_teacher_schools": 0.4
            }
        });
        assert_eq!(p5::render(&p5_frac_schools), (String::new(), String::new()));

        let p5_only_tiny_share = json!({
            "methodology_code": "P5",
            "jurisdiction": "UT:Delhi",
            "anomaly_metrics": {
                "state_name": "Delhi",
                "single_teacher_share_pct": 0.01
            }
        });
        assert_eq!(
            p5::render(&p5_only_tiny_share),
            (String::new(), String::new())
        );

        let p7_tiny_rate = json!({
            "methodology_code": "P7",
            "rule_triggered": "P7-SINGLE-BID",
            "entity_name": "Public Works Department",
            "jurisdiction": "State:Assam",
            "monetary_exposure_inr": 5_000_000.0,
            "anomaly_metrics": {
                "signal_category": "single_bid_tender",
                "triggered_rules": ["P7-SINGLE-BID", "P7-HIGH-AUTHORITY-SB-RATE"],
                "bids_received": 1,
                "authority_single_bid_rate_pct": 0.04
            }
        });
        let (h7, b7) = p7::render(&p7_tiny_rate);
        assert!(
            !format!("{h7} {b7}").contains("0%"),
            "PLAIN-09 P7 emitted 0%: h={h7:?}, b={b7:?}"
        );
    }

    #[test]
    fn plain10_and_plain11_p8_big_int_precision_tilde_currency_and_cag_zero() {
        // PLAIN-10: >15-digit integers and leading-zero codes preserved verbatim; normal ints grouped cleanly
        assert_eq!(
            p8::tidy("Sanction 9007199254740993 issued"),
            "Sanction 9007199254740993 issued"
        );
        assert_eq!(p8::tidy("Sanction 012345 issued"), "Sanction 012345 issued");
        assert_eq!(
            p8::tidy("123456 households covered"),
            "1,23,456 households covered"
        );

        // PLAIN-11: both `INR ~500 Cr` and `~INR 500 Cr` normalize cleanly without stranded `₹~`
        assert_eq!(p8::tidy("INR ~500 Cr"), "About ₹500 crore");
        assert_eq!(p8::tidy("~INR 500 Cr"), "About ₹500 crore");
        assert_eq!(p8::tidy("Outlay INR ~500 Cr"), "Outlay about ₹500 crore");
        assert_eq!(p8::tidy("Rs. ~12.5 L"), "About ₹12.5 lakh");

        // PLAIN-11: family_cag never emits "₹0 crore" for sub-0.005 crore values
        let cag_tiny = json!({
            "methodology_code": "P8",
            "rule_triggered": "P8-ARREARS-OR-UNFUNDED-PROMISE",
            "monetary_exposure_inr": 40_000.0,
            "anomaly_metrics": {
                "scheme_name": "Union CAG Audit — State Finances Audit",
                "revised_metric": "CAG finding: ₹0.004 crore",
                "metric_unit": "CAG audited outlay / delivery variance",
                "state_or_ut": "Maharashtra"
            }
        });
        let (h_cag, b_cag) = p8::render(&cag_tiny);
        assert!(
            !format!("{h_cag} {b_cag}").contains("₹0 crore"),
            "PLAIN-11 emitted ₹0 crore: h={h_cag:?}, b={b_cag:?}"
        );
        assert!(h_cag.contains("₹40,000"), "h_cag={h_cag:?}");
    }
}
