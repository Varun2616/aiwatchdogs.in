//! Deterministic Indian public procurement audit engines (M1, M2, M3, M4).
//!
//! - **M1**: Single-bidder share >35%, repeat single-bidder vendor >=3, shortened bid windows (<14d).
//! - **M2**: Split-tendering & jurisdiction-aware threshold hugging (pre/post 10 Jul 2024 GFR 2017 & Assam APPR 2020).
//! - **M3**: Repeat-winner vendor concentration (HHI > 0.35, top supplier share > 40%, narrow L1-L2 bid spread <= 3%).
//! - **M4**: Unit-price outliers (>2.5 MAD or >1.75x peer median with peer_n >= 4), post-award escalation, and award-vs-estimate variance.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::numbers::{to_float_opt_strict as to_float_opt, to_int_opt};
use aiwatchdogs_core::safety::sanitize_external_neutrality_text;
use chrono::{NaiveDate, NaiveDateTime};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_engine_output, first_non_blank_value, parse_portal_date as parse_date,
    parse_portal_datetime as parse_datetime, validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

fn add_audited_finite(acc: &mut f64, delta: f64) {
    if delta.is_finite() && delta > 0.0 {
        let next = *acc + delta;
        if next.is_finite() {
            *acc = next;
        }
    }
}

fn format_pct_clean(pct: f64) -> String {
    let r = round_dp(pct, 2);
    if (r - r.trunc()).abs() < 1e-9 {
        format!("{:.0}", r)
    } else {
        let s = format!("{r:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Effective date of MoF DoE O.M. No. F.1/3/2024-PPD revising Central GFR 2017 thresholds.
const GFR_JULY_2024_EFFECTIVE_DATE_YMD: (i32, u32, u32) = (2024, 7, 10);

fn gfr_july_2024_effective_date() -> NaiveDate {
    NaiveDate::from_ymd_opt(
        GFR_JULY_2024_EFFECTIVE_DATE_YMD.0,
        GFR_JULY_2024_EFFECTIVE_DATE_YMD.1,
        GFR_JULY_2024_EFFECTIVE_DATE_YMD.2,
    )
    .unwrap_or(NaiveDate::MIN)
}

#[derive(Debug, Clone, Copy)]
struct ThresholdRule {
    amount_inr: f64,
    label: &'static str,
    rule_anchor: &'static str,
}

/// Central Government GFR 2017 thresholds (original: effective 2017-03-08 to 2024-07-09).
const UNION_GFR_2017_PRE_JUL2024: &[ThresholdRule] = &[
    ThresholdRule {
        amount_inr: 25_000.0,
        label: "INR 25,000",
        rule_anchor:
            "GFR 2017 Rule 149(i)/154 (GeM Direct / Without Quotation ceiling, pre-Jul 2024)",
    },
    ThresholdRule {
        amount_inr: 250_000.0,
        label: "INR 2.5 Lakh",
        rule_anchor: "GFR 2017 Rule 155 (Local Purchase Committee ceiling, pre-Jul 2024)",
    },
    ThresholdRule {
        amount_inr: 500_000.0,
        label: "INR 5 Lakh",
        rule_anchor: "GFR 2017 Rule 149(ii) (GeM L1 vs Online Bidding/RA ceiling, pre-Jul 2024)",
    },
    ThresholdRule {
        amount_inr: 2_500_000.0,
        label: "INR 25 Lakh",
        rule_anchor: "GFR 2017 Rule 161 (Limited vs Open Advertised Tender ceiling, pre-Jul 2024)",
    },
];

/// Central Government GFR 2017 thresholds (revised by MoF DoE O.M. F.1/3/2024-PPD dated 10 July 2024).
const UNION_GFR_2017_POST_JUL2024: &[ThresholdRule] = &[
    ThresholdRule {
        amount_inr: 50_000.0,
        label: "INR 50,000",
        rule_anchor: "GFR 2017 Rule 149(i)/154 (GeM Direct / Without Quotation ceiling, Jul 2024 PPD revision)",
    },
    ThresholdRule {
        amount_inr: 500_000.0,
        label: "INR 5 Lakh",
        rule_anchor: "GFR 2017 Rule 155 (Local Purchase Committee ceiling, Jul 2024 PPD revision)",
    },
    ThresholdRule {
        amount_inr: 1_000_000.0,
        label: "INR 10 Lakh",
        rule_anchor: "GFR 2017 Rule 149(ii) (GeM L1 vs Online Bidding/RA ceiling, Jul 2024 PPD revision)",
    },
    ThresholdRule {
        amount_inr: 5_000_000.0,
        label: "INR 50 Lakh",
        rule_anchor: "GFR 2017 Rule 161 (Limited vs Open Advertised Tender ceiling, Jul 2024 PPD revision)",
    },
];

/// Assam State reference thresholds (Assam Public Procurement Act 2017 / APPR 2020 & DFP Rules).
const ASSAM_APPR_2020_THRESHOLDS: &[ThresholdRule] = &[ThresholdRule {
    amount_inr: 2_500_000.0,
    label: "INR 25 Lakh",
    rule_anchor: "Assam Public Procurement Rules 2020 / Assam e-Procurement Open Tender reference threshold (subject to Assam DFP Rules)",
}];

static FY_YEAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(20\d{2})").expect("valid static regex"));

const M1_COMPETITIVE_METHODS: &[&str] = &[
    "open",
    "open tender",
    "open_tender",
    "open competitive",
    "open bidding",
    "competitive",
    "selective",
    "limited",
    "limited tender",
    "limited_tender",
    "e-tender",
    "etender",
    "e-procurement",
    "two-stage",
    "two stage",
    "rfb",
    "rfp",
    "rfq",
    "ncb",
    "icb",
    "lcb",
    "eot",
    "public tender",
    "advertised",
    "advertised tender",
    "national competitive bidding",
    "international competitive bidding",
];

const M1_EXEMPT_NONCOMPETITIVE_METHODS: &[&str] = &[
    "direct",
    "direct_exempt",
    "direct award",
    "direct_award",
    "direct contracting",
    "direct procurement",
    "direct selection",
    "proprietary",
    "pac",
    "oem",
    "sole source",
    "sole_source",
    "single source",
    "single_source",
    "single tender",
    "single_tender",
    "nomination",
    "emergency",
];

const GENERIC_JURISDICTIONS: &[&str] = &[
    "",
    "union of india",
    "india",
    "unspecified",
    "union",
    "central",
];

fn neutralize_external_text(text: &str) -> String {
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

fn format_commas_2(val: f64) -> String {
    let v = if val.is_finite() { val } else { 0.0 };
    let neg = v < 0.0;
    let formatted = format!("{:.2}", v.abs());
    let (int_part, frac_part) = formatted.split_once('.').unwrap_or((&formatted, "00"));
    let grouped = insert_thousands_commas(int_part);
    if neg && v.abs() >= 0.005 {
        format!("-{grouped}.{frac_part}")
    } else {
        format!("{grouped}.{frac_part}")
    }
}

fn insert_thousands_commas(digits: &str) -> String {
    let bytes = digits.as_bytes();
    let len = bytes.len();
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

fn to_float(val: Option<&Value>, default: f64) -> f64 {
    to_float_opt(val).unwrap_or(default)
}

fn first_num(rec: &Record, keys: &[&str], default: f64) -> f64 {
    for key in keys {
        if let Some(val) = to_float_opt(rec.get(*key)) {
            return val;
        }
    }
    default
}

fn first_int_opt(rec: &Record, keys: &[&str]) -> Option<i64> {
    for key in keys {
        if let Some(val) = to_int_opt(rec.get(*key)) {
            return Some(val);
        }
    }
    None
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

fn norm_key_str(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    let base = if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    };
    base.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn first_datetime(rec: &Record, keys: &[&str]) -> Option<NaiveDateTime> {
    for key in keys {
        if let Some(dt) = parse_datetime(rec.get(*key)) {
            return Some(dt);
        }
    }
    None
}

fn first_date(rec: &Record, keys: &[&str]) -> Option<NaiveDate> {
    for key in keys {
        if let Some(d) = parse_date(rec.get(*key)) {
            return Some(d);
        }
    }
    None
}

fn fy_sort_key(fy_label: &str) -> (i32, String) {
    let yr = FY_YEAR_RE
        .captures(fy_label)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<i32>().ok())
        .unwrap_or(9999);
    (yr, fy_label.to_string())
}

fn extract_fiscal_year_span(
    rows: &[&Record],
) -> (String, Option<String>, Option<String>, Vec<String>) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for rec in rows {
        let fy = norm_str(rec.get("fiscal_year"), "");
        let lower = fy.to_lowercase();
        if !fy.is_empty() && !matches!(lower.as_str(), "unspecified" | "unknown" | "na" | "n/a") {
            seen.insert(fy);
        }
    }
    if seen.is_empty() {
        return ("Unspecified".to_string(), None, None, Vec::new());
    }
    let mut ordered: Vec<String> = seen.into_iter().collect();
    ordered.sort_by_key(|a| fy_sort_key(a));
    if ordered.len() == 1 {
        let single = ordered[0].clone();
        return (single.clone(), Some(single.clone()), Some(single), ordered);
    }
    let start = ordered[0].clone();
    let end = ordered[ordered.len() - 1].clone();
    (format!("{start} to {end}"), Some(start), Some(end), ordered)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MethodClass {
    Competitive,
    NonCompetitive,
    Unknown,
}

fn classify_m1_procurement_method(rec: &Record) -> MethodClass {
    let has_method_key =
        rec.contains_key("procurement_method") || rec.contains_key("tender/procurementMethod");
    let raw_val = first_non_blank_value(rec, &["procurement_method", "tender/procurementMethod"]);
    let raw_str = val_to_clean_str(raw_val);
    if raw_str.is_empty() {
        return if has_method_key {
            MethodClass::Unknown
        } else {
            MethodClass::Competitive
        };
    }
    let method = norm_key_str(&raw_str, "");
    if M1_COMPETITIVE_METHODS.contains(&method.as_str()) {
        MethodClass::Competitive
    } else if M1_EXEMPT_NONCOMPETITIVE_METHODS.contains(&method.as_str()) {
        MethodClass::NonCompetitive
    } else {
        MethodClass::Unknown
    }
}

fn canonical_display_label(counts: &HashMap<String, usize>, fallback: &str) -> String {
    counts
        .iter()
        .min_by(|(ka, va), (kb, vb)| {
            vb.cmp(va)
                .then_with(|| {
                    let a_has_upper = ka.chars().any(char::is_uppercase);
                    let b_has_upper = kb.chars().any(char::is_uppercase);
                    let a_rank = usize::from(!a_has_upper);
                    let b_rank = usize::from(!b_has_upper);
                    a_rank.cmp(&b_rank)
                })
                .then_with(|| ka.cmp(kb))
        })
        .map(|(k, _)| k.clone())
        .unwrap_or_else(|| fallback.to_string())
}

fn resolve_group_jurisdiction(rows: &[&Record], default: &str) -> String {
    let mut specific_counts: HashMap<String, usize> = HashMap::new();
    let mut generic_counts: HashMap<String, usize> = HashMap::new();
    for rec in rows {
        let jur = norm_str(rec.get("jurisdiction"), "");
        if jur.is_empty() {
            continue;
        }
        if GENERIC_JURISDICTIONS.contains(&jur.to_lowercase().as_str()) {
            *generic_counts.entry(jur).or_insert(0) += 1;
        } else {
            *specific_counts.entry(jur).or_insert(0) += 1;
        }
    }
    if !specific_counts.is_empty() {
        return canonical_display_label(&specific_counts, default);
    }
    if !generic_counts.is_empty() {
        return canonical_display_label(&generic_counts, default);
    }
    default.to_string()
}

fn is_inactive_award_status(status: &str) -> bool {
    let low = status.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "cancel",
        "unsuccessful",
        "rejected-aoc",
        "rejected_aoc",
        "rejected-",
        "rejected_",
        "annul",
        "revok",
        "void",
        "withdraw",
        "retender",
        "re-tender",
    ];
    if PREFIXES.iter().any(|p| low.starts_with(p)) {
        return true;
    }
    matches!(
        low.as_str(),
        "cancelled"
            | "canceled"
            | "unsuccessful"
            | "rejected"
            | "revoked"
            | "void"
            | "voided"
            | "annulled"
            | "withdrawn"
            | "failed"
            | "aborted"
            | "dropped"
            | "retendered"
            | "re-tendered"
            | "superseded"
            | "terminated"
    )
}

fn is_explicit_inr_currency(val: Option<&Value>) -> bool {
    let s = val_to_clean_str(val).to_ascii_uppercase();
    matches!(
        s.as_str(),
        "INR" | "RS" | "RS." | "RUPEES" | "INDIAN RUPEES" | "₹"
    )
}

fn is_inr_or_empty_currency(val: Option<&Value>) -> bool {
    let s = val_to_clean_str(val);
    s.is_empty() || is_explicit_inr_currency(val)
}

fn currency_assumed_false(rec: &Record) -> bool {
    matches!(rec.get("currency_assumed_inr"), Some(Value::Bool(false)))
}

fn tender_status_is_cancelled(rec: &Record) -> bool {
    let status = first_nonempty_str(rec, &["tender_status", "tender/status"], "");
    is_inactive_award_status(&status)
}

fn is_real_vendor(raw: &str) -> bool {
    let key = norm_key_str(raw, "");
    if key.is_empty() || !key.chars().any(char::is_alphanumeric) {
        return false;
    }
    !matches!(
        key.as_str(),
        "na" | "n/a"
            | "n.a."
            | "nil"
            | "null"
            | "none"
            | "unknown"
            | "unspecified"
            | "unspecified vendor"
            | "not available"
            | "not disclosed"
            | "not specified"
            | "not applicable"
    )
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum AwardInrStatus {
    Amount(f64),
    NoAmount,
    NonInr,
}

fn extract_award_inr(rec: &Record, awd: &Record) -> AwardInrStatus {
    let assume_false = currency_assumed_false(rec);
    match awd.get("value") {
        Some(Value::Object(vobj)) => {
            let curr_val = first_non_blank_value(vobj, &["currency"])
                .or_else(|| first_non_blank_value(awd, &["currency"]));
            let raw_amt = to_float_opt(vobj.get("amount"));
            if !is_inr_or_empty_currency(curr_val) {
                return AwardInrStatus::NonInr;
            }
            let Some(amt) = raw_amt else {
                return AwardInrStatus::NoAmount;
            };
            if assume_false && !is_explicit_inr_currency(curr_val) {
                return AwardInrStatus::NonInr;
            }
            AwardInrStatus::Amount(amt)
        }
        _ => {
            let curr_val = first_non_blank_value(awd, &["currency"]);
            if !is_inr_or_empty_currency(curr_val) {
                return AwardInrStatus::NonInr;
            }
            // ENG-07: When `value_inr` is explicitly present as `null`, never fall through to raw
            // `value`/`amount` as a positive INR amount. Only classify as `NonInr` when currency is
            // not explicitly INR; explicit-INR zero/negative awards from OCDS flattening (`value: 0.0`
            // or `< 0.0`, `currency: "INR"`, `value_inr: null`) must not be misclassified as NonInr.
            if awd.contains_key("value_inr") {
                if let Some(v_inr) = to_float_opt(awd.get("value_inr")) {
                    return AwardInrStatus::Amount(v_inr);
                }
                if let Some(raw_val) = first_non_blank_value(awd, &["value", "amount"]) {
                    if !is_explicit_inr_currency(curr_val) {
                        return AwardInrStatus::NonInr;
                    }
                    if let Some(raw_amt) = to_float_opt(Some(raw_val)) {
                        if raw_amt < 0.0 {
                            return AwardInrStatus::Amount(raw_amt);
                        }
                    }
                }
                return AwardInrStatus::NoAmount;
            }
            let raw_amt = to_float_opt(first_non_blank_value(awd, &["value", "amount"]));
            let Some(amt) = raw_amt else {
                return AwardInrStatus::NoAmount;
            };
            if assume_false && !is_explicit_inr_currency(curr_val) {
                return AwardInrStatus::NonInr;
            }
            AwardInrStatus::Amount(amt)
        }
    }
}

/// Result of inspecting OCDS `awards[]` or row-level award/tender status (ENG-11 / ENG-12).
#[derive(Debug, Clone, Copy, PartialEq)]
enum ActiveAwardsOverride {
    NoAwards,
    ActiveInrSum(f64),
    AllCancelled,
    NonInrOnly,
    ActiveNoAmount,
    ActiveNegative,
}

fn active_awards_override_inr(rec: &Record) -> ActiveAwardsOverride {
    if tender_status_is_cancelled(rec) {
        return ActiveAwardsOverride::AllCancelled;
    }
    if let Some(Value::Array(raw_awards)) = rec.get("awards") {
        let mut saw_obj = false;
        let mut saw_active = false;
        let mut saw_non_inr = false;
        let mut saw_negative = false;
        let mut active_sum = 0.0_f64;
        let mut has_active_val = false;
        for awd_val in raw_awards {
            let Some(awd) = awd_val.as_object() else {
                continue;
            };
            saw_obj = true;
            let status = val_to_clean_str(first_non_blank_value(awd, &["status", "award_status"]));
            if is_inactive_award_status(&status) {
                continue;
            }
            saw_active = true;
            match extract_award_inr(rec, awd) {
                AwardInrStatus::Amount(v) => {
                    if v < 0.0 {
                        saw_negative = true;
                    } else if v > 0.0 {
                        let next = active_sum + v;
                        if !next.is_finite() {
                            return ActiveAwardsOverride::NonInrOnly;
                        }
                        active_sum = next;
                        has_active_val = true;
                    }
                }
                AwardInrStatus::NonInr => {
                    saw_non_inr = true;
                }
                AwardInrStatus::NoAmount => {}
            }
        }
        if saw_obj {
            if !saw_active {
                return ActiveAwardsOverride::AllCancelled;
            }
            if saw_non_inr {
                return ActiveAwardsOverride::NonInrOnly;
            }
            if saw_negative {
                return ActiveAwardsOverride::ActiveNegative;
            }
            if has_active_val {
                return ActiveAwardsOverride::ActiveInrSum(active_sum);
            }
            return ActiveAwardsOverride::ActiveNoAmount;
        }
    }

    let row_status = first_nonempty_str(
        rec,
        &[
            "award_status",
            "awards/0/status",
            "award/status",
            "Award Status",
        ],
        "",
    );
    if is_inactive_award_status(&row_status) {
        return ActiveAwardsOverride::AllCancelled;
    }
    ActiveAwardsOverride::NoAwards
}

fn extract_real_buyer(rec: &Record) -> Option<String> {
    let raw = first_nonempty_str(
        rec,
        &["buyer_name", "buyer/name", "entity_name", "department"],
        "",
    );
    let key = norm_key_str(&raw, "");
    if key.is_empty()
        || matches!(
            key.as_str(),
            "unspecified public buyer" | "unspecified" | "unknown" | "na" | "n/a" | "none" | "null"
        )
    {
        None
    } else {
        Some(raw)
    }
}

fn tender_raw_is_inr(rec: &Record) -> bool {
    let currency_val = first_non_blank_value(
        rec,
        &[
            "tender/value/currency",
            "tender_value_currency",
            "tender_estimate_currency",
            "estimate_currency",
        ],
    )
    .or_else(|| {
        rec.get("tender")
            .and_then(Value::as_object)
            .and_then(|t| t.get("value"))
            .and_then(Value::as_object)
            .and_then(|v| first_non_blank_value(v, &["currency"]))
    })
    .or_else(|| first_non_blank_value(rec, &["currency"]));
    if currency_assumed_false(rec) {
        is_explicit_inr_currency(currency_val)
    } else {
        is_inr_or_empty_currency(currency_val)
    }
}

fn award_raw_is_inr(rec: &Record) -> bool {
    let currency_val = first_non_blank_value(
        rec,
        &[
            "awards/0/value/currency",
            "award_value_currency",
            "award_currency",
            "currency",
        ],
    );
    if currency_assumed_false(rec) {
        is_explicit_inr_currency(currency_val)
    } else {
        is_inr_or_empty_currency(currency_val)
    }
}

fn extract_m4_tender_estimate(rec: &Record) -> f64 {
    for key in ["tender_estimate_inr", "tender_value_inr"] {
        if let Some(val) = to_float_opt(rec.get(key)) {
            if val > 0.0 {
                return val;
            }
        }
    }
    if tender_raw_is_inr(rec) {
        if let Some(val) = to_float_opt(rec.get("tender/value/amount")) {
            if val > 0.0 {
                return val;
            }
        }
    }
    0.0
}

fn record_is_cancelled_or_unawarded(rec: &Record) -> bool {
    if rec.get("has_award") == Some(&Value::Bool(false)) {
        return true;
    }
    // Check tender-level status independently first so `award_status: "active"` cannot shadow a cancelled tender (ENG-08).
    if tender_status_is_cancelled(rec) {
        return true;
    }
    // Prefer structured `awards[]` over raw flat `awards/0/status` columns preserved by OCDS flat normalization (ENG-08).
    if let Some(Value::Array(raw_awards)) = rec.get("awards") {
        let mut saw_obj = false;
        let mut any_active = false;
        for awd_val in raw_awards {
            let Some(awd) = awd_val.as_object() else {
                continue;
            };
            saw_obj = true;
            let status = val_to_clean_str(first_non_blank_value(awd, &["status", "award_status"]));
            if !is_inactive_award_status(&status) {
                any_active = true;
                break;
            }
        }
        if saw_obj {
            return !any_active;
        }
    }
    let row_status = first_nonempty_str(
        rec,
        &[
            "award_status",
            "awards/0/status",
            "award/status",
            "Award Status",
        ],
        "",
    );
    is_inactive_award_status(&row_status)
}

fn extract_m3_award_value_with_neg(rec: &Record) -> (f64, bool) {
    if rec.get("has_award") == Some(&Value::Bool(false)) || tender_status_is_cancelled(rec) {
        return (0.0, false);
    }
    match active_awards_override_inr(rec) {
        ActiveAwardsOverride::ActiveInrSum(sum) => return (sum, false),
        ActiveAwardsOverride::ActiveNegative => return (0.0, true),
        ActiveAwardsOverride::AllCancelled
        | ActiveAwardsOverride::NonInrOnly
        | ActiveAwardsOverride::ActiveNoAmount => return (0.0, false),
        ActiveAwardsOverride::NoAwards => {}
    }
    let mut keys: Vec<&str> = vec![
        "award_amount_inr",
        "awarded_value_inr",
        "award_value_inr",
        "contract_value_inr",
    ];
    let amount_type_is_estimate =
        norm_str(rec.get("amount_type"), "").eq_ignore_ascii_case("tender_estimate");
    if award_raw_is_inr(rec) {
        keys.push("awards/0/value/amount");
        // ENG-28: Allow value_inr / l1_bid_inr whenever has_award != Some(false) (checked above),
        // award_raw_is_inr(rec) is true, and amount_type is not tender_estimate.
        if !amount_type_is_estimate {
            keys.push("value_inr");
            keys.push("l1_bid_inr");
        }
    }
    let mut saw_negative = false;
    for key in &keys {
        if let Some(val) = to_float_opt(rec.get(*key)) {
            if val > 0.0 {
                return (val, false);
            }
            if val < 0.0 {
                saw_negative = true;
            }
        }
    }
    (0.0, saw_negative)
}

fn extract_m3_award_value(rec: &Record) -> f64 {
    extract_m3_award_value_with_neg(rec).0
}

struct M3AwardAttribution {
    entries: Vec<(String, f64)>,
    total_active_inr: f64,
    saw_non_inr: bool,
    saw_negative: bool,
    saw_unidentified_award: bool,
    saw_overflow: bool,
}

fn extract_award_suppliers(awd: &Record) -> Vec<(String, Option<f64>)> {
    let mut out: Vec<(String, Option<f64>)> = Vec::new();
    if let Some(Value::Array(sups)) = awd.get("suppliers") {
        for s in sups {
            match s {
                Value::Object(sobj) => {
                    let name = val_to_clean_str(first_non_blank_value(
                        sobj,
                        &["name", "supplier_name", "vendor_name"],
                    ));
                    if is_real_vendor(&name) {
                        let explicit_amt = to_float_opt(first_non_blank_value(
                            sobj,
                            &["award_amount_inr", "amount_inr", "value_inr"],
                        ))
                        .filter(|&v| v > 0.0);
                        out.push((name, explicit_amt));
                    }
                }
                Value::String(sstr) => {
                    let name = sstr.trim().to_string();
                    if is_real_vendor(&name) {
                        out.push((name, None));
                    }
                }
                _ => {}
            }
        }
    }
    if out.is_empty() {
        let single = val_to_clean_str(first_non_blank_value(
            awd,
            &["supplier_name", "vendor_name", "awardee", "supplier"],
        ));
        if is_real_vendor(&single) {
            out.push((single, None));
        }
    }
    out
}

struct ActiveAward {
    orig_idx: usize,
    val: f64,
    suppliers: Vec<(String, Option<f64>)>,
}

fn extract_m3_award_attributions(rec: &Record) -> M3AwardAttribution {
    if rec.get("has_award") == Some(&Value::Bool(false)) || tender_status_is_cancelled(rec) {
        return M3AwardAttribution {
            entries: Vec::new(),
            total_active_inr: 0.0,
            saw_non_inr: false,
            saw_negative: false,
            saw_unidentified_award: false,
            saw_overflow: false,
        };
    }

    if let Some(Value::Array(raw_awards)) = rec.get("awards") {
        let saw_obj = raw_awards.iter().any(|v| v.is_object());
        if saw_obj {
            let mut active_awards: Vec<ActiveAward> = Vec::new();
            let mut total_active_inr = 0.0_f64;
            let mut saw_non_inr = false;
            let mut saw_negative = false;
            let mut saw_unidentified_award = false;
            let mut saw_overflow = false;
            let mut any_award_had_suppliers = false;

            for (i, awd_val) in raw_awards.iter().enumerate() {
                let Some(awd) = awd_val.as_object() else {
                    continue;
                };
                let status =
                    val_to_clean_str(first_non_blank_value(awd, &["status", "award_status"]));
                if is_inactive_award_status(&status) {
                    continue;
                }
                let val = match extract_award_inr(rec, awd) {
                    AwardInrStatus::NonInr => {
                        saw_non_inr = true;
                        continue;
                    }
                    AwardInrStatus::NoAmount => continue,
                    AwardInrStatus::Amount(x) => {
                        if x < 0.0 {
                            saw_negative = true;
                            continue;
                        }
                        if x <= 0.0 {
                            continue;
                        }
                        x
                    }
                };
                let next_total = total_active_inr + val;
                if !next_total.is_finite() {
                    saw_overflow = true;
                    continue;
                }
                total_active_inr = next_total;
                let suppliers = extract_award_suppliers(awd);
                if !suppliers.is_empty() {
                    any_award_had_suppliers = true;
                }
                active_awards.push(ActiveAward {
                    orig_idx: i,
                    val,
                    suppliers,
                });
            }

            let mut entries: Vec<(String, f64)> = Vec::new();
            let single_active = active_awards.len() == 1;
            for ActiveAward {
                orig_idx,
                val,
                suppliers: mut sups,
            } in active_awards
            {
                if sups.is_empty() {
                    if orig_idx == 0 {
                        let s0 = val_to_clean_str(rec.get("awards/0/suppliers/0/name"));
                        if is_real_vendor(&s0) {
                            sups.push((s0, None));
                        }
                    }
                    if sups.is_empty() && !any_award_had_suppliers && single_active {
                        let fallback = first_nonempty_str(
                            rec,
                            &["vendor_name", "supplier_name", "awardee"],
                            "",
                        );
                        if is_real_vendor(&fallback) {
                            sups.push((fallback, None));
                        }
                    }
                }
                if sups.is_empty() {
                    saw_unidentified_award = true;
                    continue;
                }
                let explicit_sum: f64 = sups.iter().filter_map(|(_, a)| *a).sum();
                if sups.iter().all(|(_, a)| a.is_some())
                    && explicit_sum.is_finite()
                    && explicit_sum > 0.0
                {
                    for (name, amt_opt) in sups {
                        if let Some(a) = amt_opt {
                            entries.push((name, a));
                        }
                    }
                } else {
                    let per_sup = val / (sups.len() as f64);
                    for (name, _) in sups {
                        entries.push((name, per_sup));
                    }
                }
            }

            return M3AwardAttribution {
                entries,
                total_active_inr,
                saw_non_inr,
                saw_negative,
                saw_unidentified_award,
                saw_overflow,
            };
        }
    }

    let row_status = first_nonempty_str(
        rec,
        &[
            "award_status",
            "awards/0/status",
            "award/status",
            "Award Status",
        ],
        "",
    );
    if is_inactive_award_status(&row_status) {
        return M3AwardAttribution {
            entries: Vec::new(),
            total_active_inr: 0.0,
            saw_non_inr: false,
            saw_negative: false,
            saw_unidentified_award: false,
            saw_overflow: false,
        };
    }

    let saw_non_inr = !award_raw_is_inr(rec)
        && first_non_blank_value(
            rec,
            &[
                "awards/0/value/amount",
                "award_value_original",
                "value_inr",
                "l1_bid_inr",
            ],
        )
        .is_some();
    let (val, saw_negative) = extract_m3_award_value_with_neg(rec);
    let vendor_raw = first_nonempty_str(
        rec,
        &[
            "vendor_name",
            "supplier_name",
            "awardee",
            "awards/0/suppliers/0/name",
        ],
        "",
    );
    let mut entries = Vec::new();
    let mut saw_unidentified_award = false;
    if val > 0.0 {
        if is_real_vendor(&vendor_raw) {
            entries.push((vendor_raw, val));
        } else {
            saw_unidentified_award = true;
        }
    }
    M3AwardAttribution {
        entries,
        total_active_inr: val,
        saw_non_inr,
        saw_negative,
        saw_unidentified_award,
        saw_overflow: false,
    }
}

fn extract_typed_value(rec: &Record) -> (f64, String) {
    if tender_status_is_cancelled(rec) {
        return (0.0, "unrecorded".to_string());
    }
    let has_award_false = rec.get("has_award") == Some(&Value::Bool(false));
    let mut award_suppressed = has_award_false;

    if !has_award_false {
        match active_awards_override_inr(rec) {
            ActiveAwardsOverride::ActiveInrSum(val) => {
                if val > 0.0 {
                    return (val, "award_value".to_string());
                }
                award_suppressed = true;
            }
            ActiveAwardsOverride::AllCancelled
            | ActiveAwardsOverride::NonInrOnly
            | ActiveAwardsOverride::ActiveNoAmount
            | ActiveAwardsOverride::ActiveNegative => {
                award_suppressed = true;
            }
            ActiveAwardsOverride::NoAwards => {
                for key in [
                    "awarded_value_inr",
                    "award_amount_inr",
                    "contract_value_inr",
                ] {
                    if let Some(val) = to_float_opt(rec.get(key)) {
                        if val > 0.0 {
                            return (val, "award_value".to_string());
                        }
                    }
                }
                if award_raw_is_inr(rec) {
                    if let Some(val) = to_float_opt(rec.get("awards/0/value/amount")) {
                        if val > 0.0 {
                            return (val, "award_value".to_string());
                        }
                    }
                }
                if let Some(aw_val) = to_float_opt(rec.get("award_value_inr")) {
                    if aw_val > 0.0 {
                        return (aw_val, "award_value".to_string());
                    }
                }
            }
        }
    }

    for key in ["tender_estimate_inr", "tender_value_inr"] {
        if let Some(val) = to_float_opt(rec.get(key)) {
            if val > 0.0 {
                return (val, "tender_estimate".to_string());
            }
        }
    }
    if tender_raw_is_inr(rec) {
        if let Some(val) = to_float_opt(rec.get("tender/value/amount")) {
            if val > 0.0 {
                return (val, "tender_estimate".to_string());
            }
        }
    }

    for key in ["po_value_inr", "value_inr", "amount_inr", "l1_bid_inr"] {
        if let Some(val) = to_float_opt(rec.get(key)) {
            if val > 0.0 {
                let explicit = neutralize_external_text(&norm_str(rec.get("amount_type"), ""));
                if award_suppressed {
                    if !explicit.is_empty() && !explicit.eq_ignore_ascii_case("award_value") {
                        return (val, explicit);
                    }
                    continue;
                }
                if !award_raw_is_inr(rec) {
                    continue;
                }
                return (
                    val,
                    if explicit.is_empty() {
                        "award_value".to_string()
                    } else {
                        explicit
                    },
                );
            }
        }
    }

    (0.0, "unrecorded".to_string())
}

fn summarize_amount_type(types: &[String]) -> String {
    let non_empty: BTreeSet<&str> = types
        .iter()
        .map(String::as_str)
        .filter(|t| !t.is_empty() && *t != "unrecorded")
        .collect();
    if non_empty.is_empty() {
        return "unrecorded".to_string();
    }
    if non_empty.len() == 1 {
        if let Some(only) = non_empty.into_iter().next() {
            return only.to_string();
        }
    }
    "mixed_award_and_estimate".to_string()
}

fn extract_proc_value(rec: &Record) -> f64 {
    extract_typed_value(rec).0
}

fn extract_bid_window_days(rec: &Record) -> Option<i64> {
    let start = first_datetime(
        rec,
        &[
            "tender_start_date",
            "tender/tenderPeriod/startDate",
            "tender_published_date",
            "published_date",
            "tender/datePublished",
        ],
    );
    let end = first_datetime(
        rec,
        &[
            "tender_end_date",
            "tender/tenderPeriod/endDate",
            "closing_date",
        ],
    );
    let explicit_window = first_int_opt(rec, &["bid_window_days"]).filter(|&d| d >= 0);
    let duration_fallback =
        first_int_opt(rec, &["tender/tenderPeriod/durationInDays"]).filter(|&d| d >= 0);
    if let (Some(s), Some(e)) = (start, end) {
        if e < s {
            return None;
        }
        return explicit_window.or_else(|| Some((e - s).num_days()));
    }
    explicit_window.or(duration_fallback)
}

fn row_index_for(rec: &Record, idx: usize) -> i64 {
    to_int_opt(rec.get("source_row_index"))
        .filter(|&v| v > 0)
        .unwrap_or((idx + 1) as i64)
}

fn row_locator(rows: &[(usize, &Record)], limit: usize) -> String {
    let ids: Vec<String> = rows
        .iter()
        .take(limit)
        .map(|(idx, rec)| row_index_for(rec, *idx).to_string())
        .collect();
    if ids.is_empty() {
        "rows=none".to_string()
    } else {
        format!("rows={}", ids.join(","))
    }
}

fn build_citation(rec: &Record, idx: usize, excerpt: String) -> Citation {
    let fallback_id = format!("row-{}", idx + 1);
    let record_id = neutralize_external_text(&first_nonempty_str(
        rec,
        &["tender_id", "tender/id", "ocid", "po_id", "contract_id"],
        &fallback_id,
    ));
    let row_id = row_index_for(rec, idx);
    let source_url = rec
        .get("source_url")
        .and_then(Value::as_str)
        .and_then(validate_safe_citation_url)
        .unwrap_or_else(|| "https://eprocure.gov.in".to_string());
    let mut extra = Map::new();
    extra.insert("record_id".into(), Value::String(record_id));
    extra.insert("row_id".into(), Value::Number(row_id.into()));
    Citation {
        source_url: Some(source_url),
        excerpt: Some(excerpt),
        extra,
        ..Default::default()
    }
}

fn severity_from_exposure(exposure_inr: f64, high_signal: bool) -> Severity {
    if exposure_inr >= 100_000_000.0 || (high_signal && exposure_inr >= 50_000_000.0) {
        Severity::Critical
    } else if exposure_inr >= 10_000_000.0 || high_signal {
        Severity::High
    } else if exposure_inr >= 1_000_000.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn cap_leads_deterministically(
    mut leads: Vec<AuditLead>,
    ctx: &Context,
    default_cap: usize,
) -> (Vec<AuditLead>, usize) {
    leads.sort_by(|a, b| {
        b.monetary_exposure_inr
            .total_cmp(&a.monetary_exposure_inr)
            .then_with(|| a.entity_name.cmp(&b.entity_name))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.source_locator.cmp(&b.source_locator))
            .then_with(|| a.fiscal_year.cmp(&b.fiscal_year))
            .then_with(|| a.jurisdiction.cmp(&b.jurisdiction))
    });
    let total_detected = leads.len();
    let max_leads = match to_int_opt(ctx.get("max_leads")) {
        Some(v) if v > 0 => (v as usize).clamp(1, 50),
        _ => default_cap.clamp(1, 50),
    };
    if leads.len() > max_leads {
        leads.truncate(max_leads);
    }
    (leads, total_detected)
}

fn bounded_ctx_float(
    ctx: &Context,
    key: &str,
    default: f64,
    min_inclusive: Option<f64>,
    min_exclusive: Option<f64>,
    max_inclusive: Option<f64>,
    max_exclusive: Option<f64>,
) -> f64 {
    to_float_opt(ctx.get(key))
        .filter(|&v| {
            v.is_finite()
                && min_inclusive.is_none_or(|lo| v >= lo)
                && min_exclusive.is_none_or(|lo| v > lo)
                && max_inclusive.is_none_or(|hi| v <= hi)
                && max_exclusive.is_none_or(|hi| v < hi)
        })
        .unwrap_or(default)
}

struct ThresholdSchedule {
    thresholds: &'static [ThresholdRule],
    governing_instrument: String,
    threshold_scope: &'static str,
    threshold_effective_date: &'static str,
    statutory_applicability_verified: bool,
}

fn resolve_threshold_schedule(
    jurisdiction: &str,
    event_dates: &[NaiveDate],
    fiscal_years: &[String],
) -> ThresholdSchedule {
    let jur_lower = jurisdiction.trim().to_lowercase();
    let is_central = matches!(
        jur_lower.as_str(),
        "" | "union" | "union of india" | "central" | "india" | "government of india"
    );
    let cutoff = gfr_july_2024_effective_date();

    if is_central {
        if let (Some(&min_dt), Some(&max_dt)) = (event_dates.iter().min(), event_dates.iter().max())
        {
            if min_dt >= cutoff {
                return ThresholdSchedule {
                    thresholds: UNION_GFR_2017_POST_JUL2024,
                    governing_instrument: "Central GFR 2017 (as revised by MoF DoE O.M. F.1/3/2024-PPD dated 10 Jul 2024)".to_string(),
                    threshold_scope: "central_union_gfr_post_2024_07_10",
                    threshold_effective_date: "2024-07-10",
                    statutory_applicability_verified: true,
                };
            }
            if max_dt < cutoff {
                return ThresholdSchedule {
                    thresholds: UNION_GFR_2017_PRE_JUL2024,
                    governing_instrument:
                        "Central GFR 2017 (original ceilings prior to 10 Jul 2024 PPD revision)"
                            .to_string(),
                    threshold_scope: "central_union_gfr_pre_2024_07_10",
                    threshold_effective_date: "2017-03-08",
                    statutory_applicability_verified: true,
                };
            }
            return ThresholdSchedule {
                thresholds: UNION_GFR_2017_PRE_JUL2024,
                governing_instrument: "Central GFR 2017 (records span 10 Jul 2024 PPD revision — verify effective date per order)".to_string(),
                threshold_scope: "central_union_gfr_mixed_pre_post_2024_07_10",
                threshold_effective_date: "2017-03-08/2024-07-10",
                statutory_applicability_verified: false,
            };
        }

        let start_years: Vec<i32> = fiscal_years
            .iter()
            .map(|fy| fy_sort_key(fy).0)
            .filter(|&y| y < 9999)
            .collect();
        if let Some(&max_y) = start_years.iter().max() {
            if max_y <= 2023 {
                return ThresholdSchedule {
                    thresholds: UNION_GFR_2017_PRE_JUL2024,
                    governing_instrument:
                        "Central GFR 2017 (original ceilings prior to 10 Jul 2024 PPD revision)"
                            .to_string(),
                    threshold_scope: "central_union_gfr_pre_2024_07_10",
                    threshold_effective_date: "2017-03-08",
                    statutory_applicability_verified: false,
                };
            }
        }
        if let Some(&min_y) = start_years.iter().min() {
            if min_y >= 2025 {
                return ThresholdSchedule {
                    thresholds: UNION_GFR_2017_POST_JUL2024,
                    governing_instrument: "Central GFR 2017 (as revised by MoF DoE O.M. F.1/3/2024-PPD dated 10 Jul 2024)".to_string(),
                    threshold_scope: "central_union_gfr_post_2024_07_10",
                    threshold_effective_date: "2024-07-10",
                    statutory_applicability_verified: false,
                };
            }
        }
        return ThresholdSchedule {
            thresholds: UNION_GFR_2017_POST_JUL2024,
            governing_instrument: "Central GFR 2017 (date unrecorded — confirm applicable pre/post 10 Jul 2024 regime)".to_string(),
            threshold_scope: "central_union_gfr_date_unverified",
            threshold_effective_date: "unverified",
            statutory_applicability_verified: false,
        };
    }

    if jur_lower.contains("assam") {
        return ThresholdSchedule {
            thresholds: ASSAM_APPR_2020_THRESHOLDS,
            governing_instrument: "Assam Public Procurement Act 2017 / Assam Public Procurement Rules 2020 (subject to Assam DFP Rules)".to_string(),
            threshold_scope: "state_assam_appr_2020_reference",
            threshold_effective_date: "2020-07-01",
            statutory_applicability_verified: false,
        };
    }

    let safe_jur = neutralize_external_text(jurisdiction);
    ThresholdSchedule {
        thresholds: UNION_GFR_2017_PRE_JUL2024,
        governing_instrument: format!(
            "Reference price-band benchmark only ({safe_jur} State procurement rules & DFP thresholds unverified)"
        ),
        threshold_scope: "reference_benchmark_only_state_rules_unverified",
        threshold_effective_date: "unverified",
        statutory_applicability_verified: false,
    }
}

fn has_explicit_m4_item_and_unit(rec: &Record) -> bool {
    let item = first_nonempty_str(
        rec,
        &[
            "item_category",
            "tenderclassification/description",
            "tender/classification/description",
            "sku_category",
            "item_name",
        ],
        "",
    );
    let unit = val_to_clean_str(rec.get("unit"));
    let item_key = norm_key_str(&item, "");
    let unit_key = norm_key_str(&unit, "");
    !item_key.is_empty()
        && !matches!(
            item_key.as_str(),
            "standard item" | "unspecified" | "na" | "n/a"
        )
        && !unit_key.is_empty()
        && !matches!(unit_key.as_str(), "unspecified" | "na" | "n/a")
}

fn m4_sku_key(rec: &Record, unit_price: f64) -> ((String, String), String, String) {
    let cat_display = first_nonempty_str(
        rec,
        &[
            "item_category",
            "tenderclassification/description",
            "tender/classification/description",
            "sku_category",
            "item_name",
        ],
        "Standard Item",
    );
    let unit_fallback = if unit_price <= 0.0 {
        "contract"
    } else {
        "unit"
    };
    let unit_display = norm_str(rec.get("unit"), unit_fallback);
    let key = (
        norm_key_str(&cat_display, "standard item"),
        norm_key_str(&unit_display, "unit"),
    );
    (key, cat_display, unit_display)
}

fn median_f64(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        let lo = sorted[n / 2 - 1];
        let hi = sorted[n / 2];
        lo + (hi - lo) / 2.0
    }
}

/// M1: Single-bidder share >35%, repeat single-bidder vendor >=3, shortened bid windows (<14d).
pub fn run_m1(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) = digest_gate_failure_engine_output("M1", records, ctx, "award_value") {
        return Ok(fail);
    }

    let min_tenders = to_int_opt(ctx.get("min_tenders")).unwrap_or(4).max(1) as usize;
    let single_bid_share_threshold = bounded_ctx_float(
        ctx,
        "single_bid_share_threshold",
        0.35,
        None,
        Some(0.0),
        None,
        Some(1.0),
    );
    let short_window_limit = to_int_opt(ctx.get("short_window_days"))
        .filter(|&d| d > 0)
        .unwrap_or(14);

    let mut total_audited = 0.0_f64;
    let mut all_amount_types: Vec<String> = Vec::new();
    let mut by_buyer: BTreeMap<String, Vec<(usize, &Record)>> = BTreeMap::new();
    let mut buyer_label_counts: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut missing_buyer_unevaluable: usize = 0;

    for (idx, rec) in records.iter().enumerate() {
        let Some(buyer_raw) = extract_real_buyer(rec) else {
            missing_buyer_unevaluable += 1;
            continue;
        };
        let buyer_key = norm_key_str(&buyer_raw, "");
        by_buyer
            .entry(buyer_key.clone())
            .or_default()
            .push((idx, rec));
        *buyer_label_counts
            .entry(buyer_key)
            .or_default()
            .entry(buyer_raw)
            .or_insert(0) += 1;
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_count: usize = 0;
    let mut unevaluable_count: usize = missing_buyer_unevaluable;
    let mut unevaluable_buyer_groups: usize = 0;

    for (buyer_key, indexed_rows) in &by_buyer {
        let buyer = buyer_label_counts
            .get(buyer_key)
            .map(|c| canonical_display_label(c, "Unspecified Public Buyer"))
            .unwrap_or_else(|| "Unspecified Public Buyer".to_string());

        let mut competitive: Vec<(usize, &Record)> = Vec::new();
        let mut non_competitive_rows: Vec<(usize, &Record)> = Vec::new();
        let mut unknown_method_count: usize = 0;

        for &(idx, rec) in indexed_rows {
            match classify_m1_procurement_method(rec) {
                MethodClass::Competitive => competitive.push((idx, rec)),
                MethodClass::NonCompetitive => non_competitive_rows.push((idx, rec)),
                MethodClass::Unknown => unknown_method_count += 1,
            }
        }
        let non_competitive_count = non_competitive_rows.len();

        // Credit cleared non-competitive records (excluding cancelled/unawarded tenders, ENG-29).
        for &(_, rec) in &non_competitive_rows {
            if !record_is_cancelled_or_unawarded(rec) {
                let (val, vtype) = extract_typed_value(rec);
                add_audited_finite(&mut total_audited, val);
                all_amount_types.push(vtype);
            }
        }

        if competitive.is_empty() {
            if non_competitive_count > 0 {
                cleared_count += non_competitive_count;
            }
            if unknown_method_count > 0 {
                unevaluable_count += unknown_method_count;
                unevaluable_buyer_groups += 1;
            }
            continue;
        }

        let mut positive_bid_rows: Vec<(usize, &Record)> = Vec::new();
        let mut multi_bid_count: usize = 0;
        let mut zero_bid_count: usize = 0;
        let mut unknown_bid_count: usize = 0;
        let mut cancelled_unawarded_count: usize = 0;
        let mut single_bid_rows: Vec<(usize, &Record)> = Vec::new();
        let mut short_window_single_rows: Vec<(usize, &Record)> = Vec::new();
        let mut vendor_single_rows: BTreeMap<String, Vec<(usize, &Record)>> = BTreeMap::new();
        let mut vendor_label_counts: HashMap<String, HashMap<String, usize>> = HashMap::new();

        for &(idx, rec) in &competitive {
            if record_is_cancelled_or_unawarded(rec) {
                cancelled_unawarded_count += 1;
                continue;
            }
            let bid_count = first_int_opt(
                rec,
                &[
                    "bid_count",
                    "num_bids",
                    "number_of_tenderers",
                    "tender/numberOfTenderers",
                ],
            );
            let Some(bc) = bid_count.filter(|&v| v >= 0) else {
                unknown_bid_count += 1;
                continue;
            };
            if bc == 0 {
                zero_bid_count += 1;
                continue;
            }

            positive_bid_rows.push((idx, rec));
            let window_days = extract_bid_window_days(rec);
            if bc == 1 {
                single_bid_rows.push((idx, rec));
                let vendor_raw = first_nonempty_str(
                    rec,
                    &[
                        "vendor_name",
                        "supplier_name",
                        "awardee",
                        "awards/0/suppliers/0/name",
                    ],
                    "",
                );
                if is_real_vendor(&vendor_raw) {
                    let vendor_key = norm_key_str(&vendor_raw, "");
                    vendor_single_rows
                        .entry(vendor_key.clone())
                        .or_default()
                        .push((idx, rec));
                    *vendor_label_counts
                        .entry(vendor_key)
                        .or_default()
                        .entry(vendor_raw)
                        .or_insert(0) += 1;
                }
                if let Some(wd) = window_days {
                    if wd < short_window_limit {
                        short_window_single_rows.push((idx, rec));
                    }
                }
            } else {
                multi_bid_count += 1;
            }
        }
        let positive_bid_count = positive_bid_rows.len();

        if positive_bid_count == 0 {
            let uncounted_competitive = unknown_bid_count + zero_bid_count;
            cleared_count += non_competitive_count + cancelled_unawarded_count;
            unevaluable_count += uncounted_competitive + unknown_method_count;
            if uncounted_competitive > 0 || unknown_method_count > 0 {
                unevaluable_buyer_groups += 1;
            }
            continue;
        }

        let single_share = (single_bid_rows.len() as f64) / (positive_bid_count as f64);
        let mut repeat_vendors: BTreeMap<String, Vec<(usize, &Record)>> = BTreeMap::new();
        for (vk, rows) in vendor_single_rows {
            if rows.len() >= 3 {
                let label = vendor_label_counts
                    .get(&vk)
                    .map(|c| canonical_display_label(c, &vk))
                    .unwrap_or(vk);
                repeat_vendors.insert(label, rows);
            }
        }

        let share_triggered = !single_bid_rows.is_empty()
            && positive_bid_count >= min_tenders
            && single_share > single_bid_share_threshold;
        let repeat_triggered = !repeat_vendors.is_empty();
        let short_window_triggered = short_window_single_rows.len() >= 2;

        if !(share_triggered || repeat_triggered || short_window_triggered) {
            for &(_, rec) in &positive_bid_rows {
                let (val, vtype) = extract_typed_value(rec);
                add_audited_finite(&mut total_audited, val);
                all_amount_types.push(vtype);
            }
            cleared_count += positive_bid_count + non_competitive_count + cancelled_unawarded_count;
            unevaluable_count += unknown_bid_count + zero_bid_count + unknown_method_count;
            continue;
        }
        cleared_count += non_competitive_count + cancelled_unawarded_count;
        unevaluable_count += unknown_bid_count + zero_bid_count + unknown_method_count;

        let typed_single: Vec<(f64, String)> = single_bid_rows
            .iter()
            .map(|(_, r)| extract_typed_value(r))
            .collect();
        let exposure_inr: f64 = typed_single.iter().map(|(v, _)| *v).sum();
        if !exposure_inr.is_finite() {
            unevaluable_count += single_bid_rows.len() + multi_bid_count;
            unevaluable_buyer_groups += 1;
            continue;
        }
        for &(_, rec) in &positive_bid_rows {
            let (val, vtype) = extract_typed_value(rec);
            add_audited_finite(&mut total_audited, val);
            all_amount_types.push(vtype);
        }
        let lead_amount_type = summarize_amount_type(
            &typed_single
                .iter()
                .map(|(_, t)| t.clone())
                .collect::<Vec<_>>(),
        );
        let all_buyer_recs: Vec<&Record> = indexed_rows.iter().map(|(_, r)| *r).collect();
        let comp_recs: Vec<&Record> = competitive.iter().map(|(_, r)| *r).collect();
        let jurisdiction = resolve_group_jurisdiction(&all_buyer_recs, "Union of India");
        let safe_jur = neutralize_external_text(&jurisdiction);
        let (fy_display, fy_start, fy_end, fy_list) = extract_fiscal_year_span(&comp_recs);
        let safe_fy_display = neutralize_external_text(&fy_display);
        let safe_fy_start = fy_start.as_deref().map(neutralize_external_text);
        let safe_fy_end = fy_end.as_deref().map(neutralize_external_text);
        let safe_fy_list: Vec<String> = fy_list
            .iter()
            .map(|s| neutralize_external_text(s))
            .collect();
        let safe_buyer = neutralize_external_text(&buyer);
        let coverage_pct = round_dp(
            (positive_bid_count as f64 / competitive.len() as f64) * 100.0,
            2,
        );

        let mut rules_hit: Vec<String> = Vec::new();
        if share_triggered {
            rules_hit.push(format!(
                "single_bid_share={}/{} ({:.2}%) > {:.0}%",
                single_bid_rows.len(),
                positive_bid_count,
                single_share * 100.0,
                single_bid_share_threshold * 100.0
            ));
        }
        if repeat_triggered {
            if let Some((vname, vrows)) = repeat_vendors
                .iter()
                .max_by(|(ka, va), (kb, vb)| va.len().cmp(&vb.len()).then_with(|| ka.cmp(kb)))
            {
                rules_hit.push(format!(
                    "repeat_single_bid_vendor={} ({} awards)",
                    neutralize_external_text(vname),
                    vrows.len()
                ));
            }
        }
        if short_window_triggered {
            rules_hit.push(format!(
                "short_bid_window<{}d_with_single_bid={}",
                short_window_limit,
                short_window_single_rows.len()
            ));
        }

        let amount_label = if lead_amount_type == "award_value" {
            "award values"
        } else if lead_amount_type == "tender_estimate" {
            "tender estimates"
        } else {
            "recorded amounts"
        };

        let citations: Vec<Citation> = single_bid_rows
            .iter()
            .take(5)
            .map(|&(idx, rec)| {
                let tid = neutralize_external_text(&first_nonempty_str(
                    rec,
                    &["tender_id", "ocid"],
                    "None",
                ));
                let bc =
                    first_int_opt(rec, &["bid_count", "tender/numberOfTenderers"]).unwrap_or(1);
                let wd_str = extract_bid_window_days(rec)
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "None".to_string());
                let (v, vt) = extract_typed_value(rec);
                build_citation(
                    rec,
                    idx,
                    format!(
                        "Tender {tid}: bids={bc}, window={wd_str}d, {vt}=INR {}",
                        format_commas_0(v)
                    ),
                )
            })
            .collect();

        let summary = format!(
            "Public record anomaly observed in {safe_buyer} ({safe_jur}, {safe_fy_display}): {} of {} competitive tenders with positive bidder counts ({:.2}%; total group rows={}, multi-bid={}, literal zero-bid={}, blank/unknown bid count={}) recorded a single bidder totaling INR {} in {amount_label}, including {} single-bid tender(s) with bid windows under {} days. Triggers noted under CVC Single-Tender Guidelines and GFR 2017 Rule 166 (or state equivalent): {}.",
            single_bid_rows.len(),
            positive_bid_count,
            single_share * 100.0,
            indexed_rows.len(),
            multi_bid_count,
            zero_bid_count,
            unknown_bid_count,
            format_commas_0(exposure_inr),
            short_window_single_rows.len(),
            short_window_limit,
            rules_hit.join("; ")
        );

        let mut repeat_map: Map<String, Value> = Map::new();
        for (v, rows) in &repeat_vendors {
            let safe_v = neutralize_external_text(v);
            let prev = repeat_map.get(&safe_v).and_then(Value::as_u64).unwrap_or(0);
            repeat_map.insert(safe_v, Value::Number((prev + rows.len() as u64).into()));
        }

        let mut metrics = Map::new();
        metrics.insert("numerator".into(), json!(single_bid_rows.len()));
        metrics.insert("denominator".into(), json!(positive_bid_count));
        metrics.insert("competitive_tenders".into(), json!(positive_bid_count));
        metrics.insert("competitive_tenders_total".into(), json!(competitive.len()));
        metrics.insert("total_buyer_tenders".into(), json!(indexed_rows.len()));
        metrics.insert("single_bid_count".into(), json!(single_bid_rows.len()));
        metrics.insert("multi_bid_count".into(), json!(multi_bid_count));
        metrics.insert("zero_bid_count".into(), json!(zero_bid_count));
        metrics.insert("unknown_bid_count".into(), json!(unknown_bid_count));
        metrics.insert("positive_bid_coverage_pct".into(), json!(coverage_pct));
        metrics.insert(
            "single_bid_share_pct".into(),
            json!(round_dp(single_share * 100.0, 2)),
        );
        metrics.insert(
            "short_window_single_bid_count".into(),
            json!(short_window_single_rows.len()),
        );
        metrics.insert(
            "repeat_single_bid_vendors".into(),
            Value::Object(repeat_map),
        );
        metrics.insert("flagged_value_inr".into(), json!(round_dp(exposure_inr, 2)));
        metrics.insert("amount_type".into(), json!(lead_amount_type));
        metrics.insert("fiscal_year_start".into(), json!(safe_fy_start));
        metrics.insert("fiscal_year_end".into(), json!(safe_fy_end));
        metrics.insert("fiscal_years_observed".into(), json!(safe_fy_list));

        let high_signal = single_share >= 0.50
            || !repeat_vendors.is_empty()
            || short_window_single_rows.len() >= 3;

        leads.push(AuditLead {
            title: format!(
                "Procurement Red-Flag Lead: Single-Bidder Concentration ({:.1}%) — {safe_buyer}",
                single_share * 100.0
            ),
            summary,
            methodology_code: "M1".to_string(),
            entity_name: safe_buyer.clone(),
            jurisdiction: safe_jur,
            fiscal_year: safe_fy_display,
            fiscal_year_start: safe_fy_start,
            fiscal_year_end: safe_fy_end,
            source_locator: Some(row_locator(&single_bid_rows, 10)),
            amount_type: Some(lead_amount_type),
            monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure_inr, 2)),
            severity: severity_from_exposure(exposure_inr, high_signal),
            anomaly_metrics: metrics,
            rule_triggered: format!(
                "CVC Single-Tender Guidelines & GFR 2017 Rule 166 / State Equivalent ({})",
                rules_hit.join("; ")
            ),
            citations,
            benign_explanations: vec![
                "Specialized proprietary equipment or OEM spares may lawfully qualify for single-tender procurement under GFR 2017 Rule 166 or applicable state rules with recorded competent authority justification.".to_string(),
                "Shortened bid windows can reflect urgent public-health, flood-relief, or emergency infrastructure restoration timelines approved by the department.".to_string(),
                "A single responsive bid may occur after open advertisement if other participating bidders failed routine technical or statutory eligibility checks.".to_string(),
            ],
            suggested_authority: safe_buyer,
            ..Default::default()
        });
    }

    if records.is_empty() {
        unevaluable_count = 1;
    }

    let (top_leads, total_detected) = cap_leads_deterministically(leads, ctx, 5);
    let omitted_leads = total_detected.saturating_sub(top_leads.len());
    let lead_note = if total_detected > top_leads.len() {
        format!("top {} of {} lead(s)", top_leads.len(), total_detected)
    } else {
        format!("{} lead(s)", top_leads.len())
    };
    let overall_amount_type = summarize_amount_type(&all_amount_types);
    let audited_out = clamp_nonneg_finite(round_dp(total_audited, 2));
    let summary_text = format!(
        "M1 scanned {} procurement records across {} buyers (INR {} in {overall_amount_type}): {lead_note}, {cleared_count} cleared record(s), {unevaluable_count} unevaluable record(s) ({unevaluable_buyer_groups} buyer group(s) with no positive bidder counts).",
        records.len(),
        by_buyer.len(),
        format_commas_0(audited_out)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert(
        "unevaluable_buyer_groups".into(),
        json!(unevaluable_buyer_groups),
    );
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert("amount_type".into(), json!(overall_amount_type));

    Ok(EngineOutput {
        leads: top_leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: audited_out,
        omitted_leads,
        amount_type: overall_amount_type,
        engine_meta,
    })
}

#[derive(Clone, Copy)]
struct M2Row<'a> {
    idx: usize,
    rec: &'a Record,
    val: f64,
    val_type_is_award: bool,
    val_type: &'a str,
    order_dt: Option<NaiveDate>,
    tender_pub_dt: Option<NaiveDate>,
    bid_open_dt: Option<NaiveDate>,
}

fn extract_disjoint_m2_clusters<'a>(
    rows: Vec<M2Row<'a>>,
    date_fn: fn(&M2Row<'a>) -> Option<NaiveDate>,
    window_days_limit: i64,
    min_cluster_count: usize,
    threshold_inr: f64,
) -> Vec<(Vec<M2Row<'a>>, f64)> {
    let dated: Vec<(NaiveDate, M2Row<'a>)> = rows
        .into_iter()
        .filter_map(|r| date_fn(&r).map(|dt| (dt, r)))
        .collect();
    if dated.len() < min_cluster_count {
        return Vec::new();
    }

    // Partition sorted rows into independent date-gap components in O(N).
    // No window of span <= window_days_limit can cross a gap > window_days_limit.
    let mut clusters: Vec<(Vec<M2Row<'a>>, f64)> = Vec::new();
    let mut comp_start = 0_usize;
    while comp_start < dated.len() {
        let mut comp_end = comp_start + 1;
        while comp_end < dated.len()
            && (dated[comp_end].0 - dated[comp_end - 1].0).num_days() <= window_days_limit
        {
            comp_end += 1;
        }
        let comp = &dated[comp_start..comp_end];
        comp_start = comp_end;

        if comp.len() < min_cluster_count {
            continue;
        }

        // O(M) fast path when the entire connected component fits within one window.
        if (comp[comp.len() - 1].0 - comp[0].0).num_days() <= window_days_limit {
            let sum: f64 = comp.iter().map(|(_, r)| r.val).sum();
            if sum.is_finite() && sum > threshold_inr {
                clusters.push((comp.iter().map(|(_, r)| *r).collect(), sum));
            }
            continue;
        }

        let mut prefix = Vec::with_capacity(comp.len() + 1);
        prefix.push(0.0_f64);
        let mut prefix_finite = true;
        for (_, r) in comp {
            let next = prefix.last().copied().unwrap_or(0.0) + r.val;
            if !next.is_finite() {
                prefix_finite = false;
            }
            prefix.push(next);
        }

        let find_best_in_segment = |seg_start: usize,
                                    seg_end: usize|
         -> Option<(f64, usize, usize)> {
            if seg_end.saturating_sub(seg_start) < min_cluster_count {
                return None;
            }
            let mut best: Option<(f64, usize, usize)> = None;
            let mut right = seg_start;
            for left in seg_start..seg_end {
                if right < left {
                    right = left;
                }
                let start_dt = comp[left].0;
                while right < seg_end && (comp[right].0 - start_dt).num_days() <= window_days_limit
                {
                    right += 1;
                }
                let count = right.saturating_sub(left);
                if count >= min_cluster_count {
                    let window_sum = if prefix_finite {
                        prefix[right] - prefix[left]
                    } else {
                        comp[left..right].iter().map(|(_, r)| r.val).sum()
                    };
                    if window_sum.is_finite()
                        && window_sum > threshold_inr
                        && best.is_none_or(|(bs, _, _)| window_sum > bs)
                    {
                        best = Some((window_sum, left, right));
                    }
                }
                if right == seg_end {
                    break;
                }
            }
            best
        };

        type M2BestWindow = (f64, usize, usize);
        let mut segments: Vec<(usize, usize, Option<M2BestWindow>)> = Vec::new();
        if let Some(b) = find_best_in_segment(0, comp.len()) {
            segments.push((0, comp.len(), Some(b)));
        }

        while !segments.is_empty() {
            let mut best_seg_idx: Option<usize> = None;
            let mut best_cand: Option<(f64, usize, usize)> = None;
            for (si, &(_, _, cand_opt)) in segments.iter().enumerate() {
                if let Some(cand) = cand_opt {
                    let better = match best_cand {
                        None => true,
                        Some(bc) => cand.0 > bc.0 || (cand.0 == bc.0 && cand.1 < bc.1),
                    };
                    if better {
                        best_cand = Some(cand);
                        best_seg_idx = Some(si);
                    }
                }
            }
            let (Some(si), Some((_, b_left, b_right))) = (best_seg_idx, best_cand) else {
                break;
            };
            let (seg_start, seg_end, _) = segments.swap_remove(si);
            let exact_sum: f64 = comp[b_left..b_right].iter().map(|(_, r)| r.val).sum();
            if exact_sum.is_finite() && exact_sum > threshold_inr {
                clusters.push((
                    comp[b_left..b_right].iter().map(|(_, r)| *r).collect(),
                    exact_sum,
                ));
            }
            if b_left.saturating_sub(seg_start) >= min_cluster_count {
                if let Some(lb) = find_best_in_segment(seg_start, b_left) {
                    segments.push((seg_start, b_left, Some(lb)));
                }
            }
            if seg_end.saturating_sub(b_right) >= min_cluster_count {
                if let Some(rb) = find_best_in_segment(b_right, seg_end) {
                    segments.push((b_right, seg_end, Some(rb)));
                }
            }
        }
    }
    clusters
}

/// M2: Split-tendering & threshold-hugging detection with strict date/value & jurisdiction discipline.
pub fn run_m2(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) = digest_gate_failure_engine_output("M2", records, ctx, "award_value") {
        return Ok(fail);
    }

    let raw_lower = bounded_ctx_float(ctx, "lower_ratio", 0.85, None, Some(0.0), None, Some(1.0));
    let raw_upper = bounded_ctx_float(ctx, "upper_ratio", 0.999, None, Some(0.0), Some(1.0), None);
    let (lower_ratio, upper_ratio) = if raw_lower < raw_upper {
        (raw_lower, raw_upper)
    } else {
        (0.85, 0.999)
    };
    let window_days_limit = to_int_opt(ctx.get("window_days")).unwrap_or(60).max(0);
    let min_cluster_count = to_int_opt(ctx.get("min_cluster_count")).unwrap_or(3).max(1) as usize;

    let mut total_audited = 0.0_f64;
    let mut all_amount_types: Vec<String> = Vec::new();

    // Store val_type strings in a Vec indexed by record idx so M2Row can borrow cleanly
    let mut record_types: Vec<String> = Vec::with_capacity(records.len());
    let mut record_vals: Vec<f64> = Vec::with_capacity(records.len());
    for rec in records {
        let (val, vtype) = extract_typed_value(rec);
        record_vals.push(val);
        record_types.push(vtype);
    }

    let mut grouped: BTreeMap<(String, String), Vec<M2Row<'_>>> = BTreeMap::new();
    let mut m2_buyer_labels: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut m2_cat_labels: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut flagged_record_indices: HashSet<usize> = HashSet::new();
    let mut unevaluable_indices: HashSet<usize> = HashSet::new();
    let mut cancelled_tender_indices: HashSet<usize> = HashSet::new();
    let mut cancelled_award_indices: HashSet<usize> = HashSet::new();

    for (idx, rec) in records.iter().enumerate() {
        let Some(buyer_raw) = extract_real_buyer(rec) else {
            unevaluable_indices.insert(idx);
            continue;
        };
        // ENG-12: Exclude cancelled tenders and all-cancelled awards from both Track A and Track B.
        if tender_status_is_cancelled(rec) {
            cancelled_tender_indices.insert(idx);
            continue;
        }
        if matches!(
            active_awards_override_inr(rec),
            ActiveAwardsOverride::AllCancelled
        ) {
            cancelled_award_indices.insert(idx);
            continue;
        }
        let cat_raw = first_nonempty_str(
            rec,
            &[
                "item_category",
                "tenderclassification/description",
                "tender/classification/description",
                "category",
            ],
            "General Goods & Services",
        );
        let buyer_key = norm_key_str(&buyer_raw, "");
        let cat_key = norm_key_str(&cat_raw, "general goods & services");
        *m2_buyer_labels
            .entry(buyer_key.clone())
            .or_default()
            .entry(buyer_raw)
            .or_insert(0) += 1;
        *m2_cat_labels
            .entry(cat_key.clone())
            .or_default()
            .entry(cat_raw)
            .or_insert(0) += 1;

        let order_dt = first_date(
            rec,
            &[
                "award_date",
                "po_date",
                "order_date",
                "award/date",
                "awards/0/date",
            ],
        );
        let tender_pub_dt = first_date(
            rec,
            &[
                "tender_published_date",
                "tender/datePublished",
                "tender_start_date",
                "tender/tenderPeriod/startDate",
            ],
        );
        let bid_open_dt = first_date(rec, &["bid_opening_date", "tender/bidOpening/date"]);

        let val_type = record_types[idx].as_str();
        grouped
            .entry((buyer_key, cat_key))
            .or_default()
            .push(M2Row {
                idx,
                rec,
                val: record_vals[idx],
                val_type_is_award: val_type == "award_value",
                val_type,
                order_dt,
                tender_pub_dt,
                bid_open_dt,
            });
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let cutoff = gfr_july_2024_effective_date();

    for ((buyer_key, cat_key), group_rows) in &grouped {
        let buyer = m2_buyer_labels
            .get(buyer_key)
            .map(|c| canonical_display_label(c, "Unspecified Public Buyer"))
            .unwrap_or_else(|| "Unspecified Public Buyer".to_string());
        let category = m2_cat_labels
            .get(cat_key)
            .map(|c| canonical_display_label(c, "General Goods & Services"))
            .unwrap_or_else(|| "General Goods & Services".to_string());

        let group_recs: Vec<&Record> = group_rows.iter().map(|r| r.rec).collect();
        let sample_jur = resolve_group_jurisdiction(&group_recs, "Union of India");
        let jur_lower = sample_jur.trim().to_lowercase();
        let is_central_group = matches!(
            jur_lower.as_str(),
            "" | "union" | "union of india" | "central" | "india" | "government of india"
        );

        let partitions: Vec<(bool, Vec<M2Row<'_>>)> = if is_central_group {
            let mut pre = Vec::new();
            let mut post = Vec::new();
            let mut undated = Vec::new();
            for &item in group_rows {
                let ref_dt = item.order_dt.or(item.tender_pub_dt);
                if let Some(dt) = ref_dt {
                    if dt >= cutoff {
                        post.push(item);
                    } else {
                        pre.push(item);
                    }
                } else {
                    let fy_y = fy_sort_key(&norm_str(item.rec.get("fiscal_year"), "")).0;
                    if fy_y <= 2023 {
                        pre.push(item);
                    } else if (2025..9999).contains(&fy_y) {
                        post.push(item);
                    } else {
                        undated.push(item);
                    }
                }
            }
            [(false, pre), (true, post), (false, undated)]
                .into_iter()
                .filter(|(_, p)| !p.is_empty())
                .collect()
        } else {
            vec![(false, group_rows.clone())]
        };

        for (is_central_post, rows) in partitions {
            let all_group_event_dates: Vec<NaiveDate> = if is_central_post {
                rows.iter()
                    .filter_map(|item| item.order_dt.or(item.tender_pub_dt))
                    .collect()
            } else {
                rows.iter()
                    .flat_map(|item| [item.order_dt, item.tender_pub_dt])
                    .flatten()
                    .collect()
            };
            let part_recs: Vec<&Record> = rows.iter().map(|item| item.rec).collect();
            let (_, _, _, group_fys) = extract_fiscal_year_span(&part_recs);
            let schedule =
                resolve_threshold_schedule(&sample_jur, &all_group_event_dates, &group_fys);

            for rule in schedule.thresholds {
                let threshold_inr = rule.amount_inr;
                let threshold_label = rule.label;
                let rule_anchor = rule.rule_anchor;
                let low_bound = lower_ratio * threshold_inr;
                let high_bound = upper_ratio * threshold_inr;

                let hugging: Vec<M2Row<'_>> = rows
                    .iter()
                    .copied()
                    .filter(|item| {
                        !flagged_record_indices.contains(&item.idx)
                            && item.val >= low_bound
                            && item.val <= high_bound
                    })
                    .collect();
                if hugging.len() < min_cluster_count {
                    continue;
                }

                // Track A: Genuine award/PO temporal clustering (collect all disjoint clusters)
                let mut dated_awards: Vec<M2Row<'_>> = hugging
                    .iter()
                    .copied()
                    .filter(|h| h.val_type_is_award && h.order_dt.is_some())
                    .collect();
                dated_awards.sort_by_key(|item| (item.order_dt, item.idx));

                let award_clusters = extract_disjoint_m2_clusters(
                    dated_awards,
                    |item| item.order_dt,
                    window_days_limit,
                    min_cluster_count,
                    threshold_inr,
                );

                for (best_award_cluster, best_award_sum) in award_clusters {
                    for item in &best_award_cluster {
                        flagged_record_indices.insert(item.idx);
                    }
                    let dates: Vec<NaiveDate> = best_award_cluster
                        .iter()
                        .filter_map(|x| x.order_dt)
                        .collect();
                    let min_dt = dates.iter().min().copied();
                    let max_dt = dates.iter().max().copied();
                    let span_days: Option<i64> = match (min_dt, max_dt) {
                        (Some(mn), Some(mx)) if dates.len() >= 2 => Some((mx - mn).num_days()),
                        _ => None,
                    };
                    let ratios: Vec<f64> = best_award_cluster
                        .iter()
                        .map(|x| round_dp((x.val / threshold_inr) * 100.0, 2))
                        .collect();
                    let min_ratio = ratios.iter().copied().fold(f64::INFINITY, f64::min);
                    let max_ratio = ratios.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                    let cluster_recs: Vec<&Record> =
                        best_award_cluster.iter().map(|x| x.rec).collect();
                    let (fy_display, fy_start, fy_end, fy_list) =
                        extract_fiscal_year_span(&cluster_recs);
                    let cluster_sched = resolve_threshold_schedule(&sample_jur, &dates, &fy_list);
                    let safe_buyer = neutralize_external_text(&buyer);
                    let safe_cat = neutralize_external_text(&category);
                    let safe_jur = neutralize_external_text(&sample_jur);
                    let safe_fy_display = neutralize_external_text(&fy_display);
                    let safe_fy_start = fy_start.as_deref().map(neutralize_external_text);
                    let safe_fy_end = fy_end.as_deref().map(neutralize_external_text);

                    let citations: Vec<Citation> = best_award_cluster
                        .iter()
                        .take(6)
                        .map(|item| {
                            let id = neutralize_external_text(&first_nonempty_str(
                                item.rec,
                                &["po_id", "award_id", "tender_id", "ocid"],
                                "None",
                            ));
                            let dt_str = item
                                .order_dt
                                .map(|d| d.format("%Y-%m-%d").to_string())
                                .unwrap_or_else(|| "unrecorded".to_string());
                            build_citation(
                                item.rec,
                                item.idx,
                                format!(
                                    "PO/Award {id}: award_value=INR {} ({:.1}% of {threshold_label}) on award_date={dt_str}",
                                    format_commas_0(item.val),
                                    (item.val / threshold_inr) * 100.0
                                ),
                            )
                        })
                        .collect();

                    let span_str = span_days
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "None".to_string());
                    let min_dt_iso = min_dt
                        .map(|d| d.format("%Y-%m-%d").to_string())
                        .unwrap_or_else(|| "unrecorded".to_string());
                    let max_dt_iso = max_dt
                        .map(|d| d.format("%Y-%m-%d").to_string())
                        .unwrap_or_else(|| "unrecorded".to_string());

                    let summary = format!(
                        "Public record anomaly in {safe_buyer} ({safe_jur}, {safe_fy_display}) for '{safe_cat}': {} awarded purchase orders within {span_str} day(s) (award dates {min_dt_iso} to {max_dt_iso}) clustered between {min_ratio:.1}% and {max_ratio:.1}% of {threshold_label} ({rule_anchor}), aggregating INR {} in award values ({:.2}x the ceiling). Governing instrument scope: {}.",
                        best_award_cluster.len(),
                        format_commas_0(best_award_sum),
                        best_award_sum / threshold_inr,
                        cluster_sched.governing_instrument
                    );

                    let mut metrics = Map::new();
                    metrics.insert("item_category".into(), json!(safe_cat));
                    metrics.insert("threshold_inr".into(), json!(threshold_inr));
                    metrics.insert("threshold_label".into(), json!(threshold_label));
                    metrics.insert("cluster_po_count".into(), json!(best_award_cluster.len()));
                    metrics.insert("cluster_sum_inr".into(), json!(round_dp(best_award_sum, 2)));
                    metrics.insert("span_days".into(), json!(span_days));
                    metrics.insert("date_basis".into(), json!("award_date"));
                    metrics.insert("amount_type".into(), json!("award_value"));
                    metrics.insert(
                        "evidence_type".into(),
                        json!("award_order_temporal_cluster"),
                    );
                    metrics.insert("splitting_claim_supported".into(), json!(true));
                    metrics.insert("has_award_evidence".into(), json!(true));
                    metrics.insert("min_threshold_pct".into(), json!(min_ratio));
                    metrics.insert("max_threshold_pct".into(), json!(max_ratio));
                    metrics.insert(
                        "threshold_multiple".into(),
                        json!(round_dp(best_award_sum / threshold_inr, 2)),
                    );
                    metrics.insert(
                        "governing_instrument".into(),
                        json!(cluster_sched.governing_instrument),
                    );
                    metrics.insert(
                        "threshold_scope".into(),
                        json!(cluster_sched.threshold_scope),
                    );
                    metrics.insert(
                        "threshold_effective_date".into(),
                        json!(cluster_sched.threshold_effective_date),
                    );
                    metrics.insert(
                        "statutory_applicability_verified".into(),
                        json!(cluster_sched.statutory_applicability_verified),
                    );
                    metrics.insert("fiscal_year_start".into(), json!(safe_fy_start));
                    metrics.insert("fiscal_year_end".into(), json!(safe_fy_end));

                    let loc_pairs: Vec<(usize, &Record)> =
                        best_award_cluster.iter().map(|x| (x.idx, x.rec)).collect();
                    let lower_pct_str = format_pct_clean(lower_ratio * 100.0);
                    let upper_pct_str = format_pct_clean(upper_ratio * 100.0);
                    leads.push(AuditLead {
                        title: format!(
                            "Procurement Red-Flag Lead: {} Awarded POs Clustering Below {threshold_label} — {safe_buyer}",
                            best_award_cluster.len()
                        ),
                        summary,
                        methodology_code: "M2".to_string(),
                        entity_name: safe_buyer.clone(),
                        jurisdiction: safe_jur,
                        fiscal_year: safe_fy_display,
                        fiscal_year_start: safe_fy_start,
                        fiscal_year_end: safe_fy_end,
                        source_locator: Some(row_locator(&loc_pairs, 10)),
                        amount_type: Some("award_value".to_string()),
                        monetary_exposure_inr: clamp_nonneg_finite(round_dp(best_award_sum, 2)),
                        severity: severity_from_exposure(
                            best_award_sum,
                            best_award_cluster.len() >= 4,
                        ),
                        anomaly_metrics: metrics,
                        rule_triggered: format!(
                            "{rule_anchor}; CVC Splitting Circulars (>={min_cluster_count} dated awarded POs in {lower_pct_str}%-{upper_pct_str}% band within {window_days_limit}d summing > threshold)"
                        ),
                        citations,
                        benign_explanations: vec![
                            format!(
                                "Staggered budget allocations or phased sub-office indents can lawfully produce separate purchase orders across a {window_days_limit}-day period."
                            ),
                            "Emergent operational requirements or distinct delivery locations may necessitate independent call-offs under approved rate contracts.".to_string(),
                            "Standardized unit pack sizes or GeM lot limits can naturally price individual orders just below administrative ceilings.".to_string(),
                        ],
                        suggested_authority: safe_buyer,
                        ..Default::default()
                    });
                }

                // Track B: Tender-estimate / undated price-band observation ONLY
                // Exclude dated award_value rows (Track A rows cleared by spacing must never enter Track B)
                // and any rows already flagged by Track A.
                let track_b_hugging: Vec<M2Row<'_>> = hugging
                    .iter()
                    .copied()
                    .filter(|h| {
                        !flagged_record_indices.contains(&h.idx)
                            && !(h.val_type_is_award && h.order_dt.is_some())
                    })
                    .collect();
                if track_b_hugging.len() < min_cluster_count {
                    continue;
                }

                let mut dated_tenders: Vec<M2Row<'_>> = track_b_hugging
                    .iter()
                    .copied()
                    .filter(|h| h.tender_pub_dt.is_some())
                    .collect();
                dated_tenders.sort_by_key(|item| (item.tender_pub_dt, item.idx));

                let mut track_b_clusters: Vec<(Vec<M2Row<'_>>, f64, &'static str, Option<i64>)> =
                    Vec::new();
                for (cluster, cluster_sum) in extract_disjoint_m2_clusters(
                    dated_tenders,
                    |item| item.tender_pub_dt,
                    window_days_limit,
                    min_cluster_count,
                    threshold_inr,
                ) {
                    let pub_dates: Vec<NaiveDate> =
                        cluster.iter().filter_map(|x| x.tender_pub_dt).collect();
                    let span_days = match (pub_dates.iter().min(), pub_dates.iter().max()) {
                        (Some(&mn), Some(&mx)) if pub_dates.len() >= 2 => {
                            Some((mx - mn).num_days())
                        }
                        _ => None,
                    };
                    track_b_clusters.push((
                        cluster,
                        cluster_sum,
                        "tender_published_date",
                        span_days,
                    ));
                }

                // R4-HIGH-39: Only genuinely UNDATED tender estimates may enter the undated fallback!
                let undated_tenders: Vec<M2Row<'_>> = track_b_hugging
                    .iter()
                    .copied()
                    .filter(|h| {
                        !flagged_record_indices.contains(&h.idx)
                            && h.order_dt.is_none()
                            && h.tender_pub_dt.is_none()
                    })
                    .collect();
                let u_sum: f64 = undated_tenders.iter().map(|x| x.val).sum();
                if undated_tenders.len() >= min_cluster_count
                    && u_sum.is_finite()
                    && u_sum > threshold_inr
                {
                    track_b_clusters.push((undated_tenders, u_sum, "unrecorded", None));
                }

                for (obs_cluster, obs_sum, obs_date_basis, obs_span_days) in track_b_clusters {
                    for item in &obs_cluster {
                        flagged_record_indices.insert(item.idx);
                    }

                    let ratios: Vec<f64> = obs_cluster
                        .iter()
                        .map(|x| round_dp((x.val / threshold_inr) * 100.0, 2))
                        .collect();
                    let min_ratio = ratios.iter().copied().fold(f64::INFINITY, f64::min);
                    let max_ratio = ratios.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                    let obs_amount_type = summarize_amount_type(
                        &obs_cluster
                            .iter()
                            .map(|x| x.val_type.to_string())
                            .collect::<Vec<_>>(),
                    );
                    let obs_recs: Vec<&Record> = obs_cluster.iter().map(|x| x.rec).collect();
                    let (fy_display, fy_start, fy_end, obs_fy_list) =
                        extract_fiscal_year_span(&obs_recs);
                    let obs_dates: Vec<NaiveDate> = obs_cluster
                        .iter()
                        .filter_map(|x| x.order_dt.or(x.tender_pub_dt))
                        .collect();
                    let obs_sched =
                        resolve_threshold_schedule(&sample_jur, &obs_dates, &obs_fy_list);
                    let bid_open_dates: BTreeSet<NaiveDate> =
                        obs_cluster.iter().filter_map(|x| x.bid_open_dt).collect();
                    let bid_open_span_days: Option<i64> = match (
                        bid_open_dates.first().copied(),
                        bid_open_dates.last().copied(),
                    ) {
                        (Some(mn), Some(mx)) if bid_open_dates.len() >= 2 => {
                            Some((mx - mn).num_days())
                        }
                        _ => None,
                    };

                    let safe_buyer = neutralize_external_text(&buyer);
                    let safe_cat = neutralize_external_text(&category);
                    let safe_jur = neutralize_external_text(&sample_jur);
                    let safe_fy_display = neutralize_external_text(&fy_display);
                    let safe_fy_start = fy_start.as_deref().map(neutralize_external_text);
                    let safe_fy_end = fy_end.as_deref().map(neutralize_external_text);

                    let citations: Vec<Citation> = obs_cluster
                        .iter()
                        .take(6)
                        .map(|item| {
                            let id = neutralize_external_text(&first_nonempty_str(
                                item.rec,
                                &["tender_id", "ocid"],
                                "None",
                            ));
                            let pub_s = item
                                .tender_pub_dt
                                .map(|d| d.format("%Y-%m-%d").to_string())
                                .unwrap_or_else(|| "unrecorded".to_string());
                            let bo_s = item
                                .bid_open_dt
                                .map(|d| d.format("%Y-%m-%d").to_string())
                                .unwrap_or_else(|| "unrecorded".to_string());
                            build_citation(
                                item.rec,
                                item.idx,
                                format!(
                                    "Tender {id}: {}=INR {} ({:.1}% of {threshold_label}); tender_published={pub_s}; bid_opening={bo_s}; award_date=unrecorded",
                                    item.val_type,
                                    format_commas_0(item.val),
                                    (item.val / threshold_inr) * 100.0
                                ),
                            )
                        })
                        .collect();

                    let timing_clause = if let Some(sd) = obs_span_days {
                        format!("published across {sd} day(s) by tender publication date")
                    } else if !bid_open_dates.is_empty() {
                        let bo_span_s = bid_open_span_days
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "None".to_string());
                        format!(
                            "with award and tender publication dates unrecorded ({} distinct bid-opening date(s) spanning {bo_span_s} days)",
                            bid_open_dates.len()
                        )
                    } else {
                        "with award and tender publication dates unrecorded".to_string()
                    };

                    let has_award_val = obs_cluster.iter().any(|x| x.val_type_is_award);
                    let track_b_header = if has_award_val {
                        "Price-band observation (undated award/tender rows; no award-date evidence)"
                    } else {
                        "Price-band observation (tender estimates only; no award-date evidence)"
                    };
                    let missing_evidence_clause = if has_award_val {
                        "Because award dates are not present in these source rows"
                    } else {
                        "Because neither award dates nor award values are present in these source rows"
                    };
                    let summary = format!(
                        "{track_b_header} in {safe_buyer} ({safe_jur}, {safe_fy_display}) for '{safe_cat}': {} tender records {timing_clause} carry {obs_amount_type} values between {min_ratio:.1}% and {max_ratio:.1}% of the {threshold_label} reference band ({rule_anchor}), totalling INR {} in {obs_amount_type}. {missing_evidence_clause}, this observation does NOT establish same-day ordering or statutory split-tendering; governing scope: {}.",
                        obs_cluster.len(),
                        format_commas_0(obs_sum),
                        obs_sched.governing_instrument
                    );

                    let obs_severity = if obs_date_basis == "tender_published_date" {
                        Severity::Medium
                    } else {
                        Severity::Low
                    };

                    let mut metrics = Map::new();
                    metrics.insert("item_category".into(), json!(safe_cat));
                    metrics.insert("threshold_inr".into(), json!(threshold_inr));
                    metrics.insert("threshold_label".into(), json!(threshold_label));
                    metrics.insert("cluster_po_count".into(), json!(obs_cluster.len()));
                    metrics.insert("tender_count".into(), json!(obs_cluster.len()));
                    metrics.insert("cluster_sum_inr".into(), json!(round_dp(obs_sum, 2)));
                    metrics.insert("span_days".into(), json!(obs_span_days));
                    metrics.insert("date_basis".into(), json!(obs_date_basis));
                    metrics.insert("amount_type".into(), json!(obs_amount_type));
                    metrics.insert(
                        "evidence_type".into(),
                        json!("tender_estimate_price_band_observation"),
                    );
                    metrics.insert("splitting_claim_supported".into(), json!(false));
                    metrics.insert("has_award_evidence".into(), json!(false));
                    metrics.insert(
                        "distinct_bid_opening_dates".into(),
                        json!(bid_open_dates.len()),
                    );
                    metrics.insert("bid_opening_span_days".into(), json!(bid_open_span_days));
                    metrics.insert("min_threshold_pct".into(), json!(min_ratio));
                    metrics.insert("max_threshold_pct".into(), json!(max_ratio));
                    metrics.insert(
                        "threshold_multiple".into(),
                        json!(round_dp(obs_sum / threshold_inr, 2)),
                    );
                    metrics.insert(
                        "governing_instrument".into(),
                        json!(obs_sched.governing_instrument),
                    );
                    metrics.insert("threshold_scope".into(), json!(obs_sched.threshold_scope));
                    metrics.insert(
                        "threshold_effective_date".into(),
                        json!(obs_sched.threshold_effective_date),
                    );
                    metrics.insert(
                        "statutory_applicability_verified".into(),
                        json!(obs_sched.statutory_applicability_verified),
                    );
                    metrics.insert("fiscal_year_start".into(), json!(safe_fy_start));
                    metrics.insert("fiscal_year_end".into(), json!(safe_fy_end));

                    let loc_pairs: Vec<(usize, &Record)> =
                        obs_cluster.iter().map(|x| (x.idx, x.rec)).collect();
                    let obs_title_kind = if has_award_val {
                        "Undated Awards/Estimates"
                    } else {
                        "Tender Estimates"
                    };
                    let obs_benign_first = if has_award_val {
                        "Source rows lack award dates needed to establish temporal splitting; distinct tenders or awards may have been issued across months or fiscal years.".to_string()
                    } else {
                        "Source rows contain tender estimates without award dates or award values; distinct tenders may have been issued across months or fiscal years and may not have been awarded.".to_string()
                    };
                    leads.push(AuditLead {
                        title: format!(
                            "Price-Band Observation ({obs_title_kind}): {} Tenders Near {threshold_label} — {safe_buyer}",
                            obs_cluster.len()
                        ),
                        summary,
                        methodology_code: "M2".to_string(),
                        entity_name: safe_buyer.clone(),
                        jurisdiction: safe_jur,
                        fiscal_year: safe_fy_display,
                        fiscal_year_start: safe_fy_start,
                        fiscal_year_end: safe_fy_end,
                        source_locator: Some(row_locator(&loc_pairs, 10)),
                        amount_type: Some(obs_amount_type.clone()),
                        monetary_exposure_inr: clamp_nonneg_finite(round_dp(obs_sum, 2)),
                        severity: obs_severity,
                        anomaly_metrics: metrics,
                        rule_triggered: format!(
                            "Price-Band Observation Only ({rule_anchor}; amount_type={obs_amount_type}; award dates unrecorded — splitting claim not established)"
                        ),
                        citations,
                        benign_explanations: vec![
                            obs_benign_first,
                            "Applicable State Public Procurement Rules and Delegation of Financial Powers (DFP) monetary limits may differ materially from Central GFR 2017 ceilings.".to_string(),
                            "Standardized departmental cost estimates, recurring district-level works, or phased budget releases can naturally fall within the same nominal price band.".to_string(),
                        ],
                        suggested_authority: safe_buyer,
                        ..Default::default()
                    });
                }
            }
        }
    }

    for (idx, val) in record_vals.iter().enumerate() {
        if flagged_record_indices.contains(&idx)
            || cancelled_tender_indices.contains(&idx)
            || cancelled_award_indices.contains(&idx)
        {
            continue;
        }
        if *val <= 0.0 {
            unevaluable_indices.insert(idx);
        }
    }
    // Credit monetary_audited_inr only for evaluated records (not unevaluable or cancelled, ENG-29).
    for (idx, val) in record_vals.iter().enumerate() {
        if unevaluable_indices.contains(&idx)
            || cancelled_tender_indices.contains(&idx)
            || cancelled_award_indices.contains(&idx)
        {
            continue;
        }
        add_audited_finite(&mut total_audited, *val);
        all_amount_types.push(record_types[idx].clone());
    }

    let cleared_count = records
        .len()
        .saturating_sub(flagged_record_indices.len())
        .saturating_sub(unevaluable_indices.len());
    let unevaluable_count = if records.is_empty() {
        1
    } else {
        unevaluable_indices.len()
    };
    let (top_leads, total_detected) = cap_leads_deterministically(leads, ctx, 5);
    let omitted_leads = total_detected.saturating_sub(top_leads.len());
    let lead_note = if total_detected > top_leads.len() {
        format!(
            "top {} of {} threshold/price-band lead(s)",
            top_leads.len(),
            total_detected
        )
    } else {
        format!("{} threshold/price-band lead(s)", top_leads.len())
    };
    let overall_amount_type = summarize_amount_type(&all_amount_types);
    let audited_out = clamp_nonneg_finite(round_dp(total_audited, 2));
    let summary_text = format!(
        "M2 scanned {} procurement records across {} buyer-category groups (INR {} in {overall_amount_type}): {lead_note}, {cleared_count} cleared record(s), {unevaluable_count} unevaluable record(s).",
        records.len(),
        grouped.len(),
        format_commas_0(audited_out),
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert("amount_type".into(), json!(overall_amount_type));

    Ok(EngineOutput {
        leads: top_leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: audited_out,
        omitted_leads,
        amount_type: overall_amount_type,
        engine_meta,
    })
}

/// M3: Repeat-winner vendor HHI > 0.35, top vendor share > 40%, or narrow bid-spread clustering (<= 3%).
pub fn run_m3(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) = digest_gate_failure_engine_output("M3", records, ctx, "award_value") {
        return Ok(fail);
    }

    let hhi_threshold =
        bounded_ctx_float(ctx, "hhi_threshold", 0.35, None, Some(0.0), None, Some(1.0));
    let share_threshold = bounded_ctx_float(
        ctx,
        "share_threshold",
        0.40,
        None,
        Some(0.0),
        None,
        Some(1.0),
    );
    let min_group_tenders = to_int_opt(ctx.get("min_group_tenders")).unwrap_or(4).max(1) as usize;

    let mut total_audited = 0.0_f64;
    let mut grouped_awarded: BTreeMap<(String, String), Vec<(usize, &Record)>> = BTreeMap::new();
    let mut grouped_excluded: HashMap<(String, String), Vec<(usize, &Record)>> = HashMap::new();
    let mut m3_buyer_labels: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut m3_cat_labels: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut unawarded_cleared: usize = 0;
    let mut unevaluable_count: usize = 0;

    for (idx, rec) in records.iter().enumerate() {
        let Some(buyer_raw) = extract_real_buyer(rec) else {
            unevaluable_count += 1;
            continue;
        };
        let cat_raw = first_nonempty_str(
            rec,
            &[
                "item_category",
                "tenderclassification/description",
                "tender/classification/description",
                "category",
            ],
            "General Procurement",
        );
        let buyer_key = norm_key_str(&buyer_raw, "");
        let cat_key = norm_key_str(&cat_raw, "general procurement");
        *m3_buyer_labels
            .entry(buyer_key.clone())
            .or_default()
            .entry(buyer_raw)
            .or_insert(0) += 1;
        *m3_cat_labels
            .entry(cat_key.clone())
            .or_default()
            .entry(cat_raw)
            .or_insert(0) += 1;

        let attr = extract_m3_award_attributions(rec);
        // ENG-13: Quarantine any record where an active award fails attribution (unidentified supplier,
        // non-INR currency, negative value, or overflow) so partial subsets cannot inflate HHI/share.
        if attr.saw_non_inr || attr.saw_negative || attr.saw_unidentified_award || attr.saw_overflow
        {
            unevaluable_count += 1;
            continue;
        }
        if attr.entries.is_empty() {
            if attr.total_active_inr > 0.0 {
                unevaluable_count += 1;
            } else {
                unawarded_cleared += 1;
                grouped_excluded
                    .entry((buyer_key, cat_key))
                    .or_default()
                    .push((idx, rec));
            }
            continue;
        }
        grouped_awarded
            .entry((buyer_key, cat_key))
            .or_default()
            .push((idx, rec));
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_count = unawarded_cleared;

    for ((buyer_key, cat_key), rows) in &grouped_awarded {
        let buyer = m3_buyer_labels
            .get(buyer_key)
            .map(|c| canonical_display_label(c, "Unspecified Public Buyer"))
            .unwrap_or_else(|| "Unspecified Public Buyer".to_string());
        let category = m3_cat_labels
            .get(cat_key)
            .map(|c| canonical_display_label(c, "General Procurement"))
            .unwrap_or_else(|| "General Procurement".to_string());

        let mut vendor_totals: BTreeMap<String, f64> = BTreeMap::new();
        let mut vendor_counts: HashMap<String, usize> = HashMap::new();
        let mut vendor_labels: HashMap<String, HashMap<String, usize>> = HashMap::new();
        let mut group_value = 0.0_f64;

        let mut spread_values: Vec<f64> = Vec::new();
        let mut narrow_spread_rows: Vec<(usize, &Record, f64)> = Vec::new();

        for &(idx, rec) in rows {
            let attr = extract_m3_award_attributions(rec);
            let val = attr.total_active_inr;
            let mut row_seen_vendors: HashSet<String> = HashSet::new();
            for (vendor_raw, awd_val) in attr.entries {
                if awd_val > 0.0 && is_real_vendor(&vendor_raw) {
                    let vendor_key = norm_key_str(&vendor_raw, "");
                    *vendor_totals.entry(vendor_key.clone()).or_insert(0.0) += awd_val;
                    if row_seen_vendors.insert(vendor_key.clone()) {
                        *vendor_counts.entry(vendor_key.clone()).or_insert(0) += 1;
                    }
                    *vendor_labels
                        .entry(vendor_key)
                        .or_default()
                        .entry(vendor_raw)
                        .or_insert(0) += 1;
                    group_value += awd_val;
                }
            }

            // Guard l1_bid_inr: null and include exact 0.0% / L1 == L2 spreads
            let l1_opt = to_float_opt(rec.get("l1_bid_inr"));
            let l1 = match l1_opt {
                Some(v) if v > 0.0 => Some(v),
                _ if val > 0.0 => Some(val),
                _ => None,
            };
            let l2 = to_float_opt(rec.get("l2_bid_inr"));
            let raw_spread = to_float_opt(rec.get("bid_spread_pct"))
                .or_else(|| to_float_opt(rec.get("l1_l2_spread_pct")));

            if let Some(sp) = raw_spread {
                if sp >= 0.0 {
                    spread_values.push(sp);
                    if sp <= 3.0 {
                        narrow_spread_rows.push((idx, rec, sp));
                    }
                }
            } else if let (Some(l1v), Some(l2v)) = (l1, l2) {
                if l1v > 0.0 && l2v >= l1v {
                    let spread_pct = ((l2v - l1v) / l1v) * 100.0;
                    if spread_pct.is_finite() {
                        spread_values.push(spread_pct);
                        if spread_pct <= 3.0 {
                            narrow_spread_rows.push((idx, rec, spread_pct));
                        }
                    }
                }
            }
        }

        if !group_value.is_finite() {
            unevaluable_count += rows.len();
            continue;
        }
        if group_value <= 0.0 || vendor_totals.is_empty() {
            cleared_count += rows.len();
            continue;
        }
        add_audited_finite(&mut total_audited, group_value);

        let shares: Vec<(String, f64)> = vendor_totals
            .iter()
            .map(|(vk, amt)| (vk.clone(), *amt / group_value))
            .collect();
        let hhi: f64 = shares.iter().map(|(_, s)| s * s).sum();
        let Some((top_vendor_key, top_share)) = shares
            .iter()
            .max_by(|(ka, sa), (kb, sb)| sa.total_cmp(sb).then_with(|| ka.cmp(kb)))
        else {
            cleared_count += rows.len();
            continue;
        };
        let top_vendor_key = top_vendor_key.clone();
        let top_share = *top_share;
        let top_vendor = vendor_labels
            .get(&top_vendor_key)
            .map(|c| canonical_display_label(c, &top_vendor_key))
            .unwrap_or_else(|| top_vendor_key.clone());

        let narrow_ratio = if !spread_values.is_empty() {
            (narrow_spread_rows.len() as f64) / (spread_values.len() as f64)
        } else {
            0.0
        };

        let hhi_triggered = rows.len() >= min_group_tenders && hhi > hhi_threshold;
        let share_triggered = rows.len() >= min_group_tenders && top_share > share_threshold;
        let narrow_triggered = narrow_spread_rows.len() >= 3 && narrow_ratio >= 0.60;

        if !(hhi_triggered || share_triggered || narrow_triggered) {
            cleared_count += rows.len();
            continue;
        }

        let mut thresholds_triggered: Vec<&'static str> = Vec::new();
        let mut rules_hit: Vec<String> = Vec::new();
        if hhi_triggered {
            thresholds_triggered.push("hhi");
            rules_hit.push(format!("HHI={hhi:.3} > {hhi_threshold:.2}"));
        }
        if share_triggered {
            thresholds_triggered.push("top_supplier_share");
            rules_hit.push(format!(
                "top_supplier_share={:.2}% > {:.0}%",
                top_share * 100.0,
                share_threshold * 100.0
            ));
        }
        if narrow_triggered {
            thresholds_triggered.push("narrow_bid_spread");
            let avg_spread = narrow_spread_rows.iter().map(|x| x.2).sum::<f64>()
                / (narrow_spread_rows.len() as f64);
            rules_hit.push(format!(
                "narrow_l2_l1_spread={}/{} tenders (avg {avg_spread:.2}%)",
                narrow_spread_rows.len(),
                spread_values.len()
            ));
        }

        let excluded_rows = grouped_excluded
            .get(&(buyer_key.clone(), cat_key.clone()))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let total_group_rows = rows.len() + excluded_rows.len();
        let excluded_row_share_pct = if total_group_rows > 0 {
            round_dp(
                (excluded_rows.len() as f64 / total_group_rows as f64) * 100.0,
                2,
            )
        } else {
            0.0
        };
        let excluded_est_value: f64 = excluded_rows
            .iter()
            .map(|(_, r)| extract_proc_value(r))
            .sum();
        let total_group_est_plus_award = group_value + excluded_est_value;
        let excluded_value_share_pct = if total_group_est_plus_award > 0.0 {
            round_dp((excluded_est_value / total_group_est_plus_award) * 100.0, 2)
        } else {
            0.0
        };

        let mut all_recs: Vec<&Record> = rows.iter().map(|(_, r)| *r).collect();
        all_recs.extend(excluded_rows.iter().map(|(_, r)| *r));
        let awarded_recs: Vec<&Record> = rows.iter().map(|(_, r)| *r).collect();
        let jurisdiction = resolve_group_jurisdiction(&all_recs, "Union of India");
        let (fy_display, fy_start, fy_end, fy_list) = extract_fiscal_year_span(&awarded_recs);

        let top_vendor_total = vendor_totals.get(&top_vendor_key).copied().unwrap_or(0.0);
        let top_vendor_count = vendor_counts.get(&top_vendor_key).copied().unwrap_or(0);
        let exposure_inr = if hhi_triggered || share_triggered {
            top_vendor_total
        } else {
            group_value
        };

        let safe_buyer = neutralize_external_text(&buyer);
        let safe_cat = neutralize_external_text(&category);
        let safe_vendor = neutralize_external_text(&top_vendor);
        let safe_jur = neutralize_external_text(&jurisdiction);
        let safe_fy_display = neutralize_external_text(&fy_display);
        let safe_fy_start = fy_start.as_deref().map(neutralize_external_text);
        let safe_fy_end = fy_end.as_deref().map(neutralize_external_text);
        let safe_fy_list: Vec<String> = fy_list
            .iter()
            .map(|s| neutralize_external_text(s))
            .collect();

        let citations: Vec<Citation> = rows
            .iter()
            .take(5)
            .map(|&(idx, rec)| {
                let cid = neutralize_external_text(&first_nonempty_str(
                    rec,
                    &["tender_id", "contract_id", "ocid"],
                    "None",
                ));
                let attr = extract_m3_award_attributions(rec);
                let snippet = if attr.entries.len() > 1 {
                    let parts: Vec<String> = attr
                        .entries
                        .iter()
                        .map(|(v, a)| {
                            format!(
                                "{}: INR {}",
                                neutralize_external_text(v),
                                format_commas_0(*a)
                            )
                        })
                        .collect();
                    format!(
                        "Contract {cid}: awards=[{}], total_award_value=INR {}",
                        parts.join("; "),
                        format_commas_0(attr.total_active_inr)
                    )
                } else if let Some((v, a)) = attr.entries.first() {
                    format!(
                        "Contract {cid}: vendor={}, award_value=INR {}",
                        neutralize_external_text(v),
                        format_commas_0(*a)
                    )
                } else {
                    format!(
                        "Contract {cid}: vendor=None, award_value=INR {}",
                        format_commas_0(extract_m3_award_value(rec))
                    )
                };
                build_citation(rec, idx, snippet)
            })
            .collect();

        let title_signal = if hhi_triggered && share_triggered {
            format!(
                "HHI {hhi:.2} & Top-Supplier Share {:.1}%",
                top_share * 100.0
            )
        } else if hhi_triggered {
            format!("HHI {hhi:.2} > {hhi_threshold:.2}")
        } else if share_triggered {
            format!(
                "Top-Supplier Share {:.1}% > {:.0}% (HHI {hhi:.2} below {hhi_threshold:.2})",
                top_share * 100.0,
                share_threshold * 100.0
            )
        } else {
            "Narrow L1-L2 Bid-Spread Clustering".to_string()
        };

        let hhi_status_clause = if hhi_triggered {
            format!("HHI {hhi:.3} exceeded {hhi_threshold:.2}")
        } else if rows.len() < min_group_tenders {
            format!(
                "HHI {hhi:.3} was not triggered because awarded group size ({}) was below min_group_tenders ({min_group_tenders})",
                rows.len()
            )
        } else {
            format!("HHI {hhi:.3} remained below the {hhi_threshold:.2} threshold")
        };

        let summary = format!(
            "Statistical divergence in vendor award concentration for {safe_buyer} — '{safe_cat}' ({safe_jur}, {safe_fy_display}): across {} awarded contracts with identified suppliers totaling INR {} (excluding {} unawarded/unidentified row(s), {excluded_row_share_pct:.1}% of {total_group_rows} group rows), {hhi_status_clause}, while top supplier {safe_vendor} held {:.2}% ({top_vendor_count} contracts, INR {}). Fired threshold(s): {} ({}). Concentration warrants review of market structure, specifications, and procurement context.",
            rows.len(),
            format_commas_0(group_value),
            excluded_rows.len(),
            top_share * 100.0,
            format_commas_0(top_vendor_total),
            thresholds_triggered.join(", "),
            rules_hit.join("; ")
        );

        let mut metrics = Map::new();
        metrics.insert("item_category".into(), json!(safe_cat));
        metrics.insert("tender_count".into(), json!(rows.len()));
        metrics.insert("total_group_rows".into(), json!(total_group_rows));
        metrics.insert("excluded_row_count".into(), json!(excluded_rows.len()));
        metrics.insert(
            "excluded_row_share_pct".into(),
            json!(excluded_row_share_pct),
        );
        metrics.insert(
            "excluded_estimate_value_inr".into(),
            json!(round_dp(excluded_est_value, 2)),
        );
        metrics.insert(
            "excluded_value_share_pct".into(),
            json!(excluded_value_share_pct),
        );
        metrics.insert("distinct_vendors".into(), json!(vendor_totals.len()));
        metrics.insert("hhi".into(), json!(round_dp(hhi, 4)));
        metrics.insert("hhi_threshold".into(), json!(hhi_threshold));
        metrics.insert("hhi_triggered".into(), json!(hhi_triggered));
        metrics.insert("top_vendor_name".into(), json!(safe_vendor));
        metrics.insert(
            "top_vendor_share_pct".into(),
            json!(round_dp(top_share * 100.0, 2)),
        );
        metrics.insert(
            "top_supplier_share_threshold_pct".into(),
            json!(round_dp(share_threshold * 100.0, 2)),
        );
        metrics.insert(
            "top_supplier_share_triggered".into(),
            json!(share_triggered),
        );
        metrics.insert("narrow_spread_triggered".into(), json!(narrow_triggered));
        metrics.insert("thresholds_triggered".into(), json!(thresholds_triggered));
        metrics.insert(
            "top_vendor_value_inr".into(),
            json!(round_dp(top_vendor_total, 2)),
        );
        metrics.insert(
            "narrow_spread_count".into(),
            json!(narrow_spread_rows.len()),
        );
        metrics.insert(
            "narrow_spread_ratio_pct".into(),
            json!(round_dp(narrow_ratio * 100.0, 2)),
        );
        metrics.insert(
            "group_total_value_inr".into(),
            json!(round_dp(group_value, 2)),
        );
        metrics.insert("amount_type".into(), json!("award_value"));
        metrics.insert("fiscal_year_start".into(), json!(safe_fy_start));
        metrics.insert("fiscal_year_end".into(), json!(safe_fy_end));
        metrics.insert("fiscal_years_observed".into(), json!(safe_fy_list));

        leads.push(AuditLead {
            title: format!("Statistical Divergence: {title_signal} in {safe_cat} — {safe_buyer}"),
            summary,
            methodology_code: "M3".to_string(),
            entity_name: safe_buyer.clone(),
            jurisdiction: safe_jur,
            fiscal_year: safe_fy_display,
            fiscal_year_start: safe_fy_start,
            fiscal_year_end: safe_fy_end,
            source_locator: Some(row_locator(rows, 10)),
            amount_type: Some("award_value".to_string()),
            monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure_inr, 2)),
            severity: severity_from_exposure(exposure_inr, hhi >= 0.50 || narrow_triggered),
            anomaly_metrics: metrics,
            rule_triggered: format!(
                "CCI Competition Assessment Indicators & OECD Concentration Metrics ({})",
                rules_hit.join("; ")
            ),
            citations,
            benign_explanations: vec![
                "A niche technical domain or regional market may have only a small pool of qualified vendors capable of meeting statutory performance criteria.".to_string(),
                "Repeated awards to one supplier across multiple fiscal years may reflect genuine price competitiveness or call-offs under a lawfully bid multi-year rate contract.".to_string(),
                "Narrow L1-L2 bid spreads can also arise when bidders independently benchmark against transparent GeM catalog prices or published PWD Schedule of Rates.".to_string(),
            ],
            suggested_authority: safe_buyer,
            ..Default::default()
        });
    }

    if records.is_empty() {
        unevaluable_count = 1;
    }

    let (top_leads, total_detected) = cap_leads_deterministically(leads, ctx, 5);
    let omitted_leads = total_detected.saturating_sub(top_leads.len());
    let lead_note = if total_detected > top_leads.len() {
        format!(
            "top {} of {} concentration/spread lead(s)",
            top_leads.len(),
            total_detected
        )
    } else {
        format!("{} concentration/spread lead(s)", top_leads.len())
    };
    let audited_out = clamp_nonneg_finite(round_dp(total_audited, 2));
    let summary_text = format!(
        "M3 scanned {} contract records across {} awarded buyer-category groups (INR {} in award_value): {lead_note}, {cleared_count} cleared/excluded record(s), {unevaluable_count} unevaluable record(s).",
        records.len(),
        grouped_awarded.len(),
        format_commas_0(audited_out)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("excluded_unawarded_count".into(), json!(unawarded_cleared));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert("amount_type".into(), json!("award_value"));

    Ok(EngineOutput {
        leads: top_leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: audited_out,
        omitted_leads,
        amount_type: "award_value".to_string(),
        engine_meta,
    })
}

fn m4_record_is_non_inr(rec: &Record) -> bool {
    match active_awards_override_inr(rec) {
        ActiveAwardsOverride::NonInrOnly => true,
        ActiveAwardsOverride::ActiveInrSum(_)
        | ActiveAwardsOverride::ActiveNoAmount
        | ActiveAwardsOverride::ActiveNegative
        | ActiveAwardsOverride::AllCancelled => false,
        ActiveAwardsOverride::NoAwards => {
            let flat_curr = first_non_blank_value(
                rec,
                &[
                    "awards/0/value/currency",
                    "award_value_currency",
                    "award_currency",
                    "currency",
                ],
            );
            !is_inr_or_empty_currency(flat_curr)
                || (currency_assumed_false(rec)
                    && !is_explicit_inr_currency(flat_curr)
                    && first_non_blank_value(
                        rec,
                        &["award_value_original", "awards/0/value/amount", "value_inr"],
                    )
                    .is_some())
        }
    }
}

fn get_m4_award_val(rec: &Record, unit_price: f64, qty: f64) -> (f64, bool) {
    if rec.get("has_award") == Some(&Value::Bool(false)) || tender_status_is_cancelled(rec) {
        return (0.0, false);
    }
    match active_awards_override_inr(rec) {
        ActiveAwardsOverride::ActiveInrSum(val) => {
            if val > 0.0 {
                return (val, true);
            }
            return (0.0, false);
        }
        ActiveAwardsOverride::AllCancelled
        | ActiveAwardsOverride::NonInrOnly
        | ActiveAwardsOverride::ActiveNegative => {
            return (0.0, false);
        }
        ActiveAwardsOverride::ActiveNoAmount => {
            // ENG-11: Price-omitted active INR award allows BOQ Check 4A unit_price * qty
            // while keeping has_explicit_award = false so Check 4B/4C cannot trigger falsely.
            if unit_price > 0.0 {
                let prod = unit_price * qty;
                if prod.is_finite() {
                    return (prod, false);
                }
            }
            return (0.0, false);
        }
        ActiveAwardsOverride::NoAwards => {}
    }
    for key in [
        "awarded_value_inr",
        "award_amount_inr",
        "contract_value_inr",
    ] {
        if let Some(val) = to_float_opt(rec.get(key)) {
            if val > 0.0 {
                return (val, true);
            }
        }
    }
    if award_raw_is_inr(rec) {
        if let Some(val) = to_float_opt(rec.get("awards/0/value/amount")) {
            if val > 0.0 {
                return (val, true);
            }
        }
    }
    if let Some(aw_val) = to_float_opt(rec.get("award_value_inr")) {
        if aw_val > 0.0 {
            return (aw_val, true);
        }
    }
    if unit_price > 0.0 {
        let prod = unit_price * qty;
        if prod.is_finite() {
            return (prod, false);
        }
    }
    (0.0, false)
}

/// M4: Unit-price outliers (>2.5 MAD or >1.75x peer median), post-award escalation, and award-vs-estimate variance.
pub fn run_m4(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) = digest_gate_failure_engine_output("M4", records, ctx, "award_value") {
        return Ok(fail);
    }

    let mad_cutoff = bounded_ctx_float(ctx, "mad_cutoff", 2.5, None, Some(0.0), None, None);
    let median_ratio_cutoff = bounded_ctx_float(
        ctx,
        "median_ratio_cutoff",
        1.75,
        None,
        Some(1.0),
        None,
        None,
    );
    let escalation_cutoff_pct = bounded_ctx_float(
        ctx,
        "escalation_cutoff_pct",
        20.0,
        None,
        Some(0.0),
        None,
        None,
    );
    let min_tender_estimate_inr = bounded_ctx_float(
        ctx,
        "min_tender_estimate_inr",
        10_000.0,
        Some(0.0),
        None,
        None,
        None,
    );
    let min_escalation_inr = bounded_ctx_float(
        ctx,
        "min_escalation_inr",
        100_000.0,
        Some(0.0),
        None,
        None,
        None,
    );

    let mut total_audited = 0.0_f64;
    let mut by_sku: HashMap<(String, String), Vec<f64>> = HashMap::new();

    for rec in records {
        let is_cancelled = record_is_cancelled_or_unawarded(rec);
        let is_non_inr = !is_cancelled && m4_record_is_non_inr(rec);
        let is_neg_award = !is_cancelled
            && matches!(
                active_awards_override_inr(rec),
                ActiveAwardsOverride::ActiveNegative
            );
        let raw_qty_opt = to_float_opt(rec.get("quantity"));
        let bad_qty = raw_qty_opt.is_some_and(|q| q <= 0.0);
        let unit_price = to_float(rec.get("unit_price_inr"), 0.0);

        if !is_cancelled
            && !is_non_inr
            && !is_neg_award
            && !bad_qty
            && extract_real_buyer(rec).is_some()
            && unit_price > 0.0
            && has_explicit_m4_item_and_unit(rec)
        {
            let (sku_key, _, _) = m4_sku_key(rec, unit_price);
            by_sku.entry(sku_key).or_default().push(unit_price);
        }
    }

    let mut sku_stats: HashMap<(String, String), (f64, f64, usize)> = HashMap::new();
    for (key, prices) in &by_sku {
        let med = median_f64(prices);
        let deviations: Vec<f64> = prices.iter().map(|p| (p - med).abs()).collect();
        let mad = median_f64(&deviations);
        sku_stats.insert(key.clone(), (med, mad, prices.len()));
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut flagged_indices: HashSet<usize> = HashSet::new();
    let mut cleared_count: usize = 0;
    let mut unevaluable_count: usize = 0;

    for (idx, rec) in records.iter().enumerate() {
        let Some(buyer) = extract_real_buyer(rec) else {
            unevaluable_count += 1;
            continue;
        };
        let is_cancelled = record_is_cancelled_or_unawarded(rec);
        if is_cancelled {
            cleared_count += 1;
            continue;
        }
        if m4_record_is_non_inr(rec)
            || matches!(
                active_awards_override_inr(rec),
                ActiveAwardsOverride::ActiveNegative
            )
        {
            unevaluable_count += 1;
            continue;
        }
        let raw_qty_opt = to_float_opt(rec.get("quantity"));
        if raw_qty_opt.is_some_and(|q| q <= 0.0) {
            unevaluable_count += 1;
            continue;
        }
        let unit_price = to_float(rec.get("unit_price_inr"), 0.0);
        let qty = raw_qty_opt.unwrap_or(1.0);
        let tender_est = extract_m4_tender_estimate(rec);
        let (awarded, has_explicit_award) = get_m4_award_val(rec, unit_price, qty);
        let final_val = first_num(rec, &["final_value_inr", "revised_value_inr"], 0.0);
        let has_final_field = !val_to_clean_str(rec.get("final_value_inr")).is_empty()
            || !val_to_clean_str(rec.get("revised_value_inr")).is_empty();
        let has_final_val = has_final_field && final_val > 0.0;

        let est_dt = first_date(
            rec,
            &[
                "tender_estimate_date",
                "tender_published_date",
                "tender/datePublished",
                "tender_start_date",
            ],
        );
        let aw_dt = first_date(rec, &["award_date", "awards/0/date"]);
        let fin_dt = first_date(
            rec,
            &["final_cost_date", "completion_date", "disbursement_date"],
        );

        let (key, cat_display, unit_display) = m4_sku_key(rec, unit_price);

        let mut price_outlier = false;
        let mut price_ref_basis: Option<&'static str> = None;
        let mut ref_price = 0.0_f64;
        let mut peer_median_val: Option<f64> = None;
        let mut external_benchmark_val: Option<f64> = None;
        let mut peer_mad_val: Option<f64> = None;
        let mut peer_group_size: usize = 0;
        let mut price_ratio = 1.0_f64;
        let mut mad_multiple = 0.0_f64;
        let mut excess_price_inr = 0.0_f64;

        if unit_price > 0.0 && has_explicit_m4_item_and_unit(rec) {
            let benchmark = to_float(rec.get("benchmark_unit_price_inr"), 0.0);
            let (med_val, mad_calc, peer_n) = sku_stats.get(&key).copied().unwrap_or((0.0, 0.0, 0));
            peer_group_size = peer_n;
            // R4-MED-38: Require peer_n >= 4 for peer-median outliers; never mix an external benchmark
            // with a peer MAD computed around a different center.
            let use_peer_group = peer_n >= 4 && med_val > 0.0;
            let use_external_benchmark = !use_peer_group && benchmark > 0.0;
            let ref_median = if use_peer_group {
                price_ref_basis = Some("peer_median");
                peer_median_val = Some(med_val);
                peer_mad_val = Some(mad_calc);
                med_val
            } else if use_external_benchmark {
                price_ref_basis = Some("external_benchmark");
                external_benchmark_val = Some(benchmark);
                benchmark
            } else {
                0.0
            };

            if ref_median > 0.0 {
                ref_price = ref_median;
                let mad_val = if use_peer_group { mad_calc } else { 0.0 };
                let ratio_calc = unit_price / ref_median;
                let excess_calc = (unit_price - ref_median) * qty;
                if !ratio_calc.is_finite() || !excess_calc.is_finite() {
                    price_ref_basis = None;
                } else {
                    price_ratio = ratio_calc;
                    let mut mad_ok = false;
                    if use_peer_group && mad_val > 0.0 {
                        let mm = (unit_price - ref_median) / mad_val;
                        if mm.is_finite() {
                            mad_multiple = mm;
                            mad_ok = mad_multiple > mad_cutoff && price_ratio > 1.35;
                        }
                    }
                    if mad_ok || price_ratio > median_ratio_cutoff {
                        price_outlier = true;
                        excess_price_inr = excess_calc.max(0.0);
                    }
                }
            }
        }

        let check_4a_evaluable = price_ref_basis.is_some();
        let check_4b_dates_valid = match (aw_dt, fin_dt) {
            (Some(a), Some(f)) => f >= a,
            _ => true,
        };
        let mut check_4b_evaluable =
            has_final_val && has_explicit_award && awarded > 0.0 && check_4b_dates_valid;
        let check_4c_dates_valid = match (est_dt, aw_dt) {
            (Some(e), Some(a)) => a >= e,
            _ => true,
        };
        let mut check_4c_evaluable = has_explicit_award
            && awarded > 0.0
            && tender_est > 0.0
            && tender_est >= min_tender_estimate_inr
            && check_4c_dates_valid;

        // Check 4B: Post-award cost variation (requires explicit award value!)
        let mut escalation_flag = false;
        let mut escalation_pct = 0.0_f64;
        let mut escalation_inr = 0.0_f64;
        let mut escalation_kind = "none";
        let mut comparison_basis = match price_ref_basis {
            Some("peer_median") => "unit_price_peer_median",
            Some("external_benchmark") => "unit_price_external_benchmark",
            _ => "unit_price_benchmark",
        };
        let mut is_final_cost_overrun = false;
        let mut lead_amount_type = "unit_price";

        if check_4b_evaluable && final_val > awarded {
            let post_excess = final_val - awarded;
            let post_pct = (post_excess / awarded) * 100.0;
            if !post_excess.is_finite() || !post_pct.is_finite() {
                check_4b_evaluable = false;
            } else if post_pct > escalation_cutoff_pct {
                escalation_flag = true;
                escalation_inr = post_excess;
                escalation_pct = post_pct;
                escalation_kind = "post_award_escalation";
                comparison_basis = "final_value_vs_award_value";
                is_final_cost_overrun = true;
                lead_amount_type = "final_vs_award_value";
            }
        }

        // Check 4C: Award value vs published tender estimate
        if !escalation_flag && check_4c_evaluable && awarded > tender_est {
            let est_excess = awarded - tender_est;
            let est_pct = (est_excess / tender_est) * 100.0;
            if !est_excess.is_finite() || !est_pct.is_finite() {
                check_4c_evaluable = false;
            } else if est_pct > escalation_cutoff_pct && est_excess >= min_escalation_inr {
                escalation_flag = true;
                escalation_inr = est_excess;
                escalation_pct = est_pct;
                escalation_kind = "award_vs_estimate_escalation";
                comparison_basis = "award_value_vs_tender_estimate";
                is_final_cost_overrun = false;
                lead_amount_type = "award_vs_tender_estimate";
            }
        }

        let row_evaluable = check_4a_evaluable || check_4b_evaluable || check_4c_evaluable;
        if !(price_outlier || escalation_flag) {
            if row_evaluable {
                add_audited_finite(&mut total_audited, tender_est.max(awarded).max(final_val));
                cleared_count += 1;
            } else {
                unevaluable_count += 1;
            }
            continue;
        }

        add_audited_finite(&mut total_audited, tender_est.max(awarded).max(final_val));
        flagged_indices.insert(idx);
        let jurisdiction = norm_str(rec.get("jurisdiction"), "Union of India");
        let fiscal_year = norm_str(rec.get("fiscal_year"), "Unspecified");
        let fallback_tid = format!("BOQ-{}", idx + 1);
        let tender_id = neutralize_external_text(&first_nonempty_str(
            rec,
            &["tender_id", "ocid", "contract_id"],
            &fallback_tid,
        ));
        let exposure_inr = excess_price_inr.max(escalation_inr).max(0.0);
        let safe_buyer = neutralize_external_text(&buyer);
        let safe_cat = neutralize_external_text(&cat_display);
        let safe_unit = neutralize_external_text(&unit_display);
        let safe_jur = neutralize_external_text(&jurisdiction);
        let safe_fy = neutralize_external_text(&fiscal_year);

        let est_dt_iso = est_dt.map(|d| d.format("%Y-%m-%d").to_string());
        let aw_dt_iso = aw_dt.map(|d| d.format("%Y-%m-%d").to_string());
        let fin_dt_iso = fin_dt.map(|d| d.format("%Y-%m-%d").to_string());

        let mut reasons: Vec<String> = Vec::new();
        if price_outlier {
            if price_ref_basis == Some("peer_median") {
                reasons.push(format!(
                    "unit_price=INR {} vs peer_median=INR {} ({price_ratio:.2}x median, {mad_multiple:.2} MAD)",
                    format_commas_2(unit_price),
                    format_commas_2(ref_price)
                ));
            } else {
                reasons.push(format!(
                    "unit_price=INR {} vs external_benchmark=INR {} ({price_ratio:.2}x benchmark; peer_n={peer_group_size} < 4)",
                    format_commas_2(unit_price),
                    format_commas_2(ref_price)
                ));
            }
        }
        if escalation_flag && escalation_kind == "award_vs_estimate_escalation" {
            reasons.push(format!(
                "award_value=INR {} (date={}) vs tender_estimate=INR {} (date={}): +{escalation_pct:.1}%",
                format_commas_0(awarded),
                aw_dt_iso.as_deref().unwrap_or("unrecorded"),
                format_commas_0(tender_est),
                est_dt_iso.as_deref().unwrap_or("unrecorded")
            ));
        } else if escalation_flag {
            reasons.push(format!(
                "final_value=INR {} (date={}) vs award_value=INR {} (date={}): +{escalation_pct:.1}%",
                format_commas_0(final_val),
                fin_dt_iso.as_deref().unwrap_or("unrecorded"),
                format_commas_0(awarded),
                aw_dt_iso.as_deref().unwrap_or("unrecorded")
            ));
        }

        let overrun_caveat = if escalation_kind == "award_vs_estimate_escalation" {
            " Final contract completion cost and disbursement records are not present in this dataset, so this award-versus-estimate variance does not establish a final cost overrun."
        } else {
            ""
        };
        let summary = format!(
            "Public record anomaly on {tender_id} ({safe_buyer}, {safe_jur}, {safe_fy}) for '{safe_cat}' ({safe_unit}): {}. Computed difference is INR {}.{overrun_caveat}",
            reasons.join("; "),
            format_commas_0(exposure_inr)
        );

        let lead_label = if price_outlier && escalation_flag {
            if escalation_kind == "award_vs_estimate_escalation" {
                "Unit-Price Outlier & Award vs Estimate Variance"
            } else {
                "Unit-Price Outlier & Post-Award Cost Escalation"
            }
        } else if price_outlier {
            "Unit-Price Outlier"
        } else if escalation_kind == "award_vs_estimate_escalation" {
            "Award vs Tender-Estimate Variance"
        } else {
            "Post-Award Cost Escalation"
        };

        let fy_opt = if safe_fy != "Unspecified" {
            Some(safe_fy.clone())
        } else {
            None
        };

        let mut metrics = Map::new();
        metrics.insert("tender_id".into(), json!(tender_id));
        metrics.insert("item_category".into(), json!(safe_cat));
        metrics.insert("unit".into(), json!(safe_unit));
        metrics.insert("quantity".into(), json!(qty));
        metrics.insert(
            "unit_price_inr".into(),
            if unit_price > 0.0 {
                json!(round_dp(unit_price, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "price_reference_basis".into(),
            price_ref_basis.map(|b| json!(b)).unwrap_or(Value::Null),
        );
        metrics.insert("peer_group_size".into(), json!(peer_group_size));
        metrics.insert(
            "peer_median_unit_price_inr".into(),
            peer_median_val
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert(
            "peer_mad_inr".into(),
            peer_mad_val
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert(
            "external_benchmark_unit_price_inr".into(),
            external_benchmark_val
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert(
            "median_ratio".into(),
            if price_ref_basis == Some("peer_median") {
                json!(round_dp(price_ratio, 3))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "benchmark_ratio".into(),
            if price_ref_basis == Some("external_benchmark") {
                json!(round_dp(price_ratio, 3))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "price_ratio".into(),
            if price_ref_basis.is_some() {
                json!(round_dp(price_ratio, 3))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "mad_multiple".into(),
            if price_ref_basis.is_some() {
                json!(round_dp(mad_multiple, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "tender_estimate_inr".into(),
            if tender_est > 0.0 {
                json!(round_dp(tender_est, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "award_value_inr".into(),
            if awarded > 0.0 {
                json!(round_dp(awarded, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "awarded_value_inr".into(),
            if awarded > 0.0 {
                json!(round_dp(awarded, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "final_value_inr".into(),
            if has_final_val {
                json!(round_dp(final_val, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert("tender_estimate_date".into(), json!(est_dt_iso));
        metrics.insert("award_date".into(), json!(aw_dt_iso));
        metrics.insert("final_cost_date".into(), json!(fin_dt_iso));
        metrics.insert("escalation_pct".into(), json!(round_dp(escalation_pct, 2)));
        metrics.insert("escalation_kind".into(), json!(escalation_kind));
        metrics.insert("comparison_basis".into(), json!(comparison_basis));
        metrics.insert("is_final_cost_overrun".into(), json!(is_final_cost_overrun));
        metrics.insert("final_cost_data_available".into(), json!(has_final_val));
        metrics.insert("amount_type".into(), json!(lead_amount_type));
        metrics.insert(
            "estimated_excess_inr".into(),
            json!(round_dp(exposure_inr, 2)),
        );

        let final_cite = if has_final_val {
            format!("INR {}", format_commas_0(final_val))
        } else {
            "unrecorded".to_string()
        };

        leads.push(AuditLead {
            title: format!("Procurement Red-Flag Lead: {lead_label} in {safe_cat} — {safe_buyer}"),
            summary,
            methodology_code: "M4".to_string(),
            entity_name: safe_buyer.clone(),
            jurisdiction: safe_jur,
            fiscal_year: safe_fy,
            fiscal_year_start: fy_opt.clone(),
            fiscal_year_end: fy_opt,
            source_locator: Some(format!("row={}", row_index_for(rec, idx))),
            amount_type: Some(lead_amount_type.to_string()),
            monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure_inr, 2)),
            severity: severity_from_exposure(
                exposure_inr,
                (price_outlier && price_ratio >= 2.25)
                    || (escalation_flag && escalation_pct >= 35.0),
            ),
            anomaly_metrics: metrics,
            rule_triggered: format!(
                "GeM/CPPP BOQ Benchmark & CVC Variation Guidelines ({})",
                reasons.join("; ")
            ),
            citations: vec![build_citation(
                rec,
                idx,
                format!(
                    "{tender_id} ({safe_cat}): tender_estimate=INR {} ({}), award_value=INR {} ({}), final_value={final_cite}",
                    format_commas_0(tender_est),
                    est_dt_iso.as_deref().unwrap_or("date N/A"),
                    format_commas_0(awarded),
                    aw_dt_iso.as_deref().unwrap_or("date N/A")
                ),
            )],
            benign_explanations: vec![
                "Higher unit rates or award values relative to initial tender estimates may reflect outdated Schedule-of-Rates estimates, market inflation, or revised technical specifications.".to_string(),
                "Remote, hilly, or disaster-affected delivery locations can lawfully increase freight, raw material, and execution costs above baseline estimates.".to_string(),
                "Comparable scope, approved variation orders, and actual disbursement records are required before drawing any conclusion regarding final contract cost.".to_string(),
            ],
            suggested_authority: safe_buyer,
            ..Default::default()
        });
    }

    debug_assert_eq!(
        flagged_indices.len() + cleared_count + unevaluable_count,
        records.len()
    );
    if records.is_empty() {
        unevaluable_count = 1;
    }
    let (top_leads, total_detected) = cap_leads_deterministically(leads, ctx, 5);
    let omitted_leads = total_detected.saturating_sub(top_leads.len());
    let lead_note = if total_detected > top_leads.len() {
        format!(
            "top {} of {} price/variance lead(s)",
            top_leads.len(),
            total_detected
        )
    } else {
        format!("{} price/variance lead(s)", top_leads.len())
    };
    let audited_out = clamp_nonneg_finite(round_dp(total_audited, 2));
    let summary_text = format!(
        "M4 scanned {} BOQ/contract items across {} normalized item categories (INR {} audited): {lead_note}, {cleared_count} cleared record(s), {unevaluable_count} unevaluable record(s).",
        records.len(),
        by_sku.len(),
        format_commas_0(audited_out)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert("amount_type".into(), json!("award_vs_tender_estimate"));

    Ok(EngineOutput {
        leads: top_leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: audited_out,
        omitted_leads,
        amount_type: "award_vs_tender_estimate".to_string(),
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
    fn m1_excludes_direct_proprietary_and_unknown_methods_from_competitive_denominator() {
        let records = vec![
            rec(
                json!({"buyer_name": "Dept A", "procurement_method": "direct", "bid_count": 1, "award_value_inr": 500000}),
            ),
            rec(
                json!({"buyer_name": "Dept A", "procurement_method": "proprietary", "bid_count": 1, "award_value_inr": 500000}),
            ),
            rec(
                json!({"buyer_name": "Dept A", "procurement_method": "direct_exempt", "bid_count": 1, "award_value_inr": 500000}),
            ),
            rec(
                json!({"buyer_name": "Dept A", "procurement_method": "custom_weird_method", "bid_count": 1, "award_value_inr": 500000}),
            ),
            rec(
                json!({"buyer_name": "Dept A", "procurement_method": "open", "bid_count": 3, "award_value_inr": 500000}),
            ),
            rec(
                json!({"buyer_name": "Dept A", "procurement_method": "open", "bid_count": 4, "award_value_inr": 500000}),
            ),
            rec(
                json!({"buyer_name": "Dept A", "procurement_method": "open", "bid_count": 2, "award_value_inr": 500000}),
            ),
            rec(
                json!({"buyer_name": "Dept A", "procurement_method": "open", "bid_count": 1, "award_value_inr": 500000}),
            ),
        ];
        let out = run_m1(&records, &Context::new()).expect("m1");
        assert!(out.leads.is_empty(), "single-bid share is 1/4 = 25% <= 35%");
        assert_eq!(
            out.unevaluable_count, 1,
            "unknown method row counted unevaluable"
        );
        assert_eq!(
            out.cleared_count, 7,
            "4 competitive + 3 exempt non-competitive cleared"
        );
    }

    #[test]
    fn m1_flags_concentration_and_emits_omitted_leads_when_capped() {
        let mut records = Vec::new();
        for b in 0..7 {
            for i in 0..4 {
                records.push(rec(json!({
                    "buyer_name": format!("Buyer {b}"),
                    "procurement_method": "open",
                    "bid_count": if i < 3 { 1 } else { 3 },
                    "award_value_inr": 1_000_000 * (b + 1),
                    "fiscal_year": "FY2023-24"
                })));
            }
        }
        let mut ctx = Context::new();
        ctx.insert("max_leads".into(), json!(3));
        let out = run_m1(&records, &ctx).expect("m1");
        assert_eq!(out.leads.len(), 3);
        assert_eq!(out.omitted_leads, 4);
        assert_eq!(out.engine_meta.get("omitted_leads"), Some(&json!(4)));
    }

    #[test]
    fn m2_pre_and_post_july_2024_gfr_thresholds_and_track_b_undated_guard() {
        // 1) Pre-Jul 2024: INR 2.5L ceiling (85%-99.9% = 212,500..249,750)
        let pre_rows = vec![
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "IT", "award_value_inr": 240000, "award_date": "2024-05-01"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "IT", "award_value_inr": 235000, "award_date": "2024-05-10"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "IT", "award_value_inr": 245000, "award_date": "2024-05-20"}),
            ),
        ];
        let pre_out = run_m2(&pre_rows, &Context::new()).expect("m2 pre");
        assert_eq!(pre_out.leads.len(), 1);
        assert_eq!(
            pre_out.leads[0].anomaly_metrics.get("threshold_scope"),
            Some(&json!("central_union_gfr_pre_2024_07_10"))
        );
        assert_eq!(
            pre_out.leads[0].anomaly_metrics.get("threshold_inr"),
            Some(&json!(250_000.0))
        );

        // 2) Post-Jul 2024: INR 5L ceiling (85%-99.9% = 425,000..499,500)
        let post_rows = vec![
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "IT", "award_value_inr": 480000, "award_date": "2024-08-01"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "IT", "award_value_inr": 475000, "award_date": "2024-08-10"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "IT", "award_value_inr": 490000, "award_date": "2024-08-20"}),
            ),
        ];
        let post_out = run_m2(&post_rows, &Context::new()).expect("m2 post");
        assert_eq!(post_out.leads.len(), 1);
        assert_eq!(
            post_out.leads[0].anomaly_metrics.get("threshold_scope"),
            Some(&json!("central_union_gfr_post_2024_07_10"))
        );
        assert_eq!(
            post_out.leads[0].anomaly_metrics.get("threshold_inr"),
            Some(&json!(500_000.0))
        );

        // 3) Track B undated fallback MUST NOT sweep spaced dated tender estimates into date_basis="unrecorded"
        let spaced_estimates = vec![
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Furniture", "tender_estimate_inr": 480000, "tender_published_date": "2024-08-01"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Furniture", "tender_estimate_inr": 475000, "tender_published_date": "2024-11-15"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Furniture", "tender_estimate_inr": 490000, "tender_published_date": "2025-03-01"}),
            ),
        ];
        let spaced_out = run_m2(&spaced_estimates, &Context::new()).expect("m2 spaced");
        assert!(
            spaced_out.leads.is_empty(),
            "spaced dated tenders (>60d apart) must NOT enter undated fallback"
        );
    }

    #[test]
    fn m3_narrow_spread_zero_pct_and_case_insensitive_grouping_and_null_l1() {
        let records = vec![
            rec(
                json!({"buyer_name": "PWD Assam", "item_category": "Roads", "vendor_name": "Alpha Infra", "award_amount_inr": 1000000, "l1_bid_inr": null, "l2_bid_inr": 1000000}),
            ),
            rec(
                json!({"buyer_name": "pwd assam", "item_category": "roads", "vendor_name": "BETA INFRA", "awarded_value_inr": 1000000, "l1_bid_inr": 1000000, "l2_bid_inr": 1010000}),
            ),
            rec(
                json!({"buyer_name": "PWD Assam", "item_category": "Roads", "vendor_name": "Gamma Infra", "contract_value_inr": 1000000, "bid_spread_pct": 0.0}),
            ),
            rec(
                json!({"buyer_name": "PWD Assam", "item_category": "Roads", "vendor_name": "Delta Infra", "award_amount_inr": 1000000, "l1_bid_inr": 1000000, "l2_bid_inr": 1020000}),
            ),
        ];
        let out = run_m3(&records, &Context::new()).expect("m3");
        assert_eq!(out.leads.len(), 1);
        let metrics = &out.leads[0].anomaly_metrics;
        assert_eq!(metrics.get("narrow_spread_triggered"), Some(&json!(true)));
        assert_eq!(metrics.get("narrow_spread_count"), Some(&json!(4)));
        assert_eq!(metrics.get("distinct_vendors"), Some(&json!(4)));
    }

    #[test]
    fn m4_peer_n_4_and_zero_mad_on_external_benchmark_and_no_synthetic_escalation() {
        // Only 3 items in peer group -> peer_n < 4 so falls back to benchmark, mad_multiple must be 0.0
        // Also has final_value_inr without explicit award_value -> MUST NOT trigger synthetic Check 4B escalation!
        let records = vec![
            rec(
                json!({"buyer_name": "Health Dept", "item_category": "Gloves", "unit": "box", "unit_price_inr": 100.0, "quantity": 10}),
            ),
            rec(
                json!({"buyer_name": "Health Dept", "item_category": "Gloves", "unit": "box", "unit_price_inr": 105.0, "quantity": 10}),
            ),
            rec(
                json!({"buyer_name": "Health Dept", "item_category": "Gloves", "unit": "box", "unit_price_inr": 250.0, "quantity": 10, "benchmark_unit_price_inr": 100.0, "final_value_inr": 4000.0}),
            ),
        ];
        let out = run_m4(&records, &Context::new()).expect("m4");
        assert_eq!(out.leads.len(), 1);
        let metrics = &out.leads[0].anomaly_metrics;
        assert_eq!(metrics.get("mad_multiple"), Some(&json!(0.0)));
        assert_eq!(metrics.get("escalation_kind"), Some(&json!("none")));
        assert_eq!(metrics.get("is_final_cost_overrun"), Some(&json!(false)));
        // D-33: External benchmark MUST NOT be mislabeled as peer_median!
        assert_eq!(
            metrics.get("price_reference_basis"),
            Some(&json!("external_benchmark"))
        );
        assert_eq!(
            metrics.get("peer_median_unit_price_inr"),
            Some(&Value::Null)
        );
        assert_eq!(metrics.get("peer_mad_inr"), Some(&Value::Null));
        assert_eq!(metrics.get("median_ratio"), Some(&Value::Null));
        assert_eq!(
            metrics.get("external_benchmark_unit_price_inr"),
            Some(&json!(100.0))
        );
        assert_eq!(metrics.get("benchmark_ratio"), Some(&json!(2.5)));
        assert!(
            !out.leads[0].summary.contains("peer_median"),
            "summary must not describe external benchmark as peer_median: {}",
            out.leads[0].summary
        );
        assert!(
            out.leads[0]
                .summary
                .contains("external_benchmark=INR 100.00"),
            "summary must label external_benchmark clearly: {}",
            out.leads[0].summary
        );
        // D-42: The other 2 rows have peer_n < 4 and no benchmark/award/estimate -> unevaluable, NOT cleared!
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 2);
    }

    #[test]
    fn quantities_m1_does_not_create_a_single_bid_signal_by_rounding() {
        let rows: Vec<_> = [json!(1.4), json!("1.4"), json!(0.6), json!("0.6")]
            .into_iter()
            .enumerate()
            .map(|(i, count)| {
                rec(json!({"tender_id":format!("T{i}"),"buyer_name":"Buyer A",
                "procurement_method":"open","bid_count":count,"award_value_inr":500000}))
            })
            .collect();
        let out = run_m1(&rows, &Context::new()).expect("m1");
        assert!(out.leads.is_empty());
        assert_eq!(out.unevaluable_count, rows.len());
        assert_eq!(out.cleared_count, 0);
    }

    #[test]
    fn m1_does_not_clear_unknown_or_zero_bid_count_tenders_d36() {
        let records = vec![
            rec(
                json!({"buyer_name": "Dept B", "procurement_method": "open", "bid_count": 3, "award_value_inr": 500000}),
            ),
            rec(
                json!({"buyer_name": "Dept B", "procurement_method": "open", "bid_count": 4, "award_value_inr": 600000}),
            ),
            rec(
                json!({"buyer_name": "Dept B", "procurement_method": "open", "award_value_inr": 700000}),
            ), // missing bid_count
            rec(
                json!({"buyer_name": "Dept B", "procurement_method": "open", "bid_count": -1, "award_value_inr": 800000}),
            ), // negative bid_count
            rec(
                json!({"buyer_name": "Dept B", "procurement_method": "open", "bid_count": 0, "award_value_inr": 900000}),
            ), // zero bid_count
        ];
        let out = run_m1(&records, &Context::new()).expect("m1");
        assert!(out.leads.is_empty());
        assert_eq!(
            out.cleared_count, 2,
            "only the 2 tenders with positive bid counts may be cleared"
        );
        assert_eq!(
            out.unevaluable_count, 3,
            "missing/negative/zero bid_count rows must be unevaluable"
        );
        assert_eq!(out.engine_meta.get("unevaluable_count"), Some(&json!(3)));
    }

    #[test]
    fn m1_rejects_inverted_and_negative_bid_windows_d38() {
        // Closing date precedes tender start/published date -> must return None (NOT 0 days)
        let inverted = rec(json!({
            "buyer_name": "Dept C",
            "procurement_method": "open",
            "bid_count": 1,
            "tender_start_date": "2024-06-20",
            "tender_end_date": "2024-06-10",
            "award_value_inr": 1_000_000
        }));
        assert_eq!(extract_bid_window_days(&inverted), None);

        let negative_explicit = rec(json!({
            "buyer_name": "Dept C",
            "procurement_method": "open",
            "bid_count": 1,
            "bid_window_days": -5,
            "award_value_inr": 1_000_000
        }));
        assert_eq!(extract_bid_window_days(&negative_explicit), None);

        // Two single-bid tenders with inverted dates + 4 multi-bid tenders (share 2/6 = 33.3% <= 35%):
        // MUST NOT trigger short-window finding!
        let records = vec![
            inverted.clone(),
            rec(json!({
                "buyer_name": "Dept C",
                "procurement_method": "open",
                "bid_count": 1,
                "tender_published_date": "2024-07-15",
                "closing_date": "2024-07-01",
                "award_value_inr": 1_000_000
            })),
            rec(
                json!({"buyer_name": "Dept C", "procurement_method": "open", "bid_count": 3, "award_value_inr": 1_000_000}),
            ),
            rec(
                json!({"buyer_name": "Dept C", "procurement_method": "open", "bid_count": 4, "award_value_inr": 1_000_000}),
            ),
            rec(
                json!({"buyer_name": "Dept C", "procurement_method": "open", "bid_count": 3, "award_value_inr": 1_000_000}),
            ),
            rec(
                json!({"buyer_name": "Dept C", "procurement_method": "open", "bid_count": 5, "award_value_inr": 1_000_000}),
            ),
        ];
        let out = run_m1(&records, &Context::new()).expect("m1 inverted windows");
        assert!(
            out.leads.is_empty(),
            "inverted closing-before-opening windows must NOT be clamped to 0d and trigger short-window leads"
        );
    }

    #[test]
    fn m4_counts_unassessable_records_as_unevaluable_not_cleared_d42() {
        let records = vec![
            // Completely blank / missing price, benchmark, award, estimate, final
            rec(json!({"buyer_name": "PWD", "item_category": "Pipes"})),
            // Has unit_price but peer_n < 4 and no benchmark/award/estimate
            rec(
                json!({"buyer_name": "PWD", "item_category": "Valves", "unit": "unit", "unit_price_inr": 500.0}),
            ),
            // Truly evaluable and cleared via external benchmark within threshold
            rec(
                json!({"buyer_name": "PWD", "item_category": "Pumps", "unit": "unit", "unit_price_inr": 105.0, "benchmark_unit_price_inr": 100.0}),
            ),
            // Truly evaluable and cleared via award vs estimate within threshold
            rec(
                json!({"buyer_name": "PWD", "item_category": "Road", "award_value_inr": 500_000.0, "tender_estimate_inr": 520_000.0}),
            ),
        ];
        let out = run_m4(&records, &Context::new()).expect("m4");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 2);
        assert_eq!(out.unevaluable_count, 2);
        assert_eq!(out.engine_meta.get("unevaluable_count"), Some(&json!(2)));
    }

    #[test]
    fn procurement_excludes_cancelled_awards_from_exposure_d16() {
        let row = rec(json!({
            "tender_id": "T-CANC",
            "award_value_inr": 900_000.0,
            "awards": [
                {"id": "A1", "status": "cancelled", "value": {"amount": 900_000.0, "currency": "INR"}},
                {"id": "A2", "status": "active", "value": {"amount": 400_000.0, "currency": "INR"}}
            ]
        }));
        assert_eq!(
            extract_typed_value(&row),
            (400_000.0, "award_value".to_string())
        );
        assert_eq!(extract_m3_award_value(&row), 400_000.0);

        let all_cancelled = rec(json!({
            "tender_id": "T-CANC-ALL",
            "award_value_inr": 900_000.0,
            "tender_estimate_inr": 500_000.0,
            "awards": [
                {"id": "A1", "status": "cancelled", "value": {"amount": 900_000.0, "currency": "INR"}}
            ]
        }));
        assert_eq!(
            extract_typed_value(&all_cancelled),
            (500_000.0, "tender_estimate".to_string())
        );
        assert_eq!(extract_m3_award_value(&all_cancelled), 0.0);
    }

    #[test]
    fn f021_m3_attributes_each_active_award_to_its_own_suppliers() {
        let records = vec![
            rec(json!({
                "buyer_name": "Municipal Corp",
                "item_category": "Road Works",
                "tender_id": "T-MULTI-AWD",
                "awards/0/suppliers/0/name": "Legacy A",
                "awards": [
                    {"id": "A1", "status": "active", "value": {"amount": 100_000.0, "currency": "INR"}, "suppliers": [{"name": "Legacy A"}]},
                    {"id": "A2", "status": "active", "value": {"amount": 900_000.0, "currency": "INR"}, "suppliers": [{"name": "True Dominant"}]}
                ]
            })),
            rec(
                json!({"buyer_name": "Municipal Corp", "item_category": "Road Works", "vendor_name": "Vendor C", "award_amount_inr": 100_000.0}),
            ),
            rec(
                json!({"buyer_name": "Municipal Corp", "item_category": "Road Works", "vendor_name": "Vendor D", "award_amount_inr": 100_000.0}),
            ),
            rec(
                json!({"buyer_name": "Municipal Corp", "item_category": "Road Works", "vendor_name": "Vendor E", "award_amount_inr": 100_000.0}),
            ),
        ];
        let out = run_m3(&records, &Context::new()).expect("m3");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("top_vendor_name"),
            Some(&json!("True Dominant"))
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("top_vendor_value_inr"),
            Some(&json!(900_000.0))
        );
    }

    #[test]
    fn f022_enforces_inr_currency_before_raw_tender_and_award_amounts() {
        let usd_row = rec(json!({
            "buyer_name": "Foreign Aid Dept",
            "item_category": "Gloves",
            "unit": "box",
            "tender_estimate_inr": null,
            "tender_value_inr": null,
            "tender/value/amount": 500_000.0,
            "tender/value/currency": "USD",
            "awards/0/value/amount": 900_000.0,
            "awards/0/value/currency": "USD"
        }));
        assert_eq!(
            extract_typed_value(&usd_row),
            (0.0, "unrecorded".to_string())
        );
        assert_eq!(extract_m3_award_value(&usd_row), 0.0);

        let m4_out = run_m4(std::slice::from_ref(&usd_row), &Context::new()).expect("m4 non-inr");
        assert!(m4_out.leads.is_empty());
        assert_eq!(m4_out.cleared_count, 0);
        assert_eq!(m4_out.unevaluable_count, 1);

        let m2_out = run_m2(&[usd_row], &Context::new()).expect("m2 non-inr");
        assert_eq!(m2_out.unevaluable_count, 1);
    }

    #[test]
    fn f023_m2_post_partition_resolves_threshold_from_order_dt_only() {
        // Tender published pre-2024-07-10, awarded post-2024-07-10: must use POST (5L ceiling), not mixed/pre (2.5L)!
        let records = vec![
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Switches", "award_value_inr": 480_000.0, "tender_published_date": "2024-06-15", "award_date": "2024-08-01"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Switches", "award_value_inr": 475_000.0, "tender_published_date": "2024-06-20", "award_date": "2024-08-10"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Switches", "award_value_inr": 490_000.0, "tender_published_date": "2024-06-25", "award_date": "2024-08-20"}),
            ),
        ];
        let out = run_m2(&records, &Context::new()).expect("m2 f023");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("threshold_scope"),
            Some(&json!("central_union_gfr_post_2024_07_10"))
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("threshold_inr"),
            Some(&json!(500_000.0))
        );
    }

    #[test]
    fn f026_empty_records_mark_one_unevaluable_across_m1_to_m4() {
        let empty: Vec<Record> = Vec::new();
        for out in [
            run_m1(&empty, &Context::new()).expect("m1"),
            run_m2(&empty, &Context::new()).expect("m2"),
            run_m3(&empty, &Context::new()).expect("m3"),
            run_m4(&empty, &Context::new()).expect("m4"),
        ] {
            assert!(out.leads.is_empty());
            assert_eq!(out.cleared_count, 0);
            assert_eq!(out.unevaluable_count, 1);
            assert_eq!(out.engine_meta.get("unevaluable_count"), Some(&json!(1)));
        }
    }

    #[test]
    fn f063_m2_collects_all_disjoint_clusters_in_track_a_and_track_b() {
        // Two disjoint Track A clusters (>60d apart) AND two disjoint Track B clusters in the same partition
        let records = vec![
            // Track A Cluster 1 (Aug 2024)
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "award_value_inr": 480_000.0, "award_date": "2024-08-01"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "award_value_inr": 470_000.0, "award_date": "2024-08-10"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "award_value_inr": 460_000.0, "award_date": "2024-08-20"}),
            ),
            // Track A Cluster 2 (Nov 2024)
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "award_value_inr": 490_000.0, "award_date": "2024-11-01"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "award_value_inr": 485_000.0, "award_date": "2024-11-10"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "award_value_inr": 480_000.0, "award_date": "2024-11-20"}),
            ),
            // Track B Cluster 1 (Sep 2024 tender estimates)
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "tender_estimate_inr": 480_000.0, "tender_published_date": "2024-09-01"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "tender_estimate_inr": 470_000.0, "tender_published_date": "2024-09-10"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "tender_estimate_inr": 465_000.0, "tender_published_date": "2024-09-20"}),
            ),
            // Track B Cluster 2 (Feb 2025 tender estimates)
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "tender_estimate_inr": 495_000.0, "tender_published_date": "2025-02-01"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "tender_estimate_inr": 492_000.0, "tender_published_date": "2025-02-10"}),
            ),
            rec(
                json!({"buyer_name": "Union Ministry", "item_category": "Hardware", "tender_estimate_inr": 491_000.0, "tender_published_date": "2025-02-20"}),
            ),
        ];
        let out = run_m2(&records, &Context::new()).expect("m2 f063");
        assert_eq!(out.leads.len(), 4);
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 0);
    }

    #[test]
    fn f070_m4_missing_item_descriptor_or_unit_marked_unevaluable() {
        let records = vec![
            rec(
                json!({"buyer_name": "PWD", "unit_price_inr": 100.0, "benchmark_unit_price_inr": 10.0}),
            ),
            rec(
                json!({"buyer_name": "PWD", "item_category": "Cement", "unit": "", "unit_price_inr": 100.0, "benchmark_unit_price_inr": 10.0}),
            ),
            rec(
                json!({"buyer_name": "PWD", "unit": "unit", "unit_price_inr": 100.0, "benchmark_unit_price_inr": 10.0}),
            ),
            rec(
                json!({"buyer_name": "PWD", "unit_price_inr": 5000.0, "benchmark_unit_price_inr": 10.0}),
            ),
        ];
        let out = run_m4(&records, &Context::new()).expect("m4 f070");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 4);
    }

    #[test]
    fn f071_m4_check_4b_rejects_inverted_final_before_award_dates() {
        let records = vec![rec(json!({
            "buyer_name": "PWD",
            "item_category": "Roads",
            "award_value_inr": 1_000_000.0,
            "final_value_inr": 2_000_000.0,
            "award_date": "2024-09-15",
            "final_cost_date": "2024-06-01"
        }))];
        let out = run_m4(&records, &Context::new()).expect("m4 f071");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
    }

    #[test]
    fn f072_m1_m2_m3_mark_missing_buyer_as_unevaluable() {
        let records = vec![
            rec(
                json!({"procurement_method": "open", "bid_count": 1, "award_value_inr": 480_000.0, "award_date": "2024-08-01", "vendor_name": "V1"}),
            ),
            rec(
                json!({"buyer_name": "Unspecified Public Buyer", "procurement_method": "open", "bid_count": 1, "award_value_inr": 480_000.0, "award_date": "2024-08-02", "vendor_name": "V1"}),
            ),
        ];
        let m1 = run_m1(&records, &Context::new()).expect("m1 f072");
        assert!(m1.leads.is_empty());
        assert_eq!(m1.unevaluable_count, 2);

        let m2 = run_m2(&records, &Context::new()).expect("m2 f072");
        assert!(m2.leads.is_empty());
        assert_eq!(m2.unevaluable_count, 2);

        let m3 = run_m3(&records, &Context::new()).expect("m3 f072");
        assert!(m3.leads.is_empty());
        assert_eq!(m3.unevaluable_count, 2);
    }

    #[test]
    fn ec04_ec15_ec18_m2_tender_pub_dt_m3_neutral_rule_and_citations() {
        // EC-15: Central tender post-10 Jul 2024 with ONLY tender_published_date (no order_date)
        // Value 48L hugs the revised 50L ceiling (0.96x) and must resolve the post-Jul 2024 schedule!
        let m2_recs: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Central PWD",
                    "item_category": "Road Repair",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "tender_id": format!("T-{i}"),
                    "tender_published_date": format!("2024-08-0{}", i + 1),
                    "award_value_inr": 4_800_000.0,
                    "vendor_name": format!("Vendor {i}")
                }))
            })
            .collect();
        let m2_out = run_m2(&m2_recs, &Context::new()).expect("m2 ec15");
        assert_eq!(m2_out.leads.len(), 1);
        assert!(
            m2_out.leads[0]
                .rule_triggered
                .contains("Jul 2024 PPD revision"),
            "must resolve post-Jul 2024 schedule from tender_published_date: {}",
            m2_out.leads[0].rule_triggered
        );

        // EC-04 & EC-18: M3 rule_triggered has no "Bid-Rigging" and vendor citations neutralize siphoning/colluding
        let m3_recs: Vec<Record> = (0..5)
            .map(|i| {
                rec(json!({
                    "buyer_name": "State Highway Dept",
                    "item_category": "Bitumen",
                    "jurisdiction": "Union of India",
                    "fiscal_year": "FY2024-25",
                    "tender_id": format!("C-{i}"),
                    "vendor_name": "Siphoning Colluding Traders",
                    "award_value_inr": 2_000_000.0
                }))
            })
            .collect();
        let m3_out = crate::run_engine("M3", &m3_recs, &Context::new()).expect("run_engine M3");
        assert_eq!(m3_out.leads.len(), 1);
        assert!(!m3_out.leads[0].rule_triggered.contains("Bid-Rigging"));
        for c in &m3_out.leads[0].citations {
            let ex = c.excerpt.as_deref().unwrap_or("");
            assert!(
                aiwatchdogs_core::safety::scan_forbidden_terms(ex).is_empty(),
                "citation excerpt must be neutral: {ex}"
            );
        }
    }

    #[test]
    fn audit_14_m4_non_breaching_4b_variation_does_not_corrupt_4a_lead() {
        // #14: 15% post-award variation (<= 20% cutoff) must NOT leak into Check 4A exposure,
        // escalation_pct, or severity!
        let records = vec![rec(json!({
            "buyer_name": "PWD",
            "item_category": "Steel Rods",
            "unit": "kg",
            "unit_price_inr": 200.0,
            "benchmark_unit_price_inr": 100.0,
            "quantity": 10.0,
            "award_value_inr": 10_000_000.0,
            "final_value_inr": 11_500_000.0
        }))];
        let out = crate::run_engine("M4", &records, &Context::new()).expect("run_engine M4 #14");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert!(
            (lead.monetary_exposure_inr - 1_000.0).abs() < 1e-6,
            "exposure must be true 4A excess 1,000, not non-breaching 1,500,000: {}",
            lead.monetary_exposure_inr
        );
        assert_eq!(lead.severity, Severity::Low);
        assert_eq!(
            lead.anomaly_metrics.get("escalation_pct"),
            Some(&json!(0.0))
        );
        assert_eq!(
            lead.anomaly_metrics.get("escalation_kind"),
            Some(&json!("none"))
        );

        // Under custom escalation_cutoff_pct = 40%, non-breaching 38% must NOT trigger >=35% High severity
        let records_38 = vec![rec(json!({
            "buyer_name": "PWD",
            "item_category": "Steel Rods",
            "unit": "kg",
            "unit_price_inr": 200.0,
            "benchmark_unit_price_inr": 100.0,
            "quantity": 10.0,
            "award_value_inr": 1_000_000.0,
            "final_value_inr": 1_380_000.0
        }))];
        let mut ctx_40 = Context::new();
        ctx_40.insert("escalation_cutoff_pct".into(), json!(40.0));
        let out_38 =
            crate::run_engine("M4", &records_38, &ctx_40).expect("run_engine M4 #14 custom");
        assert_eq!(out_38.leads.len(), 1);
        assert_eq!(out_38.leads[0].severity, Severity::Low);
        assert_eq!(
            out_38.leads[0].anomaly_metrics.get("escalation_pct"),
            Some(&json!(0.0))
        );
    }

    #[test]
    fn audit_15_cancelled_or_unawarded_rows_never_labeled_award_value() {
        // #15: has_award == false or cancelled award_status / awards[] must NOT fall through
        // to label value_inr/po_value_inr as "award_value".
        let cancelled_rows: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Union Ministry",
                    "item_category": "IT Hardware",
                    "award_status": "cancelled",
                    "value_inr": 480_000.0,
                    "award_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();
        for r in &cancelled_rows {
            assert_eq!(extract_typed_value(r), (0.0, "unrecorded".to_string()));
        }
        let out_m2 = run_m2(&cancelled_rows, &Context::new()).expect("m2 #15 cancelled");
        assert!(out_m2.leads.is_empty());
        assert_eq!(out_m2.cleared_count, 3);
        assert_eq!(out_m2.unevaluable_count, 0);
        assert_eq!(out_m2.monetary_audited_inr, 0.0);

        let no_award_row = rec(json!({
            "buyer_name": "Union Ministry",
            "has_award": false,
            "po_value_inr": 480_000.0
        }));
        assert_eq!(
            extract_typed_value(&no_award_row),
            (0.0, "unrecorded".to_string())
        );
        let out_no_award = run_m2(&[no_award_row], &Context::new()).expect("m2 #15 no_award");
        assert!(out_no_award.leads.is_empty());
        assert_eq!(out_no_award.unevaluable_count, 1);
        assert_eq!(out_no_award.cleared_count, 0);

        // Explicit non-award amount_type is still honored when award is suppressed
        let explicit_est = rec(json!({
            "buyer_name": "Union Ministry",
            "has_award": false,
            "value_inr": 480_000.0,
            "amount_type": "tender_estimate"
        }));
        assert_eq!(
            extract_typed_value(&explicit_est),
            (480_000.0, "tender_estimate".to_string())
        );
    }

    #[test]
    fn audit_16_m2_undated_no_fy_central_records_stay_undated_and_track_b_recomputes_schedule() {
        // #16(a): 1 dated post-Jul-2024 row + 3 undated no-FY rows must NOT share the post partition
        // and must NOT claim statutory_applicability_verified = true!
        let mixed_recs = vec![
            rec(json!({
                "buyer_name": "Union Ministry",
                "item_category": "IT Services",
                "jurisdiction": "Union of India",
                "tender_estimate_inr": 100_000.0,
                "tender_published_date": "2024-08-01"
            })),
            rec(json!({
                "buyer_name": "Union Ministry",
                "item_category": "IT Services",
                "jurisdiction": "Union of India",
                "tender_estimate_inr": 480_000.0
            })),
            rec(json!({
                "buyer_name": "Union Ministry",
                "item_category": "IT Services",
                "jurisdiction": "Union of India",
                "tender_estimate_inr": 485_000.0
            })),
            rec(json!({
                "buyer_name": "Union Ministry",
                "item_category": "IT Services",
                "jurisdiction": "Union of India",
                "tender_estimate_inr": 490_000.0
            })),
        ];
        let out_a = crate::run_engine("M2", &mixed_recs, &Context::new()).expect("m2 #16a");
        assert_eq!(out_a.leads.len(), 1);
        let m = &out_a.leads[0].anomaly_metrics;
        assert_eq!(m.get("date_basis"), Some(&json!("unrecorded")));
        assert_eq!(
            m.get("threshold_scope"),
            Some(&json!("central_union_gfr_date_unverified"))
        );
        assert_eq!(
            m.get("statutory_applicability_verified"),
            Some(&json!(false))
        );

        // #16(b): 2 undated FY2024-25 + 2 undated no-FY rows must land together in undated (size 4 >= 3)
        let combined_undated = vec![
            rec(json!({
                "buyer_name": "Union Ministry",
                "item_category": "Office Gear",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
                "tender_estimate_inr": 480_000.0
            })),
            rec(json!({
                "buyer_name": "Union Ministry",
                "item_category": "Office Gear",
                "jurisdiction": "Union of India",
                "fiscal_year": "FY2024-25",
                "tender_estimate_inr": 482_000.0
            })),
            rec(json!({
                "buyer_name": "Union Ministry",
                "item_category": "Office Gear",
                "jurisdiction": "Union of India",
                "tender_estimate_inr": 485_000.0
            })),
            rec(json!({
                "buyer_name": "Union Ministry",
                "item_category": "Office Gear",
                "jurisdiction": "Union of India",
                "tender_estimate_inr": 490_000.0
            })),
        ];
        let out_b = crate::run_engine("M2", &combined_undated, &Context::new()).expect("m2 #16b");
        assert_eq!(
            out_b.leads.len(),
            1,
            "2 undated FY2024-25 + 2 undated no-FY rows must group together in undated partition"
        );
        assert_eq!(
            out_b.leads[0]
                .anomaly_metrics
                .get("statutory_applicability_verified"),
            Some(&json!(false))
        );
    }

    #[test]
    fn audit_32_m3_summary_distinguishes_min_group_tenders_from_below_hhi() {
        // #32: 3 single-vendor awarded tenders (< min_group_tenders=4) with narrow L1-L2 spread
        // have HHI=1.000 > 0.35; summary must NOT falsely claim "HHI 1.000 remained below the 0.35 threshold".
        let records: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "State PWD",
                    "item_category": "Pipes",
                    "tender_id": format!("T-{i}"),
                    "vendor_name": "Solo Infra Ltd",
                    "award_value_inr": 1_000_000.0,
                    "l1_bid_inr": 1_000_000.0,
                    "l2_bid_inr": 1_010_000.0
                }))
            })
            .collect();
        let out = crate::run_engine("M3", &records, &Context::new()).expect("m3 #32");
        assert_eq!(out.leads.len(), 1);
        assert!(!out.leads[0].summary.contains("remained below"));
        assert!(
            out.leads[0].summary.contains("below min_group_tenders (4)"),
            "expected min_group_tenders explanation in summary: {}",
            out.leads[0].summary
        );
    }

    #[test]
    fn audit_12_procurement_m1_m2_m4_pass_run_engine_neutrality_lint() {
        // #12: External forbidden terms in M1 repeat vendor keys / tender_id, M2 po_id / tender_id,
        // and M4 tender_id / unit_display must pass full registry::run_engine neutrality lint.
        let m1_recs: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Directorate of Vigilance and Anti-Corruption",
                    "procurement_method": "open",
                    "bid_count": 1,
                    "tender_id": format!("T-FRAUD-CORRUPTION-{i}"),
                    "vendor_name": "Apex Anti-Theft Systems Pvt Ltd",
                    "award_value_inr": 500_000.0,
                    "jurisdiction": "Anti-Corruption State",
                    "fiscal_year": "FY-BRIBE-2024"
                }))
            })
            .collect();
        let out_m1 = crate::run_engine("M1", &m1_recs, &Context::new())
            .expect("run_engine M1 must neutralize repeat_single_bid_vendors keys and tender_id");
        assert_eq!(out_m1.leads.len(), 1);

        let m2_recs: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Anti-Corruption Dept",
                    "item_category": "Fraud Detection Tools",
                    "po_id": format!("PO-THEFT-{i}"),
                    "tender_id": format!("T-COLLUSION-{i}"),
                    "award_value_inr": 480_000.0,
                    "award_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();
        let out_m2 = crate::run_engine("M2", &m2_recs, &Context::new())
            .expect("run_engine M2 must neutralize po_id/tender_id");
        assert_eq!(out_m2.leads.len(), 1);

        let m4_recs = vec![rec(json!({
            "buyer_name": "Anti-Corruption Cell",
            "item_category": "Fraud Kits",
            "tender_id": "T-SCAM-999",
            "unit": "anti-theft kit",
            "unit_price_inr": 500.0,
            "benchmark_unit_price_inr": 100.0,
            "quantity": 100.0
        }))];
        let out_m4 = crate::run_engine("M4", &m4_recs, &Context::new())
            .expect("run_engine M4 must neutralize tender_id and unit_display");
        assert_eq!(out_m4.leads.len(), 1);
    }

    #[test]
    fn vb_hardening_procurement_dates_urls_null_fallback_caps_m2_m3_m4_and_buyer_guard() {
        // VB-M114: %Y-%d-%m rejected (month 13 must not silently parse as Feb 13)
        assert_eq!(parse_date(Some(&json!("2024-13-02"))), None);
        assert_eq!(parse_date(Some(&json!("2024-13-02 10:30:00"))), None);
        assert_eq!(
            parse_date(Some(&json!("2024-02-13"))),
            NaiveDate::from_ymd_opt(2024, 2, 13)
        );

        // VB-H58: unsafe citation source_url falls back to https://eprocure.gov.in
        let unsafe_rec = rec(json!({
            "tender_id": "T-BRIBE-1",
            "source_url": "javascript:alert(1)"
        }));
        let cite = build_citation(&unsafe_rec, 0, "ok".to_string());
        assert_eq!(cite.source_url.as_deref(), Some("https://eprocure.gov.in"));
        let rid = cite
            .extra
            .get("record_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            aiwatchdogs_core::safety::scan_forbidden_terms(rid).is_empty(),
            "citation record_id must be neutralized: {rid}"
        );

        // VB-H62: null primary currency must not shadow non-INR fallback currency; whitespace method falls through
        let usd_fallback = rec(json!({
            "tender/value/currency": null,
            "currency": "USD",
            "awards/0/value/currency": "",
            "award_currency": "EUR",
            "procurement_method": "   ",
            "tender/procurementMethod": "direct"
        }));
        assert!(!tender_raw_is_inr(&usd_fallback));
        assert!(!award_raw_is_inr(&usd_fallback));
        assert_eq!(
            classify_m1_procurement_method(&usd_fallback),
            MethodClass::NonCompetitive
        );

        // VB-M102: max_leads <= 0 and > 50 both clamped cleanly
        let dummy_leads: Vec<AuditLead> = (0..60)
            .map(|i| AuditLead {
                title: format!("Lead {i}"),
                entity_name: format!("Buyer {i:02}"),
                monetary_exposure_inr: (i + 1) as f64,
                ..Default::default()
            })
            .collect();
        let mut ctx_zero = Context::new();
        ctx_zero.insert("max_leads".into(), json!(0));
        let (capped_zero, _) = cap_leads_deterministically(dummy_leads.clone(), &ctx_zero, 5);
        assert_eq!(capped_zero.len(), 5);
        let mut ctx_huge = Context::new();
        ctx_huge.insert("max_leads".into(), json!(1000));
        let (capped_huge, _) = cap_leads_deterministically(dummy_leads, &ctx_huge, 5);
        assert_eq!(capped_huge.len(), 50);

        // VB-M114: M2 Track A dynamic rule_triggered + Track B undated award prose
        let m2_track_a: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Union Ministry",
                    "item_category": "Networking",
                    "award_value_inr": 450_000.0,
                    "award_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();
        let mut m2_ctx = Context::new();
        m2_ctx.insert("lower_ratio".into(), json!(0.80));
        m2_ctx.insert("upper_ratio".into(), json!(0.95));
        m2_ctx.insert("window_days".into(), json!(45));
        m2_ctx.insert("min_cluster_count".into(), json!(4));
        let m2_out = run_m2(&m2_track_a, &m2_ctx).expect("m2 custom");
        assert_eq!(m2_out.leads.len(), 1);
        assert!(
            m2_out.leads[0]
                .rule_triggered
                .contains(">=4 dated awarded POs in 80%-95% band within 45d"),
            "rule_triggered must reflect dynamic params: {}",
            m2_out.leads[0].rule_triggered
        );

        let m2_undated_award: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Union Ministry",
                    "item_category": "Cables",
                    "award_value_inr": 480_000.0,
                    "tender_published_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();
        let m2_b = run_m2(&m2_undated_award, &Context::new()).expect("m2 track b");
        assert_eq!(m2_b.leads.len(), 1);
        assert!(
            !m2_b.leads[0]
                .summary
                .contains("neither award dates nor award values"),
            "Track B must not falsely claim award values are absent when award_value is present: {}",
            m2_b.leads[0].summary
        );

        // VB-M114: M3 blank-vendor active award -> unevaluable, NOT unawarded_cleared
        let m3_blank_vendor = vec![rec(json!({
            "buyer_name": "PWD",
            "item_category": "Civil",
            "award_value_inr": 2_000_000.0,
            "vendor_name": ""
        }))];
        let m3_out = run_m3(&m3_blank_vendor, &Context::new()).expect("m3 blank vendor");
        assert!(m3_out.leads.is_empty());
        assert_eq!(m3_out.unevaluable_count, 1);
        assert_eq!(m3_out.cleared_count, 0);

        // VB-M114 + VB-I19: M4 median overflow guard, Check 4C inverted dates, missing buyer -> unevaluable
        assert_eq!(median_f64(&[f64::MAX, f64::MAX]), f64::MAX);
        let m4_recs = vec![
            // Missing buyer -> unevaluable (never emits "Unspecified Public Buyer")
            rec(json!({
                "item_category": "Steel",
                "unit": "kg",
                "unit_price_inr": 500.0,
                "benchmark_unit_price_inr": 100.0,
                "quantity": 10.0
            })),
            // Inverted Check 4C dates (award_date < tender_published_date) -> unevaluable
            rec(json!({
                "buyer_name": "PWD",
                "item_category": "Bridge",
                "tender_estimate_inr": 1_000_000.0,
                "award_value_inr": 2_000_000.0,
                "tender_published_date": "2024-09-10",
                "award_date": "2024-08-01"
            })),
            // Overflowing unit_price * qty -> unevaluable, must not poison audited_inr
            rec(json!({
                "buyer_name": "PWD",
                "item_category": "Copper",
                "unit": "kg",
                "unit_price_inr": 1e308,
                "benchmark_unit_price_inr": 100.0,
                "quantity": 10.0
            })),
        ];
        let m4_out = run_m4(&m4_recs, &Context::new()).expect("m4 hardening");
        assert!(m4_out.leads.is_empty());
        assert_eq!(m4_out.cleared_count, 0);
        assert_eq!(m4_out.unevaluable_count, 3);
        assert!(m4_out.monetary_audited_inr.is_finite());
    }

    #[test]
    fn vb2_h31_m30_m31_m32_l10_l17_procurement_fixes() {
        // VB2-AWD-H31: M1 must exclude cancelled/unawarded single-bid tenders (CVC-compliant)
        let m1_cancelled: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "tender_id": format!("T-CANC-{i}"),
                    "buyer_name": "Dept of Health",
                    "procurement_method": "open",
                    "bid_count": 1,
                    "award_status": "cancelled",
                    "has_award": false,
                    "vendor_name": "Sole Bidder Pvt Ltd",
                    "tender_estimate_inr": 5_000_000.0
                }))
            })
            .collect();
        let out_m1 = run_m1(&m1_cancelled, &Context::new()).unwrap();
        assert!(
            out_m1.leads.is_empty(),
            "cancelled single-bid tenders must not emit repeat-winner 'awards' lead"
        );
        assert_eq!(out_m1.cleared_count, 4);

        // VB2-AWD-M30: M3 negative award -> unevaluable (not cleared); zero primary key does not shadow fallback
        let m3_neg = rec(json!({
            "buyer_name": "PWD",
            "item_category": "Roads",
            "vendor_name": "ABC",
            "award_amount_inr": -5_000_000.0
        }));
        let out_m3_neg = run_m3(&[m3_neg], &Context::new()).unwrap();
        assert_eq!(out_m3_neg.cleared_count, 0);
        assert_eq!(out_m3_neg.unevaluable_count, 1);

        let m3_zero_shadow: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "tender_id": format!("T-Z-{i}"),
                    "buyer_name": "PWD",
                    "item_category": "Roads",
                    "vendor_name": "Dominant Co",
                    "award_amount_inr": 0.0,
                    "award_value_inr": 10_000_000.0
                }))
            })
            .collect();
        let out_m3_shadow = run_m3(&m3_zero_shadow, &Context::new()).unwrap();
        assert_eq!(
            out_m3_shadow.leads.len(),
            1,
            "zero award_amount_inr must not shadow positive award_value_inr"
        );

        // VB2-AWD-M31: M4 excludes cancelled/USD rows from by_sku & Check 4A; negative quantity -> unevaluable
        let mut m4_mix = Vec::new();
        for i in 0..3 {
            m4_mix.push(rec(json!({
                "tender_id": format!("T-OK-{i}"),
                "buyer_name": "Dept A",
                "item_category": "Laptop",
                "unit": "piece",
                "unit_price_inr": 50_000.0,
                "quantity": 10.0,
                "award_value_inr": 500_000.0
            })));
        }
        m4_mix.push(rec(json!({
            "tender_id": "T-CANC",
            "buyer_name": "Dept A",
            "item_category": "Laptop",
            "unit": "piece",
            "unit_price_inr": 200_000.0,
            "quantity": 10.0,
            "award_status": "cancelled",
            "has_award": false
        })));
        m4_mix.push(rec(json!({
            "tender_id": "T-USD",
            "buyer_name": "Dept A",
            "item_category": "Laptop",
            "unit": "piece",
            "unit_price_inr": 200_000.0,
            "quantity": 10.0,
            "currency": "USD"
        })));
        m4_mix.push(rec(json!({
            "tender_id": "T-NEGQTY",
            "buyer_name": "Dept A",
            "item_category": "Laptop",
            "unit": "piece",
            "unit_price_inr": 200_000.0,
            "quantity": -10.0
        })));
        let out_m4 = run_m4(&m4_mix, &Context::new()).unwrap();
        assert!(out_m4.leads.is_empty());
        assert_eq!(out_m4.unevaluable_count, 5); // 3 active (peer_n=3 < 4) + 1 USD + 1 neg_qty

        let m4_all_canc = rec(json!({
            "unit_price_inr": 1000.0,
            "quantity": 5.0,
            "awards": [{"id": "A1", "status": "cancelled", "value": {"amount": 5000.0, "currency": "INR"}}]
        }));
        assert_eq!(get_m4_award_val(&m4_all_canc, 1000.0, 5.0), (0.0, false));

        // VB2-AWD-M32: M2 handles 20,000 same-date rows AND spaced triples in well under 2 seconds (no O(N^2)/drain DoS)
        let start = std::time::Instant::now();
        let same_date_rows: Vec<Record> = (0..10_000)
            .map(|i| {
                rec(json!({
                    "tender_id": format!("SD-{i}"),
                    "buyer_name": "Union Ministry",
                    "item_category": "Supplies",
                    "award_value_inr": 240_000.0,
                    "award_date": "2024-01-15"
                }))
            })
            .collect();
        let out_m2_sd = run_m2(&same_date_rows, &Context::new()).unwrap();
        assert!(!out_m2_sd.leads.is_empty());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "M2 same-date cluster extraction took too long: {:?}",
            start.elapsed()
        );

        let start2 = std::time::Instant::now();
        let base_dt = NaiveDate::from_ymd_opt(2020, 1, 1).unwrap();
        let spaced_rows: Vec<Record> = (0..3_000)
            .map(|i| {
                let dt = base_dt + chrono::Duration::days((i / 3) as i64 * 65);
                rec(json!({
                    "tender_id": format!("SP-{i}"),
                    "buyer_name": "Union Ministry",
                    "item_category": "Supplies",
                    "award_value_inr": 240_000.0,
                    "award_date": dt.format("%Y-%m-%d").to_string()
                }))
            })
            .collect();
        let out_m2_sp = run_m2(&spaced_rows, &Context::new()).unwrap();
        assert!(!out_m2_sp.leads.is_empty());
        assert!(
            start2.elapsed() < std::time::Duration::from_secs(3),
            "M2 spaced triples cluster extraction took too long: {:?}",
            start2.elapsed()
        );

        // VB2-AWD-L17: M1 non-finite exposure -> unevaluable; round_dp/format_commas_0 safe
        assert_eq!(round_dp(1e307, 2), 1e307);
        assert!(!format_commas_0(1e40).starts_with("340,282,366"));
        let m1_inf: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Extreme Buyer",
                    "procurement_method": "open",
                    "bid_count": 1,
                    "award_value_inr": 1e308,
                    "vendor_name": format!("V{i}")
                }))
            })
            .collect();
        let out_m1_inf = run_m1(&m1_inf, &Context::new()).unwrap();
        assert!(out_m1_inf.leads.is_empty());
        assert!(out_m1_inf.unevaluable_count >= 4);

        // VB2-AWD-L10: direct run_m1..m4 enforce internal digest gate
        let mut bad_ctx = Context::new();
        bad_ctx.insert("digest_verified".into(), json!(false));
        assert_eq!(run_m1(&[], &bad_ctx).unwrap().unevaluable_count, 1);
        assert_eq!(run_m2(&[], &bad_ctx).unwrap().unevaluable_count, 1);
        assert_eq!(run_m3(&[], &bad_ctx).unwrap().unevaluable_count, 1);
        assert_eq!(run_m4(&[], &bad_ctx).unwrap().unevaluable_count, 1);
    }

    #[test]
    fn w3_m10_m1_record_conservation_on_flagged_and_overflow_groups() {
        // 1. Flagged buyer group with non-competitive, cancelled, unknown-bid, zero-bid,
        //    unknown-method, and missing-buyer rows must conserve every record exactly.
        let flagged_mix = vec![
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1_000_000.0, "vendor_name": "V1"}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1_200_000.0, "vendor_name": "V2"}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1_500_000.0, "vendor_name": "V3"}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "open", "bid_count": 4, "award_value_inr": 2_000_000.0, "vendor_name": "V4"}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "direct", "bid_count": 1, "award_value_inr": 500_000.0, "vendor_name": "V5"}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "direct", "bid_count": 1, "award_value_inr": 600_000.0, "vendor_name": "V6"}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "open", "bid_count": 1, "tender_status": "cancelled", "award_value_inr": 900_000.0}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "open", "award_value_inr": 800_000.0}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "open", "bid_count": 0, "award_value_inr": 700_000.0}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "mystery_mode", "bid_count": 1, "award_value_inr": 400_000.0}),
            ),
            rec(
                json!({"procurement_method": "open", "bid_count": 2, "award_value_inr": 300_000.0}),
            ),
        ];
        let out_flag = run_m1(&flagged_mix, &Context::new()).expect("m1 flagged mix");
        assert_eq!(out_flag.leads.len(), 1);
        let evaluable_tenders = out_flag.leads[0].anomaly_metrics["competitive_tenders"]
            .as_u64()
            .expect("competitive_tenders") as usize;
        assert_eq!(evaluable_tenders, 4);
        assert_eq!(
            out_flag.cleared_count, 3,
            "2 non-competitive + 1 cancelled must be counted in cleared_count"
        );
        assert_eq!(
            out_flag.unevaluable_count, 4,
            "1 unknown-bid + 1 zero-bid + 1 unknown-method + 1 missing-buyer must be unevaluable"
        );
        assert_eq!(
            evaluable_tenders + out_flag.cleared_count + out_flag.unevaluable_count,
            flagged_mix.len(),
            "exact record conservation on flagged group"
        );

        // 2. Exposure-overflow buyer group with multi-bid, non-competitive, cancelled, and
        //    unknown-bid rows must conserve every record (including multi_bid_count).
        let overflow_mix = vec![
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1e308, "vendor_name": "V1"}),
            ),
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1e308, "vendor_name": "V2"}),
            ),
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1e308, "vendor_name": "V3"}),
            ),
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "open", "bid_count": 3, "award_value_inr": 500_000.0, "vendor_name": "V4"}),
            ),
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "open", "bid_count": 5, "award_value_inr": 750_000.0, "vendor_name": "V5"}),
            ),
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "direct", "bid_count": 1, "award_value_inr": 250_000.0, "vendor_name": "V6"}),
            ),
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "direct", "bid_count": 1, "award_value_inr": 250_000.0, "vendor_name": "V7"}),
            ),
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "open", "bid_count": 1, "tender_status": "cancelled", "award_value_inr": 300_000.0}),
            ),
            rec(
                json!({"buyer_name": "Mega Dept", "procurement_method": "open", "award_value_inr": 200_000.0}),
            ),
        ];
        let out_ov = run_m1(&overflow_mix, &Context::new()).expect("m1 overflow mix");
        assert!(out_ov.leads.is_empty());
        assert_eq!(out_ov.cleared_count, 3);
        assert_eq!(out_ov.unevaluable_count, 6);
        assert_eq!(
            out_ov.cleared_count + out_ov.unevaluable_count,
            overflow_mix.len(),
            "exact record conservation on exposure-overflow group"
        );

        // 3. Pure competitive exposure-overflow group fails strictly closed with 0 cleared.
        let pure_ov = vec![
            rec(
                json!({"buyer_name": "Pure Ov", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1e308}),
            ),
            rec(
                json!({"buyer_name": "Pure Ov", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1e308}),
            ),
            rec(
                json!({"buyer_name": "Pure Ov", "procurement_method": "open", "bid_count": 1, "award_value_inr": 1e308}),
            ),
            rec(
                json!({"buyer_name": "Pure Ov", "procurement_method": "open", "bid_count": 3, "award_value_inr": 100_000.0}),
            ),
            rec(
                json!({"buyer_name": "Pure Ov", "procurement_method": "open", "bid_count": 4, "award_value_inr": 100_000.0}),
            ),
        ];
        let out_pure_ov = run_m1(&pure_ov, &Context::new()).expect("m1 pure overflow");
        assert!(out_pure_ov.leads.is_empty());
        assert_eq!(out_pure_ov.cleared_count, 0);
        assert_eq!(out_pure_ov.unevaluable_count, pure_ov.len());
    }

    #[test]
    fn pr297_bid_window_preserves_datetime_time_of_day_and_precomputed_window() {
        // 16 hours = 0.67 days -> 0 full days (NOT 1).
        let sub_day = rec(json!({
            "tender_start_date": "2025-01-01T17:00:00Z",
            "tender_end_date": "2025-01-02T09:00:00Z"
        }));
        assert_eq!(extract_bid_window_days(&sub_day), Some(0));

        // 13.5 days (naive ISO datetime from Excel serial) -> 13 full days (NOT 14).
        let thirteen_half = rec(json!({
            "tender_start_date": "2025-01-01T12:00:00",
            "tender_end_date": "2025-01-15T00:00:00"
        }));
        assert_eq!(extract_bid_window_days(&thirteen_half), Some(13));

        // Reversed same-day timestamps -> None (NOT 0), even if bid_window_days is present.
        let reversed = rec(json!({
            "tender_start_date": "2025-01-01T17:00:00Z",
            "tender_end_date": "2025-01-01T09:00:00Z",
            "bid_window_days": 0
        }));
        assert_eq!(extract_bid_window_days(&reversed), None);

        // Pre-computed bid_window_days honored alongside date-only endpoints.
        let precomputed = rec(json!({
            "tender_start_date": "2025-01-01",
            "tender_end_date": "2025-01-15",
            "bid_window_days": 13
        }));
        assert_eq!(extract_bid_window_days(&precomputed), Some(13));
    }

    #[test]
    fn eng07_foreign_and_unconverted_ocds_currencies_blocked_across_m1_to_m4() {
        // Exact shape produced by ocds::flatten_ocds_release on a non-Indian OCDS release with empty currency
        let foreign_rows: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Foreign Dept",
                    "item_category": "Roads",
                    "procurement_method": "open",
                    "bid_count": 1,
                    "currency_assumed_inr": false,
                    "currency": "",
                    "estimate_currency": "",
                    "award_currency": "",
                    "tender_estimate_inr": null,
                    "award_value_inr": null,
                    "total_award_value_inr": null,
                    "tender/value/amount": 500_000.0,
                    "awards": [{
                        "id": format!("AF-{i}"),
                        "status": "active",
                        "value": 450_000.0,
                        "currency": "",
                        "value_inr": null,
                        "suppliers": [{"name": "Foreign Co"}]
                    }],
                    "award_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();

        // extract_typed_value must never resurrect 450,000 or 500,000 as INR
        for r in &foreign_rows {
            assert_eq!(extract_typed_value(r), (0.0, "unrecorded".to_string()));
            assert!(!tender_raw_is_inr(r));
        }

        // M2: must not emit threshold-hugging leads from foreign currency
        let m2 = run_m2(&foreign_rows, &Context::new()).unwrap();
        assert!(m2.leads.is_empty());
        assert_eq!(m2.unevaluable_count, 4);
        assert_eq!(m2.monetary_audited_inr, 0.0);

        // M3: must quarantine as unevaluable, not emit Foreign Co monopoly lead
        let m3 = run_m3(&foreign_rows, &Context::new()).unwrap();
        assert!(m3.leads.is_empty());
        assert_eq!(m3.unevaluable_count, 4);
        assert_eq!(m3.monetary_audited_inr, 0.0);

        // M4: must quarantine as unevaluable
        let m4 = run_m4(&foreign_rows, &Context::new()).unwrap();
        assert!(m4.leads.is_empty());
        assert_eq!(m4.unevaluable_count, 4);
        assert_eq!(m4.monetary_audited_inr, 0.0);

        // estimate_currency: "USD" must block raw tender/value/amount
        let usd_est = rec(json!({
            "estimate_currency": "USD",
            "tender/value/amount": 500_000.0
        }));
        assert!(!tender_raw_is_inr(&usd_est));
        assert_eq!(extract_m4_tender_estimate(&usd_est), 0.0);
    }

    #[test]
    fn eng08_active_award_in_awards_array_survives_flat_awards0_and_cancelled_tender_wins() {
        // 1. Flat OCDS row with awards/0/status=cancelled but awards[] containing active award A1 -> active in M1 & M4!
        let m1_rows: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Assam PWD",
                    "procurement_method": "open",
                    "bid_count": 1,
                    "vendor_name": "Active Flat Co",
                    "awards/0/status": "cancelled",
                    "awards/0/value/currency": "USD",
                    "awards": [{
                        "id": format!("A1-{i}"),
                        "status": "active",
                        "value": 550_000.0,
                        "currency": "INR",
                        "value_inr": 550_000.0
                    }],
                    "award_value_inr": 550_000.0
                }))
            })
            .collect();
        let out_m1 = run_m1(&m1_rows, &Context::new()).unwrap();
        assert_eq!(out_m1.leads.len(), 1);
        assert_eq!(out_m1.cleared_count, 0);

        // 2. award_status: "active" MUST NOT shadow tender_status: "cancelled"
        let shadowed = rec(json!({
            "buyer_name": "Assam PWD",
            "procurement_method": "open",
            "bid_count": 1,
            "award_status": "active",
            "tender_status": "cancelled",
            "award_value_inr": 550_000.0
        }));
        assert!(record_is_cancelled_or_unawarded(&shadowed));
    }

    #[test]
    fn eng10_placeholder_vendors_do_not_trigger_m1_repeat_or_m3_monopoly() {
        // 1. M3: 5 awarded tenders with vendor_name="NA" / "N/A" / "-" -> 0 leads, 5 unevaluable, 0 audited
        let m3_placeholders: Vec<Record> = ["NA", "N/A", "-", "--", "Not Available"]
            .into_iter()
            .enumerate()
            .map(|(i, v)| {
                rec(json!({
                    "tender_id": format!("T-PH-{i}"),
                    "buyer_name": "State PWD",
                    "item_category": "Civil Works",
                    "vendor_name": v,
                    "award_value_inr": 5_000_000.0
                }))
            })
            .collect();
        let out_m3 = run_m3(&m3_placeholders, &Context::new()).unwrap();
        assert!(out_m3.leads.is_empty());
        assert_eq!(out_m3.unevaluable_count, 5);
        assert_eq!(out_m3.monetary_audited_inr, 0.0);

        // 2. M1: 3 single-bid tenders with vendor_name="NA" out of 10 total (30% <= 35%) -> 0 leads (no repeat vendor)
        let mut m1_rows: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "tender_id": format!("SB-{i}"),
                    "buyer_name": "State PWD",
                    "procurement_method": "open",
                    "bid_count": 1,
                    "vendor_name": "NA",
                    "award_value_inr": 1_000_000.0
                }))
            })
            .collect();
        for i in 0..7 {
            m1_rows.push(rec(json!({
                "tender_id": format!("MB-{i}"),
                "buyer_name": "State PWD",
                "procurement_method": "open",
                "bid_count": 4,
                "vendor_name": format!("Real Vendor {i}"),
                "award_value_inr": 1_000_000.0
            })));
        }
        let out_m1 = run_m1(&m1_rows, &Context::new()).unwrap();
        assert!(
            out_m1.leads.is_empty(),
            "placeholder 'NA' must not trigger M1 repeat-winner lead"
        );
        assert_eq!(out_m1.cleared_count, 10);
    }

    #[test]
    fn eng11_m4_evaluates_boq_check_4a_on_price_omitted_active_inr_awards() {
        let boq_row = rec(json!({
            "buyer_name": "State Health Dept",
            "item_category": "Surgical Gloves",
            "unit": "box",
            "quantity": 100.0,
            "unit_price_inr": 500.0,
            "benchmark_unit_price_inr": 100.0,
            "awards": [{
                "id": "AW-NOPRICE",
                "status": "active",
                "value": null,
                "currency": "INR",
                "value_inr": null,
                "suppliers": [{"name": "MedSupply Co"}]
            }]
        }));
        assert_eq!(
            active_awards_override_inr(&boq_row),
            ActiveAwardsOverride::ActiveNoAmount
        );
        let out = run_m4(&[boq_row], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1, "Check 4A 5x outlier must fire");
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(out.leads[0].monetary_exposure_inr, 40_000.0);
        assert_eq!(out.monetary_audited_inr, 50_000.0);
    }

    #[test]
    fn eng12_cancelled_tenders_and_awards_excluded_from_m2_and_m3() {
        // 1. M2 Track A: 3 records with tender_status="cancelled" and award_value_inr=480_000 -> 0 leads
        let m2_cancelled_tenders: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Union Ministry",
                    "item_category": "IT Hardware",
                    "tender_status": "cancelled",
                    "award_value_inr": 480_000.0,
                    "award_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();
        let out_m2_a = run_m2(&m2_cancelled_tenders, &Context::new()).unwrap();
        assert!(out_m2_a.leads.is_empty());
        assert_eq!(out_m2_a.cleared_count, 3);
        assert_eq!(out_m2_a.monetary_audited_inr, 0.0);

        // 2. M2 Track B: 3 records with award_status="cancelled" and tender_estimate_inr=480_000 -> 0 leads
        let m2_cancelled_awards: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Union Ministry",
                    "item_category": "IT Hardware",
                    "award_status": "cancelled",
                    "tender_estimate_inr": 480_000.0,
                    "tender_published_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();
        let out_m2_b = run_m2(&m2_cancelled_awards, &Context::new()).unwrap();
        assert!(out_m2_b.leads.is_empty());
        assert_eq!(out_m2_b.monetary_audited_inr, 0.0);

        // 3. M3: 4 cancelled tenders with vendor_name="Alpha" -> 0 leads, 4 cleared
        let m3_cancelled: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "tender_id": format!("TC-{i}"),
                    "buyer_name": "Union Ministry",
                    "item_category": "IT Hardware",
                    "tender_status": "cancelled",
                    "vendor_name": "Alpha Corp",
                    "award_value_inr": 480_000.0
                }))
            })
            .collect();
        let out_m3 = run_m3(&m3_cancelled, &Context::new()).unwrap();
        assert!(out_m3.leads.is_empty());
        assert_eq!(out_m3.cleared_count, 4);
        assert_eq!(out_m3.monetary_audited_inr, 0.0);
    }

    #[test]
    fn eng13_m3_quarantines_multi_award_records_with_any_unattributed_or_non_inr_award() {
        // 4 tenders where Small Co has 1 Cr and an unidentified Award 2 has 9 Cr -> MUST quarantine as unevaluable
        let rows: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "tender_id": format!("T-MA-{i}"),
                    "buyer_name": "Urban Dept",
                    "item_category": "Water Supply",
                    "awards": [
                        {"id": "A1", "status": "active", "value": {"amount": 10_000_000.0, "currency": "INR"}, "suppliers": [{"name": "Small Co"}]},
                        {"id": "A2", "status": "active", "value": {"amount": 90_000_000.0, "currency": "INR"}, "suppliers": []}
                    ]
                }))
            })
            .collect();
        let out = run_m3(&rows, &Context::new()).unwrap();
        assert!(
            out.leads.is_empty(),
            "partial award drop must not fabricate 100% HHI"
        );
        assert_eq!(out.unevaluable_count, 4);
        assert_eq!(out.monetary_audited_inr, 0.0);

        // Multi-award with 1 INR award and 1 USD award -> also quarantined
        let mixed_curr = rec(json!({
            "tender_id": "T-MIX-CURR",
            "buyer_name": "Urban Dept",
            "item_category": "Water Supply",
            "awards": [
                {"id": "A1", "status": "active", "value": {"amount": 10_000_000.0, "currency": "INR"}, "suppliers": [{"name": "Local Co"}]},
                {"id": "A2", "status": "active", "value": {"amount": 90_000.0, "currency": "USD"}, "suppliers": [{"name": "Foreign Co"}]}
            ]
        }));
        let out_mix = run_m3(&[mixed_curr], &Context::new()).unwrap();
        assert!(out_mix.leads.is_empty());
        assert_eq!(out_mix.unevaluable_count, 1);
        assert_eq!(out_mix.monetary_audited_inr, 0.0);
    }

    #[test]
    fn eng28_m3_honors_value_inr_and_l1_bid_inr_when_has_award_is_true() {
        let rows: Vec<Record> = (0..4)
            .map(|i| {
                rec(json!({
                    "tender_id": format!("T-HA-{i}"),
                    "buyer_name": "State Roads",
                    "item_category": "Surfacing",
                    "has_award": true,
                    "vendor_name": "Dominant Builders",
                    "value_inr": 5_000_000.0
                }))
            })
            .collect();
        let out = run_m3(&rows, &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.monetary_audited_inr, 20_000_000.0);
        assert_eq!(out.unevaluable_count, 0);

        // amount_type="tender_estimate" still prevents value_inr from being treated as an award
        let est_row = rec(json!({
            "buyer_name": "State Roads",
            "has_award": true,
            "vendor_name": "Dominant Builders",
            "value_inr": 5_000_000.0,
            "amount_type": "tender_estimate"
        }));
        assert_eq!(extract_m3_award_value(&est_row), 0.0);
    }

    #[test]
    fn eng29_monetary_audited_inr_excludes_unevaluable_records_across_m1_to_m4() {
        // M1: missing buyer + unknown method + missing bid_count -> 0 audited
        let m1_uneval = vec![
            rec(
                json!({"procurement_method": "open", "bid_count": 2, "award_value_inr": 10_000_000.0}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "mystery", "bid_count": 2, "award_value_inr": 20_000_000.0}),
            ),
            rec(
                json!({"buyer_name": "PWD", "procurement_method": "open", "award_value_inr": 30_000_000.0}),
            ),
        ];
        let out_m1 = run_m1(&m1_uneval, &Context::new()).unwrap();
        assert_eq!(out_m1.unevaluable_count, 3);
        assert_eq!(out_m1.monetary_audited_inr, 0.0);

        // M2: missing buyer with huge award -> 0 audited
        let m2_uneval = vec![rec(json!({"award_value_inr": 50_000_000.0}))];
        let out_m2 = run_m2(&m2_uneval, &Context::new()).unwrap();
        assert_eq!(out_m2.unevaluable_count, 1);
        assert_eq!(out_m2.monetary_audited_inr, 0.0);

        // M4: inverted dates -> unevaluable_count=1 and monetary_audited_inr=0.0
        let m4_inv = vec![rec(json!({
            "buyer_name": "PWD",
            "tender_estimate_inr": 50_000_000.0,
            "award_value_inr": 80_000_000.0,
            "tender_published_date": "2025-06-01",
            "award_date": "2025-05-01"
        }))];
        let out_m4 = run_m4(&m4_inv, &Context::new()).unwrap();
        assert!(out_m4.leads.is_empty());
        assert_eq!(out_m4.cleared_count, 0);
        assert_eq!(out_m4.unevaluable_count, 1);
        assert_eq!(out_m4.monetary_audited_inr, 0.0);
    }

    #[test]
    fn eng30_invalid_context_float_thresholds_fall_back_to_safe_defaults() {
        // M1: single_bid_share_threshold = -0.1 on 0% single-bid tenders -> 0 leads!
        let m1_clean: Vec<Record> = (0..5)
            .map(|i| {
                rec(json!({
                    "buyer_name": "Clean Dept",
                    "procurement_method": "open",
                    "bid_count": 4,
                    "award_value_inr": 1_000_000.0,
                    "tender_id": format!("C-{i}")
                }))
            })
            .collect();
        let mut m1_ctx = Context::new();
        m1_ctx.insert("single_bid_share_threshold".into(), json!(-0.1));
        let out_m1 = run_m1(&m1_clean, &m1_ctx).unwrap();
        assert!(out_m1.leads.is_empty());
        assert_eq!(out_m1.cleared_count, 5);

        // M4: median_ratio_cutoff = 0.5 must NOT flag an 80-vs-100 discount
        let m4_discount = rec(json!({
            "buyer_name": "Clean Dept",
            "item_category": "Desk Lamp",
            "unit": "piece",
            "quantity": 10.0,
            "unit_price_inr": 80.0,
            "benchmark_unit_price_inr": 100.0
        }));
        let mut m4_ctx = Context::new();
        m4_ctx.insert("median_ratio_cutoff".into(), json!(0.5));
        let out_m4 = run_m4(&[m4_discount], &m4_ctx).unwrap();
        assert!(out_m4.leads.is_empty());
        assert_eq!(out_m4.cleared_count, 1);
    }

    #[test]
    fn eng51_m4_accepts_standard_ocds_classification_and_tie_breaks_deterministically() {
        // 1. Standard OCDS "tender/classification/description" recognized by has_explicit_m4_item_and_unit & m4_sku_key
        let ocds_boq = rec(json!({
            "buyer_name": "Public Works",
            "tender/classification/description": "Portland Cement",
            "unit": "bag",
            "quantity": 50.0,
            "unit_price_inr": 800.0,
            "benchmark_unit_price_inr": 350.0
        }));
        assert!(has_explicit_m4_item_and_unit(&ocds_boq));
        let out_ocds = run_m4(&[ocds_boq], &Context::new()).unwrap();
        assert_eq!(out_ocds.leads.len(), 1);
        assert!(out_ocds.leads[0].summary.contains("Portland Cement"));

        // 2. Same exposure/entity/title BOQ leads tie-break deterministically by source_locator/fiscal_year/jurisdiction
        let r_b = rec(json!({
            "tender_id": "SAME-TID",
            "buyer_name": "Public Works",
            "item_category": "Bitumen",
            "unit": "ton",
            "quantity": 10.0,
            "unit_price_inr": 200_000.0,
            "benchmark_unit_price_inr": 100_000.0,
            "jurisdiction": "Maharashtra",
            "fiscal_year": "FY 2024-25",
            "source_row_index": 20
        }));
        let r_a = rec(json!({
            "tender_id": "SAME-TID",
            "buyer_name": "Public Works",
            "item_category": "Bitumen",
            "unit": "ton",
            "quantity": 10.0,
            "unit_price_inr": 200_000.0,
            "benchmark_unit_price_inr": 100_000.0,
            "jurisdiction": "Assam",
            "fiscal_year": "FY 2024-25",
            "source_row_index": 10
        }));
        let mut ctx = Context::new();
        ctx.insert("max_leads".into(), json!(1));
        let out_ba = run_m4(&[r_b.clone(), r_a.clone()], &ctx).unwrap();
        let out_ab = run_m4(&[r_a, r_b], &ctx).unwrap();
        assert_eq!(out_ba.leads.len(), 1);
        assert_eq!(out_ab.leads.len(), 1);
        assert_eq!(out_ba.leads[0].source_locator, Some("row=10".to_string()));
        assert_eq!(out_ab.leads[0].source_locator, Some("row=10".to_string()));
    }

    #[test]
    fn rev_r07_run_m2_clears_cancelled_awards_with_or_without_tender_estimate() {
        // 1. All-cancelled awards[] without tender_estimate_inr (*val == 0.0) -> cleared, not unevaluable
        let cancelled_without_est: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "State PWD",
                    "item_category": "Road Works",
                    "awards": [{
                        "id": format!("C-{i}"),
                        "status": "cancelled",
                        "value": {"amount": 480_000.0, "currency": "INR"}
                    }],
                    "award_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();
        let out_no_est = run_m2(&cancelled_without_est, &Context::new()).unwrap();
        assert!(out_no_est.leads.is_empty());
        assert_eq!(out_no_est.cleared_count, 3);
        assert_eq!(out_no_est.unevaluable_count, 0);
        assert_eq!(out_no_est.monetary_audited_inr, 0.0);

        // 2. Identical all-cancelled awards[] WITH tender_estimate_inr > 0 -> identically cleared & 0 audited
        let cancelled_with_est: Vec<Record> = (0..3)
            .map(|i| {
                rec(json!({
                    "buyer_name": "State PWD",
                    "item_category": "Road Works",
                    "tender_estimate_inr": 480_000.0,
                    "awards": [{
                        "id": format!("C-{i}"),
                        "status": "cancelled",
                        "value": {"amount": 480_000.0, "currency": "INR"}
                    }],
                    "award_date": format!("2024-08-0{}", i + 1)
                }))
            })
            .collect();
        let out_with_est = run_m2(&cancelled_with_est, &Context::new()).unwrap();
        assert!(out_with_est.leads.is_empty());
        assert_eq!(out_with_est.cleared_count, 3);
        assert_eq!(out_with_est.unevaluable_count, 0);
        assert_eq!(out_with_est.monetary_audited_inr, 0.0);
    }

    #[test]
    fn ocds_zero_inr_mixed_currency_negative_awards_and_flat_award_value_inr_parity() {
        // 1. OCDS flattened zero-value active INR award (`value: 0.0, currency: "INR", value_inr: null`)
        //    must NOT be misclassified as NonInr; BOQ Check 4A still evaluates cleanly.
        let zero_inr_boq = rec(json!({
            "buyer_name": "State Health Dept",
            "item_category": "Surgical Gloves",
            "unit": "box",
            "quantity": 100.0,
            "unit_price_inr": 500.0,
            "benchmark_unit_price_inr": 100.0,
            "awards": [{
                "id": "AW-ZERO",
                "status": "active",
                "value": 0.0,
                "currency": "INR",
                "value_inr": null
            }]
        }));
        assert_eq!(
            active_awards_override_inr(&zero_inr_boq),
            ActiveAwardsOverride::ActiveNoAmount
        );
        assert!(!m4_record_is_non_inr(&zero_inr_boq));
        let out_zero = run_m4(&[zero_inr_boq], &Context::new()).unwrap();
        assert_eq!(out_zero.leads.len(), 1);
        assert_eq!(out_zero.unevaluable_count, 0);

        // Zero-value active INR award alongside a positive active INR award preserves the positive sum.
        let zero_plus_pos = rec(json!({
            "awards": [
                {"id": "A1", "status": "active", "value": 500_000.0, "currency": "INR", "value_inr": 500_000.0},
                {"id": "A2", "status": "active", "value": 0.0, "currency": "INR", "value_inr": null}
            ]
        }));
        assert_eq!(
            active_awards_override_inr(&zero_plus_pos),
            ActiveAwardsOverride::ActiveInrSum(500_000.0)
        );

        // 2. Mixed INR + USD active awards[] must quarantine as NonInrOnly (matching M3 ENG-13).
        let mixed_curr = rec(json!({
            "buyer_name": "Urban Dept",
            "tender_estimate_inr": 500_000.0,
            "awards": [
                {"id": "A1", "status": "active", "value": 900_000.0, "currency": "INR", "value_inr": 900_000.0},
                {"id": "A2", "status": "active", "value": 50_000.0, "currency": "USD", "value_inr": null}
            ]
        }));
        assert_eq!(
            active_awards_override_inr(&mixed_curr),
            ActiveAwardsOverride::NonInrOnly
        );
        assert!(m4_record_is_non_inr(&mixed_curr));
        let out_mixed = run_m4(&[mixed_curr], &Context::new()).unwrap();
        assert!(out_mixed.leads.is_empty());
        assert_eq!(out_mixed.unevaluable_count, 1);
        assert_eq!(out_mixed.monetary_audited_inr, 0.0);

        // 3. Negative active INR award must NOT silently fall into ActiveNoAmount / BOQ Check 4A.
        let neg_award_boq = rec(json!({
            "buyer_name": "State Health Dept",
            "item_category": "Surgical Gloves",
            "unit": "box",
            "quantity": 100.0,
            "unit_price_inr": 500.0,
            "benchmark_unit_price_inr": 100.0,
            "awards": [{
                "id": "AW-NEG",
                "status": "active",
                "value": -50_000.0,
                "currency": "INR",
                "value_inr": null
            }]
        }));
        assert_eq!(
            active_awards_override_inr(&neg_award_boq),
            ActiveAwardsOverride::ActiveNegative
        );
        assert_eq!(get_m4_award_val(&neg_award_boq, 500.0, 100.0), (0.0, false));
        let out_neg = run_m4(&[neg_award_boq], &Context::new()).unwrap();
        assert!(out_neg.leads.is_empty());
        assert_eq!(out_neg.unevaluable_count, 1);
        assert_eq!(out_neg.monetary_audited_inr, 0.0);

        // 4. Flat record with currency_assumed_inr: false, empty currency, and explicit award_value_inr
        //    is already INR and must NOT be treated as an unconverted non-INR raw column in M4.
        let flat_inr = rec(json!({
            "buyer_name": "State PWD",
            "currency_assumed_inr": false,
            "currency": "",
            "tender_estimate_inr": 500_000.0,
            "award_value_inr": 800_000.0
        }));
        assert!(!m4_record_is_non_inr(&flat_inr));
        let out_flat = run_m4(&[flat_inr], &Context::new()).unwrap();
        assert_eq!(out_flat.leads.len(), 1);
        assert_eq!(out_flat.unevaluable_count, 0);
    }
}
