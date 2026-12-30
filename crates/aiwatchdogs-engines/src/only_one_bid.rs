//! P7: Only One Bid — deterministic single-bidder & repeat-winner procurement audit engine.
//!
//! Reads checksummed Indian government procurement / OCDS records, locates the pinned target
//! tender and procuring-authority cohort, and evaluates:
//! - Single-bidder competition status (distinguishing `bids_received` vs `qualified_bid_count`,
//!   handling unjudged raw OCDS bidder lists, zero qualified bids -> `unevaluable`, and documented PAC/OEM exemptions).
//! - Multi-award & multi-supplier tenders (`awards`, `all_suppliers`, `total_award_value_inr`)
//!   counting each tender once in tender-level stats, plus same-shard multi-lot award aggregation.
//! - Non-INR currency exclusion (`currency`, `award_currency`, `estimate_currency`).
//! - Cross-shard exemption preservation (never letting default `"open"` erase secondary `"direct_exempt"`/`"proprietary"`).
//! - Strict blank/null `field_map` semantics (no fallthrough), safe citation URLs, and anti-double-counting exposure.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_connectors::ocds::{is_inactive_award_status, BidDetailCounts, SupplierAllocation};
use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::numbers::{to_float_opt_strict, to_int_opt};
use aiwatchdogs_core::safety::{
    sanitize_external_neutrality_text, scrub_pii, truncate_preserving_redaction_tokens,
};
use chrono::{Datelike, NaiveDate};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_reason, parse_portal_date as parse_date,
    parse_portal_datetime as parse_datetime, record_is_secondary,
    truncate_scrubbed_then_neutralize, validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

pub const ONLY_ONE_BID_PROJECT_SLUG: &str = "only-one-bid";
pub const ONLY_ONE_BID_METHODOLOGY: &str = "P7";

pub const DE_MINIMIS_VALUE_INR: f64 = 500_000.0;
pub const SHORT_WINDOW_DAYS: i64 = 14;
pub const CRITICAL_SHORT_WINDOW_DAYS: i64 = 7;
pub const AUTHORITY_MIN_EVALUABLE_TENDERS: usize = 5;
pub const AUTHORITY_HIGH_SB_RATE_PCT: f64 = 35.0;
pub const REPEAT_WINNER_MIN_WINS: usize = 3;
pub const REPEAT_WINNER_PERSISTENT_WINS: usize = 5;
pub const REPEAT_WINNER_SB_MIN_WINS: usize = 2;
pub const REPEAT_WINNER_SHARE_COUNT_PCT: f64 = 25.0;
pub const REPEAT_WINNER_SHARE_VALUE_PCT: f64 = 30.0;
pub const REPEAT_WINNER_STREAK_MIN: usize = 3;
pub const EXEMPT_OVERRIDE_MIN_WINS: usize = 5;
pub const EXEMPT_OVERRIDE_MIN_VALUE_INR: f64 = 5_000_000.0;
pub const EXEMPT_OVERRIDE_SHARE_PCT: f64 = 40.0;
pub const PROCESS_GAP_MIN_VALUE_INR: f64 = 2_500_000.0;
pub const PROCESS_GAP_14D_MIN_VALUE_INR: f64 = 5_000_000.0;

static FY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:FY)?(20\d{2})(?:-(\d{2}))?$").expect("valid static regex")
});
static FY_FULL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:FY)?(20\d{2})[-/](20\d{2})$").expect("valid static regex")
});
static FY_YEAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(20\d{2})").expect("valid static regex"));
static ENTITY_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:m\s*/\s*s\.\s*|m\s*/\s*s\s+|messrs\.\s*|messrs\s+|ms\.\s*|ms\s+|shri\.\s*|shri\s+|smt\.\s*|smt\s+|sri\.\s*|sri\s+|dr\.\s*|dr\s+|er\.\s*|er\s+)",
    )
    .expect("valid static regex")
});
static ENTITY_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:private\s+limited|pvt\.?\s*ltd\.?|p\.?\s*ltd\.?|public\s+limited|limited|ltd\.?|llp|l\.l\.p\.?|opc|one\s+person\s+company|incorporated|inc\.?|corp\.?|corporation|proprietorship|proprietary|co\.?)\b\.?$",
    )
    .expect("valid static regex")
});
static NON_ALNUM_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9\s]+").expect("valid static regex"));
static MULTI_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid static regex"));
static CTRL_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("valid static regex"));
static PAC_OEM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:pac\s+(?:certificate|procurement|tender|basis|clause|item|exemption|exempt|approval|approved|gfr|rule[\s-]*166|proprietary|oem)|(?:under|on|via|as|by)\s+pac\b|proprietary\s+article(?:\s+certificate)?|proprietary|oem|original\s+equipment\s+manufacturer|patented|sole\s+(?:source|authorized|authorised|manufacturer|distributor|dealer|oem)|gfr[\s-]*166|rule[\s-]*166)\b",
    )
    .expect("valid static regex")
});
static TITLE_PAC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:pac\s+(?:certificate|procurement|tender|basis|clause|item|exemption|exempt|approval|approved|gfr|rule[\s-]*166)|(?:under|on|via|as|by)\s+pac\b|proprietary\s+article(?:\s+certificate)?|sole\s+oem)\b",
    )
    .expect("valid static regex")
});
static PAC_NON_EXEMPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\bpoly\s+alumini?um\s+chloride\b|\bprobable\s+amount\s+of\s+contract\b|\bpublic\s+accounts?\s+committee\b|\bpac\s*(?:rs\.?|inr|₹|\d))",
    )
    .expect("valid static regex")
});
static DIRECT_METHOD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:direct|direct_exempt|nomination|single[\s_-]*tender|emergency|disaster|force[\s_-]*majeure|limited[\s_-]*exempt|psu[\s_-]*nomination)\b",
    )
    .expect("valid static regex")
});
static JUSTIFICATION_MARKER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:emergency|disaster|flood|cyclone|covid|pandemic|force\s+majeure|urgent|urgency|inter[\s-]*government|government\s+psu|cpsu|statutory\s+monopoly|pac\s+(?:certificate|procurement|tender|basis|exemption|approval|approved|gfr)|(?:under|on|via|by)\s+pac|proprietary|oem|sole\s+source|repeat\s+order|rate\s+contract|competent\s+authority|gfr[\s-]*\d+|rule[\s-]*166|rule[\s-]*194|waiver|exempt(?:ed|ion)?)\b",
    )
    .expect("valid static regex")
});
static NEGATED_JUSTIFICATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:no|without|not|nil|none|absent|lacking|missing|unrecorded|unavailable)\s+(?:valid\s+|recorded\s+|written\s+|prior\s+|competent\s+authority\s+|statutory\s+|pac\s+|oem\s+|specific\s+)?(?:justification|rationale|exemption|approval|waiver|certificate|reason|pac|grounds?)\b",
    )
    .expect("valid static regex")
});

const INR_CURRENCY_ALIASES: &[&str] = &[
    "INR",
    "RS",
    "RS.",
    "₹",
    "RUPEE",
    "RUPEES",
    "INDIAN RUPEE",
    "INDIAN RUPEES",
];

const BENIGN_EXPLANATIONS: &[&str] = &[
    "A valid Proprietary Article Certificate (PAC), Original Equipment Manufacturer (OEM) compatibility requirement, or patented spares/sole-authorized-dealer exemption under GFR 2017 Rule 166 or equivalent State procurement rules may exist on the physical procurement file even when omitted from tabular feeds.",
    "Specialized technical niches, remote or difficult geographical locations, or high-capital equipment markets can lawfully attract only one responsive bidder after full open advertisement.",
    "Repeat awards to the same supplier or contractor can lawfully reflect genuinely lowest-evaluated (L1) pricing across multi-bid competitive tenders, approved rate contracts, or phased maintenance renewals.",
    "Emergency, disaster-response, or retendered procurement following an earlier zero-bid tender may lawfully proceed with a single bid once the competent authority records rate reasonableness per CVC guidelines.",
];

fn default_field_fallbacks(logical_key: &str) -> &'static [&'static str] {
    match logical_key {
        "tender_id" => &[
            "tender_id",
            "tender/id",
            "Tender ID",
            "Tender Reference Number",
            "bid_reference_no",
            "contract_id",
            "award_id",
            "bid_no",
            "bid_number",
            "nit_no",
            "id",
        ],
        "ocid" => &["ocid", "release_id"],
        "title" => &[
            "tender_title",
            "tender/title",
            "Work Description",
            "Tender Title",
            "work_description",
            "description",
            "title",
            "item_description",
            "subject",
        ],
        "buyer" => &[
            "buyer_name",
            "buyer/name",
            "Organisation Chain",
            "Department",
            "procuring_entity",
            "tender/procuringEntity/name",
            "authority",
            "department",
            "organization",
            "organisation",
            "ministry",
            "entity_name",
        ],
        "winner" => &[
            "vendor_name",
            "supplier_name",
            "Name of the Bidder",
            "Bidder Name",
            "winner_name",
            "awardee",
            "contractor_name",
            "bidder_name",
            "awards/0/suppliers/0/name",
            "supplier",
            "vendor",
        ],
        // NEVER include GePNIC's "No of Bids Received" (envelope cover count 1/2)
        "bid_count" => &[
            "bid_count",
            "bids_received",
            "num_bids",
            "number_of_bids",
            "number_of_tenderers",
            "tender/numberOfTenderers",
            "total_bids",
            "bidder_count",
        ],
        "qualified_bid_count" => &[
            "qualified_bid_count",
            "technically_qualified_bids",
            "qualified_bidders",
            "number_of_qualified_tenderers",
            "tender/numberOfQualifiedTenderers",
            "tender/qualifiedTenderers",
            "valid_bids",
            "responsive_bids",
        ],
        "procurement_method" => &[
            "procurement_method",
            "tender/procurementMethod",
            "Tender Type",
            "tender_type",
            "bidding_type",
            "method",
        ],
        "procurement_method_details" => &[
            "procurement_method_details",
            "tender/procurementMethodDetails",
            "Tender Category",
            "tender_category",
            "method_details",
        ],
        "exemption_reason" => &[
            "exemption_reason",
            "procurement_method_rationale",
            "tender/procurementMethodRationale",
            "rationale",
            "justification",
            "remarks",
        ],
        "award_value_inr" => &[
            "award_value_inr",
            "award_amount_inr",
            "Awarded Value",
            "Contract Value",
            "awarded_value_inr",
            "contract_value_inr",
            "awards/0/value/amount",
            "award_value",
            "contract_value",
            "awarded_amount",
        ],
        "tender_estimate_inr" => &[
            "tender_estimate_inr",
            "tender_value_inr",
            "Tender Value in ₹",
            "Tender Value in Rs.",
            "Tender Value in INR",
            "Tender Value",
            "estimated_value_inr",
            "tender/value/amount",
            "estimated_cost",
            "estimate_inr",
        ],
        "publish_date" => &[
            "tender_published_date",
            "Published Date",
            "publish_date",
            "tender_start_date",
            "tender/datePublished",
            "tender/tenderPeriod/startDate",
            "nit_date",
        ],
        "close_date" => &[
            "tender_end_date",
            "Bid Submission End Date",
            "close_date",
            "bid_submission_end_date",
            "tender/tenderPeriod/endDate",
            "closing_date",
        ],
        "award_date" => &[
            "award_date",
            "AOC Date",
            "Contract Date :",
            "Contract Date:",
            "Contract Date",
            "contract_date",
            "aoc_date",
            "awards/0/date",
            "award/date",
            "awards/0/contractPeriod/startDate",
        ],
        "bid_window_days" => &[
            "bid_window_days",
            "tender/tenderPeriod/durationInDays",
            "window_days",
        ],
        "category" => &[
            "item_category",
            "Product Category",
            "Tender Category",
            "category",
            "product_category",
            "work_category",
            "tender/mainProcurementCategory",
            "tenderclassification/description",
            "tender/classification/description",
        ],
        "status" => &[
            "Status",
            "status",
            "Bid Status",
            "bid_status",
            "tender_status",
        ],
        "record_url" => &["record_url", "tender_url", "award_url", "source_url", "url"],
        "fiscal_year" => &["fiscal_year", "fy", "financial_year"],
        "jurisdiction" => &["jurisdiction", "state", "region"],
        _ => &[],
    }
}

#[derive(Clone)]
#[allow(dead_code)]
struct AwardEntry {
    id: String,
    value_inr: Option<f64>,
    currency: String,
    suppliers: Vec<String>,
}

#[derive(Clone)]
struct ExtractedRow {
    raw: Record,
    doc_role: String,
    row_index: i64,
    tender_id: String,
    ocid: String,
    dedup_key: String,
    title: String,
    buyer_name: String,
    normalized_buyer: String,
    winner_name: String,
    normalized_winner: String,
    bids_received: Option<i64>,
    qualified_bids: Option<i64>,
    effective_bids: Option<i64>,
    procurement_method: String,
    procurement_method_details: String,
    exemption_reason: String,
    award_value_inr: Option<f64>,
    tender_estimate_inr: Option<f64>,
    value_inr: Option<f64>,
    amount_type: String,
    publish_date: Option<NaiveDate>,
    close_date: Option<NaiveDate>,
    award_date: Option<NaiveDate>,
    bid_window_days: Option<i64>,
    category: String,
    fiscal_year: String,
    jurisdiction: String,
    record_url: String,
    secondary_sha256: String,
    all_suppliers: Vec<String>,
    normalized_suppliers: Vec<String>,
    supplier_values_inr: HashMap<String, f64>,
    consortium_split_assumed_equal: bool,
    inherent_consortium_split_assumed: bool,
    supplier_values_from_authoritative_shard: bool,
    cross_shard_supplier_values_inr: BTreeMap<String, f64>,
    cross_shard_lot_signatures: BTreeSet<(String, String, Option<i64>, String, String)>,
    awards: Vec<AwardEntry>,
    award_currency: String,
    estimate_currency: String,
    non_inr_excluded: bool,
    all_awards_inactive: bool,
    lot_id: String,
    award_value_shard: Option<String>,
    doc_roles: HashSet<String>,
    lot_signatures: BTreeSet<(String, String, Option<i64>, String, String)>,
}

fn doc_role_is_secondary(role: &str) -> bool {
    role.trim().eq_ignore_ascii_case("secondary")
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

fn pct_crosses_cutoff(raw: f64, rounded: f64, cutoffs: &[(f64, bool)]) -> bool {
    cutoffs.iter().any(|&(cutoff, strict_gt)| {
        if strict_gt {
            (raw > cutoff) != (rounded > cutoff)
        } else {
            (raw >= cutoff) != (rounded >= cutoff)
        }
    })
}

fn round_pct_for_metric(raw: f64, cutoffs: &[(f64, bool)]) -> f64 {
    let r2 = round_dp(raw, 2);
    if pct_crosses_cutoff(raw, r2, cutoffs) {
        round_dp(raw, 4)
    } else {
        r2
    }
}

fn format_pct_for_display(raw: f64, cutoffs: &[(f64, bool)]) -> String {
    let r1 = round_dp(raw, 1);
    if pct_crosses_cutoff(raw, r1, cutoffs) {
        format!("{raw:.4}")
    } else {
        format!("{r1:.1}")
    }
}

fn format_commas_0(val: f64) -> String {
    let v = if val.is_finite() { val.round() } else { 0.0 };
    let abs_v = v.abs();
    let s = if abs_v >= 1e38 {
        format!("{abs_v:.0}")
    } else {
        (abs_v as u128).to_string()
    };
    insert_thousands_commas(&s)
}

fn format_commas_2(val: f64) -> String {
    let v = if val.is_finite() { val } else { 0.0 };
    let formatted = format!("{:.2}", v.abs());
    let (int_part, frac_part) = formatted.split_once('.').unwrap_or((&formatted, "00"));
    format!("{}.{frac_part}", insert_thousands_commas(int_part))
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

fn val_to_str(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => if *b { "True" } else { "False" }.to_string(),
        Some(other) => other.to_string(),
    }
}

fn clean_raw_id(val: Option<&Value>, max_len: usize) -> String {
    let raw = val_to_str(val);
    if raw.is_empty() {
        return String::new();
    }
    let no_ctrl = CTRL_CHARS_RE.replace_all(&raw, " ");
    let compact = MULTI_SPACE_RE.replace_all(&no_ctrl, " ").trim().to_string();
    if max_len > 0 && compact.chars().count() > max_len {
        truncate_preserving_redaction_tokens(&compact, max_len)
            .trim_end()
            .to_string()
    } else {
        compact
    }
}

fn clean_text(val: Option<&Value>, max_len: usize) -> String {
    let raw = val_to_str(val);
    if raw.is_empty() {
        return String::new();
    }
    clean_str(&raw, max_len)
}

fn clean_str(raw: &str, max_len: usize) -> String {
    let no_ctrl = CTRL_CHARS_RE.replace_all(raw, " ");
    let compact = MULTI_SPACE_RE.replace_all(&no_ctrl, " ").trim().to_string();
    if compact.is_empty() {
        return String::new();
    }
    let scrubbed = scrub_pii(&compact);
    if max_len > 0 && scrubbed.chars().count() > max_len {
        truncate_preserving_redaction_tokens(&scrubbed, max_len)
            .trim_end()
            .to_string()
    } else {
        scrubbed
    }
}

fn neutralize_external_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let scrubbed = scrub_pii(text);
    let no_ctrl = CTRL_CHARS_RE.replace_all(&scrubbed, " ");
    let sanitized = sanitize_external_neutrality_text(&no_ctrl);
    MULTI_SPACE_RE
        .replace_all(&sanitized, " ")
        .trim()
        .to_string()
}

pub fn normalize_entity_name(name: &str) -> String {
    let raw = clean_str(name, 240).to_lowercase();
    if raw.is_empty()
        || matches!(
            raw.as_str(),
            "na" | "n/a"
                | "none"
                | "null"
                | "--"
                | "-"
                | "unspecified"
                | "unknown"
                | "unspecified vendor"
        )
    {
        return String::new();
    }
    let s = raw.replace('&', " and ");
    let prefix_stripped = ENTITY_PREFIX_RE.replace(&s, "").trim().to_string();
    let s = if prefix_stripped.chars().any(|c| c.is_ascii_alphanumeric()) {
        prefix_stripped
    } else {
        s
    };
    let s = NON_ALNUM_SPACE_RE.replace_all(&s, " ").into_owned();
    let mut s = MULTI_SPACE_RE.replace_all(&s, " ").trim().to_string();
    for _ in 0..3 {
        let updated = ENTITY_SUFFIX_RE.replace(&s, "").trim().to_string();
        if updated == s
            || updated.is_empty()
            || !updated.chars().any(|c| c.is_ascii_alphanumeric())
            || matches!(updated.as_str(), "and" | "the" | "of")
        {
            break;
        }
        s = updated;
    }
    MULTI_SPACE_RE.replace_all(&s, " ").trim().to_string()
}

fn parse_int_strict(val: Option<&Value>) -> Option<i64> {
    to_int_opt(val).filter(|&i| i >= 0)
}

fn parse_nonneg_float_opt(val: Option<&Value>) -> Option<f64> {
    to_float_opt_strict(val).filter(|&x| x >= 0.0)
}

fn parse_float_opt(val: Option<&Value>) -> Option<f64> {
    parse_nonneg_float_opt(val).filter(|&x| x > 0.0)
}

fn normalize_fy(raw_fy: Option<&Value>, fallback_date: Option<NaiveDate>) -> String {
    let text = val_to_str(raw_fy).trim().to_string();
    if !text.is_empty() {
        let compact = text.replace(' ', "");
        if let Some(caps) = FY_RE.captures(&compact) {
            if let Ok(y1) = caps.get(1).map(|m| m.as_str()).unwrap_or("").parse::<i32>() {
                let y2 = caps
                    .get(2)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_else(|| format!("{:02}", (y1 + 1).rem_euclid(100)));
                return format!("FY{y1}-{y2}");
            }
        }
        if let Some(caps) = FY_FULL_RE.captures(&compact) {
            if let (Ok(y1), Ok(y2_full)) = (
                caps.get(1).map(|m| m.as_str()).unwrap_or("").parse::<i32>(),
                caps.get(2).map(|m| m.as_str()).unwrap_or("").parse::<i32>(),
            ) {
                return format!("FY{y1}-{:02}", y2_full.rem_euclid(100));
            }
        }
    }
    if let Some(dt) = fallback_date {
        let fy_start = if dt.month() >= 4 {
            dt.year()
        } else {
            dt.year() - 1
        };
        return format!("FY{fy_start}-{:02}", (fy_start + 1).rem_euclid(100));
    }
    "Unspecified".to_string()
}

fn fy_sort_key(fy: &str) -> (i32, String) {
    let yr = FY_YEAR_RE
        .captures(fy)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<i32>().ok())
        .unwrap_or(9999);
    (yr, fy.to_string())
}

fn lookup_path<'a>(rec: &'a Record, key: &str) -> Option<&'a Value> {
    if key.is_empty() {
        return None;
    }
    if let Some(v) = rec.get(key) {
        return Some(v);
    }
    if key.contains('.') {
        let mut parts = key.split('.');
        let first = parts.next()?;
        let mut cur = rec.get(first)?;
        for part in parts {
            match cur {
                Value::Object(obj) => cur = obj.get(part)?,
                Value::Array(arr) => {
                    let idx = part.parse::<usize>().ok()?;
                    cur = arr.get(idx)?;
                }
                _ => return None,
            }
        }
        return Some(cur);
    }
    None
}

fn is_non_blank_value(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        _ => true,
    }
}

fn first_non_blank_key<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .find_map(|k| map.get(*k).filter(|v| is_non_blank_value(Some(v))))
}

fn first_non_blank_path<'a>(rec: &'a Record, paths: &[&str]) -> Option<&'a Value> {
    paths
        .iter()
        .find_map(|p| lookup_path(rec, p).filter(|v| is_non_blank_value(Some(v))))
}

fn get_field<'a>(
    rec: &'a Record,
    logical_key: &str,
    field_map: &HashMap<String, Option<String>>,
) -> Option<&'a Value> {
    if let Some(mapped_opt) = field_map.get(logical_key) {
        let mapped = mapped_opt.as_deref()?;
        if mapped.trim().is_empty() {
            return None;
        }
        let val = lookup_path(rec, mapped);
        return if is_non_blank_value(val) { val } else { None };
    }
    for &candidate in default_field_fallbacks(logical_key) {
        let val = lookup_path(rec, candidate);
        if is_non_blank_value(val) {
            return val;
        }
    }
    None
}

fn normalize_currency(val: Option<&Value>) -> String {
    let Some(v) = val else {
        return String::new();
    };
    if matches!(v, Value::Null | Value::Bool(_)) {
        return String::new();
    }
    let s = clean_text(Some(v), 32).to_uppercase();
    if s.is_empty() || matches!(s.as_str(), "NA" | "N/A" | "NONE" | "NULL" | "--" | "-") {
        return String::new();
    }
    if INR_CURRENCY_ALIASES.contains(&s.as_str()) {
        return "INR".to_string();
    }
    s
}

fn is_non_inr_currency(curr: &str) -> bool {
    !curr.is_empty() && curr != "INR"
}

fn safe_citation_url(val: Option<&Value>) -> String {
    validate_safe_citation_url(&val_to_str(val)).unwrap_or_default()
}

fn safe_citation_str(raw: &str) -> String {
    validate_safe_citation_url(raw).unwrap_or_default()
}

fn inspect_raw_bids_qualification(rec: &Record, bids_received: Option<i64>) -> (Option<i64>, bool) {
    let details: Option<&Vec<Value>> = match rec.get("bids") {
        Some(Value::Object(obj)) => obj.get("details").and_then(Value::as_array),
        Some(Value::Array(arr)) => Some(arr),
        _ => rec.get("bidders").and_then(Value::as_array),
    };
    let Some(items) = details else {
        return (None, false);
    };
    if items.is_empty() {
        return (None, false);
    }
    let observed = BidDetailCounts::inspect(items, bids_received);
    (observed.qualified, observed.qualified.is_none())
}

fn inconsistent_bid_counts(received: Option<i64>, qualified: Option<i64>) -> bool {
    matches!((received,qualified),(Some(r),Some(q)) if q>r)
}

fn effective_bid_count(received: Option<i64>, qualified: Option<i64>) -> Option<i64> {
    if inconsistent_bid_counts(received, qualified) {
        None
    } else {
        qualified.or(received)
    }
}

struct ExtractedAwards {
    awards: Vec<AwardEntry>,
    supplier_names: Vec<String>,
    supplier_values_inr: HashMap<String, f64>,
    resolved_award_inr: Option<f64>,
    non_inr_seen: bool,
    awards_filtered: bool,
    all_awards_inactive: bool,
    consortium_split_assumed_equal: bool,
}

#[cfg(test)]
fn parse_supplier_explicit_amt_and_share(s_obj: &Map<String, Value>) -> (Option<f64>, Option<f64>) {
    let allocation = SupplierAllocation::from_supplier(s_obj, "");
    (allocation.amount_inr, allocation.share)
}

fn extract_award_entries_and_suppliers(
    rec: &Record,
    fallback_winner: &str,
    fallback_award_val: Option<f64>,
    fallback_award_currency: &str,
    row_index: i64,
    lot_id: &str,
) -> ExtractedAwards {
    let mut awards_out: Vec<AwardEntry> = Vec::new();
    let mut supplier_names: Vec<String> = Vec::new();
    let mut seen_norm_suppliers: HashSet<String> = HashSet::new();
    let mut supplier_values_inr: HashMap<String, f64> = HashMap::new();
    let mut non_inr_seen = is_non_inr_currency(fallback_award_currency);
    let mut consortium_split_assumed_equal = false;

    let mut add_supplier = |name: &str| -> String {
        let clean = clean_str(name, 200);
        let norm = normalize_entity_name(&clean);
        if !norm.is_empty() && seen_norm_suppliers.insert(norm.clone()) {
            supplier_names.push(clean);
        }
        norm
    };

    let mut inr_award_sum = 0.0_f64;
    // Check the reported total for overflow before capping individual allocations.
    let mut reported_supplier_total = 0.0_f64;
    let mut has_inr_award_val = false;
    let mut saw_raw_awards = 0usize;
    let mut excluded_inactive_awards = 0usize;
    if let Some(Value::Array(raw_awards)) = rec.get("awards") {
        for (idx_0, awd_val) in raw_awards.iter().enumerate() {
            let Some(awd) = awd_val.as_object() else {
                continue;
            };
            saw_raw_awards += 1;
            let awd_status = clean_text(first_non_blank_key(awd, &["status", "award_status"]), 80);
            if is_inactive_award_status(&awd_status) {
                excluded_inactive_awards += 1;
                continue;
            }
            let a_idx = idx_0 + 1;
            let default_aid = if !lot_id.is_empty() {
                format!("{lot_id}:a{a_idx}")
            } else {
                format!("row:{row_index}:a{a_idx}")
            };
            let awd_id = {
                let s = clean_raw_id(awd.get("id"), 120);
                if s.is_empty() {
                    default_aid
                } else {
                    s
                }
            };

            let (awd_amt, awd_curr, unverified_curr_null_inr) = match awd.get("value") {
                Some(Value::Object(vobj)) => {
                    let amt = parse_float_opt(vobj.get("amount"));
                    let curr = normalize_currency(
                        vobj.get("currency")
                            .filter(|v| is_non_blank_value(Some(v)))
                            .or_else(|| {
                                awd.get("currency").filter(|v| is_non_blank_value(Some(v)))
                            }),
                    );
                    let curr = if curr.is_empty() {
                        fallback_award_currency.to_string()
                    } else {
                        curr
                    };
                    (amt, curr, false)
                }
                val_other => {
                    let curr = normalize_currency(awd.get("currency"));
                    let curr = if curr.is_empty() {
                        fallback_award_currency.to_string()
                    } else {
                        curr
                    };
                    if awd.contains_key("value_inr") && curr.is_empty() {
                        let explicit_inr = parse_float_opt(awd.get("value_inr"));
                        let raw_val_present = parse_float_opt(val_other).is_some()
                            || parse_float_opt(awd.get("amount")).is_some();
                        (
                            explicit_inr,
                            curr,
                            explicit_inr.is_none() && raw_val_present,
                        )
                    } else {
                        let amt = parse_float_opt(first_non_blank_key(
                            awd,
                            &["value", "value_inr", "amount_inr", "amount"],
                        ));
                        (amt, curr, false)
                    }
                }
            };

            let awd_inr: Option<f64> = if is_non_inr_currency(&awd_curr) {
                non_inr_seen = true;
                let explicit_inr =
                    parse_float_opt(first_non_blank_key(awd, &["value_inr", "amount_inr"]));
                let explicit_curr = normalize_currency(awd.get("value_inr_currency"));
                if explicit_inr.is_some() && !is_non_inr_currency(&explicit_curr) {
                    explicit_inr
                } else {
                    None
                }
            } else if unverified_curr_null_inr {
                non_inr_seen = true;
                None
            } else {
                awd_amt
            };

            let mut awd_supplier_names: Vec<String> = Vec::new();
            let mut awd_supplier_norms: Vec<String> = Vec::new();
            let mut awd_supplier_meta = Vec::new();
            let mut has_percentages = false;
            if let Some(Value::Array(sup_list)) = awd.get("suppliers") {
                for s_item in sup_list {
                    let (s_name, s_amt, s_share) = match s_item {
                        Value::Object(sobj) => {
                            let allocation = SupplierAllocation::from_supplier(sobj, &awd_curr);
                            has_percentages |= allocation.percentage;
                            (
                                val_to_str(sobj.get("name")),
                                allocation.amount_inr,
                                allocation.share,
                            )
                        }
                        other => (val_to_str(Some(other)), None, None),
                    };
                    let snorm = add_supplier(&s_name);
                    if !snorm.is_empty() {
                        if let Some(pos) = awd_supplier_norms
                            .iter()
                            .position(|existing| existing == &snorm)
                        {
                            let (_, ref mut existing_amt, ref mut existing_share) =
                                awd_supplier_meta[pos];
                            *existing_amt = match (*existing_amt, s_amt) {
                                (Some(a), Some(b)) => Some(a + b),
                                (Some(a), None) | (None, Some(a)) => Some(a),
                                (None, None) => None,
                            };
                            *existing_share = match (*existing_share, s_share) {
                                (Some(a), Some(b)) => Some(a + b),
                                (Some(a), None) | (None, Some(a)) => Some(a),
                                (None, None) => None,
                            };
                        } else {
                            awd_supplier_names.push(clean_str(&s_name, 200));
                            awd_supplier_norms.push(snorm.clone());
                            awd_supplier_meta.push((snorm, s_amt, s_share));
                        }
                    }
                }
            } else if let Some(s_name) =
                first_non_blank_key(awd, &["supplier_name", "vendor_name"]).and_then(Value::as_str)
            {
                let snorm = add_supplier(s_name);
                if !snorm.is_empty() {
                    awd_supplier_names.push(clean_str(s_name, 200));
                    awd_supplier_norms.push(snorm.clone());
                    awd_supplier_meta.push((snorm, None, None));
                }
            }

            if let Some(ai) = awd_inr {
                if ai > 0.0 {
                    inr_award_sum += ai;
                    has_inr_award_val = true;
                    let sum_amts: f64 = awd_supplier_meta.iter().filter_map(|(_, a, _)| *a).sum();
                    reported_supplier_total += sum_amts;
                    if awd_supplier_meta.len() == 1 {
                        let (ref snorm, explicit_amt, _) = awd_supplier_meta[0];
                        // Only honor an explicit sole-supplier amount when it reconciles
                        // to the award value within a paisa; never let amount_inr: 0 or a
                        // partial supplier amount wipe sole-supplier award attribution.
                        let attributed = match explicit_amt {
                            Some(sa) if sa > 0.0 && (sa - ai).abs() <= 0.01 => sa,
                            _ => ai,
                        };
                        *supplier_values_inr.entry(snorm.clone()).or_insert(0.0) += attributed;
                    } else if awd_supplier_meta.len() > 1 {
                        let all_amts = awd_supplier_meta.iter().all(|(_, a, _)| a.is_some());
                        let all_shares = awd_supplier_meta.iter().all(|(_, _, sh)| sh.is_some());
                        let sum_shares: f64 =
                            awd_supplier_meta.iter().filter_map(|(_, _, sh)| *sh).sum();
                        let shares_valid = all_shares
                            && ((!has_percentages && (sum_shares - 1.0).abs() <= 0.05)
                                || (sum_shares - 100.0).abs() <= 1.0);
                        // A complete split must reconcile to this award, within a paisa.
                        if all_amts && sum_amts > 0.0 && (sum_amts - ai).abs() <= 0.01 {
                            for (snorm, amt_opt, _) in &awd_supplier_meta {
                                if let Some(sa) = amt_opt {
                                    *supplier_values_inr.entry(snorm.clone()).or_insert(0.0) += *sa;
                                }
                            }
                        } else if shares_valid && sum_shares > 0.0 {
                            for (snorm, _, sh_opt) in &awd_supplier_meta {
                                if let Some(sh) = sh_opt {
                                    *supplier_values_inr.entry(snorm.clone()).or_insert(0.0) +=
                                        ai * (*sh / sum_shares);
                                }
                            }
                        } else {
                            consortium_split_assumed_equal = true;
                            let per_sup = ai / (awd_supplier_norms.len() as f64);
                            for snorm in &awd_supplier_norms {
                                *supplier_values_inr.entry(snorm.clone()).or_insert(0.0) += per_sup;
                            }
                        }
                    }
                }
            }

            awards_out.push(AwardEntry {
                id: awd_id,
                value_inr: awd_inr,
                currency: if awd_curr.is_empty() {
                    "INR".to_string()
                } else {
                    awd_curr
                },
                suppliers: awd_supplier_names,
            });
        }
    }

    let row_award_status = clean_text(
        first_non_blank_path(
            rec,
            &[
                "award_status",
                "awards/0/status",
                "award/status",
                "Award Status",
                "status",
                "Status",
                "tender_status",
                "tender/status",
                "tender.status",
            ],
        ),
        80,
    );
    let has_any_rec_suppliers = ["all_suppliers", "suppliers"].iter().any(|k| {
        rec.get(*k)
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
    });
    let explicit_all_inactive =
        rec.get("all_awards_inactive") == Some(&Value::Bool(true)) && awards_out.is_empty();
    let has_award_false_unfilled = rec.get("has_award") == Some(&Value::Bool(false))
        && awards_out.is_empty()
        && fallback_winner.is_empty()
        && fallback_award_val.is_none()
        && !has_any_rec_suppliers;
    let row_marked_inactive = saw_raw_awards == 0 && is_inactive_award_status(&row_award_status);
    let awards_filtered = excluded_inactive_awards > 0
        || row_marked_inactive
        || explicit_all_inactive
        || has_award_false_unfilled;
    let all_awards_inactive = (saw_raw_awards > 0 && awards_out.is_empty())
        || (row_marked_inactive && awards_out.is_empty())
        || explicit_all_inactive
        || has_award_false_unfilled;

    let mut top_level_suppliers: Vec<String> = Vec::new();
    let mut seen_top_level: HashSet<String> = HashSet::new();
    if !awards_filtered {
        for sup_list_key in ["all_suppliers", "suppliers"] {
            if let Some(Value::Array(raw_slist)) = rec.get(sup_list_key) {
                for s_item in raw_slist {
                    let s_name = match s_item {
                        Value::Object(sobj) => val_to_str(sobj.get("name")),
                        other => val_to_str(Some(other)),
                    };
                    let norm = add_supplier(&s_name);
                    if !norm.is_empty() && seen_top_level.insert(norm) {
                        top_level_suppliers.push(clean_str(&s_name, 200));
                    }
                }
            }
        }

        if !fallback_winner.is_empty() {
            let norm = add_supplier(fallback_winner);
            if !norm.is_empty() && seen_top_level.insert(norm) {
                top_level_suppliers.push(clean_str(fallback_winner, 200));
            }
        }
    }

    let explicit_total_inr = parse_float_opt(rec.get("total_award_value_inr"));
    let resolved_award_inr: Option<f64> = if has_inr_award_val {
        if inr_award_sum.is_finite() && reported_supplier_total.is_finite() {
            Some(round_dp(inr_award_sum, 2))
        } else {
            Some(f64::INFINITY)
        }
    } else if awards_filtered {
        None
    } else if explicit_total_inr.is_some() && !non_inr_seen {
        explicit_total_inr
    } else if fallback_award_val.is_some() && !non_inr_seen {
        fallback_award_val
    } else {
        None
    };

    if awards_out.is_empty()
        && !awards_filtered
        && (!supplier_names.is_empty() || resolved_award_inr.is_some())
    {
        awards_out.push(AwardEntry {
            id: if !lot_id.is_empty() {
                lot_id.to_string()
            } else {
                format!("row:{row_index}")
            },
            value_inr: resolved_award_inr,
            currency: if fallback_award_currency.is_empty() {
                "INR".to_string()
            } else {
                fallback_award_currency.to_string()
            },
            suppliers: supplier_names.clone(),
        });
    }

    if let Some(ra) = resolved_award_inr {
        if ra > 0.0 && supplier_values_inr.is_empty() {
            let backfill_suppliers: Vec<String> = if !has_inr_award_val {
                let mut out = Vec::new();
                let mut seen = HashSet::new();
                for a in &awards_out {
                    if !is_non_inr_currency(&a.currency)
                        && (saw_raw_awards == 0 || a.value_inr.is_none())
                    {
                        for s in &a.suppliers {
                            let sn = normalize_entity_name(s);
                            if !sn.is_empty() && seen.insert(sn) {
                                out.push(s.clone());
                            }
                        }
                    }
                }
                if out.is_empty() && saw_raw_awards == 0 {
                    supplier_names.clone()
                } else {
                    out
                }
            } else if awards_out.len() == 1 && awards_out[0].suppliers.is_empty() {
                top_level_suppliers
            } else {
                Vec::new()
            };
            if !backfill_suppliers.is_empty() {
                if backfill_suppliers.len() > 1 {
                    consortium_split_assumed_equal = true;
                }
                let per_sup = ra / (backfill_suppliers.len() as f64);
                for s_name in &backfill_suppliers {
                    let snorm = normalize_entity_name(s_name);
                    if !snorm.is_empty() {
                        *supplier_values_inr.entry(snorm).or_insert(0.0) += per_sup;
                    }
                }
            }
        }
    }

    ExtractedAwards {
        awards: awards_out,
        supplier_names,
        supplier_values_inr,
        resolved_award_inr,
        non_inr_seen,
        awards_filtered,
        all_awards_inactive,
        consortium_split_assumed_equal,
    }
}

fn extract_row(
    rec: &Record,
    idx: i64,
    field_map: &HashMap<String, Option<String>>,
    default_jurisdiction: &str,
    default_fy: &str,
    suppress_bid_counts: bool,
) -> ExtractedRow {
    let doc_role = if record_is_secondary(rec) {
        "secondary".to_string()
    } else {
        let s = val_to_str(rec.get("document")).trim().to_ascii_lowercase();
        if s.is_empty() {
            "primary".to_string()
        } else {
            s
        }
    };
    let row_index = parse_int_strict(rec.get("source_row_index"))
        .filter(|&v| v > 0)
        .unwrap_or(idx);
    let ocid = clean_raw_id(get_field(rec, "ocid", field_map), 120);
    let tender_id = {
        let t = clean_raw_id(get_field(rec, "tender_id", field_map), 120);
        if t.is_empty() {
            ocid.clone()
        } else {
            t
        }
    };
    let title = clean_text(get_field(rec, "title", field_map), 240);
    let buyer_name = clean_text(get_field(rec, "buyer", field_map), 200);
    let mut winner_name = clean_text(get_field(rec, "winner", field_map), 200);
    let lot_id = {
        let mut l = String::new();
        for k in [
            "lot_id",
            "award_id",
            "Lot ID",
            "Award ID",
            "lot_number",
            "contract_id",
        ] {
            let s = clean_raw_id(rec.get(k), 120);
            if !s.is_empty() {
                l = s;
                break;
            }
        }
        l
    };

    let (bids_received, qualified_bids, effective_bids) = if suppress_bid_counts {
        (None, None, None)
    } else {
        let br = parse_int_strict(get_field(rec, "bid_count", field_map));
        let mut qb = parse_int_strict(get_field(rec, "qualified_bid_count", field_map));
        let explicit_qb_unknown = rec.get("qualified_bid_count_unknown")
            == Some(&Value::Bool(true))
            || rec.get("bidder_status_incomplete") == Some(&Value::Bool(true));
        if explicit_qb_unknown && !inconsistent_bid_counts(br, qb) {
            // Explicit incomplete/unknown qualification status overrides even a
            // placeholder qualified_bid_count == 0 so multi-bidder records do not
            // emit false zero-bidder or single-bidder outcomes.
            qb = None;
        } else if qb != Some(0) && !inconsistent_bid_counts(br, qb) {
            // A disabled or explicitly mapped column must never fall through to
            // status inference. A recorded zero without an explicit unknown/incomplete
            // flag remains meaningful even on partial lists.
            let (derived_q, has_unjudged_bidder) = inspect_raw_bids_qualification(rec, br);
            if has_unjudged_bidder {
                qb = None;
            } else if qb.is_none() && !field_map.contains_key("qualified_bid_count") {
                qb = derived_q;
            }
        }
        let eff = effective_bid_count(br, qb);
        (br, qb, eff)
    };

    // Keep "" when unrecorded so secondary shard's "direct_exempt"/"proprietary" is preserved!
    let proc_method = clean_text(get_field(rec, "procurement_method", field_map), 80);
    let proc_details = clean_text(get_field(rec, "procurement_method_details", field_map), 160);
    let exemption_reason = clean_text(get_field(rec, "exemption_reason", field_map), 240);

    let row_currency = normalize_currency(rec.get("currency"));
    let first_currency = |paths: &[&str]| -> String {
        paths
            .iter()
            .map(|p| normalize_currency(lookup_path(rec, p)))
            .find(|c| !c.is_empty())
            .unwrap_or_default()
    };
    let award_currency = {
        let c = first_currency(&[
            "award_currency",
            "awards/0/value/currency",
            "awards.0.value.currency",
        ]);
        if c.is_empty() {
            row_currency.clone()
        } else {
            c
        }
    };
    let estimate_currency = {
        let c = first_currency(&[
            "estimate_currency",
            "tender/value/currency",
            "tender.value.currency",
        ]);
        if c.is_empty() {
            row_currency
        } else {
            c
        }
    };

    let raw_award_val = parse_float_opt(get_field(rec, "award_value_inr", field_map));
    let raw_est_val = parse_float_opt(get_field(rec, "tender_estimate_inr", field_map));

    let est_non_inr = is_non_inr_currency(&estimate_currency);
    let est_val = if est_non_inr { None } else { raw_est_val };

    let ExtractedAwards {
        awards: awards_list,
        supplier_names: all_suppliers,
        supplier_values_inr,
        resolved_award_inr: award_val,
        non_inr_seen: award_non_inr,
        awards_filtered,
        all_awards_inactive,
        consortium_split_assumed_equal,
    } = extract_award_entries_and_suppliers(
        rec,
        &winner_name,
        raw_award_val,
        &award_currency,
        row_index,
        &lot_id,
    );
    let non_inr_excluded = (award_non_inr && raw_award_val.is_some())
        || (est_non_inr && raw_est_val.is_some())
        || (award_non_inr && award_val.is_none());

    if awards_filtered {
        winner_name = all_suppliers.first().cloned().unwrap_or_default();
    } else if winner_name.is_empty() {
        if let Some(first_sup) = all_suppliers.first() {
            winner_name = first_sup.clone();
        }
    }

    let (value_inr, amount_type) = if all_awards_inactive {
        (None, "unrecorded".to_string())
    } else if let Some(av) = award_val {
        (Some(av), "award_value".to_string())
    } else if let Some(ev) = est_val {
        (Some(ev), "tender_estimate".to_string())
    } else {
        (None, "unrecorded".to_string())
    };

    let pub_dtm = parse_datetime(get_field(rec, "publish_date", field_map));
    let close_dtm = parse_datetime(get_field(rec, "close_date", field_map));
    let pub_dt = pub_dtm.map(|dt| dt.date());
    let close_dt = close_dtm.map(|dt| dt.date());
    let award_dt = parse_date(get_field(rec, "award_date", field_map));

    let (explicit_window, duration_fallback) = if field_map.contains_key("bid_window_days") {
        (
            parse_int_strict(get_field(rec, "bid_window_days", field_map)).filter(|&d| d >= 0),
            None,
        )
    } else {
        (
            parse_int_strict(first_non_blank_path(
                rec,
                &["bid_window_days", "window_days"],
            ))
            .filter(|&d| d >= 0),
            parse_int_strict(first_non_blank_path(
                rec,
                &["tender/tenderPeriod/durationInDays"],
            ))
            .filter(|&d| d >= 0),
        )
    };
    let bid_window_days = if let (Some(p), Some(c)) = (pub_dtm, close_dtm) {
        if c < p {
            None
        } else {
            explicit_window.or_else(|| Some((c - p).num_days()))
        }
    } else {
        explicit_window.or(duration_fallback)
    };

    let category = {
        let c = clean_text(get_field(rec, "category", field_map), 120);
        if c.is_empty() {
            "Public Procurement".to_string()
        } else {
            c
        }
    };
    let mut fy = normalize_fy(
        get_field(rec, "fiscal_year", field_map),
        award_dt.or(pub_dt).or(close_dt),
    );
    if fy == "Unspecified" && !default_fy.is_empty() {
        fy = normalize_fy(Some(&Value::String(default_fy.to_string())), None);
    }
    let jurisdiction = {
        let j = clean_text(get_field(rec, "jurisdiction", field_map), 120);
        if j.is_empty() {
            default_jurisdiction.to_string()
        } else {
            j
        }
    };
    let record_url = safe_citation_str(&clean_raw_id(get_field(rec, "record_url", field_map), 500));
    let sec_sha = if doc_role.eq_ignore_ascii_case("secondary") {
        clean_raw_id(
            first_non_blank_key(rec, &["secondary_sha256", "observed_sha256", "sha256"]),
            64,
        )
    } else {
        clean_raw_id(rec.get("secondary_sha256"), 64)
    };

    let dedup_key = if !ocid.is_empty() {
        format!("ocid:{}", ocid.to_lowercase())
    } else if !tender_id.is_empty() {
        format!("tid:{}", tender_id.to_lowercase())
    } else {
        format!("row:{doc_role}:{row_index}:{idx}")
    };

    let norm_winner = normalize_entity_name(&winner_name);
    let mut normalized_suppliers: Vec<String> = Vec::new();
    let mut seen_ns: HashSet<String> = HashSet::new();
    if !norm_winner.is_empty() && seen_ns.insert(norm_winner.clone()) {
        normalized_suppliers.push(norm_winner.clone());
    }
    for s in &all_suppliers {
        let ns = normalize_entity_name(s);
        if !ns.is_empty() && seen_ns.insert(ns.clone()) {
            normalized_suppliers.push(ns);
        }
    }

    let lot_sig = (
        lot_id.to_lowercase(),
        norm_winner.clone(),
        award_val.map(|v| (v * 100.0).round() as i64),
        title.to_lowercase(),
        award_dt
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_default(),
    );
    let mut doc_roles = HashSet::new();
    doc_roles.insert(doc_role.clone());
    let mut lot_signatures = BTreeSet::new();
    lot_signatures.insert(lot_sig);

    let norm_buyer = normalize_entity_name(&buyer_name);
    let award_value_shard = award_val.map(|_| doc_role.clone());

    ExtractedRow {
        raw: rec.clone(),
        doc_role,
        row_index,
        tender_id,
        ocid,
        dedup_key,
        title,
        buyer_name,
        normalized_buyer: norm_buyer,
        winner_name,
        normalized_winner: norm_winner,
        bids_received,
        qualified_bids,
        effective_bids,
        procurement_method: proc_method,
        procurement_method_details: proc_details,
        exemption_reason,
        award_value_inr: award_val,
        tender_estimate_inr: est_val,
        value_inr,
        amount_type,
        publish_date: pub_dt,
        close_date: close_dt,
        award_date: award_dt,
        bid_window_days,
        category,
        fiscal_year: fy,
        jurisdiction,
        record_url,
        secondary_sha256: sec_sha,
        all_suppliers,
        normalized_suppliers,
        supplier_values_from_authoritative_shard: !supplier_values_inr.is_empty(),
        supplier_values_inr,
        consortium_split_assumed_equal,
        inherent_consortium_split_assumed: consortium_split_assumed_equal,
        cross_shard_supplier_values_inr: BTreeMap::new(),
        cross_shard_lot_signatures: BTreeSet::new(),
        awards: awards_list,
        award_currency,
        estimate_currency,
        non_inr_excluded,
        all_awards_inactive,
        lot_id,
        award_value_shard,
        doc_roles,
        lot_signatures,
    }
}

fn is_placeholder_exemption_text(text: &str) -> bool {
    let low = text.trim().to_ascii_lowercase();
    low.is_empty()
        || matches!(
            low.as_str(),
            "-" | "--"
                | "na"
                | "n/a"
                | "none"
                | "nil"
                | "null"
                | "unknown"
                | "not applicable"
                | "not available"
                | "approved"
                | "ok"
                | "awarded"
                | "single bid"
                | "single bid received"
                | "single tender"
        )
}

fn detect_exemption(row: &ExtractedRow) -> (&'static str, String) {
    if NEGATED_JUSTIFICATION_RE.is_match(&row.exemption_reason)
        || NEGATED_JUSTIFICATION_RE.is_match(&row.procurement_method_details)
        || NEGATED_JUSTIFICATION_RE.is_match(&row.procurement_method)
    {
        return ("none_recorded", String::new());
    }
    let clean_reason = if is_placeholder_exemption_text(&row.exemption_reason) {
        ""
    } else {
        row.exemption_reason.as_str()
    };

    let combined_meta = [
        row.procurement_method.as_str(),
        row.procurement_method_details.as_str(),
        clean_reason,
    ]
    .into_iter()
    .filter(|p| !p.is_empty())
    .collect::<Vec<_>>()
    .join(" ");

    let explicit_method_pac = row.procurement_method.trim().eq_ignore_ascii_case("pac")
        || row
            .procurement_method_details
            .trim()
            .eq_ignore_ascii_case("pac")
        || row
            .procurement_method
            .trim()
            .eq_ignore_ascii_case("pac/oem")
        || row
            .procurement_method_details
            .trim()
            .eq_ignore_ascii_case("pac/oem");

    let meta_pac_oem = !NEGATED_JUSTIFICATION_RE.is_match(&combined_meta)
        && PAC_OEM_RE.is_match(&combined_meta)
        && (!PAC_NON_EXEMPTION_RE.is_match(&combined_meta)
            || combined_meta.to_ascii_lowercase().contains("proprietary")
            || combined_meta.to_ascii_lowercase().contains("oem"));

    let title_pac_oem = !NEGATED_JUSTIFICATION_RE.is_match(&row.title)
        && TITLE_PAC_RE.is_match(&row.title)
        && (!PAC_NON_EXEMPTION_RE.is_match(&row.title)
            || row.title.to_ascii_lowercase().contains("proprietary")
            || row.title.to_ascii_lowercase().contains("oem"));

    if explicit_method_pac || meta_pac_oem || title_pac_oem {
        let basis = if !clean_reason.is_empty() {
            clean_reason
        } else if !row.procurement_method_details.is_empty() {
            row.procurement_method_details.as_str()
        } else if !row.procurement_method.is_empty() {
            row.procurement_method.as_str()
        } else {
            "PAC/OEM exemption"
        };
        return (
            "documented_pac_oem",
            truncate_scrubbed_then_neutralize(basis, 160, false),
        );
    }

    if DIRECT_METHOD_RE.is_match(&row.procurement_method)
        || DIRECT_METHOD_RE.is_match(&row.procurement_method_details)
    {
        let justification_text = [clean_reason, row.procurement_method_details.as_str()]
            .into_iter()
            .filter(|p| !p.is_empty() && !is_placeholder_exemption_text(p))
            .collect::<Vec<_>>()
            .join(" ");
        if !justification_text.is_empty()
            && !NEGATED_JUSTIFICATION_RE.is_match(&justification_text)
            && JUSTIFICATION_MARKER_RE.is_match(&justification_text)
        {
            return (
                "documented_emergency_or_direct",
                truncate_scrubbed_then_neutralize(&justification_text, 160, false),
            );
        }
    }

    ("none_recorded", String::new())
}

fn combine_text_preserve_exempt(a: &str, b: &str, max_len: usize) -> String {
    if a.is_empty() {
        return clean_str(b, max_len);
    }
    if b.is_empty() || b.eq_ignore_ascii_case(a) {
        return clean_str(a, max_len);
    }
    let al = a.to_lowercase();
    let bl = b.to_lowercase();
    if al.contains(&bl) {
        return clean_str(a, max_len);
    }
    if bl.contains(&al) {
        return clean_str(b, max_len);
    }
    clean_str(&format!("{a}; {b}"), max_len)
}

fn is_exempt_method_label(method: &str) -> bool {
    let trimmed = method.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.eq_ignore_ascii_case("pac")
        || trimmed.eq_ignore_ascii_case("pac/oem")
        || DIRECT_METHOD_RE.is_match(trimmed)
        || PAC_OEM_RE.is_match(trimmed)
}

fn merge_procurement_method(primary_method: &str, secondary_method: &str) -> String {
    if primary_method.is_empty() {
        return secondary_method.to_string();
    }
    if secondary_method.is_empty() {
        return primary_method.to_string();
    }
    let pri_exempt = is_exempt_method_label(primary_method);
    let sec_exempt = is_exempt_method_label(secondary_method);
    let pri_low = primary_method.trim().to_lowercase();
    if sec_exempt
        && !pri_exempt
        && matches!(pri_low.as_str(), "open" | "competitive" | "unspecified")
    {
        return secondary_method.to_string();
    }
    primary_method.to_string()
}

fn merge_extracted_rows(base: &ExtractedRow, other: &ExtractedRow) -> ExtractedRow {
    let same_doc_role = base
        .doc_role
        .trim()
        .eq_ignore_ascii_case(other.doc_role.trim());
    let same_award_shard = match (&base.award_value_shard, &other.award_value_shard) {
        (Some(bs), Some(os)) => bs.trim().eq_ignore_ascii_case(os.trim()),
        (Some(bs), None) => bs.trim().eq_ignore_ascii_case(other.doc_role.trim()),
        (None, Some(os)) => base.doc_role.trim().eq_ignore_ascii_case(os.trim()),
        (None, None) => same_doc_role,
    };
    let (primary, secondary) = if same_doc_role || !doc_role_is_secondary(&base.doc_role) {
        (base, other)
    } else {
        (other, base)
    };

    let bids_received = primary.bids_received.or(secondary.bids_received);
    let qualified_bids = primary.qualified_bids.or(secondary.qualified_bids);
    let effective_bids = effective_bid_count(bids_received, qualified_bids);

    let mut merged_suppliers = primary.all_suppliers.clone();
    let mut seen_norm: HashSet<String> = merged_suppliers
        .iter()
        .map(|s| normalize_entity_name(s))
        .filter(|s| !s.is_empty())
        .collect();
    for s in &secondary.all_suppliers {
        let sn = normalize_entity_name(s);
        if !sn.is_empty() && seen_norm.insert(sn) {
            merged_suppliers.push(s.clone());
        }
    }

    let winner_name = if !primary.winner_name.is_empty() {
        primary.winner_name.clone()
    } else if !secondary.winner_name.is_empty() {
        secondary.winner_name.clone()
    } else {
        merged_suppliers.first().cloned().unwrap_or_default()
    };
    let norm_winner = if !primary.normalized_winner.is_empty() {
        primary.normalized_winner.clone()
    } else if !secondary.normalized_winner.is_empty() {
        secondary.normalized_winner.clone()
    } else {
        normalize_entity_name(&winner_name)
    };

    let mut norm_suppliers: Vec<String> = Vec::new();
    let mut seen_ns: HashSet<String> = HashSet::new();
    for cand in std::iter::once(norm_winner.as_str())
        .chain(primary.normalized_suppliers.iter().map(String::as_str))
        .chain(secondary.normalized_suppliers.iter().map(String::as_str))
    {
        if !cand.is_empty() && seen_ns.insert(cand.to_string()) {
            norm_suppliers.push(cand.to_string());
        }
    }

    let mut merged_awards = primary.awards.clone();
    let mut merged_supplier_vals = primary.supplier_values_inr.clone();
    let mut merged_lot_sigs = primary.lot_signatures.clone();
    let inherent_split_assumed =
        primary.inherent_consortium_split_assumed || secondary.inherent_consortium_split_assumed;
    let mut merged_split_assumed =
        primary.consortium_split_assumed_equal || secondary.consortium_split_assumed_equal;
    let mut merged_supplier_from_auth = primary.supplier_values_from_authoritative_shard;
    let mut merged_cross_vals = primary.cross_shard_supplier_values_inr.clone();
    let mut merged_cross_sigs = primary.cross_shard_lot_signatures.clone();

    let primary_has_secondary_shard_val = primary
        .award_value_shard
        .as_deref()
        .is_some_and(doc_role_is_secondary);
    let secondary_has_primary_shard_val = secondary.award_value_inr.is_some()
        && !doc_role_is_secondary(
            secondary
                .award_value_shard
                .as_deref()
                .unwrap_or(secondary.doc_role.as_str()),
        );
    let secondary_supersedes_primary_val = (primary.award_value_inr.is_none()
        && secondary.award_value_inr.is_some())
        || (primary_has_secondary_shard_val && secondary_has_primary_shard_val);

    let reconcile_cross_shard = |target_total: f64,
                                 cross_vals: &BTreeMap<String, f64>,
                                 allow_equal_split: bool,
                                 out_vals: &mut HashMap<String, f64>,
                                 out_split_assumed: &mut bool| {
        if !target_total.is_finite() || cross_vals.values().any(|v| !v.is_finite()) {
            if let Some(sn) = norm_suppliers.first() {
                out_vals.insert(sn.clone(), f64::INFINITY);
            }
        } else if target_total > 0.0 {
            let cross_sum: f64 = cross_vals.values().copied().sum();
            let cross_reconciles = !cross_vals.is_empty()
                && cross_sum.is_finite()
                && cross_vals.values().all(|v| v.is_finite() && *v >= 0.0)
                && (cross_sum - target_total).abs() <= 0.01;
            if cross_reconciles {
                *out_vals = cross_vals.iter().map(|(k, &v)| (k.clone(), v)).collect();
                *out_split_assumed = inherent_split_assumed;
            } else if allow_equal_split && !norm_suppliers.is_empty() {
                out_vals.clear();
                *out_split_assumed = inherent_split_assumed || norm_suppliers.len() > 1;
                let denom = norm_suppliers.len() as f64;
                for sn in &norm_suppliers {
                    *out_vals.entry(sn.clone()).or_insert(0.0) += target_total / denom;
                }
            }
        }
    };

    let award_val: Option<f64> = if same_award_shard {
        let is_exact_dup = !secondary.lot_signatures.is_empty()
            && secondary.lot_signatures.is_subset(&merged_lot_sigs);
        if !is_exact_dup {
            merged_lot_sigs.extend(secondary.lot_signatures.iter().cloned());
            merged_awards.extend(secondary.awards.clone());
            if primary.supplier_values_from_authoritative_shard
                || secondary.supplier_values_from_authoritative_shard
            {
                if !primary.supplier_values_from_authoritative_shard {
                    merged_supplier_vals.clear();
                }
                for (sn, val) in &secondary.supplier_values_inr {
                    *merged_supplier_vals.entry(sn.clone()).or_insert(0.0) += *val;
                }
                merged_supplier_from_auth = true;
            } else {
                for (sn, val) in &secondary.supplier_values_inr {
                    *merged_supplier_vals.entry(sn.clone()).or_insert(0.0) += *val;
                }
            }
            let sum_val = match (primary.award_value_inr, secondary.award_value_inr) {
                (Some(pa), Some(sa)) => {
                    let sum = pa + sa;
                    if sum.is_finite() {
                        Some(round_dp(sum, 2))
                    } else {
                        Some(f64::INFINITY)
                    }
                }
                (Some(pa), None) => Some(pa),
                (None, Some(sa)) => Some(sa),
                (None, None) => None,
            };
            if !merged_supplier_from_auth && !merged_cross_vals.is_empty() {
                if let Some(total) = sum_val {
                    reconcile_cross_shard(
                        total,
                        &merged_cross_vals,
                        true,
                        &mut merged_supplier_vals,
                        &mut merged_split_assumed,
                    );
                }
            }
            sum_val
        } else {
            match (primary.award_value_inr, secondary.award_value_inr) {
                (Some(pa), _) if !pa.is_finite() => Some(f64::INFINITY),
                (_, Some(sa)) if !sa.is_finite() => Some(f64::INFINITY),
                (p, s) => p.or(s),
            }
        }
    } else {
        let av = if secondary_supersedes_primary_val {
            if !secondary.awards.is_empty() {
                merged_awards = secondary.awards.clone();
            }
            merged_supplier_vals = secondary.supplier_values_inr.clone();
            merged_supplier_from_auth = secondary.supplier_values_from_authoritative_shard
                || !merged_supplier_vals.is_empty();
            merged_cross_vals.clear();
            merged_cross_sigs.clear();
            if merged_supplier_vals.is_empty() {
                if primary_has_secondary_shard_val {
                    merged_cross_vals = primary
                        .supplier_values_inr
                        .iter()
                        .map(|(k, &v)| (k.clone(), v))
                        .collect();
                    merged_cross_sigs = primary.lot_signatures.clone();
                } else if !primary.cross_shard_supplier_values_inr.is_empty() {
                    merged_cross_vals = primary.cross_shard_supplier_values_inr.clone();
                    merged_cross_sigs = primary.cross_shard_lot_signatures.clone();
                }
                if let Some(sa) = secondary.award_value_inr {
                    let allow_equal = secondary.normalized_winner.is_empty()
                        && !primary.normalized_winner.is_empty();
                    reconcile_cross_shard(
                        sa,
                        &merged_cross_vals,
                        allow_equal,
                        &mut merged_supplier_vals,
                        &mut merged_split_assumed,
                    );
                }
            }
            secondary.award_value_inr
        } else {
            if merged_awards.is_empty() && !secondary.awards.is_empty() {
                merged_awards = secondary.awards.clone();
            }
            if !primary.supplier_values_from_authoritative_shard {
                let sec_is_exact_dup = !secondary.lot_signatures.is_empty()
                    && secondary.lot_signatures.is_subset(&merged_cross_sigs);
                if !sec_is_exact_dup {
                    merged_cross_sigs.extend(secondary.lot_signatures.iter().cloned());
                    for (sn, &val) in &secondary.supplier_values_inr {
                        *merged_cross_vals.entry(sn.clone()).or_insert(0.0) += val;
                    }
                }
                if let Some(pa) = primary.award_value_inr {
                    reconcile_cross_shard(
                        pa,
                        &merged_cross_vals,
                        true,
                        &mut merged_supplier_vals,
                        &mut merged_split_assumed,
                    );
                }
            }
            primary.award_value_inr.or(secondary.award_value_inr)
        };
        merged_lot_sigs.extend(secondary.lot_signatures.clone());
        av
    };
    let merged_award_value_shard = if award_val.is_none() {
        None
    } else if same_award_shard {
        primary
            .award_value_shard
            .clone()
            .or_else(|| secondary.award_value_shard.clone())
    } else if secondary_supersedes_primary_val {
        secondary
            .award_value_shard
            .clone()
            .or_else(|| Some(secondary.doc_role.clone()))
    } else {
        primary
            .award_value_shard
            .clone()
            .or_else(|| Some(primary.doc_role.clone()))
    };

    let est_val = primary
        .tender_estimate_inr
        .or(secondary.tender_estimate_inr);
    let merged_all_awards_inactive =
        merged_awards.is_empty() && (primary.all_awards_inactive || secondary.all_awards_inactive);
    let (value_inr, amount_type) = if merged_all_awards_inactive {
        (None, "unrecorded".to_string())
    } else if let Some(av) = award_val {
        (Some(av), "award_value".to_string())
    } else if let Some(ev) = est_val {
        (Some(ev), "tender_estimate".to_string())
    } else {
        (None, "unrecorded".to_string())
    };

    let mut doc_roles = primary.doc_roles.clone();
    doc_roles.extend(secondary.doc_roles.clone());

    ExtractedRow {
        raw: primary.raw.clone(),
        doc_role: primary.doc_role.clone(),
        row_index: primary.row_index,
        tender_id: if !primary.tender_id.is_empty() {
            primary.tender_id.clone()
        } else {
            secondary.tender_id.clone()
        },
        ocid: if !primary.ocid.is_empty() {
            primary.ocid.clone()
        } else {
            secondary.ocid.clone()
        },
        dedup_key: primary.dedup_key.clone(),
        title: if !primary.title.is_empty() {
            primary.title.clone()
        } else {
            secondary.title.clone()
        },
        buyer_name: if !primary.buyer_name.is_empty() {
            primary.buyer_name.clone()
        } else {
            secondary.buyer_name.clone()
        },
        normalized_buyer: if !primary.normalized_buyer.is_empty() {
            primary.normalized_buyer.clone()
        } else {
            secondary.normalized_buyer.clone()
        },
        winner_name,
        normalized_winner: norm_winner,
        bids_received,
        qualified_bids,
        effective_bids,
        procurement_method: merge_procurement_method(
            &primary.procurement_method,
            &secondary.procurement_method,
        ),
        procurement_method_details: combine_text_preserve_exempt(
            &primary.procurement_method_details,
            &secondary.procurement_method_details,
            160,
        ),
        exemption_reason: combine_text_preserve_exempt(
            &primary.exemption_reason,
            &secondary.exemption_reason,
            240,
        ),
        award_value_inr: award_val,
        tender_estimate_inr: est_val,
        value_inr,
        amount_type,
        publish_date: primary.publish_date.or(secondary.publish_date),
        close_date: primary.close_date.or(secondary.close_date),
        award_date: primary.award_date.or(secondary.award_date),
        bid_window_days: primary.bid_window_days.or(secondary.bid_window_days),
        category: if primary.category != "Public Procurement" {
            primary.category.clone()
        } else {
            secondary.category.clone()
        },
        fiscal_year: if primary.fiscal_year != "Unspecified" {
            primary.fiscal_year.clone()
        } else {
            secondary.fiscal_year.clone()
        },
        jurisdiction: if !primary.jurisdiction.is_empty() {
            primary.jurisdiction.clone()
        } else {
            secondary.jurisdiction.clone()
        },
        record_url: if !primary.record_url.is_empty() {
            primary.record_url.clone()
        } else {
            secondary.record_url.clone()
        },
        secondary_sha256: if !primary.secondary_sha256.is_empty() {
            primary.secondary_sha256.clone()
        } else {
            secondary.secondary_sha256.clone()
        },
        all_suppliers: merged_suppliers,
        normalized_suppliers: norm_suppliers,
        supplier_values_inr: merged_supplier_vals,
        consortium_split_assumed_equal: merged_split_assumed,
        inherent_consortium_split_assumed: inherent_split_assumed,
        supplier_values_from_authoritative_shard: merged_supplier_from_auth,
        cross_shard_supplier_values_inr: merged_cross_vals,
        cross_shard_lot_signatures: merged_cross_sigs,
        awards: merged_awards,
        award_currency: if !primary.award_currency.is_empty() {
            primary.award_currency.clone()
        } else {
            secondary.award_currency.clone()
        },
        estimate_currency: if !primary.estimate_currency.is_empty() {
            primary.estimate_currency.clone()
        } else {
            secondary.estimate_currency.clone()
        },
        non_inr_excluded: primary.non_inr_excluded || secondary.non_inr_excluded,
        all_awards_inactive: merged_all_awards_inactive,
        lot_id: if !primary.lot_id.is_empty() {
            primary.lot_id.clone()
        } else {
            secondary.lot_id.clone()
        },
        award_value_shard: merged_award_value_shard,
        doc_roles,
        lot_signatures: merged_lot_sigs,
    }
}

fn locate_target_row<'a>(
    rows: &'a [ExtractedRow],
    selector: &Map<String, Value>,
    field_map: &HashMap<String, Option<String>>,
) -> Option<&'a ExtractedRow> {
    let match_field = val_to_str(selector.get("match_field")).trim().to_string();
    let match_value = val_to_str(selector.get("match_value")).trim().to_string();
    let target_tid = val_to_str(selector.get("tender_id")).trim().to_string();
    let target_row_index = parse_int_strict(selector.get("row_index"));

    let matches_field = |row: &ExtractedRow, field_name: &str, expected: &str| -> bool {
        if field_name.is_empty() || expected.is_empty() {
            return false;
        }
        if field_name == "source_row_index" {
            return row.row_index.to_string() == expected;
        }
        if let Some(raw_val) = lookup_path(&row.raw, field_name) {
            let s = val_to_str(Some(raw_val));
            if !s.trim().is_empty() && s.trim().eq_ignore_ascii_case(expected) {
                return true;
            }
        }
        if !default_field_fallbacks(field_name).is_empty() {
            if let Some(val) = get_field(&row.raw, field_name, field_map) {
                let s = val_to_str(Some(val));
                if !s.trim().is_empty() && s.trim().eq_ignore_ascii_case(expected) {
                    return true;
                }
            }
        }
        if field_name == "ocid" && !row.ocid.is_empty() && row.ocid.eq_ignore_ascii_case(expected) {
            return true;
        }
        if field_name == "tender_id"
            && !row.tender_id.is_empty()
            && row.tender_id.eq_ignore_ascii_case(expected)
        {
            return true;
        }
        false
    };

    let primary_rows: Vec<&ExtractedRow> = rows
        .iter()
        .filter(|r| !doc_role_is_secondary(&r.doc_role))
        .collect();
    let secondary_rows: Vec<&ExtractedRow> = rows
        .iter()
        .filter(|r| doc_role_is_secondary(&r.doc_role))
        .collect();

    for pool in [primary_rows, secondary_rows] {
        if !match_field.is_empty() && !match_value.is_empty() {
            for &row in &pool {
                if matches_field(row, &match_field, &match_value) {
                    return Some(row);
                }
            }
        }
        if !target_tid.is_empty() {
            for &row in &pool {
                if (!row.tender_id.is_empty() && row.tender_id.eq_ignore_ascii_case(&target_tid))
                    || (!row.ocid.is_empty() && row.ocid.eq_ignore_ascii_case(&target_tid))
                {
                    return Some(row);
                }
            }
        }
        if let Some(tri) = target_row_index {
            if match_value.is_empty() && target_tid.is_empty() {
                for &row in &pool {
                    if row.row_index == tri {
                        return Some(row);
                    }
                }
            }
        }
    }
    None
}

fn compute_consecutive_streak(stream_rows: &[&ExtractedRow], winner_key: &str) -> usize {
    if winner_key.is_empty() || stream_rows.is_empty() {
        return 0;
    }
    let mut ordered: Vec<&ExtractedRow> = stream_rows
        .iter()
        .copied()
        .filter(|r| r.award_date.is_some())
        .collect();
    if ordered.is_empty() {
        return 0;
    }
    ordered.sort_by(|a, b| {
        a.award_date
            .cmp(&b.award_date)
            .then_with(|| a.row_index.cmp(&b.row_index))
            .then_with(|| a.dedup_key.cmp(&b.dedup_key))
    });
    let mut best = 0_usize;
    let mut cur = 0_usize;
    for row in ordered {
        if row.normalized_suppliers.iter().any(|s| s == winner_key)
            || row.normalized_winner == winner_key
        {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else if !row.normalized_suppliers.is_empty() || !row.normalized_winner.is_empty() {
            cur = 0;
        }
    }
    best
}

fn governing_instrument(jurisdiction: &str, jurisdiction_level: &str) -> String {
    if jurisdiction_level == "central" {
        "Central GFR 2017 Rules 166 & 173(xx), CVC Single-Bid Guidelines, and MoF DoE Procurement Manual".to_string()
    } else {
        let jur_clean = neutralize_external_text(if jurisdiction.is_empty() {
            "State"
        } else {
            jurisdiction
        });
        format!(
            "{jur_clean} State Public Procurement / Financial Rules & CVC Single-Bid Transparency Benchmarks (verify applicable State DFP/PAC delegation)"
        )
    }
}

fn format_inr_brief(amount: Option<f64>) -> String {
    let Some(a) = amount else {
        return "unrecorded value".to_string();
    };
    if !a.is_finite() || a <= 0.0 {
        return "unrecorded value".to_string();
    }
    if a >= 10_000_000.0 {
        format!("INR {} Cr", format_commas_2(a / 10_000_000.0))
    } else if a >= 100_000.0 {
        format!("INR {} L", format_commas_2(a / 100_000.0))
    } else {
        format!("INR {}", format_commas_0(a))
    }
}

/// Run deterministic P7 single-bidder and repeat-winner verification over pinned procurement records.
pub fn run_p7(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let Some(spec) = ctx.get("only_one_bid").and_then(Value::as_object) else {
        return Err(EngineError::InvalidContext(
            "P7 requires payload.context.only_one_bid specification.".to_string(),
        ));
    };

    let case_key = val_to_str(spec.get("case_key")).trim().to_string();
    let safe_case_key_early = neutralize_external_text(&case_key);

    if let Some(reason) = digest_gate_failure_reason(records, ctx) {
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("reason".into(), json!(reason));
        meta.insert("amount_type".into(), json!("unrecorded"));
        meta.insert("case_key".into(), json!(safe_case_key_early));
        meta.insert(
            "summary".into(),
            json!(format!(
                "P7 unevaluable ({safe_case_key_early}): artifact SHA-256 verification failed ({reason})."
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 1,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "unrecorded".to_string(),
            engine_meta: meta,
        });
    }

    let audit_mode = {
        let s = val_to_str(spec.get("audit_mode")).trim().to_lowercase();
        if s.is_empty() {
            "both".to_string()
        } else {
            s
        }
    };
    if !matches!(
        audit_mode.as_str(),
        "single_bidder" | "repeat_winner" | "both"
    ) {
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("reason".into(), json!("invalid_audit_mode"));
        meta.insert("amount_type".into(), json!("unrecorded"));
        meta.insert("case_key".into(), json!(safe_case_key_early));
        meta.insert(
            "summary".into(),
            json!(format!(
                "P7 unevaluable ({safe_case_key_early}): unrecognized audit_mode (expected single_bidder, repeat_winner, or both)."
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 1,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "unrecorded".to_string(),
            engine_meta: meta,
        });
    }
    let source_format = val_to_str(spec.get("source_format")).trim().to_lowercase();
    let secondary_source_format = val_to_str(spec.get("secondary_source_format"))
        .trim()
        .to_lowercase();
    let portal = {
        let s = clean_text(spec.get("portal"), 120);
        if s.is_empty() {
            "Public Procurement Portal".to_string()
        } else {
            s
        }
    };
    let portal_key = clean_text(spec.get("portal_key"), 80);
    let spec_jurisdiction = {
        let s1 = clean_text(spec.get("jurisdiction"), 120);
        if !s1.is_empty() {
            s1
        } else {
            let s2 = clean_text(ctx.get("jurisdiction"), 120);
            if !s2.is_empty() {
                s2
            } else {
                "Union of India".to_string()
            }
        }
    };
    let jurisdiction_level = {
        let jl = val_to_str(spec.get("jurisdiction_level"))
            .trim()
            .to_lowercase();
        if matches!(jl.as_str(), "central" | "state") {
            jl
        } else if spec_jurisdiction.to_lowercase().starts_with("state:") {
            "state".to_string()
        } else {
            "central".to_string()
        }
    };

    let spec_authority = clean_text(spec.get("authority"), 200);
    let authority_key = clean_text(spec.get("authority_key"), 80);
    let spec_fy = normalize_fy(
        spec.get("fiscal_year")
            .filter(|v| is_non_blank_value(Some(v)))
            .or_else(|| {
                ctx.get("fiscal_year")
                    .filter(|v| is_non_blank_value(Some(v)))
            }),
        None,
    );
    let empty_map = Map::new();
    let selector = spec
        .get("record_selector")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let cohort_filter = spec
        .get("cohort_filter")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let status_equals = val_to_str(cohort_filter.get("status_equals"))
        .trim()
        .to_string();

    let mut field_map: HashMap<String, Option<String>> = HashMap::new();
    if let Some(raw_fmap) = spec.get("field_map").and_then(Value::as_object) {
        for (k, v) in raw_fmap {
            let kt = k.trim();
            if kt.is_empty() {
                continue;
            }
            match v {
                Value::Null => {
                    field_map.insert(kt.to_string(), None);
                }
                Value::String(s) => {
                    let st = s.trim();
                    if st.is_empty() {
                        // Blank field_map entry explicitly disables fallback!
                        field_map.insert(kt.to_string(), None);
                    } else {
                        field_map.insert(kt.to_string(), Some(st.to_string()));
                    }
                }
                _ => {}
            }
        }
    }

    let has_gepnic_in_task =
        source_format == "gepnic_aoc_csv" || secondary_source_format == "gepnic_aoc_csv";

    let mut extracted: Vec<ExtractedRow> = Vec::new();
    for (idx_0, rec) in records.iter().enumerate() {
        let idx = (idx_0 + 1) as i64;
        let is_sec_doc = record_is_secondary(rec);
        let doc_fmt = if is_sec_doc {
            secondary_source_format.as_str()
        } else {
            source_format.as_str()
        };
        let is_gepnic_doc = doc_fmt == "gepnic_aoc_csv";

        if has_gepnic_in_task {
            if is_gepnic_doc {
                let eff_req = if status_equals.is_empty() {
                    "Accepted-AOC"
                } else {
                    status_equals.as_str()
                };
                let row_status = clean_text(get_field(rec, "status", &field_map), 80);
                if !row_status.eq_ignore_ascii_case(eff_req) {
                    continue;
                }
            }
        } else if !status_equals.is_empty() && (!is_sec_doc || secondary_source_format.is_empty()) {
            let row_status = clean_text(get_field(rec, "status", &field_map), 80);
            if !row_status.eq_ignore_ascii_case(&status_equals) {
                continue;
            }
        }

        let suppress_bids =
            is_gepnic_doc && field_map.get("bid_count").is_none_or(|opt| opt.is_none());

        extracted.push(extract_row(
            rec,
            idx,
            &field_map,
            &spec_jurisdiction,
            &spec_fy,
            suppress_bids,
        ));
    }

    // Deduplicate and cross-enrich primary + secondary shards (and aggregate same-shard multi-lots).
    // Never merge two rows that carry distinct non-empty global OCIDs even when local tender_id matches.
    let ocids_conflict =
        |a: &str, b: &str| -> bool { !a.is_empty() && !b.is_empty() && !a.eq_ignore_ascii_case(b) };
    let mut deduped_order: Vec<String> = Vec::new();
    let mut deduped_by_key: HashMap<String, ExtractedRow> = HashMap::new();
    let mut ocid_to_key: HashMap<String, String> = HashMap::new();
    let mut tid_to_keys: HashMap<String, Vec<String>> = HashMap::new();

    for row in extracted {
        let tid_low = row.tender_id.to_lowercase();
        let ocid_low = row.ocid.to_lowercase();

        let existing_key: Option<String> = if !row.dedup_key.starts_with("row:")
            && deduped_by_key
                .get(&row.dedup_key)
                .is_some_and(|prev| !ocids_conflict(&prev.ocid, &row.ocid))
        {
            Some(row.dedup_key.clone())
        } else if !ocid_low.is_empty() {
            ocid_to_key
                .get(&ocid_low)
                .filter(|k| {
                    deduped_by_key
                        .get(*k)
                        .is_some_and(|prev| !ocids_conflict(&prev.ocid, &row.ocid))
                })
                .cloned()
                .or_else(|| {
                    if tid_low.is_empty() {
                        return None;
                    }
                    let candidates: Vec<&String> = tid_to_keys
                        .get(&tid_low)
                        .into_iter()
                        .flatten()
                        .filter(|k| {
                            deduped_by_key
                                .get(*k)
                                .is_some_and(|prev| !ocids_conflict(&prev.ocid, &row.ocid))
                        })
                        .collect();
                    if candidates.len() == 1 {
                        Some(candidates[0].clone())
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    let candidates: Vec<&String> = tid_to_keys
                        .get(&ocid_low)
                        .into_iter()
                        .flatten()
                        .filter(|k| {
                            deduped_by_key
                                .get(*k)
                                .is_some_and(|prev| !ocids_conflict(&prev.ocid, &row.ocid))
                        })
                        .collect();
                    if candidates.len() == 1 {
                        Some(candidates[0].clone())
                    } else {
                        None
                    }
                })
        } else if !tid_low.is_empty() {
            ocid_to_key.get(&tid_low).cloned().or_else(|| {
                tid_to_keys
                    .get(&tid_low)
                    .filter(|keys| keys.len() == 1)
                    .map(|keys| keys[0].clone())
            })
        } else {
            None
        };

        let canon_key = if let Some(ek) = existing_key {
            if let Some(prev) = deduped_by_key.get(&ek) {
                let merged = merge_extracted_rows(prev, &row);
                deduped_by_key.insert(ek.clone(), merged);
            }
            ek
        } else {
            let dk = if deduped_by_key.contains_key(&row.dedup_key) {
                format!("{}:row:{}:{}", row.dedup_key, row.doc_role, row.row_index)
            } else {
                row.dedup_key.clone()
            };
            deduped_order.push(dk.clone());
            deduped_by_key.insert(dk.clone(), row);
            dk
        };

        if !ocid_low.is_empty() {
            ocid_to_key
                .entry(ocid_low)
                .or_insert_with(|| canon_key.clone());
        }
        if !tid_low.is_empty() {
            let entry = tid_to_keys.entry(tid_low).or_default();
            if !entry.contains(&canon_key) {
                entry.push(canon_key.clone());
            }
        }
    }

    let all_unique: Vec<ExtractedRow> = deduped_order
        .into_iter()
        .filter_map(|k| deduped_by_key.remove(&k))
        .collect();

    let Some(target) = locate_target_row(&all_unique, selector, &field_map) else {
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("amount_type".into(), json!("unrecorded"));
        meta.insert("case_key".into(), json!(safe_case_key_early));
        meta.insert(
            "summary".into(),
            json!(format!(
                "P7 unevaluable ({safe_case_key_early}): target tender record not found in verified procurement dataset."
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 1,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "unrecorded".to_string(),
            engine_meta: meta,
        });
    };

    let safe_target_tender_id = neutralize_external_text(&target.tender_id);
    let resolved_authority_raw = if !target.buyer_name.is_empty() {
        target.buyer_name.clone()
    } else {
        let bv = val_to_str(cohort_filter.get("buyer_value"))
            .trim()
            .to_string();
        if !bv.is_empty() {
            bv
        } else {
            spec_authority.clone()
        }
    };
    let safe_authority = truncate_scrubbed_then_neutralize(
        if resolved_authority_raw.is_empty() {
            "Unspecified Procuring Authority"
        } else {
            &resolved_authority_raw
        },
        160,
        false,
    );
    let norm_authority = {
        let n1 = normalize_entity_name(&resolved_authority_raw);
        if !n1.is_empty() {
            n1
        } else {
            normalize_entity_name(&spec_authority)
        }
    };

    let target_winner_raw = target.winner_name.clone();
    let mut safe_winner = neutralize_external_text(&target_winner_raw);
    let mut target_winner_key = target.normalized_winner.clone();

    if target.all_awards_inactive {
        let safe_target_ref_early = if safe_target_tender_id.is_empty() {
            safe_case_key_early.as_str()
        } else {
            safe_target_tender_id.as_str()
        };
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("cleared_cancelled_or_retendered"));
        meta.insert("reason".into(), json!("all_awards_inactive"));
        meta.insert("bid_count".into(), json!(target.bids_received));
        meta.insert("effective_bids".into(), json!(target.effective_bids));
        meta.insert("unevaluable_count".into(), json!(0));
        meta.insert("amount_type".into(), json!("unrecorded"));
        meta.insert("case_key".into(), json!(safe_case_key_early));
        meta.insert("tender_id".into(), json!(safe_target_tender_id));
        meta.insert(
            "summary".into(),
            json!(format!(
                "P7 cleared ({safe_case_key_early}, cleared_cancelled_or_retendered): {safe_target_ref_early} has zero active awards (cancelled/unsuccessful/retendered)."
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "unrecorded".to_string(),
            engine_meta: meta,
        });
    }

    let inconsistent = inconsistent_bid_counts(target.bids_received, target.qualified_bids);
    if inconsistent
        || (target.effective_bids.is_none_or(|b| b == 0)
            && target_winner_key.is_empty()
            && target.normalized_suppliers.is_empty())
    {
        let aud = clamp_nonneg_finite(round_dp(target.value_inr.unwrap_or(0.0), 2));
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("amount_type".into(), json!(target.amount_type));
        meta.insert("case_key".into(), json!(safe_case_key_early));
        meta.insert("tender_id".into(), json!(safe_target_tender_id));
        let summary = if inconsistent {
            meta.insert("reason".into(), json!("inconsistent_bid_counts"));
            meta.insert("bid_count".into(), json!(target.bids_received));
            meta.insert(
                "technically_qualified_bids".into(),
                json!(target.qualified_bids),
            );
            format!("P7 unevaluable ({safe_case_key_early}). The recorded qualified count exceeds the number of bids received.")
        } else {
            format!("P7 unevaluable ({safe_case_key_early}). The verified record lacks both a positive bidder count and a winner name.")
        };
        meta.insert("summary".into(), json!(summary));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 1,
            monetary_audited_inr: aud,
            omitted_leads: 0,
            amount_type: target.amount_type.clone(),
            engine_meta: meta,
        });
    }

    let authority_rows: Vec<&ExtractedRow> = if !norm_authority.is_empty() {
        all_unique
            .iter()
            .filter(|r| {
                r.dedup_key == target.dedup_key
                    || (!r.normalized_buyer.is_empty() && r.normalized_buyer == norm_authority)
            })
            .collect()
    } else {
        vec![target]
    };

    let authority_cohort_tenders = authority_rows.len();
    let evaluable_bid_rows: Vec<&ExtractedRow> = authority_rows
        .iter()
        .copied()
        .filter(|r| !r.all_awards_inactive && r.effective_bids.is_some_and(|b| b >= 1))
        .collect();
    let single_bid_authority_rows_count = evaluable_bid_rows
        .iter()
        .filter(|r| r.effective_bids == Some(1))
        .count();
    let authority_sb_rate_cutoffs: &[(f64, bool)] = &[(AUTHORITY_HIGH_SB_RATE_PCT, true)];
    let authority_single_bid_rate_pct_raw = if !evaluable_bid_rows.is_empty() {
        Some((single_bid_authority_rows_count as f64 / evaluable_bid_rows.len() as f64) * 100.0)
    } else {
        None
    };
    let authority_single_bid_rate_pct = authority_single_bid_rate_pct_raw
        .map(|raw| round_pct_for_metric(raw, authority_sb_rate_cutoffs));

    let awarded_authority_rows: Vec<&ExtractedRow> = authority_rows
        .iter()
        .copied()
        .filter(|r| {
            !r.all_awards_inactive
                && (!r.normalized_suppliers.is_empty() || !r.normalized_winner.is_empty())
        })
        .collect();
    let authority_awarded_tenders = awarded_authority_rows.len();
    let row_has_non_finite_award = |r: &ExtractedRow| -> bool {
        r.value_inr.is_some_and(|v| !v.is_finite())
            || r.award_value_inr.is_some_and(|v| !v.is_finite())
            || r.supplier_values_inr.values().any(|v| !v.is_finite())
    };
    let has_non_finite_authority_row = awarded_authority_rows
        .iter()
        .any(|r| row_has_non_finite_award(r));
    // A tender estimate can describe the target's scale. It is not an award to a supplier.
    let valued_award_rows: Vec<&ExtractedRow> = awarded_authority_rows
        .iter()
        .copied()
        .filter(|r| r.award_value_inr.is_some_and(|v| v.is_finite() && v > 0.0))
        .collect();
    let authority_valued_awards = valued_award_rows.len();
    let authority_total_value_inr: f64 = if has_non_finite_authority_row {
        f64::INFINITY
    } else {
        valued_award_rows
            .iter()
            .map(|r| r.award_value_inr.unwrap_or(0.0))
            .sum()
    };

    let supplier_award_inr = |r: &ExtractedRow, wkey: &str| -> Option<f64> {
        if row_has_non_finite_award(r) {
            return Some(f64::INFINITY);
        }
        let value = r.award_value_inr.filter(|&v| v > 0.0)?;
        if let Some(&allocation) = r.supplier_values_inr.get(wkey) {
            return Some(allocation.min(value));
        }
        // Never transfer money from a different supplier or a different lot.
        if r.supplier_values_inr.is_empty()
            && (r.awards.len() <= 1 || !r.awards.iter().any(|a| a.value_inr.is_some()))
        {
            return Some(value / r.normalized_suppliers.len().max(1) as f64);
        }
        None
    };
    let winner_cohort_for_key = |wkey: &str| -> (Vec<&ExtractedRow>, usize, usize, f64) {
        if wkey.is_empty() {
            return (Vec::new(), 0, 0, 0.0);
        }
        let mut wrows: Vec<&ExtractedRow> = awarded_authority_rows
            .iter()
            .copied()
            .filter(|r| {
                r.normalized_suppliers.iter().any(|s| s == wkey) || r.normalized_winner == wkey
            })
            .collect();
        if !wrows.iter().any(|r| r.dedup_key == target.dedup_key)
            && !target.all_awards_inactive
            && (target.normalized_suppliers.iter().any(|s| s == wkey)
                || target.normalized_winner == wkey)
        {
            wrows.push(target);
        }
        let wins = wrows.len();
        let sb_wins = wrows.iter().filter(|r| r.effective_bids == Some(1)).count();
        let raw_total: f64 = wrows
            .iter()
            .filter_map(|r| supplier_award_inr(r, wkey))
            .sum();
        let total_val = if raw_total.is_finite() {
            round_dp(raw_total, 2)
        } else {
            f64::INFINITY
        };
        (wrows, wins, sb_wins, total_val)
    };

    let candidate_winner_keys: Vec<String> = if !target.normalized_suppliers.is_empty() {
        target.normalized_suppliers.clone()
    } else if !target_winner_key.is_empty() {
        vec![target_winner_key.clone()]
    } else {
        Vec::new()
    };

    if candidate_winner_keys.len() > 1 {
        let mut best_key = candidate_winner_keys[0].clone();
        let mut best_wins = 0_usize;
        let mut best_sb = 0_usize;
        let mut best_val = -1.0_f64;
        let mut best_neg_idx = i64::MIN;

        for (idx_s, wkey) in candidate_winner_keys.iter().enumerate() {
            let (_, w_wins, w_sb, w_val) = winner_cohort_for_key(wkey);
            let neg_idx = -(idx_s as i64);
            let better = w_wins > best_wins
                || (w_wins == best_wins && w_sb > best_sb)
                || (w_wins == best_wins && w_sb == best_sb && w_val > best_val)
                || (w_wins == best_wins
                    && w_sb == best_sb
                    && (w_val - best_val).abs() < f64::EPSILON
                    && neg_idx > best_neg_idx);
            if better || best_val < 0.0 {
                best_wins = w_wins;
                best_sb = w_sb;
                best_val = w_val;
                best_neg_idx = neg_idx;
                best_key = wkey.clone();
            }
        }
        target_winner_key = best_key.clone();
        for s_raw in &target.all_suppliers {
            if normalize_entity_name(s_raw) == best_key {
                safe_winner = neutralize_external_text(s_raw);
                break;
            }
        }
    }

    let (winner_rows, winner_total_wins, winner_single_bid_wins, winner_cohort_total_inr) =
        winner_cohort_for_key(&target_winner_key);

    let winner_valued_awards = winner_rows
        .iter()
        .filter(|r| supplier_award_inr(r, &target_winner_key).is_some())
        .count();
    let target_has_non_finite_award = row_has_non_finite_award(target);
    let winner_row_has_non_finite_award = winner_rows.iter().any(|r| row_has_non_finite_award(r));
    if target_has_non_finite_award
        || has_non_finite_authority_row
        || winner_row_has_non_finite_award
        || !authority_total_value_inr.is_finite()
        || !winner_cohort_total_inr.is_finite()
    {
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("reason".into(), json!("non_finite_award_total"));
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("amount_type".into(), json!(target.amount_type));
        meta.insert("case_key".into(), json!(safe_case_key_early));
        meta.insert("tender_id".into(), json!(safe_target_tender_id));
        meta.insert(
            "summary".into(),
            json!(format!(
                "P7 unevaluable ({safe_case_key_early}): cohort or winner award total overflows representable currency bounds."
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 1,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: target.amount_type.clone(),
            engine_meta: meta,
        });
    }

    let winner_count_share_cutoffs: &[(f64, bool)] = &[
        (REPEAT_WINNER_SHARE_COUNT_PCT, false),
        (EXEMPT_OVERRIDE_SHARE_PCT, false),
    ];
    let winner_value_share_cutoffs: &[(f64, bool)] = &[
        (REPEAT_WINNER_SHARE_VALUE_PCT, false),
        (EXEMPT_OVERRIDE_SHARE_PCT, false),
        (40.0, false),
        (50.0, false),
    ];
    let winner_share_by_count_pct_raw = if authority_awarded_tenders > 0 && winner_total_wins > 0 {
        Some((winner_total_wins as f64 / authority_awarded_tenders as f64) * 100.0)
    } else {
        None
    };
    let winner_share_by_count_pct = winner_share_by_count_pct_raw
        .map(|raw| round_pct_for_metric(raw, winner_count_share_cutoffs));
    let winner_share_by_value_pct_raw =
        if authority_total_value_inr > 0.0 && winner_cohort_total_inr > 0.0 {
            let ratio = (winner_cohort_total_inr / authority_total_value_inr) * 100.0;
            ratio.is_finite().then_some(ratio)
        } else {
            None
        };
    let winner_share_by_value_pct = winner_share_by_value_pct_raw
        .map(|raw| round_pct_for_metric(raw, winner_value_share_cutoffs));

    let target_cat_norm = clean_str(&target.category, 120).to_lowercase();
    let cat_stream: Vec<&ExtractedRow> = awarded_authority_rows
        .iter()
        .copied()
        .filter(|r| clean_str(&r.category, 120).to_lowercase() == target_cat_norm)
        .collect();
    let streak_stream = if cat_stream.len() >= REPEAT_WINNER_STREAK_MIN {
        &cat_stream
    } else {
        &awarded_authority_rows
    };
    let consecutive_win_streak = compute_consecutive_streak(streak_stream, &target_winner_key);

    let fy_source: Vec<&ExtractedRow> = if !winner_rows.is_empty() {
        winner_rows.clone()
    } else {
        vec![target]
    };
    let mut fy_candidates: Vec<String> = fy_source
        .iter()
        .filter(|r| !r.fiscal_year.is_empty() && r.fiscal_year != "Unspecified")
        .map(|r| r.fiscal_year.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    fy_candidates.sort_by_key(|f| fy_sort_key(f));

    let target_fy = if target.fiscal_year != "Unspecified" {
        target.fiscal_year.clone()
    } else if !spec_fy.is_empty() {
        spec_fy
    } else {
        "Unspecified".to_string()
    };
    let fy_start = fy_candidates
        .first()
        .cloned()
        .or_else(|| (target_fy != "Unspecified").then(|| target_fy.clone()));
    let fy_end = fy_candidates
        .last()
        .cloned()
        .or_else(|| (target_fy != "Unspecified").then(|| target_fy.clone()));

    let is_single_bidder = target.effective_bids == Some(1);
    let single_bid_mechanism = if is_single_bidder {
        if target.bids_received.is_some_and(|b| b >= 2) && target.qualified_bids == Some(1) {
            "single_qualified_after_rejection"
        } else {
            "single_bid_received"
        }
    } else if target.effective_bids.is_some_and(|b| b >= 2) {
        "multi_bid"
    } else {
        "unrecorded"
    };

    let (exemption_status, exemption_basis) = detect_exemption(target);
    let exempt_override = exemption_status != "none_recorded"
        && !target_winner_key.is_empty()
        && ((winner_total_wins >= EXEMPT_OVERRIDE_MIN_WINS
            && winner_cohort_total_inr >= EXEMPT_OVERRIDE_MIN_VALUE_INR)
            || (winner_total_wins >= REPEAT_WINNER_MIN_WINS
                && authority_awarded_tenders >= AUTHORITY_MIN_EVALUABLE_TENDERS
                && winner_share_by_count_pct_raw.unwrap_or(0.0) >= EXEMPT_OVERRIDE_SHARE_PCT)
            || (winner_total_wins >= REPEAT_WINNER_MIN_WINS
                && authority_valued_awards >= AUTHORITY_MIN_EVALUABLE_TENDERS
                && winner_share_by_value_pct_raw.unwrap_or(0.0) >= EXEMPT_OVERRIDE_SHARE_PCT));

    let repeat_winner_triggered = !target_winner_key.is_empty()
        && winner_total_wins >= REPEAT_WINNER_MIN_WINS
        && (winner_total_wins >= REPEAT_WINNER_PERSISTENT_WINS
            || consecutive_win_streak >= REPEAT_WINNER_STREAK_MIN
            || (authority_awarded_tenders >= AUTHORITY_MIN_EVALUABLE_TENDERS
                && winner_share_by_count_pct_raw.unwrap_or(0.0) >= REPEAT_WINNER_SHARE_COUNT_PCT)
            || (authority_valued_awards >= AUTHORITY_MIN_EVALUABLE_TENDERS
                && winner_share_by_value_pct_raw.unwrap_or(0.0) >= REPEAT_WINNER_SHARE_VALUE_PCT));

    let target_value = target.value_inr.unwrap_or(0.0);
    let audited_inr = clamp_nonneg_finite(round_dp(target_value, 2));

    let check_single_bidder = matches!(audit_mode.as_str(), "single_bidder" | "both");
    let check_repeat_winner = matches!(audit_mode.as_str(), "repeat_winner" | "both");

    let resolved_proc_method = if target.procurement_method.is_empty() {
        "open"
    } else {
        target.procurement_method.as_str()
    };
    let safe_proc_method = neutralize_external_text(resolved_proc_method);

    let target_ref = if target.tender_id.is_empty() {
        case_key.as_str()
    } else {
        target.tender_id.as_str()
    };
    let safe_target_ref = neutralize_external_text(target_ref);

    // 0. Zero effective/qualified bids MUST ALWAYS fail closed as unevaluable regardless of audit_mode.
    if target.effective_bids == Some(0) {
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("reason".into(), json!("zero_qualified_bids"));
        meta.insert("exemption_status".into(), json!(exemption_status));
        meta.insert("bid_count".into(), json!(target.bids_received));
        meta.insert("effective_bids".into(), json!(target.effective_bids));
        meta.insert("winner_name".into(), json!(safe_winner));
        meta.insert("winner_total_wins".into(), json!(winner_total_wins));
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("amount_type".into(), json!(target.amount_type));
        meta.insert(
            "summary".into(),
            json!(format!(
                "P7 unevaluable ({safe_case_key_early}): {safe_target_ref} has effective_bids=Some(0) (bids_received={:?}, qualified_bids={:?}); cannot evaluate or clear.",
                target.bids_received, target.qualified_bids
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 1,
            monetary_audited_inr: audited_inr,
            omitted_leads: 0,
            amount_type: target.amount_type.clone(),
            engine_meta: meta,
        });
    }

    // 1. Documented statutory/PAC/OEM exemption cleared (respecting both single_bidder and repeat_winner modes!)
    if exemption_status != "none_recorded"
        && !(check_repeat_winner && exempt_override)
        && ((check_single_bidder && (is_single_bidder || target.effective_bids.is_none()))
            || check_repeat_winner)
    {
        let basis_disp = if exemption_basis.is_empty() {
            safe_proc_method.as_str()
        } else {
            exemption_basis.as_str()
        };
        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("cleared_exempt"));
        meta.insert("exemption_status".into(), json!(exemption_status));
        meta.insert("exemption_basis".into(), json!(exemption_basis));
        meta.insert("bid_count".into(), json!(target.bids_received));
        meta.insert("effective_bids".into(), json!(target.effective_bids));
        meta.insert("winner_name".into(), json!(safe_winner));
        meta.insert("winner_total_wins".into(), json!(winner_total_wins));
        meta.insert("unevaluable_count".into(), json!(0));
        meta.insert("amount_type".into(), json!(target.amount_type));
        meta.insert(
            "summary".into(),
            json!(format!(
                "P7 cleared ({safe_case_key_early}, cleared_exempt): {safe_target_ref} records {exemption_status} ({basis_disp}); winner wins={winner_total_wins}."
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: audited_inr,
            omitted_leads: 0,
            amount_type: target.amount_type.clone(),
            engine_meta: meta,
        });
    };

    let process_gap_bids = target
        .effective_bids
        .filter(|&b| b > 0)
        .or(target.bids_received);
    let low_competition_for_process_gap = process_gap_bids.is_none_or(|b| b <= 2);

    let signal_category: &str;
    let rule_triggered: &str;
    let verdict: &str;
    let mut triggered_rules: Vec<&'static str> = Vec::new();

    let severity: Severity = if check_single_bidder
        && check_repeat_winner
        && is_single_bidder
        && (exemption_status == "none_recorded" || exempt_override)
        && !target_winner_key.is_empty()
        && (winner_single_bid_wins >= REPEAT_WINNER_SB_MIN_WINS || repeat_winner_triggered)
    {
        signal_category = "single_bidder_repeat_winner";
        rule_triggered = "P7-COMBINED-SB-RW";
        verdict = "flagged_combined";
        triggered_rules.push("P7-COMBINED-SB-RW");
        if single_bid_mechanism == "single_qualified_after_rejection" {
            triggered_rules.push("P7-SINGLE-QUALIFIED-AFTER-TECH-REJECTION");
        } else {
            triggered_rules.push("P7-SINGLE-BID-RECEIVED");
        }
        if target
            .bid_window_days
            .is_some_and(|d| d < SHORT_WINDOW_DAYS)
        {
            triggered_rules.push("P7-SHORT-BID-WINDOW");
        }
        if evaluable_bid_rows.len() >= AUTHORITY_MIN_EVALUABLE_TENDERS
            && authority_single_bid_rate_pct_raw.unwrap_or(0.0) > AUTHORITY_HIGH_SB_RATE_PCT
        {
            triggered_rules.push("P7-HIGH-AUTHORITY-SB-RATE");
        }
        if exempt_override {
            triggered_rules.push("P7-REPEATED-DIRECT-OR-EXEMPT-DOMINANCE");
        }

        if winner_single_bid_wins >= 5
            || (winner_total_wins >= 5 && winner_cohort_total_inr >= 50_000_000.0)
            || target_value >= 100_000_000.0
            || winner_cohort_total_inr >= 100_000_000.0
        {
            Severity::Critical
        } else if winner_single_bid_wins >= 3
            || winner_cohort_total_inr >= 10_000_000.0
            || target_value >= 10_000_000.0
        {
            Severity::High
        } else {
            Severity::Medium
        }
    } else if check_single_bidder && is_single_bidder && exemption_status == "none_recorded" {
        let is_de_minimis = target.value_inr.is_some_and(|v| v < DE_MINIMIS_VALUE_INR)
            && (!check_repeat_winner || winner_total_wins < REPEAT_WINNER_MIN_WINS)
            && target
                .bid_window_days
                .is_none_or(|d| d >= CRITICAL_SHORT_WINDOW_DAYS);
        if is_de_minimis {
            let mut meta = Map::new();
            meta.insert("verdict".into(), json!("cleared_de_minimis"));
            meta.insert("exemption_status".into(), json!(exemption_status));
            meta.insert("bid_count".into(), json!(target.bids_received));
            meta.insert("effective_bids".into(), json!(target.effective_bids));
            meta.insert("winner_name".into(), json!(safe_winner));
            meta.insert("winner_total_wins".into(), json!(winner_total_wins));
            meta.insert("unevaluable_count".into(), json!(0));
            meta.insert("amount_type".into(), json!(target.amount_type));
            meta.insert(
                "summary".into(),
                json!(format!(
                    "P7 cleared ({safe_case_key_early}, cleared_de_minimis): single-bidder tender {safe_target_ref} valued at {} is below INR 5 lakh LPC ceiling with no repeat-winner streak.",
                    format_inr_brief(target.value_inr)
                )),
            );
            return Ok(EngineOutput {
                leads: Vec::new(),
                cleared_count: 1,
                unevaluable_count: 0,
                monetary_audited_inr: audited_inr,
                omitted_leads: 0,
                amount_type: target.amount_type.clone(),
                engine_meta: meta,
            });
        }

        signal_category = "unexplained_single_bidder";
        rule_triggered = "P7-SINGLE-BID";
        verdict = "flagged_single_bidder";
        triggered_rules.push("P7-SINGLE-BID");
        if single_bid_mechanism == "single_qualified_after_rejection" {
            triggered_rules.push("P7-SINGLE-QUALIFIED-AFTER-TECH-REJECTION");
        } else {
            triggered_rules.push("P7-SINGLE-BID-RECEIVED");
        }
        if target
            .bid_window_days
            .is_some_and(|d| d < SHORT_WINDOW_DAYS)
        {
            triggered_rules.push("P7-SHORT-BID-WINDOW");
        }
        if evaluable_bid_rows.len() >= AUTHORITY_MIN_EVALUABLE_TENDERS
            && authority_single_bid_rate_pct_raw.unwrap_or(0.0) > AUTHORITY_HIGH_SB_RATE_PCT
        {
            triggered_rules.push("P7-HIGH-AUTHORITY-SB-RATE");
        }

        if target_value >= 100_000_000.0
            || (target_value >= 10_000_000.0
                && target
                    .bid_window_days
                    .is_some_and(|d| d < CRITICAL_SHORT_WINDOW_DAYS))
        {
            Severity::Critical
        } else if target_value >= 10_000_000.0
            || target
                .bid_window_days
                .is_some_and(|d| d < SHORT_WINDOW_DAYS)
            || (single_bid_mechanism == "single_qualified_after_rejection"
                && target.bids_received.unwrap_or(0) >= 3)
        {
            Severity::High
        } else if target_value >= 2_500_000.0
            || (evaluable_bid_rows.len() >= AUTHORITY_MIN_EVALUABLE_TENDERS
                && authority_single_bid_rate_pct_raw.unwrap_or(0.0) > AUTHORITY_HIGH_SB_RATE_PCT)
        {
            Severity::Medium
        } else {
            Severity::Low
        }
    } else if check_repeat_winner
        && repeat_winner_triggered
        && (exemption_status == "none_recorded" || exempt_override)
    {
        signal_category = "repeat_winner_concentration";
        rule_triggered = "P7-REPEAT-WINNER";
        verdict = "flagged_repeat_winner";
        triggered_rules.push("P7-REPEAT-WINNER");
        if winner_total_wins >= REPEAT_WINNER_PERSISTENT_WINS {
            triggered_rules.push("P7-PERSISTENT-MULTI-AWARD");
        }
        if consecutive_win_streak >= REPEAT_WINNER_STREAK_MIN {
            triggered_rules.push("P7-CONSECUTIVE-WIN-STREAK");
        }
        if authority_awarded_tenders >= AUTHORITY_MIN_EVALUABLE_TENDERS
            && winner_share_by_count_pct_raw.unwrap_or(0.0) >= REPEAT_WINNER_SHARE_COUNT_PCT
        {
            triggered_rules.push("P7-HIGH-AWARD-COUNT-SHARE");
        }
        if authority_valued_awards >= AUTHORITY_MIN_EVALUABLE_TENDERS
            && winner_share_by_value_pct_raw.unwrap_or(0.0) >= REPEAT_WINNER_SHARE_VALUE_PCT
        {
            triggered_rules.push("P7-HIGH-AWARD-VALUE-SHARE");
        }
        if exempt_override {
            triggered_rules.push("P7-REPEATED-DIRECT-OR-EXEMPT-DOMINANCE");
        }

        if winner_total_wins >= 10
            || (winner_share_by_value_pct_raw.unwrap_or(0.0) >= 50.0
                && winner_cohort_total_inr >= 50_000_000.0)
            || winner_cohort_total_inr >= 250_000_000.0
        {
            Severity::Critical
        } else if winner_total_wins >= 5
            || winner_share_by_value_pct_raw.unwrap_or(0.0) >= 40.0
            || winner_cohort_total_inr >= 50_000_000.0
        {
            Severity::High
        } else {
            Severity::Medium
        }
    } else if exemption_status == "none_recorded"
        && ((check_single_bidder
            && ((target_value >= PROCESS_GAP_MIN_VALUE_INR
                && target
                    .bid_window_days
                    .is_some_and(|d| d < CRITICAL_SHORT_WINDOW_DAYS)
                && low_competition_for_process_gap)
                || (target_value >= PROCESS_GAP_14D_MIN_VALUE_INR
                    && target
                        .bid_window_days
                        .is_some_and(|d| d < SHORT_WINDOW_DAYS)
                    && low_competition_for_process_gap)))
            || (check_repeat_winner
                && target.effective_bids.is_none()
                && !target_winner_key.is_empty()
                && winner_total_wins >= REPEAT_WINNER_MIN_WINS))
    {
        signal_category = "short_window_or_process_gap";
        rule_triggered = "P7-PROCESS-GAP";
        verdict = "flagged_process_gap";
        triggered_rules.push("P7-PROCESS-GAP");
        if target
            .bid_window_days
            .is_some_and(|d| d < SHORT_WINDOW_DAYS)
        {
            triggered_rules.push("P7-SHORT-BID-WINDOW");
        }
        if target.effective_bids.is_none() && winner_total_wins >= REPEAT_WINNER_MIN_WINS {
            triggered_rules.push("P7-UNRECORDED-BID-COUNT-REPEAT-WINNER");
        }
        if target_value >= 50_000_000.0
            && target
                .bid_window_days
                .is_some_and(|d| d < CRITICAL_SHORT_WINDOW_DAYS)
        {
            Severity::High
        } else {
            Severity::Medium
        }
    } else {
        // qualified_bid_count == 0 or unknown bid count in single_bidder mode MUST NEVER clear as competitive!
        if check_single_bidder && target.effective_bids.is_none_or(|b| b == 0) {
            let reason = if target.qualified_bids == Some(0) {
                "zero_qualified_bids"
            } else {
                "unrecorded_bid_count"
            };
            let mut meta = Map::new();
            meta.insert("verdict".into(), json!("unevaluable"));
            meta.insert("reason".into(), json!(reason));
            meta.insert("exemption_status".into(), json!(exemption_status));
            meta.insert("bid_count".into(), json!(target.bids_received));
            meta.insert("effective_bids".into(), json!(target.effective_bids));
            meta.insert("winner_name".into(), json!(safe_winner));
            meta.insert("winner_total_wins".into(), json!(winner_total_wins));
            meta.insert("unevaluable_count".into(), json!(1));
            meta.insert("amount_type".into(), json!(target.amount_type));
            meta.insert(
                "summary".into(),
                json!(format!(
                    "P7 unevaluable ({safe_case_key_early}): {safe_target_ref} has effective_bids={:?} (bids_received={:?}, qualified_bids={:?}); cannot clear as competitive.",
                    target.effective_bids, target.bids_received, target.qualified_bids
                )),
            );
            return Ok(EngineOutput {
                leads: Vec::new(),
                cleared_count: 0,
                unevaluable_count: 1,
                monetary_audited_inr: audited_inr,
                omitted_leads: 0,
                amount_type: target.amount_type.clone(),
                engine_meta: meta,
            });
        }

        let mut meta = Map::new();
        meta.insert("verdict".into(), json!("cleared_competitive"));
        meta.insert("exemption_status".into(), json!(exemption_status));
        meta.insert("bid_count".into(), json!(target.bids_received));
        meta.insert("effective_bids".into(), json!(target.effective_bids));
        meta.insert("winner_name".into(), json!(safe_winner));
        meta.insert("winner_total_wins".into(), json!(winner_total_wins));
        meta.insert("unevaluable_count".into(), json!(0));
        meta.insert("amount_type".into(), json!(target.amount_type));
        meta.insert(
            "summary".into(),
            json!(format!(
                "P7 cleared ({safe_case_key_early}, cleared_competitive): {safe_target_ref} drew {:?} effective bid(s) and winner wins={winner_total_wins} stayed within norms.",
                target.effective_bids
            )),
        );
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: audited_inr,
            omitted_leads: 0,
            amount_type: target.amount_type.clone(),
            engine_meta: meta,
        });
    };

    let fallback_title = format!("Tender {safe_target_ref}");
    let safe_title = truncate_scrubbed_then_neutralize(
        if target.title.is_empty() {
            &fallback_title
        } else {
            &target.title
        },
        180,
        false,
    );
    let safe_category = truncate_scrubbed_then_neutralize(
        if target.category.is_empty() {
            "Public Procurement"
        } else {
            &target.category
        },
        100,
        false,
    );
    let safe_portal = truncate_scrubbed_then_neutralize(&portal, 100, false);

    let is_generic_jur = |j: &str| {
        matches!(
            j.trim().to_lowercase().as_str(),
            "" | "union of india" | "india" | "unspecified"
        )
    };
    let resolved_jurisdiction = if !is_generic_jur(&spec_jurisdiction) {
        spec_jurisdiction.clone()
    } else if !is_generic_jur(&target.jurisdiction) {
        target.jurisdiction.clone()
    } else if !spec_jurisdiction.is_empty() {
        spec_jurisdiction.clone()
    } else if !target.jurisdiction.is_empty() {
        target.jurisdiction.clone()
    } else {
        "Union of India".to_string()
    };
    let safe_jurisdiction = neutralize_external_text(&resolved_jurisdiction);
    let safe_tender_id = neutralize_external_text(&target.tender_id);
    let safe_ocid = neutralize_external_text(&target.ocid);
    let safe_case_key = neutralize_external_text(&case_key);
    let safe_target_ref = neutralize_external_text(target_ref);
    let safe_winner_key = neutralize_external_text(&target_winner_key);
    let safe_portal_key = neutralize_external_text(&portal_key);
    let safe_authority_key = neutralize_external_text(&authority_key);
    let safe_award_currency = neutralize_external_text(&target.award_currency);
    let safe_estimate_currency = neutralize_external_text(&target.estimate_currency);
    let governing = governing_instrument(&resolved_jurisdiction, &jurisdiction_level);

    let far_future = NaiveDate::from_ymd_opt(9999, 12, 31).unwrap_or(NaiveDate::MAX);
    let mut sorted_winner_rows = winner_rows.clone();
    sorted_winner_rows.sort_by(|a, b| {
        let da = a.award_date.or(a.publish_date).unwrap_or(far_future);
        let db = b.award_date.or(b.publish_date).unwrap_or(far_future);
        let ka = if !a.tender_id.is_empty() {
            a.tender_id.as_str()
        } else if !a.ocid.is_empty() {
            a.ocid.as_str()
        } else {
            a.dedup_key.as_str()
        };
        let kb = if !b.tender_id.is_empty() {
            b.tender_id.as_str()
        } else if !b.ocid.is_empty() {
            b.ocid.as_str()
        } else {
            b.dedup_key.as_str()
        };
        da.cmp(&db).then_with(|| ka.cmp(kb))
    });
    let mut related_ids: Vec<String> = Vec::new();
    for r in &sorted_winner_rows {
        let rid = if !r.tender_id.is_empty() {
            r.tender_id.as_str()
        } else {
            r.ocid.as_str()
        };
        if !rid.is_empty() {
            let safe_rid = neutralize_external_text(rid);
            if !safe_rid.is_empty() && !related_ids.iter().any(|x| x == &safe_rid) {
                related_ids.push(safe_rid);
            }
        }
        if related_ids.len() >= 10 {
            break;
        }
    }

    let mut locator_parts = vec![format!("row={}", target.row_index)];
    if !safe_tender_id.is_empty() {
        locator_parts.push(format!("tender_id={safe_tender_id}"));
    }
    if !safe_ocid.is_empty() && safe_ocid != safe_tender_id {
        locator_parts.push(format!("ocid={safe_ocid}"));
    }
    let source_locator = locator_parts.join("; ");

    let retrieval_url =
        safe_citation_url(first_non_blank_key(ctx, &["retrieval_url", "dataset_url"]));
    let expected_sha = {
        let exp = val_to_str(ctx.get("expected_sha256")).trim().to_lowercase();
        if !exp.is_empty() {
            exp
        } else {
            val_to_str(ctx.get("observed_sha256")).trim().to_lowercase()
        }
    };
    let sec_url = safe_citation_url(first_non_blank_key(
        ctx,
        &["secondary_url", "secondary_dataset_url"],
    ));
    let sec_sha = val_to_str(first_non_blank_key(
        ctx,
        &[
            "secondary_expected_sha256",
            "secondary_observed_sha256",
            "secondary_sha256",
        ],
    ))
    .trim()
    .to_lowercase();
    let landing_url = [
        safe_citation_url(selector.get("record_url")),
        safe_citation_str(&target.record_url),
        safe_citation_url(ctx.get("source_landing_page")),
        safe_citation_url(ctx.get("source_url")),
        retrieval_url.clone(),
    ]
    .into_iter()
    .find(|u| !u.is_empty())
    .unwrap_or_default();
    let official_publisher = {
        let s = neutralize_external_text(val_to_str(ctx.get("official_publisher")).trim());
        if s.is_empty() {
            safe_authority.clone()
        } else {
            s
        }
    };

    let bid_phrase = if single_bid_mechanism == "single_qualified_after_rejection" {
        format!(
            "1 technically qualified bid out of {} received",
            target.bids_received.unwrap_or(1)
        )
    } else if let Some(eb) = target.effective_bids {
        format!("{eb} bid(s) recorded")
    } else {
        "bidder count unrecorded".to_string()
    };
    let winner_phrase = if safe_winner.is_empty() {
        "unrecorded supplier"
    } else {
        safe_winner.as_str()
    };

    let lead_title = match signal_category {
        "single_bidder_repeat_winner" => format!(
            "Procurement Pattern Lead: Single-Bidder & Repeat-Winner Tender ({winner_total_wins} wins) — {safe_authority}"
        ),
        "unexplained_single_bidder" => {
            format!("Procurement Pattern Lead: Single-Bidder Competitive Tender — {safe_authority}")
        }
        "repeat_winner_concentration" => format!(
            "Procurement Pattern Lead: Repeat-Winner Concentration ({winner_total_wins} awards) — {safe_authority}"
        ),
        // `short_window_or_process_gap` also covers repeat winners whose bid count is unrecorded,
        // so the title may only claim a short window when that rule actually fired.
        _ if triggered_rules.contains(&"P7-SHORT-BID-WINDOW") => {
            format!("Procurement Pattern Lead: Short Bid Window — {safe_authority}")
        }
        _ if triggered_rules.contains(&"P7-UNRECORDED-BID-COUNT-REPEAT-WINNER") => format!(
            "Procurement Pattern Lead: Repeat Winner, Bid Count Not Recorded ({winner_total_wins} awards) — {safe_authority}"
        ),
        _ => format!("Procurement Pattern Lead: Process Gap — {safe_authority}"),
    };

    let mut share_bits: Vec<String> = Vec::new();
    if let Some(sc) = winner_share_by_count_pct_raw {
        share_bits.push(format!(
            "{}% of {authority_awarded_tenders} authority awards",
            format_pct_for_display(sc, winner_count_share_cutoffs)
        ));
    }
    if let Some(sv) = winner_share_by_value_pct_raw {
        share_bits.push(format!(
            "{}% by value",
            format_pct_for_display(sv, winner_value_share_cutoffs)
        ));
    }
    let share_clause = if share_bits.is_empty() {
        String::new()
    } else {
        format!(" ({})", share_bits.join(", "))
    };
    let window_clause = target
        .bid_window_days
        .map(|d| format!(" The bid window was {d} day(s)."))
        .unwrap_or_default();
    let cohort_value = if winner_cohort_total_inr > 0.0 {
        format!(
            "{} in recorded INR awards",
            format_inr_brief(Some(winner_cohort_total_inr))
        )
    } else {
        "no recorded positive INR award amount".to_string()
    };
    let cohort_clause = if winner_total_wins >= 2 {
        format!(
            " The same normalized winner ({winner_phrase}) appears on {winner_total_wins} award(s) ({winner_single_bid_wins} single-bid){share_clause}, with {cohort_value} and a maximum streak of {consecutive_win_streak}."
        )
    } else {
        String::new()
    };

    let consortium_split_assumed_equal = target.consortium_split_assumed_equal
        || (target.supplier_values_inr.is_empty()
            && target.award_value_inr.is_some_and(|v| v > 0.0)
            && target.normalized_suppliers.len() > 1)
        || winner_rows.iter().any(|r| {
            r.consortium_split_assumed_equal
                || (r.supplier_values_inr.is_empty()
                    && r.award_value_inr.is_some_and(|v| v > 0.0)
                    && r.normalized_suppliers.len() > 1)
        });
    let consortium_disclosure = if consortium_split_assumed_equal {
        " At least one multi-supplier award lacked a consistent breakdown, so the calculation assumes equal shares for that award (consortium_split_assumed_equal=true)."
    } else {
        ""
    };

    let safe_proc_method = neutralize_external_text(resolved_proc_method);
    let amount_phrase = match target.amount_type.as_str() {
        "tender_estimate" => format!(
            "a tender estimate of {}",
            format_inr_brief(target.value_inr)
        ),
        "award_value" => format!("an award value of {}", format_inr_brief(target.value_inr)),
        _ => "no recorded INR value".to_string(),
    };
    let supplier_phrase = if safe_winner.is_empty() {
        "The record names no supplier.".to_string()
    } else {
        format!("The record lists {winner_phrase} as a supplier.")
    };
    let summary = format!(
        "Public procurement observation on {safe_portal} ({safe_jurisdiction}, {target_fy}) for {safe_authority}. Tender '{safe_title}' (ref. {safe_target_ref}, method {safe_proc_method}, exemption {exemption_status}) recorded {bid_phrase} and {amount_phrase}. {supplier_phrase}{window_clause}{cohort_clause}{consortium_disclosure} The governing benchmark is {governing}."
    );

    let mut citations: Vec<Citation> = Vec::new();
    let opt_str = |s: &str| (!s.is_empty()).then(|| s.to_string());

    // Citation 1: primary_tender
    {
        let mut extra = Map::new();
        extra.insert("landing_url".into(), json!(landing_url));
        extra.insert("source_landing_page".into(), json!(landing_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert("source_locator".into(), json!(source_locator));
        extra.insert("tender_id".into(), json!(safe_tender_id));
        extra.insert("ocid".into(), json!(safe_ocid));
        let (src_url, src_sha) = if !retrieval_url.is_empty() {
            (retrieval_url.clone(), opt_str(&expected_sha))
        } else {
            (landing_url.clone(), None)
        };
        let adt = target
            .award_date
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "unrecorded".to_string());
        citations.push(Citation {
            role: Some("primary_tender".to_string()),
            source_url: opt_str(&src_url),
            source_sha256: src_sha,
            excerpt: Some(format!(
                "{safe_target_ref}: '{safe_title}' | authority={safe_authority} | method={safe_proc_method} | {bid_phrase} | {}={} | award_date={adt} | winner={winner_phrase}",
                target.amount_type,
                format_inr_brief(target.value_inr)
            )),
            extra,
            ..Default::default()
        });
    }

    // Citation 2: repeat_winner_cohort
    if winner_total_wins >= 2 {
        let uses_secondary = !sec_url.is_empty()
            && winner_rows
                .iter()
                .any(|r| doc_role_is_secondary(&r.doc_role) || !r.secondary_sha256.is_empty());
        let (cohort_url, cohort_sha) = if uses_secondary {
            let csha = if !sec_sha.is_empty() {
                Some(sec_sha.clone())
            } else {
                winner_rows
                    .iter()
                    .find(|r| !r.secondary_sha256.is_empty())
                    .map(|r| r.secondary_sha256.clone())
            };
            (sec_url.clone(), csha)
        } else if !retrieval_url.is_empty() {
            (retrieval_url.clone(), opt_str(&expected_sha))
        } else {
            (landing_url.clone(), None)
        };
        let mut extra = Map::new();
        extra.insert("landing_url".into(), json!(landing_url));
        extra.insert("source_landing_page".into(), json!(landing_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert(
            "source_locator".into(),
            json!(format!(
                "authority={safe_authority}; winner={safe_winner_key}; wins={winner_total_wins}; single_bid_wins={winner_single_bid_wins}"
            )),
        );
        let refs_joined: String = related_ids
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        citations.push(Citation {
            role: Some("repeat_winner_cohort".to_string()),
            source_url: opt_str(&cohort_url),
            source_sha256: cohort_sha,
            excerpt: Some(format!(
                "Repeat-winner cohort for {winner_phrase} at {safe_authority}: {winner_total_wins} award(s) ({winner_single_bid_wins} single-bidder), {cohort_value}, refs: {refs_joined}"
            )),
            extra,
            ..Default::default()
        });
    }

    // Citation 3: statutory_benchmark
    {
        let (bench_url, bench_sha) = if !retrieval_url.is_empty() {
            (retrieval_url.clone(), opt_str(&expected_sha))
        } else {
            (landing_url.clone(), None)
        };
        let bench_landing = if !landing_url.is_empty() {
            landing_url.clone()
        } else {
            bench_url.clone()
        };
        let mut extra = Map::new();
        extra.insert("landing_url".into(), json!(bench_landing));
        extra.insert("source_landing_page".into(), json!(bench_landing));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert(
            "source_locator".into(),
            json!(format!(
                "rule={rule_triggered}; jurisdiction={safe_jurisdiction}"
            )),
        );
        let rate_str = authority_single_bid_rate_pct_raw
            .map(|r| format!("{}%", format_pct_for_display(r, authority_sb_rate_cutoffs)))
            .unwrap_or_else(|| "unrecorded".to_string());
        citations.push(Citation {
            role: Some("statutory_benchmark".to_string()),
            source_url: opt_str(&bench_url),
            source_sha256: bench_sha,
            excerpt: Some(format!(
                "{rule_triggered} ({signal_category}): evaluated against {governing}; authority_single_bid_rate={rate_str} across {} evaluable tender(s).",
                evaluable_bid_rows.len()
            )),
            extra,
            ..Default::default()
        });
    }

    let mut metrics = Map::new();
    metrics.insert("case_key".into(), json!(safe_case_key));
    metrics.insert("audit_mode".into(), json!(audit_mode));
    metrics.insert("verdict".into(), json!(verdict));
    metrics.insert("signal_category".into(), json!(signal_category));
    metrics.insert("triggered_rules".into(), json!(triggered_rules));
    metrics.insert("portal".into(), json!(safe_portal));
    metrics.insert("portal_key".into(), json!(safe_portal_key));
    metrics.insert("authority".into(), json!(safe_authority));
    metrics.insert("authority_key".into(), json!(safe_authority_key));
    metrics.insert("jurisdiction".into(), json!(safe_jurisdiction));
    metrics.insert("jurisdiction_level".into(), json!(jurisdiction_level));
    metrics.insert("tender_id".into(), json!(safe_tender_id));
    metrics.insert("ocid".into(), json!(safe_ocid));
    metrics.insert("tender_title".into(), json!(safe_title));
    metrics.insert("item_category".into(), json!(safe_category));
    metrics.insert("procurement_method".into(), json!(safe_proc_method));
    metrics.insert("exemption_status".into(), json!(exemption_status));
    metrics.insert(
        "award_currency".into(),
        if safe_award_currency.is_empty() {
            Value::Null
        } else {
            json!(safe_award_currency)
        },
    );
    metrics.insert(
        "estimate_currency".into(),
        if safe_estimate_currency.is_empty() {
            Value::Null
        } else {
            json!(safe_estimate_currency)
        },
    );
    metrics.insert("non_inr_excluded".into(), json!(target.non_inr_excluded));
    metrics.insert(
        "all_suppliers".into(),
        json!(target
            .all_suppliers
            .iter()
            .map(|s| neutralize_external_text(s))
            .collect::<Vec<_>>()),
    );
    metrics.insert("awards_count".into(), json!(target.awards.len()));
    metrics.insert("bids_received".into(), json!(target.bids_received));
    metrics.insert(
        "technically_qualified_bids".into(),
        json!(target.qualified_bids),
    );
    metrics.insert("effective_bids".into(), json!(target.effective_bids));
    metrics.insert("single_bid_mechanism".into(), json!(single_bid_mechanism));
    metrics.insert("bid_window_days".into(), json!(target.bid_window_days));
    metrics.insert(
        "publish_date".into(),
        json!(target
            .publish_date
            .map(|d| d.format("%Y-%m-%d").to_string())),
    );
    metrics.insert(
        "close_date".into(),
        json!(target.close_date.map(|d| d.format("%Y-%m-%d").to_string())),
    );
    metrics.insert(
        "award_date".into(),
        json!(target.award_date.map(|d| d.format("%Y-%m-%d").to_string())),
    );
    metrics.insert("fiscal_year".into(), json!(target_fy));
    metrics.insert("fiscal_year_start".into(), json!(fy_start));
    metrics.insert("fiscal_year_end".into(), json!(fy_end));
    metrics.insert("amount_type".into(), json!(target.amount_type));
    metrics.insert(
        "award_value_inr".into(),
        target
            .award_value_inr
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert(
        "tender_estimate_inr".into(),
        target
            .tender_estimate_inr
            .map(|v| json!(round_dp(v, 2)))
            .unwrap_or(Value::Null),
    );
    metrics.insert("winner_name".into(), json!(safe_winner));
    metrics.insert("normalized_winner_key".into(), json!(safe_winner_key));
    metrics.insert("winner_total_wins".into(), json!(winner_total_wins));
    metrics.insert(
        "winner_single_bid_wins".into(),
        json!(winner_single_bid_wins),
    );
    metrics.insert(
        "winner_cohort_total_inr".into(),
        json!((winner_valued_awards > 0).then_some(winner_cohort_total_inr)),
    );
    metrics.insert("winner_valued_awards".into(), json!(winner_valued_awards));
    metrics.insert(
        "consortium_split_assumed_equal".into(),
        json!(consortium_split_assumed_equal),
    );
    metrics.insert(
        "winner_share_by_count_pct".into(),
        json!(winner_share_by_count_pct),
    );
    metrics.insert(
        "winner_share_by_value_pct".into(),
        json!(winner_share_by_value_pct),
    );
    metrics.insert(
        "consecutive_win_streak".into(),
        json!(consecutive_win_streak),
    );
    metrics.insert(
        "authority_awarded_tenders".into(),
        json!(authority_awarded_tenders),
    );
    metrics.insert(
        "authority_valued_awards".into(),
        json!(authority_valued_awards),
    );
    metrics.insert(
        "authority_cohort_tenders".into(),
        json!(authority_cohort_tenders),
    );
    metrics.insert(
        "authority_single_bid_rate_pct".into(),
        json!(authority_single_bid_rate_pct),
    );
    metrics.insert("related_tender_ids".into(), json!(related_ids));
    metrics.insert("governing_instrument".into(), json!(governing));
    metrics.insert("source_locator".into(), json!(source_locator));
    metrics.insert(
        "is_anchor_case".into(),
        json!(spec
            .get("is_anchor_case")
            .and_then(Value::as_bool)
            .unwrap_or(false)),
    );

    let (lead_source_url, lead_artifact_sha256) = if !retrieval_url.is_empty() {
        (Some(retrieval_url.clone()), opt_str(&expected_sha))
    } else if !landing_url.is_empty() {
        (Some(landing_url.clone()), None)
    } else {
        (None, None)
    };

    let title_trunc = truncate_scrubbed_then_neutralize(&lead_title, 200, false);
    let lead = AuditLead {
        title: title_trunc,
        summary,
        methodology_code: ONLY_ONE_BID_METHODOLOGY.to_string(),
        entity_name: safe_authority.clone(),
        jurisdiction: safe_jurisdiction,
        fiscal_year: target_fy,
        fiscal_year_start: fy_start,
        fiscal_year_end: fy_end,
        monetary_exposure_inr: audited_inr,
        severity,
        anomaly_metrics: metrics,
        rule_triggered: rule_triggered.to_string(),
        source_url: lead_source_url,
        artifact_sha256: lead_artifact_sha256,
        source_locator: Some(source_locator),
        citations,
        benign_explanations: BENIGN_EXPLANATIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        suggested_authority: safe_authority.clone(),
        amount_type: Some(target.amount_type.clone()),
        ..Default::default()
    };

    let run_summary = format!(
        "P7 flagged {safe_target_ref} ({safe_authority}): {signal_category} (bids={:?}, winner_wins={winner_total_wins}, target={}).",
        target.effective_bids,
        format_inr_brief(target.value_inr)
    );
    let mut meta = Map::new();
    meta.insert("summary".into(), json!(run_summary));
    meta.insert("verdict".into(), json!(verdict));
    meta.insert("signal_category".into(), json!(signal_category));
    meta.insert("unevaluable_count".into(), json!(0));
    meta.insert("amount_type".into(), json!(target.amount_type));
    meta.insert("case_key".into(), json!(safe_case_key_early));

    Ok(EngineOutput {
        leads: vec![lead],
        cleared_count: 0,
        unevaluable_count: 0,
        monetary_audited_inr: audited_inr,
        omitted_leads: 0,
        amount_type: target.amount_type.clone(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(val: Value) -> Record {
        val.as_object().cloned().unwrap_or_default()
    }

    fn base_ctx(spec: Value) -> Context {
        let mut ctx = Context::new();
        ctx.insert("only_one_bid".into(), spec);
        ctx
    }

    #[test]
    fn unknown_bidder_qualification_never_emits_single_bidder_lead_and_zero_qualified_is_unevaluable(
    ) {
        // 1) Raw OCDS bids array with 1 valid + 1 unjudged ("submitted") -> qualified_bids=None -> falls back to bids_received=2 -> cleared_competitive!
        let recs_unjudged = vec![rec(json!({
            "tender_id": "T-UNJ",
            "buyer_name": "PWD",
            "vendor_name": "Alpha Builders",
            "bid_count": 2,
            "bids": {"details": [{"status": "valid"}, {"status": "submitted"}]},
            "award_value_inr": 5_000_000.0
        }))];
        let ctx = base_ctx(json!({
            "case_key": "unj-1",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-UNJ"}
        }));
        let out = run_p7(&recs_unjudged, &ctx).expect("p7 unjudged");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 1);

        // 2) qualified_bid_count == 0 with bids_received == 1 -> unevaluable (NOT cleared_competitive, NOT flagged)!
        let recs_zero_q = vec![rec(json!({
            "tender_id": "T-ZEROQ",
            "buyer_name": "PWD",
            "vendor_name": "Alpha Builders",
            "bid_count": 1,
            "qualified_bid_count": 0,
            "award_value_inr": 5_000_000.0
        }))];
        let ctx_zero = base_ctx(json!({
            "case_key": "zero-q",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-ZEROQ"}
        }));
        let out_zero = run_p7(&recs_zero_q, &ctx_zero).expect("p7 zero q");
        assert!(out_zero.leads.is_empty());
        assert_eq!(out_zero.unevaluable_count, 1);
        assert_eq!(out_zero.cleared_count, 0);
        assert_eq!(
            out_zero.engine_meta.get("reason"),
            Some(&json!("zero_qualified_bids"))
        );
    }

    #[test]
    fn non_inr_currency_exclusion_and_multi_lot_aggregation_and_unsafe_record_url() {
        let records = vec![
            // Same tender_id with 2 distinct lots -> aggregate award values & suppliers, count tender ONCE
            rec(json!({
                "tender_id": "T-LOT",
                "lot_id": "LOT-1",
                "buyer_name": "Metro Rail",
                "vendor_name": "Vendor One",
                "bid_count": 1,
                "award_value_inr": 2_000_000.0,
                "record_url": "javascript:alert(1)"
            })),
            rec(json!({
                "tender_id": "T-LOT",
                "lot_id": "LOT-2",
                "buyer_name": "Metro Rail",
                "vendor_name": "Vendor Two",
                "bid_count": 1,
                "award_value_inr": 3_000_000.0,
                "record_url": "https://eprocure.gov.in/t-lot"
            })),
        ];
        let ctx = base_ctx(json!({
            "case_key": "lot-1",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-LOT"}
        }));
        let out = run_p7(&records, &ctx).expect("p7 multi-lot");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].monetary_exposure_inr, 5_000_000.0);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("authority_cohort_tenders"),
            Some(&json!(1))
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("awards_count"),
            Some(&json!(2))
        );
        // javascript: URL rejected so citation uses https://eprocure.gov.in/t-lot
        assert_eq!(
            out.leads[0].citations[0].source_url.as_deref(),
            Some("https://eprocure.gov.in/t-lot")
        );

        // Non-INR currency (USD) excluded!
        let usd_recs = vec![rec(json!({
            "tender_id": "T-USD",
            "buyer_name": "Global Agency",
            "vendor_name": "Foreign Corp",
            "bid_count": 1,
            "award_value_inr": 100_000.0,
            "award_currency": "USD"
        }))];
        let ctx_usd = base_ctx(json!({
            "case_key": "usd-1",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-USD"}
        }));
        let out_usd = run_p7(&usd_recs, &ctx_usd).expect("p7 usd");
        assert_eq!(out_usd.leads.len(), 1);
        assert_eq!(out_usd.leads[0].monetary_exposure_inr, 0.0);
        assert_eq!(
            out_usd.leads[0].anomaly_metrics.get("non_inr_excluded"),
            Some(&json!(true))
        );
    }

    #[test]
    fn cross_shard_exemption_preserved_blank_field_map_no_fallthrough_and_repeat_winner_respects_pac(
    ) {
        // Primary lacks procurement_method (must NOT default to "open" before merge), secondary supplies "direct_exempt" + PAC rationale
        let records = vec![
            rec(json!({
                "document": "primary",
                "tender_id": "T-EX",
                "buyer_name": "AIIMS",
                "vendor_name": "MedTech OEM",
                "bid_count": 1,
                "award_value_inr": 10_000_000.0
            })),
            rec(json!({
                "document": "secondary",
                "tender_id": "T-EX",
                "procurement_method": "direct_exempt",
                "exemption_reason": "PAC proprietary OEM spares under GFR 166"
            })),
        ];
        // Test BOTH single_bidder and repeat_winner modes respect PAC/OEM exemption
        for mode in ["single_bidder", "repeat_winner"] {
            let ctx = base_ctx(json!({
                "case_key": "ex-1",
                "audit_mode": mode,
                "record_selector": {"match_field": "tender_id", "match_value": "T-EX"}
            }));
            let out = run_p7(&records, &ctx).expect("p7 exempt");
            assert!(
                out.leads.is_empty(),
                "mode={mode} should clear PAC/OEM exemption"
            );
            assert_eq!(out.cleared_count, 1);
            assert_eq!(
                out.engine_meta.get("verdict"),
                Some(&json!("cleared_exempt"))
            );
        }

        // Blank field_map column MUST NOT fall through to default bid_count column
        let fmap_recs = vec![rec(json!({
            "tender_id": "T-FMAP",
            "buyer_name": "Dept X",
            "vendor_name": "Vendor X",
            "bid_count": 1,
            "custom_bids": ""
        }))];
        let ctx_fmap = base_ctx(json!({
            "case_key": "fmap-1",
            "audit_mode": "single_bidder",
            "field_map": {"bid_count": "custom_bids"},
            "record_selector": {"match_field": "tender_id", "match_value": "T-FMAP"}
        }));
        let out_fmap = run_p7(&fmap_recs, &ctx_fmap).expect("p7 fmap");
        assert!(out_fmap.leads.is_empty());
        assert_eq!(out_fmap.unevaluable_count, 1);
    }

    #[test]
    fn combined_sb_rw_requires_repeat_winner_triggered_or_2_sb_wins() {
        // 3 total wins across 20 authority awards (15% share < 25%, not consecutive, only 1 SB win) ->
        // repeat_winner_triggered is FALSE and winner_single_bid_wins == 1 < 2 -> MUST fire P7-SINGLE-BID, NOT P7-COMBINED-SB-RW!
        let mut recs = Vec::new();
        for i in 1..=20 {
            let is_w = i == 1 || i == 8 || i == 15;
            recs.push(rec(json!({
                "tender_id": format!("T-{i}"),
                "buyer_name": "PWD",
                "vendor_name": if is_w { "Alpha Corp" } else { "Other Corp" },
                "bid_count": if i == 1 { 1 } else { 3 },
                "award_value_inr": 2_000_000.0,
                "award_date": format!("2024-01-{:02}", i)
            })));
        }
        let ctx = base_ctx(json!({
            "case_key": "comb-guard",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "T-1"}
        }));
        let out = run_p7(&recs, &ctx).expect("p7 comb guard");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].rule_triggered, "P7-SINGLE-BID",
            "must NOT escalate to P7-COMBINED-SB-RW when repeat_winner_triggered is false and sb_wins < 2"
        );
    }

    #[test]
    fn distinct_ocids_with_same_local_tender_id_never_merge_d13() {
        let records = vec![
            rec(json!({
                "ocid": "ocds-assam-001",
                "tender_id": "NIT-01",
                "lot_id": "L1",
                "buyer_name": "Assam PWD",
                "vendor_name": "Alpha Infra",
                "bid_count": 1,
                "award_value_inr": 2_000_000.0
            })),
            rec(json!({
                "ocid": "ocds-odisha-002",
                "tender_id": "NIT-01",
                "lot_id": "L2",
                "buyer_name": "Assam PWD",
                "vendor_name": "Beta Works",
                "bid_count": 1,
                "award_value_inr": 3_500_000.0
            })),
            // Secondary shard without OCID should STILL enrich when tender_id is unique
            rec(json!({
                "ocid": "ocds-assam-003",
                "tender_id": "NIT-UNIQUE",
                "buyer_name": "Assam PWD",
                "vendor_name": "Gamma Civil",
                "bid_count": 3,
                "award_value_inr": 1_000_000.0
            })),
            rec(json!({
                "document": "secondary",
                "tender_id": "NIT-UNIQUE",
                "procurement_method": "open"
            })),
        ];

        let ctx_first = base_ctx(json!({
            "case_key": "d13-first",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "ocid", "match_value": "ocds-assam-001"}
        }));
        let out_first = run_p7(&records, &ctx_first).expect("p7 first ocid");
        assert_eq!(out_first.leads.len(), 1);
        assert_eq!(
            out_first.leads[0].monetary_exposure_inr, 2_000_000.0,
            "must NOT sum award_value_inr from a different OCID sharing local tender_id"
        );
        assert_eq!(
            out_first.leads[0]
                .anomaly_metrics
                .get("authority_cohort_tenders"),
            Some(&json!(3)),
            "both distinct OCIDs plus NIT-UNIQUE must count as 3 separate tenders"
        );

        let ctx_second = base_ctx(json!({
            "case_key": "d13-second",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "ocid", "match_value": "ocds-odisha-002"}
        }));
        let out_second = run_p7(&records, &ctx_second).expect("p7 second ocid");
        assert_eq!(out_second.leads.len(), 1);
        assert_eq!(
            out_second.leads[0].monetary_exposure_inr, 3_500_000.0,
            "second OCID must remain intact and locateable on its own"
        );
    }

    #[test]
    fn cancelled_and_unsuccessful_awards_excluded_from_exposure_d16() {
        // 1. Single OCDS record with a cancelled award + active replacement award
        let records = vec![rec(json!({
            "ocid": "ocds-d16-1",
            "tender_id": "T-D16-1",
            "buyer_name": "State Health Dept",
            "bid_count": 1,
            "vendor_name": "Cancelled Vendor",
            "award_value_inr": 9_000_000.0,
            "total_award_value_inr": 14_000_000.0,
            "awards": [
                {
                    "id": "AW-OLD",
                    "status": "cancelled",
                    "value": {"amount": 9_000_000.0, "currency": "INR"},
                    "suppliers": [{"name": "Cancelled Vendor"}]
                },
                {
                    "id": "AW-UNSUCC",
                    "status": "unsuccessful",
                    "value": {"amount": 1_500_000.0, "currency": "INR"},
                    "suppliers": [{"name": "Failed Vendor"}]
                },
                {
                    "id": "AW-ACTIVE",
                    "status": "active",
                    "value": {"amount": 5_000_000.0, "currency": "INR"},
                    "suppliers": [{"name": "Replacement Vendor"}]
                }
            ]
        }))];
        let ctx = base_ctx(json!({
            "case_key": "d16-mixed",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "ocid", "match_value": "ocds-d16-1"}
        }));
        let out = run_p7(&records, &ctx).expect("p7 mixed awards");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].monetary_exposure_inr, 5_000_000.0,
            "only active replacement award value must count toward exposure"
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("awards_count"),
            Some(&json!(1))
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("winner_name"),
            Some(&json!("Replacement Vendor"))
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("all_suppliers"),
            Some(&json!(["Replacement Vendor"]))
        );

        // 2. Same-shard multi-lot rows where one row is cancelled and another is its active replacement
        let lot_rows = vec![
            rec(json!({
                "ocid": "ocds-d16-2",
                "tender_id": "T-D16-2",
                "lot_id": "LOT-OLD",
                "award_status": "cancelled",
                "buyer_name": "State PWD",
                "vendor_name": "Old Contractor",
                "bid_count": 1,
                "award_value_inr": 4_000_000.0
            })),
            rec(json!({
                "ocid": "ocds-d16-2",
                "tender_id": "T-D16-2",
                "lot_id": "LOT-NEW",
                "award_status": "active",
                "buyer_name": "State PWD",
                "vendor_name": "New Contractor",
                "bid_count": 1,
                "award_value_inr": 3_000_000.0
            })),
        ];
        let ctx_lot = base_ctx(json!({
            "case_key": "d16-lot",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "ocid", "match_value": "ocds-d16-2"}
        }));
        let out_lot = run_p7(&lot_rows, &ctx_lot).expect("p7 lot cancelled");
        assert_eq!(out_lot.leads.len(), 1);
        assert_eq!(
            out_lot.leads[0].monetary_exposure_inr, 3_000_000.0,
            "cancelled lot row must not be summed with replacement lot row"
        );
    }

    #[test]
    fn f068_compute_consecutive_streak_excludes_rows_missing_award_date() {
        // 4 wins by Same Vendor across undated rows -> streak must be 0 when award_date is missing!
        let undated_records = vec![
            rec(
                json!({"tender_id": "U-1", "buyer_name": "Dept S", "vendor_name": "Streak Vendor", "bid_count": 1, "award_value_inr": 1_000_000.0, "publish_date": "2024-01-01"}),
            ),
            rec(
                json!({"tender_id": "U-2", "buyer_name": "Dept S", "vendor_name": "Streak Vendor", "bid_count": 3, "award_value_inr": 1_000_000.0, "publish_date": "2024-01-05"}),
            ),
            rec(
                json!({"tender_id": "U-3", "buyer_name": "Dept S", "vendor_name": "Streak Vendor", "bid_count": 3, "award_value_inr": 1_000_000.0}),
            ),
            rec(
                json!({"tender_id": "U-4", "buyer_name": "Dept S", "vendor_name": "Other Vendor", "bid_count": 3, "award_value_inr": 1_000_000.0, "award_date": "2024-02-01"}),
            ),
        ];
        let ctx = base_ctx(json!({
            "case_key": "f068-undated",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "U-1"}
        }));
        let out = run_p7(&undated_records, &ctx).expect("p7 f068");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("consecutive_win_streak"),
            Some(&json!(0)),
            "undated awards must NOT form a chronological win streak"
        );
    }

    #[test]
    fn allocations_survive_both_ocds_import_paths() {
        use aiwatchdogs_connectors::ocds::{flatten_ocds_release, normalize_ocds_flat_row};
        let nested = rec(json!({
            "ocid":"O1", "tender":{"id":"T1","numberOfTenderers":1}, "buyer":{"name":"Metro Rail"},
            "awards":[{"id":"A1","value":{"amount":10_000_000,"currency":"INR"},
                "suppliers":[{"name":"Lead JV Partner","share_pct":"80%","other":"not needed"},
                    {"name":"Minor JV Partner","share_pct":20}]}]
        }));
        let flat = rec(json!({
            "ocid":"O1", "tender/id":"T1", "tender/numberOfTenderers":"1", "buyer/name":"Metro Rail",
            "awards/0/id":"A1","awards/0/value/amount":"1,00,00,000","awards/0/value/currency":"INR",
            "awards/0/suppliers/0/name":"Lead JV Partner","awards/0/suppliers/0/value/amount":"80,00,000",
            "awards/0/suppliers/1/name":"Minor JV Partner","awards/0/suppliers/1/amount_inr":"20,00,000"
        }));
        let ctx = base_ctx(
            json!({"case_key":"allocations","audit_mode":"single_bidder",
            "record_selector":{"match_field":"tender_id","match_value":"T1"}}),
        );
        for row in [
            flatten_ocds_release(&nested, &Map::new(), 1),
            normalize_ocds_flat_row(&flat, "tenders.csv", 1),
        ] {
            assert!(row["awards"][0]["suppliers"][0].get("other").is_none());
            let out = run_p7(&[row], &ctx).unwrap();
            assert_eq!(out.leads.len(), 1);
            let metrics = &out.leads[0].anomaly_metrics;
            assert_eq!(metrics["winner_cohort_total_inr"], json!(8_000_000.0));
            assert_eq!(metrics["consortium_split_assumed_equal"], false);
        }
    }

    #[test]
    fn allocations_inherit_the_award_currency_before_assuming_inr() {
        use aiwatchdogs_connectors::ocds::{flatten_ocds_release, normalize_ocds_flat_row};
        let nested = rec(
            json!({"jurisdiction":"India", "tender":{"id":"T1","currency":"USD","value":{"amount":11}},
            "awards":[{"currency":"USD","value":{"amount":10},"suppliers":[{"name":"A","value":{"amount":7}}]}]}),
        );
        let flat = rec(
            json!({"jurisdiction":"India","tender/id":"T1","tender/currency":"USD","tender/value/amount":11,
            "awards/0/currency":"USD","awards/0/value/amount":10,"awards/0/suppliers/0/name":"A",
            "awards/0/suppliers/0/value/amount":7}),
        );
        for row in [
            flatten_ocds_release(&nested, &Map::new(), 1),
            normalize_ocds_flat_row(&flat, "tenders.csv", 1),
        ] {
            assert_eq!(row["award_value_inr"], Value::Null);
            assert_eq!(row["tender_estimate_inr"], Value::Null);
            assert_eq!(row["awards"][0]["currency"], "USD");
            assert!(row["awards"][0]["suppliers"][0].get("value_inr").is_none());
        }
    }

    #[test]
    fn allocations_estimates_cannot_become_winner_revenue() {
        let rows = [
            rec(
                json!({"tender_id":"T1","buyer_name":"Metro Rail","bid_count":1,
            "award_value_inr":1_000_000.0,"vendor_name":"Acme"}),
            ),
            rec(
                json!({"tender_id":"T2","buyer_name":"Metro Rail","bid_count":3,
                "tender_estimate_inr":40_000_000.0,"vendor_name":"Acme"}),
            ),
            rec(
                json!({"tender_id":"T3","buyer_name":"Metro Rail","bid_count":3,
                "award_value_inr":3_000_000.0,"vendor_name":"Beta"}),
            ),
        ];
        let ctx = base_ctx(
            json!({"case_key":"allocations-estimates","audit_mode":"both",
            "record_selector":{"match_field":"tender_id","match_value":"T1"}}),
        );
        let out = run_p7(&rows, &ctx).unwrap();
        let metrics = &out.leads[0].anomaly_metrics;
        assert_eq!(metrics["winner_total_wins"], 2);
        assert_eq!(metrics["authority_awarded_tenders"], 3);
        assert_eq!(metrics["authority_valued_awards"], 2);
        assert_eq!(metrics["winner_valued_awards"], 1);
        assert_eq!(metrics["winner_cohort_total_inr"], json!(1_000_000.0));
        assert_eq!(metrics["winner_share_by_value_pct"], json!(25.0));
    }

    #[test]
    fn allocations_missing_awards_remain_unknown_even_with_an_estimate() {
        let row = rec(
            json!({"tender_id":"T1","buyer_name":"Metro Rail","bid_count":1,
            "tender_estimate_inr":1_000_000.0,"vendor_name":"Acme"}),
        );
        let ctx = base_ctx(json!({"case_key":"estimate","audit_mode":"both",
            "record_selector":{"match_field":"tender_id","match_value":"T1"}}));
        let out = run_p7(&[row], &ctx).unwrap();
        let lead = &out.leads[0];
        assert_eq!(lead.anomaly_metrics["winner_cohort_total_inr"], Value::Null);
        assert_eq!(lead.anomaly_metrics["winner_valued_awards"], 0);
        assert!(lead.summary.contains("a tender estimate"));
        assert!(!lead.summary.contains("awarded to"));
    }

    #[test]
    fn allocations_are_limited_by_each_lot_before_summing() {
        let row = rec(json!({"awards":[
            {"value":{"amount":100,"currency":"INR"},"suppliers":[{"name":"Alpha","amount_inr":1000}]},
            {"value":{"amount":900,"currency":"INR"},"suppliers":[{"name":"Beta"}]}
        ]}));
        let awards = extract_award_entries_and_suppliers(&row, "", None, "", 1, "");
        assert_eq!(awards.supplier_values_inr["alpha"], 100.0);
        assert_eq!(awards.supplier_values_inr["beta"], 900.0);
    }

    #[test]
    fn allocations_inconsistent_splits_do_not_inflate_supplier_totals() {
        for suppliers in [
            json!([{"name":"Alpha","share":"0.8%"},{"name":"Beta","share":"0.2%"}]),
            json!([{"name":"Alpha","amount_inr":90},{"name":"Beta","amount_inr":70}]),
        ] {
            let row = rec(
                json!({"awards":[{"value":{"amount":100,"currency":"INR"},"suppliers":suppliers}]}),
            );
            let awards = extract_award_entries_and_suppliers(&row, "", None, "", 1, "");
            assert!(awards.consortium_split_assumed_equal);
            assert_eq!(awards.supplier_values_inr["alpha"], 50.0);
            assert_eq!(awards.supplier_values_inr["beta"], 50.0);
        }
    }

    #[test]
    fn f069_consortium_uses_explicit_shares_or_discloses_equal_split() {
        // Case 1: Explicit per-supplier shares / amounts -> use explicit value, consortium_split_assumed_equal = false
        let explicit_recs = vec![rec(json!({
            "tender_id": "C-EXP-1",
            "buyer_name": "Metro Rail",
            "bid_count": 1,
            "awards": [{
                "id": "AW-1",
                "status": "active",
                "value": {"amount": 10_000_000.0, "currency": "INR"},
                "suppliers": [
                    {"name": "Lead JV Partner", "share_pct": 80.0},
                    {"name": "Minor JV Partner", "share_pct": 20.0}
                ]
            }]
        }))];
        let ctx_exp = base_ctx(json!({
            "case_key": "f069-explicit",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "C-EXP-1"}
        }));
        let out_exp = run_p7(&explicit_recs, &ctx_exp).expect("p7 f069 explicit");
        assert_eq!(out_exp.leads.len(), 1);
        let m_exp = &out_exp.leads[0].anomaly_metrics;
        assert_eq!(
            m_exp.get("winner_cohort_total_inr"),
            Some(&json!(8_000_000.0))
        );
        assert_eq!(
            m_exp.get("consortium_split_assumed_equal"),
            Some(&json!(false))
        );

        // Case 2: Multi-supplier award without shares -> split equally AND disclose consortium_split_assumed_equal = true
        let equal_recs = vec![rec(json!({
            "tender_id": "C-EQ-1",
            "buyer_name": "Highway Auth",
            "bid_count": 1,
            "awards": [{
                "id": "AW-EQ",
                "status": "active",
                "value": {"amount": 10_000_000.0, "currency": "INR"},
                "suppliers": [
                    {"name": "JV One"},
                    {"name": "JV Two"}
                ]
            }]
        }))];
        let ctx_eq = base_ctx(json!({
            "case_key": "f069-equal",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "C-EQ-1"}
        }));
        let out_eq = run_p7(&equal_recs, &ctx_eq).expect("p7 f069 equal");
        assert_eq!(out_eq.leads.len(), 1);
        let m_eq = &out_eq.leads[0].anomaly_metrics;
        assert_eq!(
            m_eq.get("winner_cohort_total_inr"),
            Some(&json!(5_000_000.0))
        );
        assert_eq!(
            m_eq.get("consortium_split_assumed_equal"),
            Some(&json!(true))
        );
        assert!(
            out_eq.leads[0]
                .summary
                .contains("consortium_split_assumed_equal=true"),
            "summary must disclose equal-split assumption: {}",
            out_eq.leads[0].summary
        );
    }

    #[test]
    fn ei01_all_cancelled_awards_never_flag_using_tender_estimate() {
        let records = vec![
            rec(json!({
                "ocid": "ocds-ei01-cancel",
                "tender_id": "T-CANCEL-1",
                "buyer_name": "State PWD",
                "bid_count": 1,
                "tender_estimate_inr": 25_000_000.0,
                "awards": [{
                    "id": "AW-1",
                    "status": "cancelled",
                    "value": {"amount": 25_000_000.0, "currency": "INR"},
                    "suppliers": [{"name": "Cancelled Bidder"}]
                }]
            })),
            rec(json!({
                "ocid": "ocds-ei01-ok",
                "tender_id": "T-OK-2",
                "buyer_name": "State PWD",
                "bid_count": 3,
                "award_value_inr": 10_000_000.0,
                "vendor_name": "Competitive Bidder"
            })),
        ];
        let ctx = base_ctx(json!({
            "case_key": "ei01-cancel",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "T-CANCEL-1"}
        }));
        let out = run_p7(&records, &ctx).expect("p7 ei01");
        assert!(
            out.leads.is_empty(),
            "cancelled single-bid tender must not flag"
        );
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.monetary_audited_inr, 0.0);
        assert_eq!(
            out.engine_meta.get("verdict"),
            Some(&json!("cleared_cancelled_or_retendered"))
        );

        // Cancelled tender must also be excluded from authority single-bid rate denominator
        let records_rate = vec![
            records[0].clone(),
            rec(json!({
                "ocid": "ocds-ei01-sb",
                "tender_id": "T-SB-3",
                "buyer_name": "State PWD",
                "bid_count": 1,
                "award_value_inr": 5_000_000.0,
                "vendor_name": "Active Winner"
            })),
            records[1].clone(),
        ];
        let ctx_sb = base_ctx(json!({
            "case_key": "ei01-rate",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-SB-3"}
        }));
        let out_sb = run_p7(&records_rate, &ctx_sb).expect("p7 ei01 rate");
        assert_eq!(out_sb.leads.len(), 1);
        assert_eq!(
            out_sb.leads[0]
                .anomaly_metrics
                .get("authority_single_bid_rate_pct"),
            Some(&json!(50.0)),
            "1 active SB / 2 active evaluable tenders = 50% (cancelled excluded)"
        );
    }

    #[test]
    fn ei04_unvalued_second_award_supplier_never_inherits_full_tender_value() {
        let records = vec![
            rec(json!({
                "ocid": "ocds-ei04-1",
                "tender_id": "T-MULTI-1",
                "buyer_name": "Rail Corp",
                "bid_count": 1,
                "awards": [
                    {
                        "id": "AW-INR",
                        "status": "active",
                        "value": {"amount": 10_000_000.0, "currency": "INR"},
                        "suppliers": [{"name": "Vendor A"}]
                    },
                    {
                        "id": "AW-USD",
                        "status": "active",
                        "value": {"amount": 50_000.0, "currency": "USD"},
                        "suppliers": [{"name": "Vendor B"}]
                    }
                ]
            })),
            // Give Vendor B a second small win so candidate_winner_keys selects Vendor B
            rec(json!({
                "ocid": "ocds-ei04-2",
                "tender_id": "T-MULTI-2",
                "buyer_name": "Rail Corp",
                "bid_count": 3,
                "award_value_inr": 1_000_000.0,
                "vendor_name": "Vendor B"
            })),
        ];
        let ctx = base_ctx(json!({
            "case_key": "ei04-multi",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "T-MULTI-1"}
        }));
        let out = run_p7(&records, &ctx).expect("p7 ei04");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("winner_cohort_total_inr"),
            Some(&json!(1_000_000.0)),
            "Vendor B must get 0 INR from Vendor A's INR award, total 1M not 11M"
        );
    }

    #[test]
    fn ei05_observed_vs_expected_sha256_mismatch_fails_closed() {
        let records = vec![rec(json!({
            "tender_id": "T-SHA",
            "buyer_name": "PWD",
            "vendor_name": "Alpha",
            "bid_count": 1,
            "award_value_inr": 5_000_000.0
        }))];
        let mut ctx = base_ctx(json!({
            "case_key": "ei05-sha",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-SHA"}
        }));
        ctx.insert("expected_sha256".into(), json!("a".repeat(64)));
        ctx.insert("observed_sha256".into(), json!("b".repeat(64)));
        let out = run_p7(&records, &ctx).expect("p7 ei05");
        assert!(out.leads.is_empty());
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );
    }

    #[test]
    fn ei13_truncated_pac_title_and_generic_remarks_do_not_falsely_exempt() {
        // 1. Truncated "(Pac" (from "(Package 1)") and "Poly Aluminium Chloride (PAC)" must NOT exempt
        for title in [
            "Construction of Rural Road (Pac",
            "Supply of Poly Aluminium Chloride (PAC) for Water Treatment",
            "Civil Works PAC Rs. 45.00 Lakh",
        ] {
            let records = vec![rec(json!({
                "tender_id": "T-PAC-FP",
                "tender_title": title,
                "buyer_name": "PHED",
                "vendor_name": "Chem Corp",
                "bid_count": 1,
                "procurement_method": "open",
                "award_value_inr": 5_000_000.0
            }))];
            let ctx = base_ctx(json!({
                "case_key": "ei13-title",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-PAC-FP"}
            }));
            let out = run_p7(&records, &ctx).expect("p7 ei13 title");
            assert_eq!(
                out.leads.len(),
                1,
                "false-positive PAC title must NOT exempt: {title}"
            );
        }

        // 2. Direct procurement with generic/negated remarks must NOT exempt
        for remark in ["N/A", "No justification recorded", "Single bid received"] {
            let records = vec![rec(json!({
                "tender_id": "T-REM-FP",
                "buyer_name": "Dept",
                "vendor_name": "Direct Corp",
                "bid_count": 1,
                "procurement_method": "direct",
                "remarks": remark,
                "award_value_inr": 5_000_000.0
            }))];
            let ctx = base_ctx(json!({
                "case_key": "ei13-remark",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-REM-FP"}
            }));
            let out = run_p7(&records, &ctx).expect("p7 ei13 remark");
            assert_eq!(
                out.leads.len(),
                1,
                "generic/negated remark must NOT exempt direct tender: {remark}"
            );
        }
    }

    #[test]
    fn ei15_citation_sha_binds_strictly_to_retrieval_url_and_populates_lead_provenance() {
        let records = vec![rec(json!({
            "tender_id": "T-PROV",
            "buyer_name": "PWD",
            "vendor_name": "Alpha",
            "bid_count": 1,
            "award_value_inr": 5_000_000.0
        }))];
        let sha = "c".repeat(64);
        let mut ctx = base_ctx(json!({
            "case_key": "ei15-prov",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-PROV"}
        }));
        ctx.insert(
            "retrieval_url".into(),
            json!("https://data.gov.in/tenders.csv"),
        );
        ctx.insert(
            "source_landing_page".into(),
            json!("https://eprocure.gov.in/portal"),
        );
        ctx.insert("expected_sha256".into(), json!(sha));
        let out = run_p7(&records, &ctx).expect("p7 ei15");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].source_url.as_deref(),
            Some("https://data.gov.in/tenders.csv")
        );
        assert_eq!(out.leads[0].artifact_sha256.as_deref(), Some(sha.as_str()));
        for cit in &out.leads[0].citations {
            if cit.source_sha256.is_some() {
                assert_eq!(
                    cit.source_url.as_deref(),
                    Some("https://data.gov.in/tenders.csv"),
                    "SHA-256 must bind strictly to retrieval_url, never landing_url"
                );
            }
        }
    }

    #[test]
    fn ei24_exempt_tender_with_unrecorded_bid_count_clears_exempt_in_both_mode() {
        let records = vec![rec(json!({
            "tender_id": "T-EX-BOTH",
            "buyer_name": "AIIMS",
            "vendor_name": "MedTech OEM",
            "procurement_method": "direct_exempt",
            "exemption_reason": "Proprietary Article Certificate under GFR 166",
            "award_value_inr": 8_000_000.0
        }))];
        let ctx = base_ctx(json!({
            "case_key": "ei24-both",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "T-EX-BOTH"}
        }));
        let out = run_p7(&records, &ctx).expect("p7 ei24");
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.unevaluable_count, 0);
        assert_eq!(
            out.engine_meta.get("verdict"),
            Some(&json!("cleared_exempt"))
        );
    }

    #[test]
    fn ei26_zero_pct_consortium_share_preserved_without_equal_split_fallback() {
        let records = vec![rec(json!({
            "tender_id": "C-ZERO-SH",
            "buyer_name": "Metro Rail",
            "bid_count": 1,
            "awards": [{
                "id": "AW-Z",
                "status": "active",
                "value": {"amount": 10_000_000.0, "currency": "INR"},
                "suppliers": [
                    {"name": "Lead JV Partner", "share_pct": 100.0},
                    {"name": "Nominal JV Partner", "share_pct": 0.0}
                ]
            }]
        }))];
        let ctx = base_ctx(json!({
            "case_key": "ei26-zero",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "C-ZERO-SH"}
        }));
        let out = run_p7(&records, &ctx).expect("p7 ei26");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("winner_cohort_total_inr"),
            Some(&json!(10_000_000.0))
        );
        assert_eq!(
            out.leads[0]
                .anomaly_metrics
                .get("consortium_split_assumed_equal"),
            Some(&json!(false))
        );
    }

    #[test]
    fn audit34_flattened_ocds_has_award_false_clears_as_inactive_without_flagging_estimate() {
        let records = vec![
            rec(json!({
                "ocid": "ocds-cancel-flat-1",
                "tender_id": "T-FLAT-CANCEL",
                "buyer_name": "State PWD",
                "bid_count": 1,
                "has_award": false,
                "awards": [],
                "award_value_inr": null,
                "winner_name": "",
                "tender_estimate_inr": 25_000_000.0
            })),
            rec(json!({
                "ocid": "ocds-active-flat-2",
                "tender_id": "T-FLAT-ACTIVE",
                "buyer_name": "State PWD",
                "bid_count": 3,
                "has_award": true,
                "award_value_inr": 10_000_000.0,
                "winner_name": "Active Builder"
            })),
            rec(json!({
                "ocid": "ocds-active-sb-3",
                "tender_id": "T-FLAT-SB",
                "buyer_name": "State PWD",
                "bid_count": 1,
                "has_award": true,
                "award_value_inr": 6_000_000.0,
                "winner_name": "Single Bidder"
            })),
        ];
        let ctx_cancel = base_ctx(json!({
            "case_key": "audit34-cancel",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "T-FLAT-CANCEL"}
        }));
        let out_cancel = run_p7(&records, &ctx_cancel).expect("p7 flattened has_award=false");
        assert!(out_cancel.leads.is_empty());
        assert_eq!(out_cancel.cleared_count, 1);
        assert_eq!(out_cancel.monetary_audited_inr, 0.0);
        assert_eq!(
            out_cancel.engine_meta.get("verdict"),
            Some(&json!("cleared_cancelled_or_retendered"))
        );

        // Also excluded from authority_single_bid_rate_pct denominator
        let ctx_sb = base_ctx(json!({
            "case_key": "audit34-rate",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-FLAT-SB"}
        }));
        let out_sb = run_p7(&records, &ctx_sb).expect("p7 flattened rate");
        assert_eq!(out_sb.leads.len(), 1);
        assert_eq!(
            out_sb.leads[0]
                .anomaly_metrics
                .get("authority_single_bid_rate_pct"),
            Some(&json!(50.0)),
            "1 active SB / 2 active evaluable = 50% (has_award=false excluded)"
        );
    }

    fn bidder_fixture() -> (Record, Context) {
        let row = rec(
            json!({"tender_id":"T1","buyer_name":"Metro Rail","vendor_name":"Acme",
            "award_value_inr":1_000_000.0,"bid_count":2}),
        );
        let ctx = base_ctx(json!({"case_key":"evidence","audit_mode":"single_bidder",
            "record_selector":{"match_field":"tender_id","match_value":"T1"}}));
        (row, ctx)
    }

    #[test]
    fn bidder_evidence_ignores_gepnic_envelopes_and_raw_bid_statuses() {
        let (mut row, mut ctx) = bidder_fixture();
        row.insert("Status".into(), json!("Accepted-AOC"));
        row.insert("No of Bids Received".into(), json!(1));
        row.insert(
            "bids".into(),
            json!({"details":[{"status":"valid"},{"status":"invalid"}]}),
        );
        let spec = ctx.get_mut("only_one_bid").unwrap();
        spec["source_format"] = json!("gepnic_aoc_csv");
        spec["field_map"] = json!({"bid_count":null});
        let out = run_p7(&[row], &ctx).unwrap();
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
    }

    #[test]
    fn bidder_evidence_cannot_exceed_the_received_count_even_across_shards() {
        for (received, qualified) in [(0, 1), (1, 2), (2, 3)] {
            let (mut row, ctx) = bidder_fixture();
            row.insert("bid_count".into(), json!(received));
            let secondary = rec(
                json!({"document":"secondary","tender_id":"T1","qualified_bid_count":qualified}),
            );
            let mut direct = row.clone();
            direct.insert("qualified_bid_count".into(), json!(qualified));
            for rows in [vec![direct], vec![row, secondary]] {
                let out = run_p7(&rows, &ctx).unwrap();
                assert!(out.leads.is_empty());
                assert_eq!(out.cleared_count, 0);
                assert_eq!(out.unevaluable_count, 1);
                assert_eq!(out.engine_meta["reason"], "inconsistent_bid_counts");
            }
        }
    }

    #[test]
    fn bidder_evidence_duplicates_or_extra_details_cannot_imply_one_qualified_bidder() {
        for details in [
            json!([{"id":"B1","status":"valid"},{"id":"B1","status":"invalid"}]),
            json!([{"status":"valid"},{"status":"invalid"},{"status":"invalid"}]),
        ] {
            let (mut row, ctx) = bidder_fixture();
            row.insert("bids".into(), json!({"details":details}));
            let out = run_p7(&[row], &ctx).unwrap();
            assert!(out.leads.is_empty());
            assert_eq!(out.cleared_count, 1);
        }
    }

    #[test]
    fn bidder_evidence_honors_disabled_mapping_and_explicit_zero() {
        let (mut row, mut ctx) = bidder_fixture();
        row.insert(
            "bids".into(),
            json!({"details":[{"status":"valid"},{"status":"invalid"}]}),
        );
        let expected = run_p7(&[row.clone()], &ctx).unwrap();
        assert_eq!(expected.leads.len(), 1);
        for mapping in [json!(null), json!(""), json!("unused_column")] {
            ctx.get_mut("only_one_bid").unwrap()["field_map"] =
                json!({"qualified_bid_count":mapping});
            let out = run_p7(&[row.clone()], &ctx).unwrap();
            assert!(out.leads.is_empty());
            assert_eq!(out.cleared_count, 1);
        }
        ctx.get_mut("only_one_bid").unwrap()["field_map"] = json!({});
        row.insert("bids".into(), json!({"details":[{"status":"pending"}]}));
        row.insert("qualified_bid_count".into(), json!(0));
        let out = run_p7(&[row], &ctx).unwrap();
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(out.engine_meta["reason"], "zero_qualified_bids");
    }

    #[test]
    fn audit35_partial_bids_details_never_fabricates_single_qualified_after_rejection() {
        let records = vec![rec(json!({
            "tender_id": "T-PARTIAL-BIDS",
            "buyer_name": "PWD",
            "vendor_name": "Alpha Builders",
            "bid_count": 3,
            "bids": {"details": [{"status": "valid"}]},
            "award_value_inr": 5_000_000.0
        }))];
        let ctx = base_ctx(json!({
            "case_key": "audit35-partial",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-PARTIAL-BIDS"}
        }));
        let out = run_p7(&records, &ctx).expect("p7 partial bids.details");
        assert!(
            out.leads.is_empty(),
            "partial bids.details (1 of 3 bidders) must NOT falsely flag single_qualified_after_rejection"
        );
        assert_eq!(out.cleared_count, 1);
        assert_eq!(
            out.engine_meta.get("verdict"),
            Some(&json!("cleared_competitive"))
        );
    }

    #[test]
    fn audit36_merge_extracted_rows_does_not_double_count_second_secondary_lot_onto_primary_total()
    {
        let records = vec![
            rec(json!({
                "document": "primary",
                "tender_id": "T-SHARD-SUM",
                "buyer_name": "Metro Rail",
                "vendor_name": "Alpha Corp",
                "bid_count": 1,
                "award_value_inr": 5_000_000.0
            })),
            rec(json!({
                "document": "secondary",
                "tender_id": "T-SHARD-SUM",
                "lot_id": "L1",
                "buyer_name": "Metro Rail",
                "vendor_name": "Alpha Corp",
                "award_value_inr": 2_000_000.0
            })),
            rec(json!({
                "document": "secondary",
                "tender_id": "T-SHARD-SUM",
                "lot_id": "L2",
                "buyer_name": "Metro Rail",
                "vendor_name": "Alpha Corp",
                "award_value_inr": 3_000_000.0
            })),
        ];
        let ctx = base_ctx(json!({
            "case_key": "audit36-shard",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-SHARD-SUM"}
        }));
        let out = run_p7(&records, &ctx).expect("p7 secondary lots merge");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].monetary_exposure_inr, 5_000_000.0,
            "2nd secondary lot row must NOT sum onto primary's 5M total"
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("winner_cohort_total_inr"),
            Some(&json!(5_000_000.0))
        );
    }

    #[test]
    fn audit37_null_or_blank_fallbacks_and_explicit_null_value_inr_handled_accurately() {
        // 1. Flat OCDS CSV row with awards/0/status: "" and tender/status: "cancelled" must clear as inactive
        let recs_cancel = vec![rec(json!({
            "tender_id": "T-FLAT-ST",
            "buyer_name": "PWD",
            "bid_count": 1,
            "awards/0/status": "",
            "tender/status": "cancelled",
            "tender_estimate_inr": 5_000_000.0
        }))];
        let out_c = run_p7(
            &recs_cancel,
            &base_ctx(json!({
                "case_key": "a37-cancel",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-FLAT-ST"}
            })),
        )
        .expect("p7 blank award status fallback");
        assert!(out_c.leads.is_empty());
        assert_eq!(
            out_c.engine_meta.get("verdict"),
            Some(&json!("cleared_cancelled_or_retendered"))
        );

        // 2. award_currency: "" + awards/0/value/currency: "USD" must exclude non-INR value
        let recs_usd = vec![rec(json!({
            "tender_id": "T-BLANK-CURR",
            "buyer_name": "Global Dept",
            "vendor_name": "Foreign Co",
            "bid_count": 1,
            "award_currency": "",
            "awards/0/value/currency": "USD",
            "award_value_inr": 50_000.0
        }))];
        let out_u = run_p7(
            &recs_usd,
            &base_ctx(json!({
                "case_key": "a37-usd",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-BLANK-CURR"}
            })),
        )
        .expect("p7 blank award_currency fallback");
        assert_eq!(out_u.leads.len(), 1);
        assert_eq!(out_u.leads[0].monetary_exposure_inr, 0.0);
        assert_eq!(
            out_u.leads[0].anomaly_metrics.get("non_inr_excluded"),
            Some(&json!(true))
        );

        // 3. awards[].value=50000, currency="", value_inr=null must NOT promote 50000 as INR
        let recs_null_inr = vec![rec(json!({
            "tender_id": "T-NULL-VINR",
            "buyer_name": "Dept",
            "bid_count": 1,
            "awards": [{
                "id": "A1",
                "status": "active",
                "value": 50_000.0,
                "currency": "",
                "value_inr": null,
                "suppliers": [{"name": "Foreign Supplier"}]
            }]
        }))];
        let out_ni = run_p7(
            &recs_null_inr,
            &base_ctx(json!({
                "case_key": "a37-null-vinr",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-NULL-VINR"}
            })),
        )
        .expect("p7 explicit value_inr null");
        assert_eq!(out_ni.leads.len(), 1);
        assert_eq!(out_ni.leads[0].monetary_exposure_inr, 0.0);

        // 4. awards[].value=null, value_inr=5M must preserve 5M INR
        let recs_val_null = vec![rec(json!({
            "tender_id": "T-VAL-NULL",
            "buyer_name": "Dept",
            "bid_count": 1,
            "awards": [{
                "id": "A1",
                "status": "active",
                "value": null,
                "currency": "",
                "value_inr": 5_000_000.0,
                "suppliers": [{"name": "Indian Supplier"}]
            }]
        }))];
        let out_vn = run_p7(
            &recs_val_null,
            &base_ctx(json!({
                "case_key": "a37-val-null",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-VAL-NULL"}
            })),
        )
        .expect("p7 value null fallback to value_inr");
        assert_eq!(out_vn.leads.len(), 1);
        assert_eq!(out_vn.leads[0].monetary_exposure_inr, 5_000_000.0);

        // 5. bids.details[].status=null falls back to qualification_status
        let recs_bid_null = vec![rec(json!({
            "tender_id": "T-BID-NULL",
            "buyer_name": "Dept",
            "vendor_name": "Alpha",
            "bid_count": 2,
            "bids": {"details": [
                {"status": null, "qualification_status": "valid"},
                {"status": null, "qualification_status": "valid"}
            ]},
            "award_value_inr": 5_000_000.0
        }))];
        let out_bn = run_p7(
            &recs_bid_null,
            &base_ctx(json!({
                "case_key": "a37-bid-null",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-BID-NULL"}
            })),
        )
        .expect("p7 bid status null fallback");
        assert!(out_bn.leads.is_empty());
        assert_eq!(out_bn.cleared_count, 1);
    }

    #[test]
    fn audit42_negated_exemption_reason_never_falsely_clears_direct_or_pac_tender() {
        for (method, details, reason) in [
            ("direct", "Emergency", "No justification recorded"),
            ("direct", "PAC procurement", "No valid PAC certificate"),
            ("PAC", "OEM procurement", "Without prior PAC approval"),
        ] {
            let records = vec![rec(json!({
                "tender_id": "T-NEG-EX",
                "buyer_name": "State Dept",
                "vendor_name": "Sole Vendor",
                "bid_count": 1,
                "procurement_method": method,
                "procurement_method_details": details,
                "exemption_reason": reason,
                "award_value_inr": 5_000_000.0
            }))];
            let ctx = base_ctx(json!({
                "case_key": "audit42-neg",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-NEG-EX"}
            }));
            let out = run_p7(&records, &ctx).expect("p7 negated exemption");
            assert_eq!(
                out.leads.len(),
                1,
                "negated exemption ({method} / {details} / {reason}) must NOT clear as exempt"
            );
        }
    }

    #[test]
    fn audit43_exempt_override_requires_min_wins_so_1_or_2_pac_wins_clear_exempt() {
        // 5 authority tenders: Vendor A has 2 PAC-exempt single-bid wins (40% share by count & value, < 3 wins).
        let mut recs = vec![
            rec(json!({
                "tender_id": "T-PAC-1",
                "buyer_name": "AIIMS",
                "vendor_name": "MedTech OEM",
                "bid_count": 1,
                "procurement_method": "direct_exempt",
                "exemption_reason": "PAC proprietary OEM spares under GFR 166",
                "award_value_inr": 4_000_000.0
            })),
            rec(json!({
                "tender_id": "T-PAC-2",
                "buyer_name": "AIIMS",
                "vendor_name": "MedTech OEM",
                "bid_count": 1,
                "procurement_method": "direct_exempt",
                "exemption_reason": "PAC proprietary OEM spares under GFR 166",
                "award_value_inr": 4_000_000.0
            })),
        ];
        for i in 3..=5 {
            recs.push(rec(json!({
                "tender_id": format!("T-OTH-{i}"),
                "buyer_name": "AIIMS",
                "vendor_name": format!("Other Vendor {i}"),
                "bid_count": 3,
                "award_value_inr": 2_000_000.0
            })));
        }
        let ctx = base_ctx(json!({
            "case_key": "audit43-2wins",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "T-PAC-1"}
        }));
        let out = run_p7(&recs, &ctx).expect("p7 2 PAC wins");
        assert!(
            out.leads.is_empty(),
            "2 PAC-exempt wins with 40% share must clear as cleared_exempt, not bypass into P7-COMBINED-SB-RW"
        );
        assert_eq!(out.cleared_count, 1);
        assert_eq!(
            out.engine_meta.get("verdict"),
            Some(&json!("cleared_exempt"))
        );

        // Single PAC-exempt tender worth 50% of value across 5 tenders must ALSO clear as cleared_exempt (never cleared_competitive!)
        recs.remove(1);
        recs[0].insert("award_value_inr".into(), json!(10_000_000.0));
        recs.push(rec(json!({
            "tender_id": "T-OTH-6",
            "buyer_name": "AIIMS",
            "vendor_name": "Other Vendor 6",
            "bid_count": 3,
            "award_value_inr": 4_000_000.0
        })));
        let out1 = run_p7(&recs, &ctx).expect("p7 1 PAC win 50% value");
        assert!(out1.leads.is_empty());
        assert_eq!(out1.cleared_count, 1);
        assert_eq!(
            out1.engine_meta.get("verdict"),
            Some(&json!("cleared_exempt"))
        );
    }

    #[test]
    fn audit44_sha256_checks_secondary_sha256_and_primary_record_sha256() {
        let good = "a".repeat(64);
        let bad = "b".repeat(64);

        // 1. Mismatched ctx.secondary_sha256 vs secondary_expected_sha256
        let recs = vec![rec(json!({
            "tender_id": "T-SHA44",
            "buyer_name": "PWD",
            "vendor_name": "Alpha",
            "bid_count": 1,
            "award_value_inr": 5_000_000.0
        }))];
        let mut ctx_sec = base_ctx(json!({
            "case_key": "a44-sec",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-SHA44"}
        }));
        ctx_sec.insert("secondary_expected_sha256".into(), json!(good));
        ctx_sec.insert("secondary_sha256".into(), json!(bad));
        let out_sec = run_p7(&recs, &ctx_sec).expect("p7 secondary_sha256 mismatch");
        assert!(out_sec.leads.is_empty());
        assert_eq!(out_sec.unevaluable_count, 1);
        assert_eq!(
            out_sec.engine_meta.get("reason"),
            Some(&json!("secondary_sha256_mismatch"))
        );

        // 2. Mismatched primary record sha256 (even when ctx.observed_sha256 is absent)
        let recs_pri = vec![rec(json!({
            "tender_id": "T-SHA44",
            "buyer_name": "PWD",
            "vendor_name": "Alpha",
            "bid_count": 1,
            "award_value_inr": 5_000_000.0,
            "observed_sha256": null,
            "sha256": bad
        }))];
        let mut ctx_pri = base_ctx(json!({
            "case_key": "a44-pri",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-SHA44"}
        }));
        ctx_pri.insert("expected_sha256".into(), json!(good));
        let out_pri = run_p7(&recs_pri, &ctx_pri).expect("p7 primary rec sha mismatch");
        assert!(out_pri.leads.is_empty());
        assert_eq!(out_pri.unevaluable_count, 1);
        assert_eq!(
            out_pri.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );
    }

    #[test]
    fn audit47_parse_date_handles_space_iso_datetimes_and_dmy_hm() {
        assert_eq!(
            parse_date(Some(&json!("2024-03-15 17:30:00"))),
            NaiveDate::from_ymd_opt(2024, 3, 15)
        );
        assert_eq!(
            parse_date(Some(&json!("2024-03-15 17:30"))),
            NaiveDate::from_ymd_opt(2024, 3, 15)
        );
        assert_eq!(
            parse_date(Some(&json!("15/03/2024 17:30"))),
            NaiveDate::from_ymd_opt(2024, 3, 15)
        );
    }

    #[test]
    fn audit12_registry_neutrality_lint_survives_forbidden_external_fields() {
        let records = vec![
            rec(json!({
                "ocid": "ocds-anti-corruption-001",
                "tender_id": "NIT-FRAUD-DETECTION-01",
                "tender_title": "Supply of Anti-Theft & Fraud Detection Appliances",
                "buyer_name": "Directorate of Vigilance and Anti-Corruption",
                "vendor_name": "Fraud Detection Systems Pvt Ltd",
                "jurisdiction": "State:Anti-Corruption Bureau Region",
                "bid_count": 1,
                "award_value_inr": 5_000_000.0,
                "award_date": "2024-05-01"
            })),
            rec(json!({
                "ocid": "ocds-anti-corruption-002",
                "tender_id": "NIT-THEFT-GUARD-02",
                "buyer_name": "Directorate of Vigilance and Anti-Corruption",
                "vendor_name": "Fraud Detection Systems Pvt Ltd",
                "bid_count": 1,
                "award_value_inr": 4_000_000.0,
                "award_date": "2024-06-01"
            })),
        ];
        let ctx = base_ctx(json!({
            "case_key": "fraud-systems-case-1",
            "portal_key": "anti-corruption-portal",
            "authority_key": "directorate-anti-corruption",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "NIT-FRAUD-DETECTION-01"}
        }));
        let res = crate::registry::run_engine("P7", &records, &ctx)
            .expect("P7 via registry::run_engine must pass neutrality lint");
        assert_eq!(res.leads.len(), 1);
    }

    #[test]
    fn stack02_p7_audit_mode_zero_bids_secondary_casing_shard_supersede_and_award_backfill() {
        // 1. VB-H66: unrecognized audit_mode fails closed as unevaluable (never cleared_competitive).
        let base_recs = vec![rec(json!({
            "tender_id": "T-MODE",
            "buyer_name": "PWD",
            "vendor_name": "Alpha Infra",
            "bid_count": 1,
            "award_value_inr": 5_000_000.0
        }))];
        let ctx_bad_mode = base_ctx(json!({
            "case_key": "bad-mode",
            "audit_mode": "single-bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-MODE"}
        }));
        let out_bad_mode = run_p7(&base_recs, &ctx_bad_mode).expect("bad audit_mode");
        assert!(out_bad_mode.leads.is_empty());
        assert_eq!(out_bad_mode.cleared_count, 0);
        assert_eq!(out_bad_mode.unevaluable_count, 1);
        assert_eq!(
            out_bad_mode.engine_meta.get("reason"),
            Some(&json!("invalid_audit_mode"))
        );

        // 2. VB-H66: effective_bids == Some(0) returns unevaluable even in repeat_winner mode.
        let zero_rw_recs = vec![rec(json!({
            "tender_id": "T-ZERO-RW",
            "buyer_name": "PWD",
            "vendor_name": "Alpha Infra",
            "bid_count": 1,
            "qualified_bid_count": 0,
            "award_value_inr": 5_000_000.0
        }))];
        let ctx_zero_rw = base_ctx(json!({
            "case_key": "zero-rw",
            "audit_mode": "repeat_winner",
            "record_selector": {"match_field": "tender_id", "match_value": "T-ZERO-RW"}
        }));
        let out_zero_rw = run_p7(&zero_rw_recs, &ctx_zero_rw).expect("zero bids repeat_winner");
        assert!(out_zero_rw.leads.is_empty());
        assert_eq!(out_zero_rw.cleared_count, 0);
        assert_eq!(out_zero_rw.unevaluable_count, 1);
        assert_eq!(
            out_zero_rw.engine_meta.get("reason"),
            Some(&json!("zero_qualified_bids"))
        );

        // 3. VB-M101 & VB-M110: " Secondary " casing recognized; primary award_value_inr (5M)
        //    supersedes secondary shard value (2M) when merged in order (primary None -> secondary 2M -> primary 5M).
        let shard_recs = vec![
            rec(json!({
                "document": "Primary",
                "tender_id": "T-SHARD",
                "buyer_name": "PWD",
                "bid_count": 1
            })),
            rec(json!({
                "document": " Secondary ",
                "tender_id": "T-SHARD",
                "vendor_name": "Alpha Infra",
                "award_value_inr": 2_000_000.0
            })),
            rec(json!({
                "document": "primary",
                "tender_id": "T-SHARD",
                "lot_id": "LOT-1",
                "vendor_name": "Alpha Infra",
                "award_value_inr": 5_000_000.0
            })),
        ];
        let ctx_shard = base_ctx(json!({
            "case_key": "shard-supersede",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-SHARD"}
        }));
        let out_shard = run_p7(&shard_recs, &ctx_shard).expect("shard supersede");
        assert_eq!(out_shard.leads.len(), 1);
        assert_eq!(
            out_shard.leads[0].monetary_exposure_inr, 5_000_000.0,
            "authoritative primary 5M must supersede secondary shard 2M"
        );

        // 4. VB-M110: empty-supplier INR Award 1 does NOT leak value to non-INR Award 2 supplier;
        //    flat value/amount with non-INR currency is rejected.
        let leak_recs = vec![
            rec(json!({
                "tender_id": "T-LEAK",
                "buyer_name": "Rail Corp",
                "bid_count": 1,
                "awards": [
                    {
                        "id": "AW-INR-EMPTY",
                        "status": "active",
                        "value": {"amount": 10_000_000.0, "currency": "INR"},
                        "suppliers": []
                    },
                    {
                        "id": "AW-USD",
                        "status": "active",
                        "value": {"amount": 50_000.0, "currency": "USD"},
                        "suppliers": [{"name": "Foreign Corp", "value/amount": 50_000.0, "value/currency": "USD"}]
                    }
                ]
            })),
            rec(json!({
                "tender_id": "T-LEAK-2",
                "buyer_name": "Rail Corp",
                "bid_count": 3,
                "award_value_inr": 1_000_000.0,
                "vendor_name": "Foreign Corp"
            })),
        ];
        let ctx_leak = base_ctx(json!({
            "case_key": "no-cross-award-leak",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "T-LEAK"}
        }));
        let out_leak = run_p7(&leak_recs, &ctx_leak).expect("no cross-award leak");
        assert_eq!(out_leak.leads.len(), 1);
        assert_eq!(
            out_leak.leads[0]
                .anomaly_metrics
                .get("winner_cohort_total_inr"),
            Some(&json!(1_000_000.0)),
            "Foreign Corp from USD Award 2 must not inherit empty-supplier INR Award 1 value"
        );
        let usd_sup_obj: Map<String, Value> = serde_json::from_value(json!({
            "name": "Foreign Corp",
            "value/amount": 50_000.0,
            "value/currency": "USD"
        }))
        .unwrap();
        assert_eq!(
            parse_supplier_explicit_amt_and_share(&usd_sup_obj).0,
            None,
            "flat value/amount with USD currency must be rejected"
        );
    }

    #[test]
    fn quantities_p7_keeps_shares_separate_from_money() {
        let supplier = json!({"share_pct":"19%","amount_inr":"19%"});
        assert_eq!(
            parse_supplier_explicit_amt_and_share(supplier.as_object().unwrap()),
            (None, Some(19.0))
        );
        for share in ["₹1", "1%0", "12%%", "Rs. 2"] {
            let supplier = json!({"share":share,"amount_inr":"₹1,20,000"});
            assert_eq!(
                parse_supplier_explicit_amt_and_share(supplier.as_object().unwrap()),
                (Some(120000.0), None),
                "{share}"
            );
        }
        for count in [
            json!("1.0000000000000001"),
            json!("9223372036854775808"),
            json!(9223372036854775808.0_f64),
        ] {
            assert_eq!(parse_int_strict(Some(&count)), None);
        }
    }

    #[test]
    fn vb2_h27_h28_m39_m40_l14_l17_p7_fixes() {
        // VB2-AWD-M39: Statutory titles preserved (no ACB_RE / NEUTRAL_TERM_RE corruption)
        assert!(
            neutralize_external_text("Anti-Corruption Bureau").contains("Anti-Corruption Bureau")
        );
        assert!(
            neutralize_external_text("Prevention of Corruption Act 1988")
                .contains("Prevention of Corruption Act")
        );
        assert!(
            neutralize_external_text("Serious Fraud Investigation Office")
                .contains("Serious Fraud Investigation Office")
        );

        // VB2-AWD-M39: early return engine_meta paths neutralize forbidden stems in case_key/tender_id
        let missing_ctx = base_ctx(json!({
            "case_key": "fraud-case-missing",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "NO-SUCH-TENDER"}
        }));
        let out_missing = run_p7(&[rec(json!({"tender_id": "T1"}))], &missing_ctx).unwrap();
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(
            out_missing.engine_meta["summary"].as_str().unwrap_or("")
        )
        .is_empty());

        // VB2-AWD-M40: parse_int_strict rejects fractional floats
        assert_eq!(parse_int_strict(Some(&json!(1.4))), None);
        assert_eq!(parse_int_strict(Some(&json!(6.6))), None);
        assert_eq!(parse_int_strict(Some(&json!("0.6"))), None);
        assert_eq!(parse_int_strict(Some(&json!(1.0))), Some(1));
        assert_eq!(parse_int_strict(Some(&json!("3"))), Some(3));

        // VB2-AWD-M40: multi-award USD-to-INR fallback leakage blocked & inherited enclosing USD currency respected
        let usd_fallback_rec = rec(json!({
            "award_value": 100_000.0,
            "awards": [
                {"id": "A1", "suppliers": [{"name": "Alpha"}]},
                {"id": "A2", "value": {"amount": 100_000.0, "currency": "USD"}, "suppliers": [{"name": "Beta"}]}
            ]
        }));
        let ext_fb =
            extract_award_entries_and_suppliers(&usd_fallback_rec, "", Some(100_000.0), "", 1, "");
        assert_eq!(
            ext_fb.resolved_award_inr, None,
            "USD award in awards[] must block unverified fallback_award_val"
        );

        let inherited_usd = rec(json!({
            "awards": [{
                "id": "A1",
                "value": {"amount": 100_000.0, "currency": "USD"},
                "value_inr": 8_300_000.0,
                "suppliers": [
                    {"name": "Alpha", "value": {"amount": 60_000.0}},
                    {"name": "Beta", "value": {"amount": 40_000.0}}
                ]
            }]
        }));
        let ext_inh = extract_award_entries_and_suppliers(&inherited_usd, "", None, "", 1, "");
        assert!(
            (ext_inh.supplier_values_inr["alpha"] - 4_150_000.0).abs() < 1.0,
            "USD supplier amount without explicit currency must inherit enclosing USD and not be read as INR 60,000, got {:?}",
            ext_inh.supplier_values_inr
        );

        // VB2-AWD-L14: duplicate source_row_index without ocid/tender_id must NOT falsely merge distinct tenders
        let dup_idx_recs = vec![
            rec(json!({
                "source_row_index": 1,
                "buyer_name": "PWD",
                "tender_title": "Bridge Alpha",
                "vendor_name": "Vendor One",
                "bid_count": 1,
                "award_value_inr": 2_000_000.0
            })),
            rec(json!({
                "source_row_index": 1,
                "buyer_name": "PWD",
                "tender_title": "Bridge Beta",
                "vendor_name": "Vendor Two",
                "bid_count": 4,
                "award_value_inr": 5_000_000.0
            })),
        ];
        let ctx_l14 = base_ctx(json!({
            "case_key": "dup-row-idx",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_title", "match_value": "Bridge Alpha"}
        }));
        let out_l14 = run_p7(&dup_idx_recs, &ctx_l14).unwrap();
        assert_eq!(out_l14.leads.len(), 1);
        assert_eq!(
            out_l14.leads[0].anomaly_metrics["authority_cohort_tenders"],
            json!(2),
            "distinct tenders with duplicate source_row_index=1 must stay separate"
        );

        // VB2-AWD-L17: non-finite cohort sum fails closed as unevaluable instead of NaN -> 0.0%
        let inf_recs = vec![
            rec(json!({
                "tender_id": "INF-1",
                "buyer_name": "PWD",
                "vendor_name": "Huge Co",
                "bid_count": 2,
                "award_value_inr": 1e308
            })),
            rec(json!({
                "tender_id": "INF-2",
                "buyer_name": "PWD",
                "vendor_name": "Huge Co",
                "bid_count": 2,
                "award_value_inr": 1e308
            })),
        ];
        let ctx_inf = base_ctx(json!({
            "case_key": "inf-sum",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "INF-1"}
        }));
        let out_inf = run_p7(&inf_recs, &ctx_inf).unwrap();
        assert!(out_inf.leads.is_empty());
        assert_eq!(out_inf.unevaluable_count, 1);
        assert_eq!(
            out_inf.engine_meta["reason"],
            json!("non_finite_award_total")
        );

        // VB2-AWD-H27 & H28: clean_str scrubs PII before slicing and preserves [REDACTED_*]
        let long_pii = format!("{} 2345 6789 0123", "Tender description ".repeat(12));
        let cleaned = clean_str(&long_pii, 235);
        assert!(!cleaned.contains("2345 6789"));
        assert!(!cleaned.ends_with("[REDACTED"));
    }

    #[test]
    fn w3_m08_p7_multi_award_and_merged_shard_overflows_fail_closed() {
        // 1. Single-bidder open tender with two active INR awards of 1e308 each must NOT collapse
        //    to Some(0.0) and clear as cleared_de_minimis.
        let multi_award_inf = vec![rec(json!({
            "tender_id": "MA-INF-1",
            "buyer_name": "PWD",
            "procurement_method": "open",
            "bid_count": 1,
            "awards": [
                {"id": "A1", "status": "active", "value": {"amount": 1e308, "currency": "INR"}, "suppliers": [{"name": "Overflow Co"}]},
                {"id": "A2", "status": "active", "value": {"amount": 1e308, "currency": "INR"}, "suppliers": [{"name": "Overflow Co"}]}
            ]
        }))];
        let ctx_ma = base_ctx(json!({
            "case_key": "ma-inf",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "MA-INF-1"}
        }));
        let out_ma = run_p7(&multi_award_inf, &ctx_ma).expect("p7 multi-award inf");
        assert!(out_ma.leads.is_empty());
        assert_eq!(out_ma.cleared_count, 0);
        assert_eq!(out_ma.unevaluable_count, 1);
        assert_eq!(out_ma.engine_meta["verdict"], json!("unevaluable"));
        assert_eq!(
            out_ma.engine_meta["reason"],
            json!("non_finite_award_total")
        );

        // 2. Single-bidder multi-award overflow WITHOUT supplier name must still fail closed.
        let multi_award_no_sup = vec![rec(json!({
            "tender_id": "MA-INF-NOSUP",
            "buyer_name": "PWD",
            "procurement_method": "open",
            "bid_count": 1,
            "awards": [
                {"id": "A1", "status": "active", "value": {"amount": 1e308, "currency": "INR"}},
                {"id": "A2", "status": "active", "value": {"amount": 1e308, "currency": "INR"}}
            ]
        }))];
        let ctx_nosup = base_ctx(json!({
            "case_key": "ma-inf-nosup",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "MA-INF-NOSUP"}
        }));
        let out_nosup = run_p7(&multi_award_no_sup, &ctx_nosup).expect("p7 no-sup inf");
        assert!(out_nosup.leads.is_empty());
        assert_eq!(out_nosup.cleared_count, 0);
        assert_eq!(out_nosup.unevaluable_count, 1);
        assert_eq!(
            out_nosup.engine_meta["reason"],
            json!("non_finite_award_total")
        );

        // 3. Merged-shard distinct lots overflowing f64 must NOT collapse via round_dp to Some(0.0).
        let merged_shard_inf = vec![
            rec(json!({
                "document": "primary",
                "tender_id": "SHARD-INF-1",
                "lot_id": "LOT-1",
                "buyer_name": "PWD",
                "vendor_name": "Shard Vendor",
                "procurement_method": "open",
                "bid_count": 1,
                "award_value_inr": 1e308
            })),
            rec(json!({
                "document": "primary",
                "tender_id": "SHARD-INF-1",
                "lot_id": "LOT-2",
                "buyer_name": "PWD",
                "vendor_name": "Shard Vendor",
                "procurement_method": "open",
                "bid_count": 1,
                "award_value_inr": 1e308
            })),
        ];
        let ctx_shard = base_ctx(json!({
            "case_key": "shard-inf",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "SHARD-INF-1"}
        }));
        let out_shard = run_p7(&merged_shard_inf, &ctx_shard).expect("p7 shard inf");
        assert!(out_shard.leads.is_empty());
        assert_eq!(out_shard.cleared_count, 0);
        assert_eq!(out_shard.unevaluable_count, 1);
        assert_eq!(
            out_shard.engine_meta["reason"],
            json!("non_finite_award_total")
        );

        // 4. Non-finite supplier_values_inr sum (with finite award total) must fail closed.
        let sup_inf_recs = vec![rec(json!({
            "tender_id": "SUP-INF-1",
            "buyer_name": "PWD",
            "procurement_method": "open",
            "bid_count": 1,
            "awards": [
                {"id": "A1", "status": "active", "value": {"amount": 100_000.0, "currency": "INR"}, "suppliers": [{"name": "Overflow Co", "value_inr": 1e308}]},
                {"id": "A2", "status": "active", "value": {"amount": 100_000.0, "currency": "INR"}, "suppliers": [{"name": "Overflow Co", "value_inr": 1e308}]}
            ]
        }))];
        let ctx_sup = base_ctx(json!({
            "case_key": "sup-inf",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "SUP-INF-1"}
        }));
        let out_sup = run_p7(&sup_inf_recs, &ctx_sup).expect("p7 sup inf");
        assert!(out_sup.leads.is_empty());
        assert_eq!(out_sup.cleared_count, 0);
        assert_eq!(out_sup.unevaluable_count, 1);
        assert_eq!(
            out_sup.engine_meta["reason"],
            json!("non_finite_award_total")
        );

        // 5. Sibling authority row with multi-award overflow must fail closed rather than be skipped.
        let sibling_inf_recs = vec![
            rec(json!({
                "tender_id": "SMALL-TARGET",
                "buyer_name": "PWD",
                "vendor_name": "Small Co",
                "procurement_method": "open",
                "bid_count": 1,
                "award_value_inr": 100_000.0
            })),
            rec(json!({
                "tender_id": "SIB-INF",
                "buyer_name": "PWD",
                "procurement_method": "open",
                "bid_count": 2,
                "awards": [
                    {"id": "A1", "status": "active", "value": {"amount": 1e308, "currency": "INR"}, "suppliers": [{"name": "Giant Co"}]},
                    {"id": "A2", "status": "active", "value": {"amount": 1e308, "currency": "INR"}, "suppliers": [{"name": "Giant Co"}]}
                ]
            })),
        ];
        let ctx_sib = base_ctx(json!({
            "case_key": "sib-inf",
            "audit_mode": "both",
            "record_selector": {"match_field": "tender_id", "match_value": "SMALL-TARGET"}
        }));
        let out_sib = run_p7(&sibling_inf_recs, &ctx_sib).expect("p7 sib inf");
        assert!(out_sib.leads.is_empty());
        assert_eq!(out_sib.cleared_count, 0);
        assert_eq!(out_sib.unevaluable_count, 1);
        assert_eq!(
            out_sib.engine_meta["reason"],
            json!("non_finite_award_total")
        );
    }

    /// Issue #468: a process-gap title claims a short bid window only when one was recorded.
    #[test]
    fn process_gap_title_names_only_the_rule_that_fired() {
        let award = |i: usize, window: Option<i64>| {
            let mut row = rec(json!({
                "tender_id": format!("T-GAP-{i}"),
                "buyer_name": "PWD",
                "vendor_name": "Alpha Infra",
                "procurement_method": "open",
                "award_value_inr": 20_000_000.0
            }));
            if let Some(days) = window {
                row.insert("bid_window_days".into(), json!(days));
            }
            row
        };
        let title_for = |window: Option<i64>| {
            let rows: Vec<Record> = (1..=3).map(|i| award(i, window)).collect();
            let ctx = base_ctx(json!({
                "case_key": "gap-title",
                "audit_mode": "both",
                "record_selector": {"match_field": "tender_id", "match_value": "T-GAP-1"}
            }));
            let out = run_p7(&rows, &ctx).expect("p7 process gap");
            assert_eq!(out.leads.len(), 1);
            assert_eq!(out.leads[0].rule_triggered, "P7-PROCESS-GAP");
            out.leads[0].title.clone()
        };

        let unrecorded = title_for(None);
        assert!(!unrecorded.contains("Short Bid Window"), "{unrecorded}");
        assert!(
            unrecorded.contains("Repeat Winner, Bid Count Not Recorded (3 awards)"),
            "{unrecorded}"
        );

        let short = title_for(Some(3));
        assert!(short.contains("Short Bid Window —"), "{short}");
    }

    #[test]
    fn dec13_audit_supplier_reconciliation_unknown_qb_and_datetime_bid_windows() {
        // 1. PR #273: single-supplier amount_inr: 0 or partial amount must NOT wipe or under-attribute award.
        for sup_amt in [0.0, 2_000_000.0] {
            let row = rec(json!({
                "awards": [{
                    "value": {"amount": 10_000_000.0, "currency": "INR"},
                    "suppliers": [{"name": "Sole Builders", "amount_inr": sup_amt}]
                }]
            }));
            let ext = extract_award_entries_and_suppliers(&row, "", None, "", 1, "");
            assert_eq!(ext.supplier_values_inr["sole builders"], 10_000_000.0);
        }

        // 2. PR #273: duplicate normalized suppliers within one award aggregate amounts & deduplicate identity.
        let dup_amt_row = rec(json!({
            "awards": [{
                "value": {"amount": 10_000_000.0, "currency": "INR"},
                "suppliers": [
                    {"name": "Alpha Infra", "amount_inr": 4_000_000.0},
                    {"name": "Alpha Infra.", "amount_inr": 2_000_000.0},
                    {"name": "Beta Works", "amount_inr": 4_000_000.0}
                ]
            }]
        }));
        let ext_dup = extract_award_entries_and_suppliers(&dup_amt_row, "", None, "", 1, "");
        assert!(!ext_dup.consortium_split_assumed_equal);
        assert_eq!(ext_dup.supplier_values_inr["alpha infra"], 6_000_000.0);
        assert_eq!(ext_dup.supplier_values_inr["beta works"], 4_000_000.0);
        assert_eq!(ext_dup.awards[0].suppliers.len(), 2);

        // 3. PR #274: qualified_bid_count_unknown / bidder_status_incomplete honored even when qb == 0.
        for flag in ["qualified_bid_count_unknown", "bidder_status_incomplete"] {
            let mut row = rec(json!({
                "tender_id": "T-QB-UNK-0",
                "buyer_name": "PWD",
                "vendor_name": "Alpha",
                "procurement_method": "open",
                "bid_count": 3,
                "qualified_bid_count": 0,
                "award_value_inr": 5_000_000.0
            }));
            row.insert(flag.into(), json!(true));
            let ctx = base_ctx(json!({
                "case_key": "qb-unk-0",
                "audit_mode": "single_bidder",
                "record_selector": {"match_field": "tender_id", "match_value": "T-QB-UNK-0"}
            }));
            let out = run_p7(&[row], &ctx).expect("p7 qb unknown 0");
            assert!(out.leads.is_empty());
            assert_eq!(out.cleared_count, 1);
            assert_eq!(out.unevaluable_count, 0);
        }

        // 4. PR #297: RFC3339 / naive ISO datetimes preserve time-of-day in bid_window_days.
        let fm = HashMap::new();
        // 16 hours = 0.67 days -> 0 full days (NOT 1).
        let sub_day = rec(json!({
            "tender_id": "T-DT-1",
            "tender_start_date": "2025-01-01T17:00:00Z",
            "tender_end_date": "2025-01-02T09:00:00Z",
            "bid_count": 1
        }));
        let er1 = extract_row(&sub_day, 1, &fm, "India", "FY2024-25", false);
        assert_eq!(er1.bid_window_days, Some(0));

        // 13.5 days -> 13 full days (NOT 14).
        let thirteen_half = rec(json!({
            "tender_id": "T-DT-2",
            "tender_start_date": "2025-01-01T12:00:00",
            "tender_end_date": "2025-01-15T00:00:00",
            "bid_count": 1
        }));
        let er2 = extract_row(&thirteen_half, 1, &fm, "India", "FY2024-25", false);
        assert_eq!(er2.bid_window_days, Some(13));

        // Reversed same-day timestamps -> None (NOT 0).
        let reversed = rec(json!({
            "tender_id": "T-DT-3",
            "tender_start_date": "2025-01-01T17:00:00Z",
            "tender_end_date": "2025-01-01T09:00:00Z",
            "bid_window_days": 0,
            "bid_count": 1
        }));
        let er3 = extract_row(&reversed, 1, &fm, "India", "FY2024-25", false);
        assert_eq!(er3.bid_window_days, None);

        // Pre-computed bid_window_days preserved when dates are valid non-inverted.
        let precomputed = rec(json!({
            "tender_id": "T-DT-4",
            "tender_start_date": "2025-01-01",
            "tender_end_date": "2025-01-15",
            "bid_window_days": 13,
            "bid_count": 1
        }));
        let er4 = extract_row(&precomputed, 1, &fm, "India", "FY2024-25", false);
        assert_eq!(er4.bid_window_days, Some(13));
    }

    #[test]
    fn eng04_gepnic_aoc_verbatim_headers_extract_award_date_and_tender_estimate() {
        let fm = HashMap::new();
        let gepnic_row = rec(json!({
            "document": "secondary",
            "Tender ID": "2024_AS_99999_1",
            "Organisation Chain": "Public Works Department, Assam",
            "Name of the Bidder": "Assam Infra Co",
            "Contract Date :": "15-May-2024",
            "Tender Value in ₹": "45,00,000",
            "Contract Value": "42,00,000"
        }));
        let er = extract_row(&gepnic_row, 2, &fm, "Assam", "FY2021-22", false);
        assert_eq!(
            er.award_date,
            NaiveDate::from_ymd_opt(2024, 5, 15),
            "Contract Date : must parse into award_date"
        );
        assert_eq!(
            er.tender_estimate_inr,
            Some(4_500_000.0),
            "Tender Value in ₹ must parse into tender_estimate_inr"
        );
        assert_eq!(
            er.fiscal_year, "FY2024-25",
            "award_date from Contract Date : must drive FY2024-25 instead of fallback FY2021-22"
        );
    }

    #[test]
    fn eng14_cross_shard_merge_reconciles_multi_lot_secondary_supplier_values() {
        let fm = HashMap::new();
        let pri = extract_row(
            &rec(json!({
                "tender_id": "T-MULTILOT-1",
                "buyer_name": "PWD",
                "bid_count": 2,
                "award_value_inr": 5_000_000.0
            })),
            1,
            &fm,
            "India",
            "FY2024-25",
            false,
        );
        let sec_lot1 = extract_row(
            &rec(json!({
                "document": "secondary",
                "tender_id": "T-MULTILOT-1",
                "lot_id": "L1",
                "buyer_name": "PWD",
                "vendor_name": "Alpha",
                "award_value_inr": 2_000_000.0
            })),
            2,
            &fm,
            "India",
            "FY2024-25",
            false,
        );
        let sec_lot2 = extract_row(
            &rec(json!({
                "document": "secondary",
                "tender_id": "T-MULTILOT-1",
                "lot_id": "L2",
                "buyer_name": "PWD",
                "vendor_name": "Beta",
                "award_value_inr": 3_000_000.0
            })),
            3,
            &fm,
            "India",
            "FY2024-25",
            false,
        );

        // Primary-first order: must reconcile both lots (20L + 30L == 50L) and retain Beta!
        let m_pri_first = merge_extracted_rows(&merge_extracted_rows(&pri, &sec_lot1), &sec_lot2);
        assert_eq!(m_pri_first.award_value_inr, Some(5_000_000.0));
        assert_eq!(
            m_pri_first.supplier_values_inr.get("alpha"),
            Some(&2_000_000.0)
        );
        assert_eq!(
            m_pri_first.supplier_values_inr.get("beta"),
            Some(&3_000_000.0)
        );
        assert!(!m_pri_first.consortium_split_assumed_equal);

        // Secondary-first order must produce identical allocations.
        let m_sec_first = merge_extracted_rows(&merge_extracted_rows(&sec_lot1, &sec_lot2), &pri);
        assert_eq!(
            m_sec_first.supplier_values_inr.get("alpha"),
            Some(&2_000_000.0)
        );
        assert_eq!(
            m_sec_first.supplier_values_inr.get("beta"),
            Some(&3_000_000.0)
        );
        assert!(!m_sec_first.consortium_split_assumed_equal);

        // Unreconciled secondary lots (20L + 15L = 35L != 50L): must distribute primary 50L equally with flag.
        let sec_lot2_mismatch = extract_row(
            &rec(json!({
                "document": "secondary",
                "tender_id": "T-MULTILOT-1",
                "lot_id": "L2",
                "buyer_name": "PWD",
                "vendor_name": "Beta",
                "award_value_inr": 1_500_000.0
            })),
            4,
            &fm,
            "India",
            "FY2024-25",
            false,
        );
        let m_unrec =
            merge_extracted_rows(&merge_extracted_rows(&pri, &sec_lot1), &sec_lot2_mismatch);
        assert_eq!(m_unrec.supplier_values_inr.get("alpha"), Some(&2_500_000.0));
        assert_eq!(m_unrec.supplier_values_inr.get("beta"), Some(&2_500_000.0));
        assert!(m_unrec.consortium_split_assumed_equal);
    }

    #[test]
    fn eng37_unrounded_percentage_thresholds_and_boundary_formatting() {
        // 1. Winner count share = 3/13 = 23.08% (< 25% count cutoff) and value share =
        //    29,996,000 / 100,000,000 = 29.996% (< 30% value cutoff).
        //    Old pre-rounded code rounded 29.996% -> 30.0% and falsely triggered P7-REPEAT-WINNER!
        let mut recs_under_30 = Vec::new();
        for i in 0..3 {
            recs_under_30.push(rec(json!({
                "tender_id": format!("T-W-{i}"),
                "buyer_name": "PWD Boundary",
                "vendor_name": "Alpha Co",
                "procurement_method": "open",
                "bid_count": 3,
                "award_date": format!("2024-01-{:02}", i * 2 + 1),
                "award_value_inr": if i == 0 { 9_996_000.0 } else { 10_000_000.0 }
            })));
        }
        for i in 0..10 {
            recs_under_30.push(rec(json!({
                "tender_id": format!("T-O-{i}"),
                "buyer_name": "PWD Boundary",
                "vendor_name": format!("Other Co {i}"),
                "procurement_method": "open",
                "bid_count": 3,
                "award_date": format!("2024-01-{:02}", i + 2),
                "award_value_inr": if i == 0 { 7_004_000.0 } else { 7_000_000.0 }
            })));
        }
        // Alpha total = 29,996,000; Other total = 70,004,000; Grand total = 100,000,000 -> 29.996%
        let ctx_u30 = base_ctx(json!({
            "case_key": "eng37-under-30",
            "audit_mode": "repeat_winner",
            "record_selector": {"match_field": "tender_id", "match_value": "T-W-0"}
        }));
        let out_u30 = run_p7(&recs_under_30, &ctx_u30).expect("eng37 under 30");
        assert!(
            out_u30.leads.is_empty(),
            "29.996% value share must NOT round up to 30.0% and trigger P7-REPEAT-WINNER"
        );
        assert_eq!(out_u30.cleared_count, 1);

        // 2. Authority single-bid rate = 35.004% (e.g. 35004/100000 -> use 71/202 = 35.148% or 7001/20000? Let's use 1001/2860? No, small cohort:
        //    Actually 35.004% needs denominator ~2500; 700/2000 = 35.0%, 701/2000 = 35.05%, 3501/10000 = 35.01%, 8751/25000 = 35.004%.
        //    Keep unit test fast: test helper directly for 35.004% and 29.996% and 49.996%, AND test 49.996% severity via run_p7 on a small 10-row cohort!).
        assert_eq!(round_pct_for_metric(29.996, &[(30.0, false)]), 29.996);
        assert_eq!(format_pct_for_display(29.996, &[(30.0, false)]), "29.9960");
        assert_eq!(round_pct_for_metric(35.004, &[(35.0, true)]), 35.004);
        assert_eq!(format_pct_for_display(35.004, &[(35.0, true)]), "35.0040");
        assert_eq!(round_pct_for_metric(49.996, &[(50.0, false)]), 49.996);
        assert_eq!(format_pct_for_display(49.996, &[(50.0, false)]), "49.9960");

        // 3. 49.996% value share with >= 5 Cr cohort total must stay High, NOT escalate to Critical (>= 50.0%).
        let mut recs_49996 = Vec::new();
        for i in 0..3 {
            recs_49996.push(rec(json!({
                "tender_id": format!("T-HI-{i}"),
                "buyer_name": "PWD Severity",
                "vendor_name": "Big Co",
                "procurement_method": "open",
                "bid_count": 3,
                "award_date": format!("2024-02-0{}", i * 2 + 1),
                "award_value_inr": 20_000_000.0
            })));
        }
        // Big Co total = 60,000,000. Set Others total = 60,009,601 -> total = 120,009,601 -> 49.99600%
        for i in 0..7 {
            let v = if i == 0 { 12_009_601.0 } else { 8_000_000.0 };
            recs_49996.push(rec(json!({
                "tender_id": format!("T-OHI-{i}"),
                "buyer_name": "PWD Severity",
                "vendor_name": format!("Rival {i}"),
                "procurement_method": "open",
                "bid_count": 3,
                "award_date": format!("2024-02-0{}", i + 2),
                "award_value_inr": v
            })));
        }
        let ctx_hi = base_ctx(json!({
            "case_key": "eng37-49996",
            "audit_mode": "repeat_winner",
            "record_selector": {"match_field": "tender_id", "match_value": "T-HI-0"}
        }));
        let out_hi = run_p7(&recs_49996, &ctx_hi).expect("eng37 49.996");
        assert_eq!(out_hi.leads.len(), 1);
        assert_eq!(
            out_hi.leads[0].severity,
            Severity::High,
            "49.996% share must remain High and not escalate to Critical via 2dp rounding"
        );
        assert!(
            out_hi.leads[0].anomaly_metrics["winner_share_by_value_pct"]
                .as_f64()
                .unwrap()
                < 50.0
        );
    }

    #[test]
    fn eng38_merge_procurement_method_preserves_bare_pac_secondary_exemption() {
        assert_eq!(merge_procurement_method("open", "PAC"), "PAC");
        assert_eq!(merge_procurement_method("open", "pac/oem"), "pac/oem");

        let recs = vec![
            rec(json!({
                "tender_id": "T-PAC-MERGE-1",
                "buyer_name": "AIIMS",
                "vendor_name": "OEM Medical Ltd",
                "procurement_method": "open",
                "bid_count": 1,
                "award_value_inr": 15_000_000.0
            })),
            rec(json!({
                "document": "secondary",
                "tender_id": "T-PAC-MERGE-1",
                "buyer_name": "AIIMS",
                "vendor_name": "OEM Medical Ltd",
                "procurement_method": "PAC",
                "award_value_inr": 15_000_000.0
            })),
        ];
        let ctx = base_ctx(json!({
            "case_key": "eng38-pac",
            "audit_mode": "single_bidder",
            "record_selector": {"match_field": "tender_id", "match_value": "T-PAC-MERGE-1"}
        }));
        let out = run_p7(&recs, &ctx).expect("eng38 pac merge");
        assert!(
            out.leads.is_empty(),
            "bare secondary PAC must clear single-bidder tender"
        );
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.engine_meta["verdict"], json!("cleared_exempt"));
    }

    #[test]
    fn rev_r06_secondary_supersedes_primary_val_is_order_independent() {
        let fm = HashMap::new();
        let pri_no_val = extract_row(
            &rec(json!({
                "tender_id": "T-REV-R06",
                "buyer_name": "PWD",
                "bid_count": 2
            })),
            1,
            &fm,
            "India",
            "FY2024-25",
            false,
        );
        let pri_with_val = extract_row(
            &rec(json!({
                "tender_id": "T-REV-R06",
                "buyer_name": "PWD",
                "bid_count": 2,
                "award_value_inr": 5_000_000.0
            })),
            2,
            &fm,
            "India",
            "FY2024-25",
            false,
        );
        let sec_lot1 = extract_row(
            &rec(json!({
                "document": "secondary",
                "tender_id": "T-REV-R06",
                "lot_id": "L1",
                "buyer_name": "PWD",
                "vendor_name": "Alpha",
                "award_value_inr": 2_000_000.0
            })),
            3,
            &fm,
            "India",
            "FY2024-25",
            false,
        );
        let sec_lot2 = extract_row(
            &rec(json!({
                "document": "secondary",
                "tender_id": "T-REV-R06",
                "lot_id": "L2",
                "buyer_name": "PWD",
                "vendor_name": "Beta",
                "award_value_inr": 3_000_000.0
            })),
            4,
            &fm,
            "India",
            "FY2024-25",
            false,
        );
        let sec_lot2_mismatch = extract_row(
            &rec(json!({
                "document": "secondary",
                "tender_id": "T-REV-R06",
                "lot_id": "L2",
                "buyer_name": "PWD",
                "vendor_name": "Beta",
                "award_value_inr": 1_500_000.0
            })),
            5,
            &fm,
            "India",
            "FY2024-25",
            false,
        );

        let perms: [[usize; 4]; 24] = [
            [0, 1, 2, 3],
            [0, 1, 3, 2],
            [0, 2, 1, 3],
            [0, 2, 3, 1],
            [0, 3, 1, 2],
            [0, 3, 2, 1],
            [1, 0, 2, 3],
            [1, 0, 3, 2],
            [1, 2, 0, 3],
            [1, 2, 3, 0],
            [1, 3, 0, 2],
            [1, 3, 2, 0],
            [2, 0, 1, 3],
            [2, 0, 3, 1],
            [2, 1, 0, 3],
            [2, 1, 3, 0],
            [2, 3, 0, 1],
            [2, 3, 1, 0],
            [3, 0, 1, 2],
            [3, 0, 2, 1],
            [3, 1, 0, 2],
            [3, 1, 2, 0],
            [3, 2, 0, 1],
            [3, 2, 1, 0],
        ];

        // 1. Reconciling case (20L + 30L == 50L): all 24 permutations must agree identically.
        let reconciling = [&pri_no_val, &pri_with_val, &sec_lot1, &sec_lot2];
        for p in &perms {
            let merged = p[1..].iter().fold(reconciling[p[0]].clone(), |acc, &idx| {
                merge_extracted_rows(&acc, reconciling[idx])
            });
            assert_eq!(merged.award_value_inr, Some(5_000_000.0), "perm {p:?}");
            assert_eq!(
                merged.supplier_values_inr.get("alpha"),
                Some(&2_000_000.0),
                "perm {p:?} alpha"
            );
            assert_eq!(
                merged.supplier_values_inr.get("beta"),
                Some(&3_000_000.0),
                "perm {p:?} beta"
            );
            assert!(
                !merged.consortium_split_assumed_equal,
                "perm {p:?} must not mark reconciled lots as equal split"
            );
        }

        // 2. Unreconciled case (20L + 15L != 50L): all 24 permutations must fall back to equal 25L/25L split.
        let unreconciled = [&pri_no_val, &pri_with_val, &sec_lot1, &sec_lot2_mismatch];
        for p in &perms {
            let merged = p[1..].iter().fold(unreconciled[p[0]].clone(), |acc, &idx| {
                merge_extracted_rows(&acc, unreconciled[idx])
            });
            assert_eq!(
                merged.award_value_inr,
                Some(5_000_000.0),
                "unrec perm {p:?}"
            );
            assert_eq!(
                merged.supplier_values_inr.get("alpha"),
                Some(&2_500_000.0),
                "unrec perm {p:?} alpha"
            );
            assert_eq!(
                merged.supplier_values_inr.get("beta"),
                Some(&2_500_000.0),
                "unrec perm {p:?} beta"
            );
            assert!(
                merged.consortium_split_assumed_equal,
                "unrec perm {p:?} must mark equal split"
            );
        }

        // 3. Duplicate SecLot1 arriving after PriNoVal -> SecLot1 -> PriWithVal must stay deduped via seeded cross_sigs.
        let with_dup = merge_extracted_rows(
            &merge_extracted_rows(
                &merge_extracted_rows(&merge_extracted_rows(&pri_no_val, &sec_lot1), &pri_with_val),
                &sec_lot1,
            ),
            &sec_lot2,
        );
        assert_eq!(
            with_dup.supplier_values_inr.get("alpha"),
            Some(&2_000_000.0)
        );
        assert_eq!(with_dup.supplier_values_inr.get("beta"), Some(&3_000_000.0));
        assert!(!with_dup.consortium_split_assumed_equal);
    }

    #[test]
    fn eng14_reconcile_cross_shard_uses_deterministic_btreemap_summation_order() {
        let fm: HashMap<String, Option<String>> = HashMap::new();
        let pri = extract_row(
            &rec(json!({
                "document": "primary",
                "tender_id": "T-ENG14-DET",
                "buyer_name": "PWD",
                "award_value_inr": 5_000_001.0
            })),
            1,
            &fm,
            "India",
            "FY2024-25",
            false,
        );
        let lots = [
            ("L1", "Gamma Works", 2_000_000.34),
            ("L2", "Alpha Works", 1_000_000.33),
            ("L3", "Beta Works", 2_000_000.33),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (lot, vendor, amt))| {
            extract_row(
                &rec(json!({
                    "document": "secondary",
                    "tender_id": "T-ENG14-DET",
                    "lot_id": lot,
                    "buyer_name": "PWD",
                    "vendor_name": vendor,
                    "award_value_inr": amt
                })),
                (i + 2) as i64,
                &fm,
                "India",
                "FY2024-25",
                false,
            )
        })
        .collect::<Vec<_>>();

        let fwd = lots
            .iter()
            .fold(pri.clone(), |acc, lot| merge_extracted_rows(&acc, lot));
        let rev = lots
            .iter()
            .rev()
            .fold(pri, |acc, lot| merge_extracted_rows(&acc, lot));
        let expected_keys = vec![
            "alpha works".to_string(),
            "beta works".to_string(),
            "gamma works".to_string(),
        ];
        assert_eq!(
            fwd.cross_shard_supplier_values_inr
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            expected_keys
        );
        assert_eq!(
            fwd.cross_shard_supplier_values_inr,
            rev.cross_shard_supplier_values_inr
        );
        assert_eq!(fwd.supplier_values_inr, rev.supplier_values_inr);
        assert!(!fwd.consortium_split_assumed_equal);
        assert!(!rev.consortium_split_assumed_equal);
    }
}
