//! P8: Sovereign Lies — deterministic audit engine for Indian government scheme promises vs walk-backs.
//!
//! Verifies checksummed official Union and State/UT documents (single-document or paired
//! launch-promise + walk-back/amendment artifacts):
//! - Fails closed as `unevaluable` on `digest_verified == false`, `secondary_digest_verified == false`,
//!   or primary/secondary SHA-256 mismatch (context-level or record-level).
//! - Verifies verbatim documentary evidence tokens via word-boundary normalized matching.
//! - `premature_discontinuation` strictly requires verified documentary evidence of BOTH
//!   `announced_end_date` AND an earlier `actual_end_date` (`actual < announced`).
//! - Numeric/zero funding claims bind entity/state and fiscal-year headers to actual row/window amount values.
//! - Preserves sibling structured fields in `flatten_record_text`, guards `bool`-as-`int`, and validates `record_url`.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::{scrub_pii, validate_safe_http_url_opts};
use chrono::{Datelike, NaiveDate};
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::{Context, EngineError, EngineOutput, Record};

pub const SOVEREIGN_LIES_PROJECT_SLUG: &str = "sovereign-lies";
pub const SOVEREIGN_LIES_METHODOLOGY: &str = "P8";

pub const MIN_READABLE_DOC_CHARS: usize = 40;
pub const MIN_EVIDENCE_TOKENS: usize = 2;
pub const MAX_EVIDENCE_TOKENS: usize = 10;
pub const HIGH_EXPOSURE_INR: f64 = 1_000_000_000.0;
pub const MAJOR_EXPOSURE_INR: f64 = 10_000_000_000.0;
pub const CRITICAL_EXPOSURE_INR: f64 = 50_000_000_000.0;
pub const RAPID_WALKBACK_DAYS: i64 = 365;

const VALID_JURISDICTION_LEVELS: &[&str] = &["union", "state", "ut"];

const VALID_SCHEME_CATEGORIES: &[&str] = &[
    "sovereign_bonds_small_savings",
    "pensions_retirement",
    "tax_exempt_instruments",
    "cash_transfers_guarantees",
    "ev_housing_farm_subsidies",
    "scholarships_education",
    "industrial_export_incentives",
    "welfare_health_public_services",
];

const VALID_WALKBACK_MECHANISMS: &[&str] = &[
    "retroactive_tax_reversal",
    "midstream_benefit_cut",
    "premature_discontinuation",
    "eligibility_narrowing",
    "lockin_or_exit_restriction",
    "arrears_or_unfunded_promise",
    "grandfathered_or_honored",
];

const VALID_RETROACTIVE_IMPACTS: &[&str] = &[
    "retroactive_existing_holders",
    "mid_stream_active_scheme",
    "prospective_discontinuation",
    "eligibility_narrowing",
    "unfulfilled_arrears",
    "grandfathered_or_honored",
];

const VALID_SECONDARY_ROLES: &[&str] = &[
    "",
    "walkback_document",
    "promise_document",
    "corroborating_record",
];

const PAGE_RECORD_META_KEYS: &[&str] = &[
    "page",
    "raw_text",
    "text",
    "document",
    "secondary_sha256",
    "secondary_format",
    "secondary_url",
    "source_ref",
    "source_url",
    "source_row_index",
    "source_format",
    "jurisdiction",
    "archive_member",
    "sha256",
    "observed_sha256",
];

const SKIP_FLATTEN_KEYS: &[&str] = &[
    "document",
    "secondary_sha256",
    "secondary_format",
    "secondary_url",
    "source_ref",
    "source_url",
    "source_row_index",
    "source_format",
    "jurisdiction",
    "archive_member",
    "sha256",
    "observed_sha256",
];

const BENIGN_EXPLANATIONS: &[&str] = &[
    "Parliament and State Legislatures possess sovereign statutory authority under the Constitution of India to amend tax exemptions, interest schedules, or scheme terms prospectively or retrospectively through Finance Acts, Gazette notifications, or Government Orders.",
    "Post-launch revisions, caps, or discontinuations may reflect fiscal consolidation under FRBM targets, changing macroeconomic or commodity-price conditions (such as bullion price movements or interest-rate cycles), or budgetary reprioritisation across departments.",
    "Eligibility tightening, e-KYC deduplication, or restructuring into successor schemes may be intended to prevent tax arbitrage, reduce fiscal leakage, or target public subsidies toward narrower priority groups.",
];

static ISO_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("valid static regex"));
static CTRL_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("valid static regex"));
static MULTI_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid static regex"));
static NON_ALNUM_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9\s]+").expect("valid static regex"));
static EXPOSURE_CURRENCY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:(?:rs\.?|inr|₹|rupees)\s*([\d,]+(?:\.\d+)?)\s*(crores?|crs?|lakhs?|lacs?|thousands?|billions?|bn|millions?|mn)?\b|\b([\d,]+(?:\.\d+)?)\s*(crores?|crs?|lakhs?|lacs?)\b)",
    )
    .expect("valid EXPOSURE_CURRENCY_RE")
});
static ARREARS_DOCUMENTARY_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:arrears?|overdue|pending|dues?|unpaid|outstanding|liabilit(?:y|ies)|shortfall|unfunded|unspent|unreleased|undisbursed|non[\s-]?payment|non[\s-]?disbursal|backlog|default|deficit|withheld|paused|stopped|stoppage|delay(?:ed)?|incomplete|zero|nil|revised\s+estimate|actuals|prior\s+period\s+adjustment|cut|slashed|curtailed|less\s+than)\b",
    )
    .expect("valid ARREARS_DOCUMENTARY_CUE_RE")
});
static DASH_VARIANTS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2010}-\u{2015}\u{2212}]").expect("valid static regex"));
static QUOTE_SINGLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{2018}\u{2019}\u{201a}\u{201b}]").expect("valid static regex")
});
static QUOTE_DOUBLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{201c}\u{201d}\u{201e}\u{201f}]").expect("valid static regex")
});
static ACB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\banti[\s-]+corruption\b").expect("valid static regex"));
static NEUTRAL_TERM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:scam(?:s|med|mer|mers)?|corrupt(?:ed|ing|ly|ion)?|brib(?:e|es|ed|ing|ery)|fraud(?:s|ulent|ulently|ster|sters)?|kickback(?:s)?|guilty|stolen|rigged|crook(?:s|ed)?|loot(?:s|ed|ing|er|ers)?|embezzl(?:e|es|ed|ing|ement))",
    )
    .expect("valid static regex")
});

static FLEX_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?P<iso>\b\d{4}-\d{2}-\d{2}\b)|(?P<dmy_num>\b\d{1,2}[./-]\d{1,2}[./-]\d{4}\b)|(?P<dmy_word>\b(?P<d1>\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?(?P<m1>january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?,?\s+(?P<y1>\d{4})\b)|(?P<mdy_word>\b(?P<m2>january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?\s+(?P<d2>\d{1,2})(?:st|nd|rd|th)?,?\s+(?P<y2>\d{4})\b)",
    )
    .expect("valid static regex")
});

static MONTH_YEAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?\s*,?\s*(\d{4})\b",
    )
    .expect("valid static regex")
});

static ANNOUNCED_END_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:(?:valid|effective|approved|notified|sanctioned|operational|scheduled|extended|applicable|open|active)?\s*(?:up\s*to|upto|until|till|through|ending\s+on|valid\s+till|valid\s+until|valid\s+up\s*to|scheduled\s+(?:to\s+end|expiry|closure|sunset|completion)\s*(?:on|of|:)?|originally\s+(?:notified|scheduled|approved|valid)\s*(?:up\s*to|upto|until|till|to)?|sunset\s+(?:date|on|of)?)\s*|(?:from\s+\d{1,2}(?:st|nd|rd|th)?\s+(?:january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?,?\s+\d{4}\s*(?:to|–|—|-)\s*)|(?:from\s+\d{1,2}[./-]\d{1,2}[./-]\d{4}\s*(?:to|–|—|-)\s*)|(?:\(\s*\d{1,2}(?:st|nd|rd|th)?\s+(?:january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?,?\s+\d{4}\s*(?:to|–|—|-)\s*))",
    )
    .expect("valid static regex")
});

static FY_RANGE_END_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:fy\s*)?(20\d{2})\s*[-–—]\s*(?:fy\s*)?(?:(20\d{2})|(\d{2}))\b")
        .expect("valid static regex")
});

static DISCONTINUATION_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:discontinu\w*|terminat\w*|wound\s+up|wind\s+up|suspend\w*|clos(?:ed|ing|ure)|stopp(?:ed|ing)|ended|ending|lapsed|expir(?:ed|y|ing)|abolish\w*|withdrawn|withdrew|ceas(?:ed|ing)|curtail\w*|scrapp\w*|halted|cancel(?:led|ed)|sunset)\b",
    )
    .expect("valid static regex")
});

static ZERO_FUNDING_CLAIM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\b(?:zero|nil)\b|\b(?:inr|rs\.?|₹)\s*0(?:\.0+)?\b|\b0\.00\s*(?:cr|crore|lakh|lakhs|inr|rs)\b)")
        .expect("valid static regex")
});

static FUNDING_DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:fund(?:s|ing|ed)?|release(?:s|d)?|disburs(?:al|ed|ement|ements)?|grant(?:s)?|outlay(?:s)?|allocat(?:ed|ion|ions)?|sanction(?:ed)?|transfer(?:s|red)?|budget(?:ed)?|expenditure|remit(?:ted|tance)?)\b",
    )
    .expect("valid static regex")
});

static FY_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:fy\s*)?(20\d{2})\s*[-–—]\s*(\d{2,4})\b").expect("valid static regex")
});

static NUM_OR_NIL_CELL_INNER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:nil|zero|n/?a|-|—|–|\d{1,3}(?:,\d{2,3})*(?:\.\d+)?|\d+(?:\.\d+)?)")
        .expect("valid static regex")
});

static TWO_YEARS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:two|2)\s+(?:consecutive\s+)?(?:recent\s+)?(?:financial\s+|fiscal\s+)?years?\b",
    )
    .expect("valid static regex")
});

static THREE_YEARS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:three|3)\s+(?:consecutive\s+)?(?:recent\s+)?(?:financial\s+|fiscal\s+)?years?\b",
    )
    .expect("valid static regex")
});

static PROSE_ZERO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:nil|zero|0\.00|0\.0|no\s+(?:fund|funds|release|releases|grant|disbursement|allocation)|did\s+not\s+(?:release|recommend|sanction|disburse)|not\s+released|unfunded)\b",
    )
    .expect("valid static regex")
});

static PROSE_ZERO_STRONG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:did\s+not\s+(?:release|recommend|sanction|disburse)|no\s+(?:fund|funds|release|releases|grant)|not\s+released|nil|zero)\b",
    )
    .expect("valid static regex")
});

static UNION_ZERO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:nil|zero|0\.00|no\s+(?:fund|funds|release|releases|grant|disbursement|allocation)|did\s+not\s+(?:release|recommend|sanction|disburse)|not\s+released|unfunded|rs\.?\s*0\b|inr\s*0\b|₹\s*0\b)\b",
    )
    .expect("valid static regex")
});

fn walkback_rule_for(mech: &str) -> &'static str {
    match mech {
        "retroactive_tax_reversal" => "P8-RETROACTIVE-TAX-REVERSAL",
        "midstream_benefit_cut" => "P8-MIDSTREAM-BENEFIT-CUT",
        "premature_discontinuation" => "P8-PREMATURE-DISCONTINUATION",
        "eligibility_narrowing" => "P8-ELIGIBILITY-NARROWING",
        "lockin_or_exit_restriction" => "P8-LOCKIN-OR-EXIT-RESTRICTION",
        "arrears_or_unfunded_promise" => "P8-ARREARS-OR-UNFUNDED-PROMISE",
        _ => "",
    }
}

fn mechanism_display(mech: &str) -> &'static str {
    match mech {
        "retroactive_tax_reversal" => "Retrospective Tax Exemption Modification",
        "midstream_benefit_cut" => "Mid-Scheme Benefit / Subsidy Revision",
        "premature_discontinuation" => "Scheme Discontinuation / Suspension",
        "eligibility_narrowing" => "Post-Launch Eligibility Restriction",
        "lockin_or_exit_restriction" => "Lock-In or Exit Terms Modification",
        "arrears_or_unfunded_promise" => "Unfulfilled Outlay / Documented Arrears",
        "grandfathered_or_honored" => "Honored / Grandfathered Commitment",
        _ => "Scheme Commitment Divergence",
    }
}

fn month_name_to_num(m: &str) -> Option<u32> {
    match m.trim_end_matches('.').to_lowercase().as_str() {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

fn nfkc_compat_fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{00a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => {
                out.push(' ');
            }
            '\u{200b}' | '\u{feff}' => {}
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
            '\u{ff01}'..='\u{ff5e}' => {
                if let Some(c) = char::from_u32(ch as u32 - 0xfee0) {
                    out.push(c);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn norm_search(text: &str) -> String {
    let folded = nfkc_compat_fold(text);
    let d = DASH_VARIANTS_RE.replace_all(&folded, "-");
    let sq = QUOTE_SINGLE_RE.replace_all(&d, "'");
    let dq = QUOTE_DOUBLE_RE.replace_all(&sq, "\"");
    let nc = CTRL_CHARS_RE.replace_all(&dq, " ");
    MULTI_SPACE_RE.replace_all(&nc, " ").trim().to_lowercase()
}

fn find_token_in_norm(norm_tok: &str, norm_text: &str) -> Option<(usize, usize)> {
    if norm_tok.is_empty() || norm_text.is_empty() {
        return None;
    }
    let starts_alnum = norm_tok.chars().next().is_some_and(char::is_alphanumeric);
    let ends_alnum = norm_tok
        .chars()
        .next_back()
        .is_some_and(char::is_alphanumeric);

    let mut search_from = 0_usize;
    while let Some(rel) = norm_text[search_from..].find(norm_tok) {
        let start = search_from + rel;
        let end = start + norm_tok.len();
        let left_ok = if starts_alnum {
            norm_text[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric())
        } else {
            true
        };
        let right_ok = if ends_alnum {
            norm_text[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric())
        } else {
            true
        };
        if left_ok && right_ok {
            return Some((start, end));
        }
        if let Some(ch) = norm_text[start..].chars().next() {
            search_from = start + ch.len_utf8();
        } else {
            break;
        }
    }
    None
}

fn neutral_text(text: &str) -> String {
    let cleaned = ACB_RE.replace_all(text, "Vigilance");
    let src = cleaned.as_ref();
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut last = 0_usize;
    for m in NEUTRAL_TERM_RE.find_iter(src) {
        let prev_alpha = m.start() > 0 && bytes[m.start() - 1].is_ascii_alphabetic();
        let next_alpha = m.end() < bytes.len() && bytes[m.end()].is_ascii_alphabetic();
        if !prev_alpha && !next_alpha {
            out.push_str(&src[last..m.start()]);
            out.push_str("compliance-review");
            last = m.end();
        }
    }
    out.push_str(&src[last..]);
    out
}

fn truncate_with_ellipsis(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        return s.to_string();
    }
    let keep = max_len.saturating_sub(1).max(1);
    let prefix: String = s.chars().take(keep).collect();
    format!("{}…", prefix.trim_end())
}

fn val_to_str(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => if *b { "true" } else { "false" }.to_string(),
        Some(other) => other.to_string(),
    }
}

fn clean_scheme_text(text: &str, max_len: Option<usize>) -> String {
    let no_ctrl = CTRL_CHARS_RE.replace_all(text, " ");
    let compact = MULTI_SPACE_RE.replace_all(&no_ctrl, " ").trim().to_string();
    if compact.is_empty() {
        return String::new();
    }
    let scrubbed = scrub_pii(&compact);
    let neutral = MULTI_SPACE_RE
        .replace_all(&neutral_text(&scrubbed), " ")
        .trim()
        .to_string();
    match max_len {
        Some(ml) => truncate_with_ellipsis(&neutral, ml),
        None => neutral,
    }
}

fn canonical_key(name: &str, max_len: usize) -> String {
    let spaced = MULTI_SPACE_RE
        .replace_all(&name.replace('&', " and "), " ")
        .trim()
        .to_lowercase();
    let alnum = NON_ALNUM_SPACE_RE.replace_all(&spaced, " ");
    let collapsed = MULTI_SPACE_RE.replace_all(&alnum, " ").trim().to_string();
    collapsed
        .replace(' ', "-")
        .chars()
        .take(max_len)
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn parse_iso_date(val: Option<&Value>) -> Option<NaiveDate> {
    let raw = val_to_str(val).trim().to_string();
    if !ISO_DATE_RE.is_match(&raw) {
        return None;
    }
    NaiveDate::parse_from_str(&raw, "%Y-%m-%d").ok()
}

fn safe_date(year: i32, month: u32, day: u32) -> Option<NaiveDate> {
    let d = NaiveDate::from_ymd_opt(year, month, day)?;
    let min_d = NaiveDate::from_ymd_opt(1947, 8, 15)?;
    let max_d = NaiveDate::from_ymd_opt(2040, 12, 31)?;
    (d >= min_d && d <= max_d).then_some(d)
}

fn round_dp(val: f64, dp: i32) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let factor = 10_f64.powi(dp);
    let r = (val * factor).round() / factor;
    if r == 0.0 {
        0.0
    } else {
        r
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

fn format_commas_2(val: f64) -> String {
    let v = if val.is_finite() { val } else { 0.0 };
    let formatted = format!("{:.2}", v.abs());
    let (int_part, frac_part) = formatted.split_once('.').unwrap_or((&formatted, "00"));
    format!("{}.{frac_part}", insert_thousands_commas(int_part))
}

fn format_inr_brief(amount: Option<f64>) -> String {
    let Some(a) = amount else {
        return "unquantified in cited primary record".to_string();
    };
    if !a.is_finite() || a <= 0.0 {
        return "unquantified in cited primary record".to_string();
    }
    if a >= 10_000_000.0 {
        format!("INR {} Cr", format_commas_2(a / 10_000_000.0))
    } else if a >= 100_000.0 {
        format!("INR {} L", format_commas_2(a / 100_000.0))
    } else {
        format!(
            "INR {}",
            insert_thousands_commas(&(a.round() as u128).to_string())
        )
    }
}

fn indian_fy_from_date(dt: Option<NaiveDate>) -> String {
    let Some(d) = dt else {
        return "Unspecified".to_string();
    };
    let fy_start = if d.month() >= 4 {
        d.year()
    } else {
        d.year() - 1
    };
    format!("FY{fy_start}-{:02}", (fy_start + 1).rem_euclid(100))
}

fn parse_optional_exposure(val: Option<&Value>) -> Option<f64> {
    let v = val?;
    match v {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => n
            .as_f64()
            .filter(|x| x.is_finite() && *x >= 0.0)
            .map(|x| round_dp(x, 2)),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            trimmed
                .parse::<f64>()
                .ok()
                .filter(|x| x.is_finite() && *x >= 0.0)
                .map(|x| round_dp(x, 2))
        }
    }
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

fn is_page_text_record(rec: &Record) -> bool {
    if !rec.contains_key("page") || (!rec.contains_key("raw_text") && !rec.contains_key("text")) {
        return false;
    }
    rec.keys()
        .all(|k| PAGE_RECORD_META_KEYS.contains(&k.as_str()))
}

fn flatten_value_text(val: &Value, depth: usize) -> String {
    if depth > 12 {
        return String::new();
    }
    match val {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Array(arr) => arr
            .iter()
            .take(500)
            .map(|item| flatten_value_text(item, depth + 1))
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
        Value::Object(obj) => flatten_record_text(obj, depth),
    }
}

fn flatten_record_text(rec: &Record, depth: usize) -> String {
    if depth > 12 {
        return String::new();
    }
    if depth == 0 && is_page_text_record(rec) {
        if let Some(Value::String(rt)) = rec.get("raw_text") {
            if !rt.trim().is_empty() {
                return rt.clone();
            }
        }
        if let Some(Value::String(t)) = rec.get("text") {
            if !t.trim().is_empty() {
                return t.clone();
            }
        }
    }
    let mut parts: Vec<String> = Vec::new();
    for (k, v) in rec {
        if SKIP_FLATTEN_KEYS.contains(&k.as_str()) {
            continue;
        }
        if matches!(v, Value::Null) || matches!(v, Value::String(s) if s.is_empty()) {
            continue;
        }
        let val_txt = flatten_value_text(v, depth + 1);
        if !val_txt.is_empty() {
            parts.push(format!("{k}: {val_txt}"));
        }
    }
    parts.join(" | ")
}

fn pool_has_field(pool: &[Record], field: &str) -> bool {
    for row in pool {
        if is_page_text_record(row) {
            continue;
        }
        if let Some(val) = lookup_path(row, field) {
            if !matches!(val, Value::Null) && !matches!(val, Value::String(s) if s.is_empty()) {
                return true;
            }
        }
    }
    false
}

fn extract_dates_with_spans(text: &str) -> Vec<(NaiveDate, usize, usize)> {
    let mut out = Vec::new();
    for caps in FLEX_DATE_RE.captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let dt = if let Some(iso_m) = caps.name("iso") {
            NaiveDate::parse_from_str(iso_m.as_str(), "%Y-%m-%d").ok()
        } else if let Some(dmy_m) = caps.name("dmy_num") {
            let parts: Vec<&str> = dmy_m.as_str().split(['.', '/', '-']).collect();
            if parts.len() == 3 {
                match (
                    parts[2].parse::<i32>(),
                    parts[1].parse::<u32>(),
                    parts[0].parse::<u32>(),
                ) {
                    (Ok(y), Ok(mo), Ok(d)) => safe_date(y, mo, d),
                    _ => None,
                }
            } else {
                None
            }
        } else if caps.name("dmy_word").is_some() {
            let d = caps.name("d1").and_then(|m| m.as_str().parse::<u32>().ok());
            let mo = caps.name("m1").and_then(|m| month_name_to_num(m.as_str()));
            let y = caps.name("y1").and_then(|m| m.as_str().parse::<i32>().ok());
            match (y, mo, d) {
                (Some(yr), Some(m), Some(day)) => safe_date(yr, m, day),
                _ => None,
            }
        } else if caps.name("mdy_word").is_some() {
            let d = caps.name("d2").and_then(|m| m.as_str().parse::<u32>().ok());
            let mo = caps.name("m2").and_then(|m| month_name_to_num(m.as_str()));
            let y = caps.name("y2").and_then(|m| m.as_str().parse::<i32>().ok());
            match (y, mo, d) {
                (Some(yr), Some(m), Some(day)) => safe_date(yr, m, day),
                _ => None,
            }
        } else {
            None
        };
        if let Some(d) = dt {
            out.push((d, full.start(), full.end()));
        }
    }
    out
}

fn date_corroborated_in_text(dt: NaiveDate, text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    for (parsed, _, _) in extract_dates_with_spans(text) {
        if parsed == dt {
            return true;
        }
    }
    for caps in MONTH_YEAR_RE.captures_iter(text) {
        let mo = caps.get(1).and_then(|m| month_name_to_num(m.as_str()));
        let yr = caps.get(2).and_then(|m| m.as_str().parse::<i32>().ok());
        if mo == Some(dt.month()) && yr == Some(dt.year()) {
            return true;
        }
    }
    false
}

#[derive(Clone)]
struct TextSegment {
    doc_role: String,
    locator: String,
    page: Option<u32>,
    raw_text: String,
    norm_text: String,
}

struct TokenVerification {
    total_chars: usize,
    all_matched: bool,
    matched_tokens: Vec<String>,
    missing_tokens: Vec<String>,
    best_doc_role: String,
    best_locator: String,
    best_page: Option<u32>,
    excerpt: String,
}

fn extract_announced_end_date(
    spec: &Map<String, Value>,
    promise_segments: &[TextSegment],
    all_segments: &[TextSegment],
) -> (Option<NaiveDate>, &'static str) {
    let promise_text = promise_segments
        .iter()
        .map(|s| s.raw_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let all_text = all_segments
        .iter()
        .map(|s| s.raw_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let explicit_raw = spec
        .get("announced_end_date")
        .or_else(|| spec.get("scheduled_end_date"))
        .or_else(|| spec.get("promised_end_date"));
    if let Some(er) = explicit_raw {
        if !matches!(er, Value::Null) && !matches!(er, Value::String(s) if s.is_empty()) {
            let Some(explicit_dt) = parse_iso_date(Some(er)) else {
                return (None, "invalid_explicit_announced_end_date");
            };
            if date_corroborated_in_text(explicit_dt, &promise_text)
                || date_corroborated_in_text(explicit_dt, &all_text)
            {
                return (Some(explicit_dt), "spec_corroborated");
            }
            return (None, "announced_end_date_not_in_document");
        }
    }

    let mut candidates: Vec<NaiveDate> = Vec::new();
    for corpus in [&promise_text, &all_text] {
        if corpus.is_empty() {
            continue;
        }
        for cue in ANNOUNCED_END_CUE_RE.find_iter(corpus) {
            let mut end_idx = (cue.end() + 60).min(corpus.len());
            while end_idx > cue.end() && !corpus.is_char_boundary(end_idx) {
                end_idx -= 1;
            }
            let window = &corpus[cue.end()..end_idx];
            for (dt, start, _) in extract_dates_with_spans(window) {
                if start <= 24 {
                    candidates.push(dt);
                    break;
                }
            }
        }
        let dates_in_corpus = extract_dates_with_spans(corpus);
        for pair in dates_in_corpus.windows(2) {
            let (d1, _, e1) = pair[0];
            let (d2, s2, _) = pair[1];
            if s2 >= e1 && d2 > d1 {
                let between = corpus[e1..s2].trim().to_lowercase();
                if matches!(
                    between.as_str(),
                    "to" | "-" | "–" | "—" | "until" | "till" | "up to" | "upto" | "through"
                ) {
                    candidates.push(d2);
                }
            }
        }
        if let Some(&mx) = candidates.iter().max() {
            return (Some(mx), "document_extracted");
        }
    }

    for caps in FY_RANGE_END_RE.captures_iter(&promise_text) {
        let Ok(y_start) = caps.get(1).map(|m| m.as_str()).unwrap_or("").parse::<i32>() else {
            continue;
        };
        let y_end = if let Some(m2) = caps.get(2) {
            match m2.as_str().parse::<i32>() {
                Ok(v) => v,
                Err(_) => continue,
            }
        } else if let Some(m3) = caps.get(3) {
            match m3.as_str().parse::<i32>() {
                Ok(v) => (y_start / 100) * 100 + v,
                Err(_) => continue,
            }
        } else {
            continue;
        };
        if y_end >= y_start + 2 && y_end <= 2040 {
            if let Some(dt) = safe_date(y_end, 3, 31) {
                candidates.push(dt);
            }
        }
    }
    if let Some(&mx) = candidates.iter().max() {
        return (Some(mx), "document_span_extracted");
    }
    (None, "missing_announced_end_date")
}

fn extract_actual_end_date(
    spec: &Map<String, Value>,
    walkback_segments: &[TextSegment],
) -> (Option<NaiveDate>, &'static str) {
    let walkback_text = walkback_segments
        .iter()
        .map(|s| s.raw_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if walkback_text.is_empty() || !DISCONTINUATION_CUE_RE.is_match(&walkback_text) {
        return (None, "missing_discontinuation_evidence");
    }

    let explicit_raw = spec
        .get("actual_end_date")
        .or_else(|| spec.get("discontinuation_date"));
    if let Some(er) = explicit_raw {
        if !matches!(er, Value::Null) && !matches!(er, Value::String(s) if s.is_empty()) {
            let Some(explicit_dt) = parse_iso_date(Some(er)) else {
                return (None, "invalid_explicit_actual_end_date");
            };
            if date_corroborated_in_text(explicit_dt, &walkback_text) {
                return (Some(explicit_dt), "spec_corroborated");
            }
            return (None, "actual_end_date_not_in_document");
        }
    }

    let cue_spans: Vec<(usize, usize)> = DISCONTINUATION_CUE_RE
        .find_iter(&walkback_text)
        .map(|m| (m.start(), m.end()))
        .collect();
    let mut near_dates: Vec<NaiveDate> = Vec::new();
    for (dt, ds, de) in extract_dates_with_spans(&walkback_text) {
        if cue_spans
            .iter()
            .any(|&(cs, ce)| ds.abs_diff(ce) <= 140 || cs.abs_diff(de) <= 140)
        {
            near_dates.push(dt);
        }
    }
    if !near_dates.is_empty() {
        if let Some(wb_dt) = parse_iso_date(spec.get("walkback_date")) {
            if near_dates.contains(&wb_dt) {
                return (Some(wb_dt), "document_extracted_matching_walkback");
            }
        }
        if let Some(&mn) = near_dates.iter().min() {
            return (Some(mn), "document_extracted");
        }
    }

    (None, "missing_actual_end_date")
}

fn normalize_fy_label(y1_str: &str, y2_str: &str) -> Option<String> {
    let y1 = y1_str.parse::<i32>().ok()?;
    let y2 = y2_str.parse::<i32>().ok()?;
    let y2_full = if y2 < 100 { (y1 / 100) * 100 + y2 } else { y2 };
    if y2_full != y1 + 1 {
        return None;
    }
    Some(format!("{y1}-{:02}", y2_full.rem_euclid(100)))
}

fn extract_fy_labels(text: &str) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for caps in FY_TOKEN_RE.captures_iter(text) {
        if let (Some(m1), Some(m2)) = (caps.get(1), caps.get(2)) {
            if let Some(label) = normalize_fy_label(m1.as_str(), m2.as_str()) {
                if !seen.contains(&label) {
                    seen.push(label);
                }
            }
        }
    }
    seen
}

fn is_zero_or_nil_token(tok: &str) -> bool {
    let t = tok.trim().to_lowercase();
    if matches!(t.as_str(), "nil" | "zero" | "-" | "—" | "–") {
        return true;
    }
    t.replace(',', "").parse::<f64>().is_ok_and(|v| v == 0.0)
}

fn is_numeric_cell_token(tok: &str) -> bool {
    let t = tok.trim().to_lowercase();
    if matches!(t.as_str(), "nil" | "zero" | "-" | "—" | "–" | "n/a" | "na") {
        return true;
    }
    t.replace(',', "").parse::<f64>().is_ok_and(f64::is_finite)
}

fn extract_num_or_nil_cells(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let is_cell_neighbor = |ch: char| ch.is_ascii_alphanumeric() || ch == '.';
    for m in NUM_OR_NIL_CELL_INNER_RE.find_iter(text) {
        let left_ok = text[..m.start()]
            .chars()
            .next_back()
            .is_none_or(|c| !is_cell_neighbor(c));
        let right_ok = text[m.end()..]
            .chars()
            .next()
            .is_none_or(|c| !is_cell_neighbor(c));
        if left_ok && right_ok && is_numeric_cell_token(m.as_str()) {
            out.push(m.as_str().to_string());
        }
    }
    out
}

fn exposure_scale_multiplier(unit: Option<&str>) -> f64 {
    let u = unit.unwrap_or("").trim().to_ascii_lowercase();
    if u.starts_with("crore") || u.starts_with("cr") {
        10_000_000.0
    } else if u.starts_with("lakh") || u.starts_with("lac") {
        100_000.0
    } else if u.starts_with("billion") || u == "bn" {
        1_000_000_000.0
    } else if u.starts_with("million") || u == "mn" {
        1_000_000.0
    } else if u.starts_with("thousand") {
        1_000.0
    } else {
        1.0
    }
}

fn verify_exposure_inr_in_sources(
    exposure_inr: f64,
    segments: &[TextSegment],
    records: &[Record],
    metric_unit: &str,
) -> bool {
    if !(exposure_inr.is_finite() && exposure_inr > 0.0) {
        return false;
    }
    let tol = (exposure_inr * 0.005).max(1.0);
    let matches_val = |v: f64| v.is_finite() && (v - exposure_inr).abs() <= tol;
    for seg in segments {
        for caps in EXPOSURE_CURRENCY_RE.captures_iter(&seg.raw_text) {
            let num_str = caps
                .get(1)
                .or_else(|| caps.get(3))
                .map(|m| m.as_str().replace(',', ""));
            let unit_str = caps.get(2).or_else(|| caps.get(4)).map(|m| m.as_str());
            if let Some(base) = num_str.and_then(|s| s.parse::<f64>().ok()) {
                if matches_val(base * exposure_scale_multiplier(unit_str)) {
                    return true;
                }
            }
        }
    }
    let unit_mult = exposure_scale_multiplier((!metric_unit.is_empty()).then_some(metric_unit));
    for row in records {
        if is_page_text_record(row) {
            continue;
        }
        for (k, v) in row {
            if SKIP_FLATTEN_KEYS.contains(&k.as_str()) {
                continue;
            }
            if let Some(f) = v.as_f64() {
                if matches_val(f) || (unit_mult > 1.0 && matches_val(f * unit_mult)) {
                    return true;
                }
            } else if let Some(s) = v.as_str() {
                let clean = s.replace(',', "").trim().to_string();
                if let Ok(f) = clean.parse::<f64>() {
                    if matches_val(f) || (unit_mult > 1.0 && matches_val(f * unit_mult)) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_bare_extension_token(tok: &str) -> bool {
    matches!(
        tok.trim().to_ascii_lowercase().as_str(),
        "extended" | "extension" | "extend" | "extensions" | "continued" | "continuation"
    )
}

fn verify_arrears_documentary_evidence(
    walkback_tokens: &[String],
    walkback_segments: &[TextSegment],
    walkback_pool: &[Record],
) -> (bool, &'static str) {
    if !walkback_tokens.is_empty() && walkback_tokens.iter().all(|t| is_bare_extension_token(t)) {
        return (false, "bare_extension_not_arrears");
    }
    let seg_has_cue = walkback_segments
        .iter()
        .any(|s| ARREARS_DOCUMENTARY_CUE_RE.is_match(&s.raw_text));
    if seg_has_cue {
        return (true, "");
    }
    for rec in walkback_pool {
        if is_page_text_record(rec) {
            continue;
        }
        let flat = flatten_record_text(rec, 0);
        if ARREARS_DOCUMENTARY_CUE_RE.is_match(&flat)
            || rec.values().any(|v| {
                let s = val_to_str(Some(v));
                !s.trim().is_empty() && is_zero_or_nil_token(&s)
            })
        {
            return (true, "");
        }
    }
    (false, "arrears_evidence_not_documented")
}

fn verify_numeric_funding_binding(
    spec: &Map<String, Value>,
    walkback_records: &[Record],
    walkback_segments: &[TextSegment],
) -> (bool, &'static str, Map<String, Value>) {
    let claim_text = ["tranche_or_phase", "walkback_summary", "revised_metric"]
        .iter()
        .map(|k| val_to_str(spec.get(*k)))
        .collect::<Vec<_>>()
        .join(" ");
    if !FUNDING_DOMAIN_RE.is_match(&claim_text) {
        return (true, "", Map::new());
    }
    if !ZERO_FUNDING_CLAIM_RE.is_match(&claim_text) {
        return (true, "", Map::new());
    }

    let claimed_fys = extract_fy_labels(&claim_text);
    let mut state_or_ut = val_to_str(spec.get("state_or_ut")).trim().to_string();
    if state_or_ut.is_empty() {
        let jur_raw = val_to_str(spec.get("jurisdiction")).trim().to_string();
        let low = jur_raw.to_lowercase();
        if let Some((_, rest)) = jur_raw.split_once(':') {
            if low.starts_with("state:") || low.starts_with("ut:") {
                state_or_ut = rest.trim().to_string();
            }
        }
    }
    let norm_state = if state_or_ut.is_empty() {
        String::new()
    } else {
        norm_search(&state_or_ut)
    };

    let mut min_zero_years = claimed_fys.len().max(1);
    if TWO_YEARS_RE.is_match(&claim_text) {
        min_zero_years = min_zero_years.max(2);
    } else if THREE_YEARS_RE.is_match(&claim_text) {
        min_zero_years = min_zero_years.max(3);
    }

    // 1. Structured rows first (CSV/JSON)
    let structured_rows: Vec<&Record> = walkback_records
        .iter()
        .filter(|r| !is_page_text_record(r))
        .collect();
    if !structured_rows.is_empty() {
        let mut candidate_rows: Vec<&Record> = Vec::new();
        for row in structured_rows {
            if !norm_state.is_empty() {
                let row_str = norm_search(&flatten_record_text(row, 0));
                if find_token_in_norm(&norm_state, &row_str).is_none() {
                    continue;
                }
            }
            candidate_rows.push(row);
        }
        if candidate_rows.is_empty() {
            let mut d = Map::new();
            d.insert("claimed_fys".into(), json!(claimed_fys));
            d.insert("entity".into(), json!(state_or_ut));
            return (false, "numeric_funding_entity_row_missing", d);
        }

        for row in candidate_rows {
            let mut fy_col_values: HashMap<String, String> = HashMap::new();
            let mut all_zero_count = 0_usize;
            for (k, v) in row {
                if SKIP_FLATTEN_KEYS.contains(&k.as_str()) {
                    continue;
                }
                let k_fys = extract_fy_labels(k);
                let v_str = val_to_str(Some(v)).trim().to_string();
                if !k_fys.is_empty() {
                    for fy in k_fys {
                        fy_col_values.insert(fy, v_str.clone());
                    }
                }
                if !v_str.is_empty() && is_zero_or_nil_token(&v_str) {
                    all_zero_count += 1;
                }
            }

            if !claimed_fys.is_empty()
                && claimed_fys.iter().all(|fy| fy_col_values.contains_key(fy))
            {
                let all_zero = claimed_fys.iter().all(|fy| {
                    fy_col_values
                        .get(fy)
                        .is_some_and(|v| !v.is_empty() && is_zero_or_nil_token(v))
                });
                let mut obs = Map::new();
                for fy in &claimed_fys {
                    obs.insert(
                        fy.clone(),
                        fy_col_values
                            .get(fy)
                            .map(|v| json!(v))
                            .unwrap_or(Value::Null),
                    );
                }
                let mut d = Map::new();
                d.insert("claimed_fys".into(), json!(claimed_fys));
                if all_zero {
                    d.insert("bound_values".into(), Value::Object(obs));
                    return (true, "structured_fy_bound", d);
                }
                d.insert("observed_values".into(), Value::Object(obs));
                return (false, "numeric_funding_nonzero_in_claimed_fy", d);
            }

            let row_raw = flatten_record_text(row, 0);
            let row_fys = extract_fy_labels(&row_raw);
            if (claimed_fys.is_empty() || claimed_fys.iter().all(|fy| row_fys.contains(fy)))
                && all_zero_count >= min_zero_years
            {
                let mut d = Map::new();
                d.insert("claimed_fys".into(), json!(claimed_fys));
                d.insert("zero_cells".into(), json!(all_zero_count));
                return (true, "structured_row_zero_bound", d);
            }
        }

        let mut d = Map::new();
        d.insert("claimed_fys".into(), json!(claimed_fys));
        d.insert("entity".into(), json!(state_or_ut));
        return (false, "numeric_funding_claim_unverified", d);
    }

    // 2. Prose / PDF-extracted table segments
    let combined_raw = walkback_segments
        .iter()
        .map(|s| s.raw_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let doc_fys = extract_fy_labels(&combined_raw);
    if !claimed_fys.is_empty() && !claimed_fys.iter().all(|fy| doc_fys.contains(fy)) {
        let mut d = Map::new();
        d.insert("claimed_fys".into(), json!(claimed_fys));
        d.insert("observed_fys".into(), json!(doc_fys));
        return (false, "numeric_funding_fy_header_missing", d);
    }

    let mut last_header_fys: Vec<String> = Vec::new();
    for seg in walkback_segments {
        let seg_fys = extract_fy_labels(&seg.raw_text);
        let lines: Vec<&str> = seg
            .raw_text
            .lines()
            .map(str::trim)
            .filter(|ln| !ln.is_empty())
            .collect();
        let mut seg_header_fys: Vec<String> = Vec::new();
        for &ln in &lines {
            let ln_fys = extract_fy_labels(ln);
            if ln_fys.len() >= 2 {
                seg_header_fys = ln_fys;
                break;
            }
        }
        if !seg_header_fys.is_empty() {
            last_header_fys = seg_header_fys.clone();
        }
        let header_fys = if !seg_header_fys.is_empty() {
            &seg_header_fys
        } else {
            &last_header_fys
        };

        if !norm_state.is_empty() {
            let entity_line_indices: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, ln)| find_token_in_norm(&norm_state, &norm_search(ln)).is_some())
                .map(|(i, _)| i)
                .collect();
            if entity_line_indices.is_empty() {
                continue;
            }

            for idx in entity_line_indices {
                let eline = lines[idx];
                let norm_eline = norm_search(eline);
                let after_state = match find_token_in_norm(&norm_state, &norm_eline) {
                    Some((_, end)) => &norm_eline[end..],
                    None => &norm_eline,
                };
                let mut cells = extract_num_or_nil_cells(after_state);
                // Vertical pypdf cell extraction (e.g. "Sikkim\n7.9254\n0\n0")
                if cells.is_empty() && !header_fys.is_empty() {
                    let mut follow_cells: Vec<String> = Vec::new();
                    let limit = (idx + 1 + header_fys.len() + 2).min(lines.len());
                    for &next_ln in &lines[(idx + 1)..limit] {
                        if is_numeric_cell_token(next_ln) {
                            follow_cells.push(next_ln.to_string());
                        } else {
                            break;
                        }
                    }
                    if !follow_cells.is_empty() {
                        cells = follow_cells;
                    }
                }

                if !header_fys.is_empty() && cells.len() >= header_fys.len() {
                    let aligned_cells = &cells[..header_fys.len()];
                    let col_map: HashMap<&str, &str> = header_fys
                        .iter()
                        .map(String::as_str)
                        .zip(aligned_cells.iter().map(String::as_str))
                        .collect();
                    if !claimed_fys.is_empty()
                        && claimed_fys
                            .iter()
                            .all(|fy| col_map.contains_key(fy.as_str()))
                    {
                        let all_zero = claimed_fys.iter().all(|fy| {
                            col_map
                                .get(fy.as_str())
                                .is_some_and(|v| is_zero_or_nil_token(v))
                        });
                        let mut bmap = Map::new();
                        for fy in &claimed_fys {
                            bmap.insert(
                                fy.clone(),
                                col_map
                                    .get(fy.as_str())
                                    .map(|v| json!(v))
                                    .unwrap_or(Value::Null),
                            );
                        }
                        let mut d = Map::new();
                        d.insert("entity".into(), json!(state_or_ut));
                        if all_zero {
                            d.insert("bound_values".into(), Value::Object(bmap));
                            return (true, "table_fy_row_bound", d);
                        }
                        d.insert("observed_values".into(), Value::Object(bmap));
                        return (false, "numeric_funding_nonzero_in_claimed_fy", d);
                    }
                    let zero_cells = aligned_cells
                        .iter()
                        .filter(|c| is_zero_or_nil_token(c))
                        .count();
                    let mut d = Map::new();
                    d.insert("entity".into(), json!(state_or_ut));
                    if zero_cells >= min_zero_years {
                        d.insert("zero_cells".into(), json!(zero_cells));
                        return (true, "table_row_zero_bound", d);
                    }
                    d.insert("row_values".into(), json!(aligned_cells));
                    return (false, "numeric_funding_nonzero_in_entity_row", d);
                }

                let zero_cells_line = cells.iter().filter(|c| is_zero_or_nil_token(c)).count();
                if zero_cells_line >= min_zero_years {
                    let mut d = Map::new();
                    d.insert("entity".into(), json!(state_or_ut));
                    d.insert("zero_cells".into(), json!(zero_cells_line));
                    return (true, "entity_line_zero_bound", d);
                }
                let eline_fys = extract_fy_labels(eline);
                if PROSE_ZERO_RE.is_match(&norm_eline)
                    && (claimed_fys.is_empty()
                        || claimed_fys
                            .iter()
                            .all(|fy| eline_fys.contains(fy) || seg_fys.contains(fy)))
                    && (cells.is_empty()
                        || cells.iter().any(|c| is_zero_or_nil_token(c))
                        || PROSE_ZERO_STRONG_RE.is_match(&norm_eline))
                {
                    let mut d = Map::new();
                    d.insert("entity".into(), json!(state_or_ut));
                    return (true, "entity_prose_zero_bound", d);
                }
            }
        } else {
            if !claimed_fys.is_empty() && !claimed_fys.iter().all(|fy| seg_fys.contains(fy)) {
                continue;
            }
            if UNION_ZERO_RE.is_match(&seg.norm_text) {
                let mut d = Map::new();
                d.insert("claimed_fys".into(), json!(claimed_fys));
                return (true, "union_segment_zero_bound", d);
            }
        }
    }

    let mut d = Map::new();
    d.insert("claimed_fys".into(), json!(claimed_fys));
    d.insert(
        "entity".into(),
        json!(if state_or_ut.is_empty() {
            "Union of India"
        } else {
            state_or_ut.as_str()
        }),
    );
    (false, "numeric_funding_claim_unverified", d)
}

fn split_primary_and_secondary(records: &[Record]) -> (Vec<Record>, Vec<Record>, Option<String>) {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut sec_sha: Option<String> = None;

    for rec in records {
        let doc_tag = val_to_str(rec.get("document")).trim().to_lowercase();
        if doc_tag == "secondary" {
            if sec_sha.is_none() {
                if let Some(s) = rec.get("secondary_sha256").and_then(Value::as_str) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        sec_sha = Some(trimmed.to_lowercase());
                    }
                }
            }
            secondary.push(rec.clone());
        } else {
            primary.push(rec.clone());
        }
    }
    (primary, secondary, sec_sha)
}

fn apply_record_selector(
    pool: &[Record],
    match_field: &str,
    match_value: &str,
) -> (Vec<Record>, bool) {
    if match_field.is_empty() || match_value.is_empty() {
        return (pool.to_vec(), false);
    }
    let structured_rows: Vec<&Record> = pool.iter().filter(|r| !is_page_text_record(r)).collect();
    if structured_rows.is_empty() {
        return (Vec::new(), true);
    }
    let expected = norm_search(match_value);
    let mut matched = Vec::new();
    for row in structured_rows {
        if let Some(raw_val) = lookup_path(row, match_field) {
            let s = val_to_str(Some(raw_val));
            if !s.is_empty() && norm_search(&s) == expected {
                matched.push(row.clone());
            }
        }
    }
    if matched.is_empty() {
        (Vec::new(), true)
    } else {
        (matched, false)
    }
}

fn build_segments(pool: &[Record], doc_role: &str) -> Vec<TextSegment> {
    let mut segments = Vec::new();
    for (idx_0, rec) in pool.iter().enumerate() {
        let idx = idx_0 + 1;
        let raw_text = flatten_record_text(rec, 0);
        let norm_text = norm_search(&raw_text);
        if norm_text.is_empty() {
            continue;
        }
        let page_num = rec
            .get("page")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0);
        let locator = if let Some(pg) = page_num {
            let fmt = val_to_str(rec.get("source_format")).trim().to_lowercase();
            if fmt == "html" && pg == 1 {
                "html_body".to_string()
            } else {
                format!("page={pg}")
            }
        } else {
            let row_num = rec
                .get("source_row_index")
                .and_then(Value::as_u64)
                .filter(|&r| r > 0)
                .map(|r| r as usize)
                .unwrap_or(idx);
            format!("row={row_num}")
        };
        segments.push(TextSegment {
            doc_role: doc_role.to_string(),
            locator,
            page: page_num,
            raw_text,
            norm_text,
        });
    }
    segments
}

fn extract_verbatim_window(raw_text: &str, token: &str, window_chars: usize) -> String {
    let no_ctrl = CTRL_CHARS_RE.replace_all(raw_text, " ");
    let compact_raw = MULTI_SPACE_RE.replace_all(&no_ctrl, " ").trim().to_string();
    if compact_raw.is_empty() {
        return String::new();
    }
    let norm_raw = norm_search(&compact_raw);
    let norm_tok = norm_search(token);
    let Some((pos_bytes, _)) = find_token_in_norm(&norm_tok, &norm_raw) else {
        let prefix: String = compact_raw.chars().take(window_chars).collect();
        return clean_scheme_text(&prefix, Some(window_chars));
    };

    let compact_chars: Vec<char> = compact_raw.chars().collect();
    let norm_char_pos = norm_raw[..pos_bytes].chars().count();
    let norm_char_len = norm_raw.chars().count().max(1);
    let ratio = (compact_chars.len() as f64) / (norm_char_len as f64);
    let approx_start = ((norm_char_pos as f64) * ratio) as usize;
    let half = window_chars / 2;
    let mut start = approx_start.saturating_sub(half);
    let end = (start + window_chars).min(compact_chars.len());
    if start > 0 {
        let look_end = (start + 24).min(compact_chars.len());
        if let Some(rel) = compact_chars[start..look_end]
            .iter()
            .position(|&c| c == ' ')
        {
            start = start + rel + 1;
        }
    }
    let mut snippet: String = compact_chars[start.min(end)..end]
        .iter()
        .collect::<String>()
        .trim()
        .to_string();
    if start > 0 {
        snippet = format!("…{snippet}");
    }
    if end < compact_chars.len() {
        snippet = format!("{}…", snippet.trim_end());
    }
    clean_scheme_text(&snippet, Some(window_chars + 16))
}

fn verify_evidence_tokens(
    tokens: &[String],
    segments: &[TextSegment],
    preferred_page: Option<u32>,
) -> TokenVerification {
    let total_chars: usize = segments.iter().map(|s| s.norm_text.chars().count()).sum();
    if segments.is_empty() || total_chars < MIN_READABLE_DOC_CHARS {
        return TokenVerification {
            total_chars,
            all_matched: false,
            matched_tokens: Vec::new(),
            missing_tokens: tokens.to_vec(),
            best_doc_role: String::new(),
            best_locator: String::new(),
            best_page: None,
            excerpt: String::new(),
        };
    }

    let combined_norm = segments
        .iter()
        .map(|s| s.norm_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let mut compiled: Vec<(String, String)> = Vec::with_capacity(tokens.len());
    let mut matched: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();

    for tok in tokens {
        let ntok = norm_search(tok);
        if !ntok.is_empty() && find_token_in_norm(&ntok, &combined_norm).is_some() {
            matched.push(tok.clone());
        } else {
            missing.push(tok.clone());
        }
        compiled.push((tok.clone(), ntok));
    }

    if matched.is_empty() {
        return TokenVerification {
            total_chars,
            all_matched: false,
            matched_tokens: Vec::new(),
            missing_tokens: missing,
            best_doc_role: String::new(),
            best_locator: String::new(),
            best_page: None,
            excerpt: String::new(),
        };
    }

    let matched_set: HashSet<&str> = matched.iter().map(String::as_str).collect();
    let matched_pairs: Vec<(&str, &str)> = compiled
        .iter()
        .filter(|(t, nt)| !nt.is_empty() && matched_set.contains(t.as_str()))
        .map(|(t, nt)| (t.as_str(), nt.as_str()))
        .collect();

    let mut best_seg = &segments[0];
    let mut best_hits: isize = -1;
    let mut best_first_tok = matched[0].as_str();

    for seg in segments {
        let seg_hits: Vec<&str> = matched_pairs
            .iter()
            .filter(|(_, nt)| find_token_in_norm(nt, &seg.norm_text).is_some())
            .map(|(t, _)| *t)
            .collect();
        let hit_count = seg_hits.len() as isize;
        let bonus = if preferred_page.is_some() && seg.page == preferred_page && hit_count > 0 {
            1
        } else {
            0
        };
        if hit_count + bonus > best_hits {
            best_hits = hit_count + bonus;
            best_seg = seg;
            if let Some(&first) = seg_hits.first() {
                best_first_tok = first;
            }
        }
    }

    let excerpt = extract_verbatim_window(&best_seg.raw_text, best_first_tok, 340);
    TokenVerification {
        total_chars,
        all_matched: missing.is_empty(),
        matched_tokens: matched,
        missing_tokens: missing,
        best_doc_role: best_seg.doc_role.clone(),
        best_locator: best_seg.locator.clone(),
        best_page: best_seg.page,
        excerpt,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_walkback_rule(
    walkback_mechanism: &str,
    retroactive_impact: &str,
    is_sgb_anchor: bool,
    scheme_slug: &str,
    estimated_exposure_inr: Option<f64>,
    days_from_promise_to_walkback: Option<i64>,
    announced_end_date: Option<NaiveDate>,
    actual_end_date: Option<NaiveDate>,
) -> (bool, &'static str, String, Vec<&'static str>, Severity) {
    if walkback_mechanism == "grandfathered_or_honored"
        || retroactive_impact == "grandfathered_or_honored"
    {
        return (false, "", String::new(), Vec::new(), Severity::Low);
    }

    let rule_triggered = walkback_rule_for(walkback_mechanism);
    if rule_triggered.is_empty() {
        return (false, "", String::new(), Vec::new(), Severity::Low);
    }

    if walkback_mechanism == "premature_discontinuation" {
        match (announced_end_date, actual_end_date) {
            (Some(ann), Some(act)) if act < ann => {}
            _ => return (false, "", String::new(), Vec::new(), Severity::Low),
        }
    }

    let mut triggered_rules = vec![rule_triggered];
    if retroactive_impact == "retroactive_existing_holders" {
        triggered_rules.push("P8-RETROACTIVE-EXISTING-HOLDERS");
    } else if retroactive_impact == "mid_stream_active_scheme" {
        triggered_rules.push("P8-MIDSTREAM-ACTIVE-TENURE");
    }

    if is_sgb_anchor || scheme_slug == "sovereign-gold-bond" {
        triggered_rules.push("P8-SGB-SOVEREIGN-COMMITMENT");
    }

    let exposure = estimated_exposure_inr.filter(|&v| v > 0.0).unwrap_or(0.0);
    if exposure >= MAJOR_EXPOSURE_INR {
        triggered_rules.push("P8-HIGH-PUBLISHED-EXPOSURE");
    }

    if days_from_promise_to_walkback.is_some_and(|d| (0..=RAPID_WALKBACK_DAYS).contains(&d)) {
        triggered_rules.push("P8-RAPID-WALKBACK-LE-365D");
    }

    let severity = if is_sgb_anchor
        || (retroactive_impact == "retroactive_existing_holders"
            && matches!(
                walkback_mechanism,
                "retroactive_tax_reversal" | "midstream_benefit_cut" | "lockin_or_exit_restriction"
            ))
        || exposure >= CRITICAL_EXPOSURE_INR
    {
        Severity::Critical
    } else if matches!(
        retroactive_impact,
        "retroactive_existing_holders" | "mid_stream_active_scheme" | "unfulfilled_arrears"
    ) || walkback_mechanism == "retroactive_tax_reversal"
        || exposure >= HIGH_EXPOSURE_INR
    {
        Severity::High
    } else {
        Severity::Medium
    };

    (
        true,
        rule_triggered,
        walkback_mechanism.to_string(),
        triggered_rules,
        severity,
    )
}

/// Run deterministic, fail-closed P8 scheme-promise vs walk-back verification.
pub fn run_p8(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    let spec_opt = ctx.get("sovereign_lies").and_then(Value::as_object);
    let empty_map = Map::new();
    let spec = spec_opt.unwrap_or(&empty_map);

    let as_of_dt =
        parse_iso_date(ctx.get("as_of_date")).or_else(|| parse_iso_date(spec.get("as_of_date")));
    let as_of_iso = as_of_dt.map(|d| d.format("%Y-%m-%d").to_string());

    let mut meta = Map::new();
    meta.insert("as_of_date".into(), json!(as_of_iso));
    meta.insert("amount_type".into(), json!("scheme_promises_and_revisions"));
    meta.insert("unevaluable_count".into(), json!(0));

    let case_key = val_to_str(spec.get("case_key")).trim().to_string();

    let uneval = |mut meta: Map<String, Value>, reason: &str, summary: String| {
        meta.insert("verdict".into(), json!("unevaluable"));
        meta.insert("unevaluable_count".into(), json!(1));
        meta.insert("reason".into(), json!(reason));
        if !case_key.is_empty() {
            meta.insert("case_key".into(), json!(case_key));
        }
        meta.insert("summary".into(), json!(summary));
        Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 1,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "scheme_promises_and_revisions".to_string(),
            engine_meta: meta,
        })
    };

    // Fail closed on digest verification failure or SHA-256 mismatch
    if ctx.get("digest_verified") == Some(&Value::Bool(false))
        || ctx.get("secondary_digest_verified") == Some(&Value::Bool(false))
    {
        return uneval(
            meta,
            "digest_verification_failed",
            format!(
                "P8 unevaluable ({}): artifact SHA-256 verification failed.",
                if case_key.is_empty() {
                    "unknown"
                } else {
                    &case_key
                }
            ),
        );
    }

    let expected_sha_early = val_to_str(ctx.get("expected_sha256")).trim().to_lowercase();
    let observed_sha_early = val_to_str(ctx.get("observed_sha256")).trim().to_lowercase();
    if !expected_sha_early.is_empty()
        && !observed_sha_early.is_empty()
        && expected_sha_early != observed_sha_early
    {
        return uneval(
            meta,
            "primary_sha256_mismatch",
            format!(
                "P8 unevaluable ({}): primary document SHA-256 mismatch.",
                if case_key.is_empty() {
                    "unknown"
                } else {
                    &case_key
                }
            ),
        );
    }

    if records.is_empty() || spec_opt.is_none() || case_key.is_empty() {
        return uneval(
            meta,
            "missing_records_or_spec",
            "P8 unevaluable: missing official document payload or sovereign_lies specification."
                .to_string(),
        );
    }

    let walkback_mechanism = val_to_str(spec.get("walkback_mechanism"))
        .trim()
        .to_lowercase();
    let retroactive_impact = val_to_str(spec.get("retroactive_impact"))
        .trim()
        .to_lowercase();
    if !VALID_WALKBACK_MECHANISMS.contains(&walkback_mechanism.as_str())
        || !VALID_RETROACTIVE_IMPACTS.contains(&retroactive_impact.as_str())
    {
        return uneval(
            meta,
            "invalid_mechanism_or_impact",
            format!(
                "P8 unevaluable ({case_key}): unrecognized walkback_mechanism or retroactive_impact."
            ),
        );
    }

    if (walkback_mechanism == "grandfathered_or_honored")
        != (retroactive_impact == "grandfathered_or_honored")
    {
        return uneval(
            meta,
            "mismatched_grandfathered_pair",
            format!(
                "P8 unevaluable ({case_key}): walkback_mechanism and retroactive_impact must both be 'grandfathered_or_honored' or neither."
            ),
        );
    }

    let extract_tokens = |key: &str| -> Vec<String> {
        spec.get(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let promise_tokens = extract_tokens("promise_evidence_tokens");
    let walkback_tokens = extract_tokens("walkback_evidence_tokens");
    if promise_tokens.len() < MIN_EVIDENCE_TOKENS || walkback_tokens.len() < MIN_EVIDENCE_TOKENS {
        return uneval(
            meta,
            "insufficient_evidence_tokens",
            format!(
                "P8 unevaluable ({case_key}): at least {MIN_EVIDENCE_TOKENS} promise and walkback evidence tokens are required."
            ),
        );
    }

    let (mut primary_records, mut secondary_records, sec_sha_from_recs) =
        split_primary_and_secondary(records);

    // Record-level primary SHA-256 verification
    if !expected_sha_early.is_empty() {
        for rec in &primary_records {
            let rec_sha = val_to_str(rec.get("observed_sha256").or_else(|| rec.get("sha256")))
                .trim()
                .to_lowercase();
            if !rec_sha.is_empty() && rec_sha != expected_sha_early {
                return uneval(
                    meta,
                    "primary_sha256_mismatch",
                    format!("P8 unevaluable ({case_key}): primary document SHA-256 mismatch."),
                );
            }
        }
    }

    // Context-level & record-level secondary SHA-256 verification
    let expected_sec_sha_early = val_to_str(ctx.get("secondary_expected_sha256"))
        .trim()
        .to_lowercase();
    if !expected_sec_sha_early.is_empty() {
        let mut observed_sec_candidates: Vec<String> = Vec::new();
        for k in [
            "secondary_observed_sha256",
            "observed_secondary_sha256",
            "secondary_sha256",
        ] {
            let v = val_to_str(ctx.get(k)).trim().to_lowercase();
            if !v.is_empty() {
                observed_sec_candidates.push(v);
            }
        }
        for rec in &secondary_records {
            for k in ["secondary_sha256", "observed_sha256", "sha256"] {
                let v = val_to_str(rec.get(k)).trim().to_lowercase();
                if !v.is_empty() {
                    observed_sec_candidates.push(v);
                }
            }
        }
        if observed_sec_candidates
            .iter()
            .any(|obs| obs != &expected_sec_sha_early)
        {
            return uneval(
                meta,
                "secondary_sha256_mismatch",
                format!("P8 unevaluable ({case_key}): secondary document SHA-256 mismatch."),
            );
        }
    }

    let selector: &Map<String, Value> = match spec.get("record_selector") {
        None | Some(Value::Null) => &empty_map,
        Some(Value::Object(obj)) => obj,
        Some(_) => {
            return uneval(
                meta,
                "invalid_record_selector",
                format!(
                    "P8 unevaluable ({case_key}): record_selector must be an object when provided."
                ),
            );
        }
    };

    let mut secondary_role = val_to_str(spec.get("secondary_role")).trim().to_lowercase();
    if !VALID_SECONDARY_ROLES.contains(&secondary_role.as_str()) {
        secondary_role = if !secondary_records.is_empty() {
            "walkback_document".to_string()
        } else {
            String::new()
        };
    }

    let mf_raw = selector.get("match_field");
    let mv_raw = selector.get("match_value");
    let mf_present = mf_raw.is_some_and(|v| {
        !matches!(v, Value::Null) && !matches!(v, Value::String(s) if s.is_empty())
    });
    let mv_present = mv_raw.is_some_and(|v| {
        !matches!(v, Value::Null) && !matches!(v, Value::String(s) if s.is_empty())
    });
    let mf_clean = mf_raw.and_then(Value::as_str).map(str::trim).unwrap_or("");
    let mv_clean = mv_raw.and_then(Value::as_str).map(str::trim).unwrap_or("");
    if mf_present != mv_present
        || ((mf_present || mv_present) && (mf_clean.is_empty() || mv_clean.is_empty()))
    {
        return uneval(
            meta,
            "invalid_record_selector",
            format!(
                "P8 unevaluable ({case_key}): record_selector must provide non-empty match_field and match_value together."
            ),
        );
    }

    if !mf_clean.is_empty() && !mv_clean.is_empty() {
        let pri_has_field = pool_has_field(&primary_records, mf_clean);
        let sec_has_field = pool_has_field(&secondary_records, mf_clean);
        let mut matched_any = false;
        if pri_has_field {
            let (filtered_pri, pri_failed) =
                apply_record_selector(&primary_records, mf_clean, mv_clean);
            if pri_failed {
                return uneval(
                    meta,
                    "record_selector_no_match",
                    format!(
                        "P8 unevaluable ({case_key}): record_selector matched 0 rows in primary document bytes."
                    ),
                );
            }
            primary_records = filtered_pri;
            matched_any = true;
        }
        if sec_has_field {
            let (filtered_sec, sec_failed) =
                apply_record_selector(&secondary_records, mf_clean, mv_clean);
            if sec_failed {
                return uneval(
                    meta,
                    "record_selector_no_match",
                    format!(
                        "P8 unevaluable ({case_key}): record_selector matched 0 rows in secondary document bytes."
                    ),
                );
            }
            secondary_records = filtered_sec;
            matched_any = true;
        }
        if !matched_any {
            return uneval(
                meta,
                "record_selector_no_match",
                format!(
                    "P8 unevaluable ({case_key}): record_selector matched 0 rows in verified document bytes."
                ),
            );
        }
    }

    let primary_segments = build_segments(&primary_records, "primary");
    let secondary_segments = build_segments(&secondary_records, "secondary");

    let retrieval_url = val_to_str(ctx.get("retrieval_url").or_else(|| ctx.get("dataset_url")))
        .trim()
        .to_string();
    let secondary_url = val_to_str(
        ctx.get("secondary_url")
            .or_else(|| ctx.get("secondary_dataset_url")),
    )
    .trim()
    .to_string();
    let has_secondary = !secondary_records.is_empty()
        || (!secondary_url.is_empty() && secondary_url != retrieval_url);

    let promise_page_hint = selector
        .get("promise_page")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|&p| p > 0);
    let walkback_page_hint = selector
        .get("walkback_page")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|&p| p > 0);

    let (promise_segments, walkback_segments, walkback_pool): (
        Vec<TextSegment>,
        Vec<TextSegment>,
        Vec<Record>,
    ) = if has_secondary && secondary_role == "promise_document" {
        (
            secondary_segments.clone(),
            primary_segments.clone(),
            primary_records.clone(),
        )
    } else if has_secondary && (secondary_role.is_empty() || secondary_role == "walkback_document")
    {
        (
            primary_segments.clone(),
            secondary_segments.clone(),
            secondary_records.clone(),
        )
    } else if has_secondary && secondary_role == "corroborating_record" {
        let mut both_segs = primary_segments.clone();
        both_segs.extend(secondary_segments.clone());
        let mut both_recs = primary_records.clone();
        both_recs.extend(secondary_records.clone());
        (both_segs.clone(), both_segs, both_recs)
    } else {
        (
            primary_segments.clone(),
            primary_segments.clone(),
            primary_records.clone(),
        )
    };

    let promise_ver = verify_evidence_tokens(&promise_tokens, &promise_segments, promise_page_hint);
    let walkback_ver =
        verify_evidence_tokens(&walkback_tokens, &walkback_segments, walkback_page_hint);
    let promise_uses_secondary = promise_ver.best_doc_role == "secondary";
    let walkback_uses_secondary = walkback_ver.best_doc_role == "secondary";

    if promise_ver.total_chars < MIN_READABLE_DOC_CHARS
        || walkback_ver.total_chars < MIN_READABLE_DOC_CHARS
    {
        meta.insert("promise_chars".into(), json!(promise_ver.total_chars));
        meta.insert("walkback_chars".into(), json!(walkback_ver.total_chars));
        return uneval(
            meta,
            "unreadable_or_empty_document",
            format!(
                "P8 unevaluable ({case_key}): official document lacks machine-readable text (<{MIN_READABLE_DOC_CHARS} chars)."
            ),
        );
    }

    if !promise_ver.all_matched || !walkback_ver.all_matched {
        meta.insert(
            "missing_promise_tokens".into(),
            json!(promise_ver.missing_tokens),
        );
        meta.insert(
            "missing_walkback_tokens".into(),
            json!(walkback_ver.missing_tokens),
        );
        return uneval(
            meta,
            "evidence_tokens_not_verified",
            format!(
                "P8 unevaluable ({case_key}): downloaded official bytes did not verify all required evidence tokens (missing promise={}, missing walkback={}).",
                promise_ver.missing_tokens.len(),
                walkback_ver.missing_tokens.len()
            ),
        );
    }

    if has_secondary && secondary_role == "corroborating_record" {
        let pri_chars: usize = primary_segments
            .iter()
            .map(|s| s.norm_text.chars().count())
            .sum();
        let sec_chars: usize = secondary_segments
            .iter()
            .map(|s| s.norm_text.chars().count())
            .sum();
        if pri_chars < MIN_READABLE_DOC_CHARS || sec_chars < MIN_READABLE_DOC_CHARS {
            meta.insert("primary_chars".into(), json!(pri_chars));
            meta.insert("secondary_chars".into(), json!(sec_chars));
            return uneval(
                meta,
                "unreadable_or_empty_document",
                format!(
                    "P8 unevaluable ({case_key}): corroborating primary or secondary document lacks readable text."
                ),
            );
        }
        let pri_combined = primary_segments
            .iter()
            .map(|s| s.norm_text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let sec_combined = secondary_segments
            .iter()
            .map(|s| s.norm_text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let pri_hit = promise_tokens
            .iter()
            .chain(walkback_tokens.iter())
            .any(|t| find_token_in_norm(&norm_search(t), &pri_combined).is_some());
        let sec_hit = promise_tokens
            .iter()
            .chain(walkback_tokens.iter())
            .any(|t| find_token_in_norm(&norm_search(t), &sec_combined).is_some());
        if !pri_hit || !sec_hit {
            meta.insert("primary_corroborated".into(), json!(pri_hit));
            meta.insert("secondary_corroborated".into(), json!(sec_hit));
            return uneval(
                meta,
                "secondary_document_uncorroborated",
                format!(
                    "P8 unevaluable ({case_key}): corroborating primary/secondary document lacked evidence token overlap."
                ),
            );
        }
    }

    let scheme_name = {
        let s = clean_scheme_text(&val_to_str(spec.get("scheme_name")), Some(200));
        if s.is_empty() {
            "Public Scheme".to_string()
        } else {
            s
        }
    };
    let scheme_slug = {
        let s = val_to_str(spec.get("scheme_slug")).trim().to_lowercase();
        if s.is_empty() {
            canonical_key(&scheme_name, 80)
        } else {
            s
        }
    };
    let tranche_or_phase = {
        let s = clean_scheme_text(&val_to_str(spec.get("tranche_or_phase")), Some(160));
        if s.is_empty() {
            "Scheme Terms".to_string()
        } else {
            s
        }
    };
    let mut jurisdiction_level = val_to_str(spec.get("jurisdiction_level"))
        .trim()
        .to_lowercase();
    if !VALID_JURISDICTION_LEVELS.contains(&jurisdiction_level.as_str()) {
        jurisdiction_level = "union".to_string();
    }
    let state_or_ut: Option<String> = if matches!(jurisdiction_level.as_str(), "state" | "ut") {
        let s = clean_scheme_text(&val_to_str(spec.get("state_or_ut")), Some(80));
        (!s.is_empty()).then_some(s)
    } else {
        None
    };
    let jurisdiction = {
        let j = clean_scheme_text(
            &val_to_str(spec.get("jurisdiction").or_else(|| ctx.get("jurisdiction"))),
            Some(120),
        );
        if !j.is_empty() {
            j
        } else if jurisdiction_level == "state" {
            state_or_ut
                .as_deref()
                .map(|s| format!("State:{s}"))
                .unwrap_or_else(|| "Union of India".to_string())
        } else if jurisdiction_level == "ut" {
            state_or_ut
                .as_deref()
                .map(|s| format!("UT:{s}"))
                .unwrap_or_else(|| "Union of India".to_string())
        } else {
            "Union of India".to_string()
        }
    };

    let authority = {
        let s = clean_scheme_text(
            &val_to_str(
                spec.get("authority")
                    .or_else(|| ctx.get("official_publisher")),
            ),
            Some(200),
        );
        if s.is_empty() {
            "Public Authority".to_string()
        } else {
            s
        }
    };
    let authority_key = {
        let s = val_to_str(spec.get("authority_key")).trim().to_lowercase();
        if s.is_empty() {
            canonical_key(&authority, 80)
        } else {
            s
        }
    };
    let mut scheme_category = val_to_str(spec.get("scheme_category"))
        .trim()
        .to_lowercase();
    if !VALID_SCHEME_CATEGORIES.contains(&scheme_category.as_str()) {
        scheme_category = "welfare_health_public_services".to_string();
    }

    let gov_era = clean_scheme_text(
        &val_to_str(spec.get("government_era_or_launch_year")),
        Some(64),
    );
    let promise_dt = parse_iso_date(spec.get("promise_date"));
    let walkback_dt = parse_iso_date(spec.get("walkback_date"));
    if let (Some(pdt), Some(wdt)) = (promise_dt, walkback_dt) {
        if wdt < pdt {
            return uneval(
                meta,
                "walkback_precedes_promise",
                format!(
                    "P8 unevaluable ({case_key}): walkback_date ({}) precedes promise_date ({}).",
                    wdt.format("%Y-%m-%d"),
                    pdt.format("%Y-%m-%d")
                ),
            );
        }
    }

    let promise_date_iso = promise_dt
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| val_to_str(spec.get("promise_date")).trim().to_string());
    let walkback_date_iso = walkback_dt
        .map(|d| d.format("%Y-%m-%d").to_string())
        .or_else(|| {
            let s = val_to_str(spec.get("walkback_date")).trim().to_string();
            (!s.is_empty()).then_some(s)
        });

    let launch_year: Option<i64> = promise_dt
        .map(|d| d.year() as i64)
        .or_else(|| spec.get("launch_year").and_then(Value::as_i64));
    let walkback_year = walkback_dt.map(|d| d.year() as i64);
    let days_between = match (promise_dt, walkback_dt) {
        (Some(pdt), Some(wdt)) if wdt >= pdt => Some((wdt - pdt).num_days().max(0)),
        _ => None,
    };

    // Numeric / zero funding binding check
    if walkback_mechanism != "grandfathered_or_honored" {
        let (num_ok, num_reason, num_detail) =
            verify_numeric_funding_binding(spec, &walkback_pool, &walkback_segments);
        if !num_ok {
            let reason = if num_reason.is_empty() {
                "numeric_funding_claim_unverified"
            } else {
                num_reason
            };
            meta.insert("numeric_binding_detail".into(), Value::Object(num_detail));
            return uneval(
                meta,
                reason,
                format!(
                    "P8 unevaluable ({case_key}): numeric funding claim could not be bound to entity and fiscal-year values in verified bytes ({reason})."
                ),
            );
        }
    }

    // F044: arrears_or_unfunded_promise requires explicit overdue/arrears/pending/shortfall
    // documentary evidence (bare "extended"/"extension" tokens alone are insufficient).
    if walkback_mechanism == "arrears_or_unfunded_promise" {
        let (arr_ok, arr_reason) = verify_arrears_documentary_evidence(
            &walkback_tokens,
            &walkback_segments,
            &walkback_pool,
        );
        if !arr_ok {
            return uneval(
                meta,
                arr_reason,
                format!(
                    "P8 unevaluable ({case_key}): arrears_or_unfunded_promise requires explicit overdue/arrears/pending-dues documentary evidence ({arr_reason})."
                ),
            );
        }
    }

    // Premature discontinuation date verification
    let mut announced_end_dt: Option<NaiveDate> = None;
    let mut actual_end_dt: Option<NaiveDate> = None;
    if walkback_mechanism == "premature_discontinuation" {
        let mut all_verified_segments = primary_segments.clone();
        if !secondary_segments.is_empty() {
            all_verified_segments.extend(secondary_segments.clone());
        }
        let (ann_dt, ann_status) =
            extract_announced_end_date(spec, &promise_segments, &all_verified_segments);
        let (act_dt, act_status) = extract_actual_end_date(spec, &walkback_segments);
        announced_end_dt = ann_dt;
        actual_end_dt = act_dt;
        if ann_dt.is_none() || act_dt.is_none() {
            meta.insert(
                "announced_end_date".into(),
                json!(ann_dt.map(|d| d.format("%Y-%m-%d").to_string())),
            );
            meta.insert(
                "actual_end_date".into(),
                json!(act_dt.map(|d| d.format("%Y-%m-%d").to_string())),
            );
            meta.insert("announced_end_status".into(), json!(ann_status));
            meta.insert("actual_end_status".into(), json!(act_status));
            return uneval(
                meta,
                "missing_premature_discontinuation_dates",
                format!(
                    "P8 unevaluable ({case_key}): premature_discontinuation requires documentary evidence of both an announced end date ({ann_status}) and an earlier actual end date ({act_status})."
                ),
            );
        }
        if let (Some(ann), Some(act)) = (ann_dt, act_dt) {
            if act >= ann {
                meta.insert(
                    "announced_end_date".into(),
                    json!(ann.format("%Y-%m-%d").to_string()),
                );
                meta.insert(
                    "actual_end_date".into(),
                    json!(act.format("%Y-%m-%d").to_string()),
                );
                return uneval(
                    meta,
                    "scheduled_expiry_not_premature",
                    format!(
                        "P8 unevaluable ({case_key}): actual end date ({}) is not earlier than announced end date ({}); scheduled expiry is not premature discontinuation.",
                        act.format("%Y-%m-%d"),
                        ann.format("%Y-%m-%d")
                    ),
                );
            }
        }
    }

    let promise_summary = clean_scheme_text(&val_to_str(spec.get("promise_summary")), Some(600));
    let promise_document_ref =
        clean_scheme_text(&val_to_str(spec.get("promise_document_ref")), Some(200));
    let walkback_summary = clean_scheme_text(&val_to_str(spec.get("walkback_summary")), Some(600));
    let walkback_document_ref =
        clean_scheme_text(&val_to_str(spec.get("walkback_document_ref")), Some(200));
    let promised_metric = clean_scheme_text(&val_to_str(spec.get("promised_metric")), Some(160));
    let revised_metric = clean_scheme_text(&val_to_str(spec.get("revised_metric")), Some(160));
    let metric_unit = clean_scheme_text(&val_to_str(spec.get("metric_unit")), Some(64));
    let affected_group = clean_scheme_text(&val_to_str(spec.get("affected_group")), Some(160));
    let statutory_anchor = {
        let s = clean_scheme_text(&val_to_str(spec.get("statutory_anchor")), Some(200));
        (!s.is_empty()).then_some(s)
    };
    let explicit_exposure_inr = parse_optional_exposure(spec.get("estimated_exposure_inr"));
    let exposure_basis = {
        let s = clean_scheme_text(&val_to_str(spec.get("exposure_basis")), Some(200));
        (!s.is_empty()).then_some(s)
    };
    let all_verified_exposure_segments: Vec<TextSegment> = promise_segments
        .iter()
        .cloned()
        .chain(walkback_segments.iter().cloned())
        .collect();
    let (
        estimated_exposure_inr,
        estimated_exposure_inr_verified,
        unverified_estimated_exposure_claimed,
    ) = match explicit_exposure_inr {
        Some(c) if c > 0.0 => {
            if verify_exposure_inr_in_sources(
                c,
                &all_verified_exposure_segments,
                &walkback_pool,
                &metric_unit,
            ) {
                (Some(c), true, None)
            } else {
                (None, false, Some(c))
            }
        }
        Some(c) => (Some(c), true, None),
        None => (None, false, None),
    };
    let audited_inr = clamp_nonneg_finite(estimated_exposure_inr.unwrap_or(0.0));
    let is_sgb_anchor = spec.get("is_sgb_anchor") == Some(&Value::Bool(true));
    let is_anchor_case = spec.get("is_anchor_case") == Some(&Value::Bool(true)) || is_sgb_anchor;

    let (flagged, rule_triggered, signal_category, triggered_rules, severity) =
        evaluate_walkback_rule(
            &walkback_mechanism,
            &retroactive_impact,
            is_sgb_anchor,
            &scheme_slug,
            estimated_exposure_inr,
            days_between,
            announced_end_dt,
            actual_end_dt,
        );

    let safe_promise_tokens: Vec<String> = promise_ver
        .matched_tokens
        .iter()
        .map(|t| clean_scheme_text(t, Some(120)))
        .collect();
    let safe_walkback_tokens: Vec<String> = walkback_ver
        .matched_tokens
        .iter()
        .map(|t| clean_scheme_text(t, Some(120)))
        .collect();

    if !flagged {
        let cleared_summary = clean_scheme_text(
            &format!(
                "P8 cleared ({case_key}, grandfathered_or_honored): {scheme_name} ({jurisdiction}) — launch promise ({promise_date_iso}, {promise_document_ref}) verified in official record and confirmed honored or grandfathered intact ({walkback_document_ref}): {walkback_summary}"
            ),
            Some(1200),
        );
        meta.insert("verdict".into(), json!("cleared_honored_or_grandfathered"));
        meta.insert("case_key".into(), json!(case_key));
        meta.insert("scheme_slug".into(), json!(scheme_slug));
        meta.insert("walkback_mechanism".into(), json!(walkback_mechanism));
        meta.insert("retroactive_impact".into(), json!(retroactive_impact));
        meta.insert("promise_tokens_matched".into(), json!(safe_promise_tokens));
        meta.insert(
            "walkback_tokens_matched".into(),
            json!(safe_walkback_tokens),
        );
        meta.insert("unevaluable_count".into(), json!(0));
        meta.insert("summary".into(), json!(cleared_summary));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 1,
            unevaluable_count: 0,
            monetary_audited_inr: audited_inr,
            omitted_leads: 0,
            amount_type: "scheme_promises_and_revisions".to_string(),
            engine_meta: meta,
        });
    }

    let raw_record_url = val_to_str(selector.get("record_url")).trim().to_string();
    let safe_record_url = if raw_record_url.is_empty() {
        String::new()
    } else {
        validate_safe_http_url_opts(&raw_record_url, false, false, 2048).unwrap_or_default()
    };
    let landing_url = [
        safe_record_url,
        val_to_str(ctx.get("source_landing_page"))
            .trim()
            .to_string(),
        val_to_str(ctx.get("source_url")).trim().to_string(),
        retrieval_url.clone(),
    ]
    .into_iter()
    .find(|u| !u.is_empty())
    .unwrap_or_default();

    let expected_sha = (!expected_sha_early.is_empty()).then_some(expected_sha_early);
    let expected_sec_sha = {
        let s = val_to_str(
            ctx.get("secondary_expected_sha256")
                .or_else(|| ctx.get("secondary_sha256")),
        )
        .trim()
        .to_lowercase();
        if !s.is_empty() {
            Some(s)
        } else {
            sec_sha_from_recs
        }
    };
    let official_publisher = clean_scheme_text(
        &{
            let pub_str = val_to_str(ctx.get("official_publisher"));
            if pub_str.trim().is_empty() {
                authority.clone()
            } else {
                pub_str
            }
        },
        Some(200),
    );

    let pick_url = |use_sec: bool| -> String {
        let cand = if use_sec && !secondary_url.is_empty() {
            secondary_url.clone()
        } else {
            retrieval_url.clone()
        };
        if cand.is_empty() {
            landing_url.clone()
        } else {
            cand
        }
    };
    let promise_url = pick_url(promise_uses_secondary);
    let promise_sha = if promise_uses_secondary {
        expected_sec_sha.clone()
    } else {
        expected_sha.clone()
    };
    let walkback_url = pick_url(walkback_uses_secondary);
    let walkback_sha = if walkback_uses_secondary {
        expected_sec_sha.clone()
    } else {
        expected_sha.clone()
    };

    let section_hint = clean_scheme_text(&val_to_str(selector.get("section_hint")), Some(120));
    let promise_locator = if section_hint.is_empty() {
        promise_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", promise_ver.best_locator)
    };
    let walkback_locator = if section_hint.is_empty() {
        walkback_ver.best_locator.clone()
    } else {
        format!("{}; {section_hint}", walkback_ver.best_locator)
    };
    let source_locator = format!("promise={promise_locator} | walkback={walkback_locator}");

    let mech_label = mechanism_display(&walkback_mechanism);
    let lead_title = clean_scheme_text(
        &format!("Sovereign Scheme Commitment Divergence ({mech_label}): {scheme_name} — {tranche_or_phase}"),
        Some(195),
    );

    let elapsed_clause = days_between
        .map(|d| {
            format!(
                " ({} days after launch notification)",
                insert_thousands_commas(&d.to_string())
            )
        })
        .unwrap_or_default();
    let exposure_clause = if estimated_exposure_inr.is_some_and(|v| v > 0.0) {
        let basis_part = exposure_basis
            .as_deref()
            .map(|b| format!(" ({b})"))
            .unwrap_or_default();
        format!(
            " Officially published exposure figure: {}{basis_part}.",
            format_inr_brief(estimated_exposure_inr)
        )
    } else {
        String::new()
    };

    let summary = clean_scheme_text(
        &format!(
            "Documentary comparison for {scheme_name} ({tranche_or_phase}; {jurisdiction}; {authority}): Original launch promise ({promise_date_iso}, {promise_document_ref}) stated: {promise_summary} [Promised metric: {promised_metric}]. Subsequent record ({}, {walkback_document_ref}){elapsed_clause} recorded: {walkback_summary} [Revised metric: {revised_metric}]. Classification: {mech_label} ({retroactive_impact}); affected group: {affected_group}.{exposure_clause} Verified against checksummed official primary records for public-interest review.",
            walkback_date_iso.as_deref().unwrap_or("subsequent amendment")
        ),
        Some(1500),
    );

    let mut benign_list: Vec<String> = BENIGN_EXPLANATIONS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let extra_benign = clean_scheme_text(
        &val_to_str(spec.get("benign_explanation_context")),
        Some(300),
    );
    if !extra_benign.is_empty() {
        benign_list.insert(0, extra_benign);
    }

    let fy_walkback = indian_fy_from_date(walkback_dt.or(promise_dt));
    let fy_start = promise_dt.map(|d| indian_fy_from_date(Some(d)));
    let fy_end = walkback_dt
        .map(|d| indian_fy_from_date(Some(d)))
        .or_else(|| fy_start.clone());

    let opt_url = |u: &str| (!u.is_empty()).then(|| u.to_string());

    let mut citations = Vec::new();
    // 1. original_promise
    {
        let mut extra = Map::new();
        extra.insert("title".into(), json!("Original Launch Promise"));
        extra.insert(
            "document".into(),
            json!(if promise_document_ref.is_empty() {
                format!("{scheme_name} Launch Notification")
            } else {
                promise_document_ref.clone()
            }),
        );
        extra.insert("landing_url".into(), json!(landing_url));
        extra.insert("source_landing_page".into(), json!(landing_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert("source_locator".into(), json!(promise_locator));
        citations.push(Citation {
            role: Some("original_promise".to_string()),
            source_url: opt_url(&promise_url),
            source_sha256: promise_sha,
            page: promise_ver.best_page,
            excerpt: Some(if !promise_ver.excerpt.is_empty() {
                promise_ver.excerpt.clone()
            } else {
                promise_summary.chars().take(340).collect()
            }),
            extra,
            ..Default::default()
        });
    }
    // 2. subsequent_walkback
    {
        let mut extra = Map::new();
        extra.insert("title".into(), json!("Subsequent Amendment / Walk-Back"));
        extra.insert(
            "document".into(),
            json!(if walkback_document_ref.is_empty() {
                format!("{scheme_name} Subsequent Revision")
            } else {
                walkback_document_ref.clone()
            }),
        );
        extra.insert("landing_url".into(), json!(landing_url));
        extra.insert("source_landing_page".into(), json!(landing_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert("source_locator".into(), json!(walkback_locator));
        citations.push(Citation {
            role: Some("subsequent_walkback".to_string()),
            source_url: opt_url(&walkback_url),
            source_sha256: walkback_sha,
            page: walkback_ver.best_page,
            excerpt: Some(if !walkback_ver.excerpt.is_empty() {
                walkback_ver.excerpt.clone()
            } else {
                walkback_summary.chars().take(340).collect()
            }),
            extra,
            ..Default::default()
        });
    }
    // 3. statutory_benchmark
    {
        let bench_url = if !landing_url.is_empty() {
            landing_url.clone()
        } else {
            retrieval_url.clone()
        };
        let mut extra = Map::new();
        extra.insert(
            "title".into(),
            json!("Documentary Comparison & Statutory Anchor"),
        );
        extra.insert(
            "document".into(),
            json!(statutory_anchor
                .clone()
                .unwrap_or_else(|| format!("{rule_triggered} ({jurisdiction})"))),
        );
        extra.insert("landing_url".into(), json!(bench_url));
        extra.insert("source_landing_page".into(), json!(bench_url));
        extra.insert("official_publisher".into(), json!(official_publisher));
        extra.insert(
            "source_locator".into(),
            json!(format!(
                "rule={rule_triggered}; mechanism={walkback_mechanism}; impact={retroactive_impact}"
            )),
        );
        citations.push(Citation {
            role: Some("statutory_benchmark".to_string()),
            source_url: opt_url(&bench_url),
            source_sha256: expected_sha,
            excerpt: Some(clean_scheme_text(
                &format!(
                    "{rule_triggered}: Promised '{promised_metric}' ({promise_date_iso}) vs Revised '{revised_metric}' ({}); verified {} promise token(s) and {} walk-back token(s) in official bytes.",
                    walkback_date_iso.as_deref().unwrap_or("subsequent"),
                    promise_ver.matched_tokens.len(),
                    walkback_ver.matched_tokens.len()
                ),
                Some(360),
            )),
            extra,
            ..Default::default()
        });
    }

    let mut metrics = Map::new();
    metrics.insert("case_key".into(), json!(case_key));
    metrics.insert("verdict".into(), json!("flagged_walkback"));
    metrics.insert("signal_category".into(), json!(signal_category));
    metrics.insert("triggered_rules".into(), json!(triggered_rules));
    metrics.insert("scheme_name".into(), json!(scheme_name));
    metrics.insert("scheme_slug".into(), json!(scheme_slug));
    metrics.insert("tranche_or_phase".into(), json!(tranche_or_phase));
    metrics.insert("scheme_category".into(), json!(scheme_category));
    metrics.insert("jurisdiction".into(), json!(jurisdiction));
    metrics.insert("jurisdiction_level".into(), json!(jurisdiction_level));
    metrics.insert("state_or_ut".into(), json!(state_or_ut));
    metrics.insert("authority".into(), json!(authority));
    metrics.insert("authority_key".into(), json!(authority_key));
    metrics.insert("government_era_or_launch_year".into(), json!(gov_era));
    metrics.insert("launch_year".into(), json!(launch_year));
    metrics.insert("walkback_year".into(), json!(walkback_year));
    metrics.insert("promise_date".into(), json!(promise_date_iso));
    metrics.insert("promise_summary".into(), json!(promise_summary));
    metrics.insert("promise_document_ref".into(), json!(promise_document_ref));
    metrics.insert("promise_excerpt".into(), json!(promise_ver.excerpt));
    metrics.insert("promise_locator".into(), json!(promise_locator));
    metrics.insert("promise_tokens_matched".into(), json!(safe_promise_tokens));
    metrics.insert("walkback_date".into(), json!(walkback_date_iso));
    metrics.insert("walkback_summary".into(), json!(walkback_summary));
    metrics.insert("walkback_document_ref".into(), json!(walkback_document_ref));
    metrics.insert("walkback_excerpt".into(), json!(walkback_ver.excerpt));
    metrics.insert("walkback_locator".into(), json!(walkback_locator));
    metrics.insert(
        "walkback_tokens_matched".into(),
        json!(safe_walkback_tokens),
    );
    metrics.insert("walkback_mechanism".into(), json!(walkback_mechanism));
    metrics.insert("retroactive_impact".into(), json!(retroactive_impact));
    metrics.insert("days_from_promise_to_walkback".into(), json!(days_between));
    metrics.insert(
        "announced_end_date".into(),
        json!(announced_end_dt.map(|d| d.format("%Y-%m-%d").to_string())),
    );
    metrics.insert(
        "actual_end_date".into(),
        json!(actual_end_dt.map(|d| d.format("%Y-%m-%d").to_string())),
    );
    metrics.insert("promised_metric".into(), json!(promised_metric));
    metrics.insert("revised_metric".into(), json!(revised_metric));
    metrics.insert("metric_unit".into(), json!(metric_unit));
    metrics.insert("affected_group".into(), json!(affected_group));
    metrics.insert(
        "estimated_exposure_inr".into(),
        json!(estimated_exposure_inr),
    );
    metrics.insert(
        "estimated_exposure_inr_verified".into(),
        json!(estimated_exposure_inr_verified),
    );
    if let Some(claimed_exp) = unverified_estimated_exposure_claimed {
        metrics.insert(
            "unverified_estimated_exposure_claimed".into(),
            json!(claimed_exp),
        );
    }
    metrics.insert("exposure_basis".into(), json!(exposure_basis));
    metrics.insert("statutory_anchor".into(), json!(statutory_anchor));
    metrics.insert(
        "secondary_role".into(),
        if secondary_role.is_empty() {
            Value::Null
        } else {
            json!(secondary_role)
        },
    );
    metrics.insert("is_sgb_anchor".into(), json!(is_sgb_anchor));
    metrics.insert("is_anchor_case".into(), json!(is_anchor_case));
    metrics.insert("as_of_date".into(), json!(as_of_iso));
    metrics.insert("source_locator".into(), json!(source_locator));

    let auth_trunc: String = authority.chars().take(160).collect();
    let lead = AuditLead {
        title: lead_title,
        summary,
        methodology_code: SOVEREIGN_LIES_METHODOLOGY.to_string(),
        entity_name: auth_trunc.clone(),
        jurisdiction: jurisdiction.clone(),
        fiscal_year: fy_walkback,
        fiscal_year_start: fy_start,
        fiscal_year_end: fy_end,
        monetary_exposure_inr: clamp_nonneg_finite(round_dp(audited_inr, 2)),
        severity,
        anomaly_metrics: metrics,
        rule_triggered: rule_triggered.to_string(),
        source_locator: Some(source_locator),
        citations,
        benign_explanations: benign_list,
        suggested_authority: auth_trunc,
        amount_type: Some("scheme_promises_and_revisions".to_string()),
        ..Default::default()
    };

    let run_summary = format!(
        "P8 flagged {case_key} ({scheme_name}, {jurisdiction}): {rule_triggered} ({walkback_mechanism} / {retroactive_impact}, severity={severity})."
    );
    meta.insert("verdict".into(), json!("flagged_walkback"));
    meta.insert("signal_category".into(), json!(signal_category));
    meta.insert("rule_triggered".into(), json!(rule_triggered));
    meta.insert("case_key".into(), json!(case_key));
    meta.insert("scheme_slug".into(), json!(scheme_slug));
    meta.insert("unevaluable_count".into(), json!(0));
    meta.insert("summary".into(), json!(run_summary));

    Ok(EngineOutput {
        leads: vec![lead],
        cleared_count: 0,
        unevaluable_count: 0,
        monetary_audited_inr: audited_inr,
        omitted_leads: 0,
        amount_type: "scheme_promises_and_revisions".to_string(),
        engine_meta: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(val: Value) -> Record {
        val.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn premature_discontinuation_requires_both_announced_and_earlier_actual_end_dates() {
        let records = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "The Solar Subsidy Scheme is notified as valid up to 31 March 2026 for all eligible rural households."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Office Memorandum: The Solar Subsidy Scheme stands discontinued with effect from 31 March 2026 upon expiry."
            })),
        ];
        let mut ctx = Context::new();
        ctx.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "solar-expiry",
                "scheme_name": "Solar Subsidy Scheme",
                "walkback_mechanism": "premature_discontinuation",
                "retroactive_impact": "prospective_discontinuation",
                "promise_date": "2023-04-01",
                "walkback_date": "2026-03-31",
                "promise_evidence_tokens": ["Solar Subsidy Scheme", "31 March 2026"],
                "walkback_evidence_tokens": ["discontinued", "31 March 2026"]
            }),
        );
        // Scheduled expiry (actual == announced) -> unevaluable, NOT flagged!
        let out_exp = run_p8(&records, &ctx).expect("p8 scheduled expiry");
        assert!(out_exp.leads.is_empty());
        assert_eq!(out_exp.unevaluable_count, 1);
        assert_eq!(
            out_exp.engine_meta.get("reason"),
            Some(&json!("scheduled_expiry_not_premature"))
        );

        // Actual end date earlier than announced end date -> flagged!
        let early_records = vec![
            records[0].clone(),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Office Memorandum: The Solar Subsidy Scheme is prematurely discontinued with effect from 15 September 2024."
            })),
        ];
        let mut ctx_early = Context::new();
        ctx_early.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "solar-early",
                "scheme_name": "Solar Subsidy Scheme",
                "walkback_mechanism": "premature_discontinuation",
                "retroactive_impact": "prospective_discontinuation",
                "promise_date": "2023-04-01",
                "walkback_date": "2024-09-15",
                "promise_evidence_tokens": ["Solar Subsidy Scheme", "31 March 2026"],
                "walkback_evidence_tokens": ["discontinued", "15 September 2024"]
            }),
        );
        let out_early = run_p8(&early_records, &ctx_early).expect("p8 early");
        assert_eq!(out_early.leads.len(), 1);
        assert_eq!(
            out_early.leads[0].rule_triggered,
            "P8-PREMATURE-DISCONTINUATION"
        );
        assert_eq!(
            out_early.leads[0].anomaly_metrics.get("announced_end_date"),
            Some(&json!("2026-03-31"))
        );
        assert_eq!(
            out_early.leads[0].anomaly_metrics.get("actual_end_date"),
            Some(&json!("2024-09-15"))
        );
    }

    #[test]
    fn numeric_funding_claims_bind_state_and_fy_headers_to_row_values() {
        // Table shows Sikkim received 12.50 Cr in 2023-24 (NON-ZERO!), while claim says zero funding in 2023-24 -> MUST FAIL CLOSED!
        let records = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "Central grant scheme promises annual fund release to eligible north-east states including Sikkim."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "State/UT  2022-23  2023-24  2024-25\nSikkim  7.92  12.50  0\nAssam  0  0  0"
            })),
        ];
        let mut ctx = Context::new();
        ctx.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "sikkim-funding",
                "scheme_name": "Northeast Grant Scheme",
                "jurisdiction_level": "state",
                "state_or_ut": "Sikkim",
                "jurisdiction": "State:Sikkim",
                "walkback_mechanism": "arrears_or_unfunded_promise",
                "retroactive_impact": "unfulfilled_arrears",
                "walkback_summary": "Zero fund release recorded for Sikkim in FY 2023-24 and 2024-25.",
                "promise_date": "2022-04-01",
                "walkback_date": "2025-03-31",
                "promise_evidence_tokens": ["Central grant scheme", "Sikkim"],
                "walkback_evidence_tokens": ["Sikkim", "2023-24"]
            }),
        );
        let out = run_p8(&records, &ctx).expect("p8 numeric binding");
        assert!(out.leads.is_empty());
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("numeric_funding_nonzero_in_claimed_fy"))
        );
    }

    #[test]
    fn digest_mismatch_fails_closed_and_flatten_preserves_sibling_fields() {
        // Sibling fields preserved when extra structured key exists alongside page & raw_text
        let mixed = rec(json!({"page": 1, "raw_text": "Body text", "beneficiary_state": "Kerala"}));
        let flat = flatten_record_text(&mixed, 0);
        assert!(
            flat.contains("Kerala"),
            "sibling field must be preserved: {flat}"
        );

        // Digest verified == false -> unevaluable
        let mut ctx = Context::new();
        ctx.insert("digest_verified".into(), json!(false));
        ctx.insert("sovereign_lies".into(), json!({"case_key": "bad-sha"}));
        let out = run_p8(std::slice::from_ref(&mixed), &ctx).expect("p8 bad digest");
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("digest_verification_failed"))
        );

        // Primary SHA mismatch -> unevaluable
        let mut ctx2 = Context::new();
        ctx2.insert("expected_sha256".into(), json!("a".repeat(64)));
        ctx2.insert("observed_sha256".into(), json!("b".repeat(64)));
        ctx2.insert("sovereign_lies".into(), json!({"case_key": "sha-diff"}));
        let out2 = run_p8(&[mixed], &ctx2).expect("p8 sha diff");
        assert_eq!(out2.unevaluable_count, 1);
        assert_eq!(
            out2.engine_meta.get("reason"),
            Some(&json!("primary_sha256_mismatch"))
        );
    }

    #[test]
    fn f004_ungrounded_estimated_exposure_is_not_emitted_or_escalated() {
        let records = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "Original notification promised 2.5% interest payout on Sovereign Gold Bond tranches."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Subsequent notification: premature redemption window narrowed for series tranches."
            })),
        ];
        let mut ctx = Context::new();
        ctx.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "sgb-ungrounded-exp",
                "scheme_name": "Gold Savings Bond",
                "walkback_mechanism": "eligibility_narrowing",
                "retroactive_impact": "eligibility_narrowing",
                "estimated_exposure_inr": 60_000_000_000.0,
                "exposure_basis": "Published figure not present in document",
                "promise_date": "2020-04-01",
                "walkback_date": "2024-07-23",
                "promise_evidence_tokens": ["2.5% interest", "tranches"],
                "walkback_evidence_tokens": ["redemption window", "narrowed"]
            }),
        );
        let out = run_p8(&records, &ctx).expect("run_p8");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(lead.monetary_exposure_inr, 0.0);
        assert_eq!(out.monetary_audited_inr, 0.0);
        assert_eq!(lead.severity, Severity::Medium);
        assert_eq!(
            lead.anomaly_metrics.get("estimated_exposure_inr"),
            Some(&Value::Null)
        );
        assert_eq!(
            lead.anomaly_metrics.get("estimated_exposure_inr_verified"),
            Some(&json!(false))
        );
        assert_eq!(
            lead.anomaly_metrics
                .get("unverified_estimated_exposure_claimed"),
            Some(&json!(60_000_000_000.0))
        );
        assert!(!lead
            .summary
            .contains("Officially published exposure figure:"));

        // Document stating "Rs 6,000 crore" (60,000,000,000) verifies and escalates cleanly.
        let records_ok = vec![
            records[0].clone(),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Subsequent notification: redemption window narrowed across Rs 6,000 crore outstanding series."
            })),
        ];
        let out_ok = run_p8(&records_ok, &ctx).expect("run_p8 ok");
        assert_eq!(out_ok.leads[0].monetary_exposure_inr, 60_000_000_000.0);
        assert_eq!(out_ok.leads[0].severity, Severity::Critical);
    }

    #[test]
    fn f044_rejects_bare_scheme_extension_for_arrears_mechanism() {
        let records = vec![
            rec(json!({
                "document": "primary",
                "page": 1,
                "raw_text": "Cabinet initially approved Jal Jeevan Mission coverage targets for rural households."
            })),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Lok Sabha reply: Extension of Jal Jeevan Mission has been extended up to 2028 to complete works."
            })),
        ];
        let mut ctx = Context::new();
        ctx.insert(
            "sovereign_lies".into(),
            json!({
                "case_key": "jjm-extension",
                "scheme_name": "Jal Jeevan Mission",
                "walkback_mechanism": "arrears_or_unfunded_promise",
                "retroactive_impact": "unfulfilled_arrears",
                "promise_date": "2019-08-15",
                "walkback_date": "2025-02-01",
                "promise_evidence_tokens": ["Jal Jeevan Mission", "rural households"],
                "walkback_evidence_tokens": ["extended", "extension"]
            }),
        );
        let out = run_p8(&records, &ctx).expect("run_p8 extension");
        assert!(out.leads.is_empty());
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(
            out.engine_meta.get("reason"),
            Some(&json!("bare_extension_not_arrears"))
        );

        // Even with non-extension token alongside, document lacking any overdue/arrears cue fails closed.
        let mut ctx2 = ctx.clone();
        ctx2.get_mut("sovereign_lies")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "walkback_evidence_tokens".into(),
                json!(["Jal Jeevan Mission", "extension"]),
            );
        let out2 = run_p8(&records, &ctx2).expect("run_p8 no arrears doc");
        assert!(out2.leads.is_empty());
        assert_eq!(out2.unevaluable_count, 1);
        assert_eq!(
            out2.engine_meta.get("reason"),
            Some(&json!("arrears_evidence_not_documented"))
        );

        // Explicit overdue/pending arrears evidence succeeds cleanly.
        let records_arrears = vec![
            records[0].clone(),
            rec(json!({
                "document": "secondary",
                "page": 1,
                "raw_text": "Lok Sabha reply: Pending arrears of Rs 400 crore remain unpaid under Jal Jeevan Mission."
            })),
        ];
        let mut ctx3 = ctx.clone();
        ctx3.get_mut("sovereign_lies")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "walkback_evidence_tokens".into(),
                json!(["pending", "arrears"]),
            );
        let out3 = run_p8(&records_arrears, &ctx3).expect("run_p8 real arrears");
        assert_eq!(out3.leads.len(), 1);
        assert_eq!(out3.unevaluable_count, 0);
    }
}
