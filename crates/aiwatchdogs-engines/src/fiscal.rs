//! Deterministic Indian fiscal pacing (M5) and CAG audit para tracking (M6) engines.
//!
//! - **M5**: March Rush expenditure pacing (Q4 > 33% / March > 15% under GFR 2017 Rule 62(3))
//!   and same-year BE/RE vs Actuals budget variance (> 25%), supporting CGA monthly accounts,
//!   monthly state treasury rollups, OBDS grant/account-head rollups, and flagship scheme tables.
//! - **M6**: Linked CAG audit para extraction & dated ATN disposition tracker with parenthetical
//!   and newline negation handling, TOC/unit false-positive filtering, and safe page parsing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use aiwatchdogs_core::models::{clamp_nonneg_finite, AuditLead, Citation, Severity};
use aiwatchdogs_core::safety::{sanitize_external_neutrality_text, scrub_pii};
use chrono::NaiveDate;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::registry::{
    digest_gate_failure_engine_output, first_non_blank_value, parse_rfc3339_date_ist,
    truncate_scrubbed_then_neutralize, validate_safe_citation_url,
};
use crate::{Context, EngineError, EngineOutput, Record};

const INR_CRORE: f64 = 10_000_000.0;
const INR_LAKH: f64 = 100_000.0;
const MAX_NEUTRALIZE_VALUE_DEPTH: usize = 24;

fn safe_citation_url(val: Option<&Value>, default_portal: &str) -> String {
    let raw = val_to_clean_str(val);
    if !raw.is_empty() {
        if let Some(valid) = validate_safe_citation_url(&raw) {
            return valid;
        }
    }
    default_portal.to_string()
}

fn add_audited_finite(total: &mut f64, delta: f64) {
    if delta.is_finite() && delta > 0.0 && (*total + delta).is_finite() {
        *total += delta;
    }
}

fn positive_finite_ctx(ctx: &Context, key: &str, default: f64, max_bound: Option<f64>) -> f64 {
    to_float_opt(ctx.get(key))
        .filter(|&v| v.is_finite() && v > 0.0)
        .map(|v| match max_bound {
            Some(hi) => v.min(hi),
            None => v,
        })
        .unwrap_or(default)
}

// Legacy explicit "Para X.Y" header format
static LEGACY_PARA_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t]*(?:Para(?:graph)?\.?[ \t]*|Audit[ \t]+Para[ \t]+)(\d+(?:\.\d+)+)[ \t]*[:\-–]?[ \t]*([^\n]{5,140})")
        .expect("valid static regex")
});

// Real CAG numbered audit section heading format
static NUMBERED_SECTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(\d+\.\d+(?:\.\d+)?)[ \t]+([A-Z][^\n]{12,130})$")
        .expect("valid static regex")
});

// Rupee amount regex (trailing non-word boundary checked manually in Rust)
static RUPEE_AMOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:₹|INR|Rs\.?)\s*([\d,]+(?:\.\d+)?)\s*(crores?|crs?\.?|lakhs?|lacs?|thousands?)",
    )
    .expect("valid static regex")
});

static TOC_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\.{3,}|…|\s{2,}\d{1,3})\s*$|\s+\d{1,3}\s*$").expect("valid static regex")
});

static UNIT_FALSE_POS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:Cu\.?m|MWh|MW|kWh|MT|Km|Sq\.|Kg|Crore|Lakh|Per\s*cent|%|Rs\.?|INR)\b")
        .expect("valid static regex")
});

static BOILERPLATE_HEADING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:Introduction|Audit\s+(?:Objectives|Scope|Methodology|Criteria|Approach|Sampling|Framework)|Organisation(?:al)?\s+(?:Profile|Structure|Setup)|Background|Executive\s+Summary|Conclusion|Recommendations|Ministry\s+of\s+[A-Za-z\s&]+$)",
    )
    .expect("valid static regex")
});

static NON_FINDING_HEADING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:receipts?\s+trends?|trends?\s+in\s+(?:receipts?|expenditure|revenue|debt)|overview\s+of\s+|macro[\s-]?fiscal|public\s+debt\s+profile|treasury\s+bills?|fiscal\s+indicators?|profile\s+of\s+|revenue\s+receipts?|capital\s+receipts?|components?\s+of\s+receipts?)",
    )
    .expect("valid static regex")
});

static FIGURE_OR_CHART_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:fig(?:ure)?\.?|chart|graph|box|exhibit)\s+\d+(?:\.\d+)*\b")
        .expect("valid static regex")
});

static MACRO_AGGREGATE_EXCLUSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:14[\s-]?day\s+treasury\s+bills?|treasury\s+bills?|repayments?\s+of\s+(?:14[\s-]?day|treasury|public\s+debt|market\s+loans|internal\s+debt)|ways\s+and\s+means\s+advances|gross\s+market\s+borrowings?|total\s+receipts\s+of\s+the\s+union|gross\s+tax\s+revenue|net\s+proceeds\s+of\s+treasury|consolidated\s+fund\s+of\s+india\s+receipts|public\s+debt\s+repayments?)\b",
    )
    .expect("valid static regex")
});

static AUDIT_IMPACT_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:infructuous|unfruitful|avoidable|excess\s+payment|excess\s+expenditure|extra\s+expenditure|extra\s+cost|idle\s+(?:outlay|investment|expenditure|funds?|machinery|equipment|asset)|irregular(?:ly)?|diversion|non[\s-]?recovery|short\s+recovery|non[\s-]?levy|short\s+levy|undue\s+benefit|cost\s+overrun|loss\s+of|wasteful|overpayment|unauthorised|unauthorized|unrecovered|unutilised|unutilized|remained\s+unspent|blocking\s+of\s+funds|under[\s-]?assessment|short\s+collection|non[\s-]?realisation|non[\s-]?realization|non[\s-]?release|depletion|audit\s+observed|financial\s+impact|quantified\s+impact|audit\s+impact|reconciled\s+and\s+settled|settled\s+by\s+the\s+department|incurred\s+(?:an?\s+)?(?:avoidable|infructuous|unfruitful|extra|irregular|wasteful)|resulted\s+in\s+(?:a\s+)?(?:loss|excess|avoidable|extra|unfruitful|infructuous))\b",
    )
    .expect("valid static regex")
});

static EXPLICIT_PENDING_DURATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:atn|action\s+taken\s+note|reply|response|para(?:graph)?|observation)[^\n.]{0,90}?(?:pending|unresolved|awaited|overdue)\s+(?:for\s+)?(?:over\s+|more\s+than\s+)?(\d+(?:\.\d+)?)\s*(years?|yrs?|months?)\b",
    )
    .expect("valid static regex")
});

static EXPLICIT_DATE_IN_TEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(\d{1,2})\s+(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(20\d{2})|(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(20\d{2})|(20\d{2}-\d{2}-\d{2}))\b",
    )
    .expect("valid static regex")
});

static FY_SHIFT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(20\d{2})\s*[-–]\s*(?:20)?(\d{2})").expect("valid static regex"));

static WORD_LOWER_3_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[a-z]{3,}").expect("valid static regex"));

static ABBREV_DOT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(Rs|Cr|No|Nos|Sr|Dr|Mr|Mrs|Ms|Fig|Sec|Art|Vol|Ltd|Pvt|Para|Dept|Govt|pp|p)\.\s+",
    )
    .expect("valid static regex")
});

static TABLE_MULTI_SPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\S\s{3,}\S").expect("valid static regex"));

static ATN_SETTLED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\breconciled\s+and\s+settled\b|\bsettled\s+by\s+the\s+department\b|\b(?:audit\s+)?(?:para(?:graph)?|observation|objection|atn|action\s+taken\s+note)\b[^\n.]{0,50}?\b(?:was|has\s+been|is|stands|were|have\s+been)?\s*(?:settled|dropped|closed)\b|\b(?:settled|dropped|closed)\s+(?:the\s+)?(?:audit\s+)?(?:para(?:graph)?|observation|objection|atn)\b)",
    )
    .expect("valid static regex")
});

static ATN_SETTLED_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:settled|dropped|closed)\b").expect("valid static regex")
});

static ATN_NEGATED_SETTLED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:(?:can|could|will|would|shall|should|may|might|has|have|had|is|are|was|were|do|does|did)\s+not|cannot|can't|couldn't|won't|wouldn't|hasn't|haven't|isn't|aren't|wasn't|weren't|not|never|nor|yet\s+to\s+be|neither\s+(?:[a-z]+\s+){0,3}nor)(?:\s+(?:yet|still|so\s+far|as\s+yet|finally|fully|properly|formally|however|therefore|to\s+be|been|be|reconciled\s+(?:and|or)|accepted\s+(?:and|or))){0,4}(?:\s*,\s*[^.,;:\n]{1,45},)?(?:\s+(?:yet|still|so\s+far|as\s+yet|finally|fully|properly|formally|however|therefore|to\s+be|been|be|reconciled\s+(?:and|or)|accepted\s+(?:and|or))){0,4}\s+(?:settled|dropped|closed)\b|\b(?:no|none\s+of(?:\s+the)?)\s+(?:audit\s+)?(?:para(?:graph)?s?|observations?|objections?|atns?)\b[^.;:\n]{0,60}?\b(?:settled|dropped|closed)\b)\z",
    )
    .expect("valid static regex")
});

static ATN_UNRESOLVED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:atn|action\s+taken\s+note|departmental\s+reply|reply|response)\b[^\n.]{0,60}?\b(?:unresolved|awaited|not\s+furnished|not\s+received|pending|still\s+awaited|no\s+reply)\b",
    )
    .expect("valid static regex")
});

static PAC_ATR_NOT_FILED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\bpac\s+atr\b[^\n.;:]{0,70}?\b(?:(?:(?:not|never)(?:\s+(?:yet|still|so\s+far|as\s+yet|however|been|be)){0,4}(?:\s*,\s*[^.,;:\n]{1,40},)?(?:\s+(?:yet|still|so\s+far|as\s+yet|however|been|be)){0,4}|yet\s+to\s+be)\s+(?:tabled|filed|submitted)|pending|awaited|not\s+(?:yet\s+)?(?:received|furnished))\b|\bno\s+pac\s+atr\b[^\n.;:]{0,50}?\b(?:tabled|filed|submitted|received|furnished)\b)",
    )
    .expect("valid static regex")
});

static PAC_ATR_FILED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bpac\s+atr\b[^\n.]{0,40}?\b(?:tabled|filed|submitted)\b")
        .expect("valid static regex")
});

static ATN_SENTENCE_HINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:atn|action\s+taken\s+note|reply|awaited|pending|unresolved)\b")
        .expect("valid static regex")
});

static ATN_PENDING_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:pending|unresolved|awaited|still\s+awaited|overdue|not\s+furnished|not\s+received|no\s+reply)\b",
    )
    .expect("valid static regex")
});

static REPORT_NO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)Report\s+No\.?\s*(\d+\s+of\s+20\d{2})").expect("valid static regex")
});

static FY_DETECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(20\d{2})\s*[-–]\s*(?:(20\d{2})|(\d{2}))\b").expect("valid static regex")
});

static ISO_TAIL_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^-\d{1,2}\b").expect("valid static regex"));

static DECIMAL_NUMBER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d+\.\d+").expect("valid static regex"));

const TYPOLOGY_KEYWORDS: &[(&str, &str)] = &[
    ("unfruitful", "unfruitful_expenditure"),
    ("infructuous", "unfruitful_expenditure"),
    ("idle", "idle_outlay"),
    ("excess payment", "excess_payment"),
    ("avoidable expenditure", "avoidable_expenditure"),
    ("avoidable", "avoidable_expenditure"),
    ("diversion", "fund_diversion"),
    ("non-recovery", "non_recovery"),
    ("short recovery", "non_recovery"),
    ("non-levy", "revenue_shortfall"),
    ("short levy", "revenue_shortfall"),
    ("non-release", "delayed_fund_release"),
    ("depletion", "fund_depletion"),
    ("irregular", "irregular_expenditure"),
    ("undue benefit", "undue_benefit"),
    ("cost overrun", "cost_overrun"),
    ("beyond cerc norms", "norm_variance"),
    ("controllable costs", "cost_variance"),
];

const OBDS_DOMAIN_STOPWORDS: &[&str] = &[
    "department",
    "dept",
    "of",
    "and",
    "the",
    "for",
    "state",
    "assam",
    "government",
    "govt",
    "ministry",
    "directorate",
    "commissioner",
    "grant",
    "demand",
    "no",
    "capital",
    "revenue",
    "outlay",
    "on",
    "in",
    "other",
    "general",
    "services",
    "projects",
    "scheme",
    "schemes",
    "development",
    "welfare",
    "administration",
];

const STATES: &[&str] = &[
    "Andhra Pradesh",
    "Arunachal Pradesh",
    "Assam",
    "Bihar",
    "Chhattisgarh",
    "Goa",
    "Gujarat",
    "Haryana",
    "Himachal Pradesh",
    "Jharkhand",
    "Karnataka",
    "Kerala",
    "Madhya Pradesh",
    "Maharashtra",
    "Manipur",
    "Meghalaya",
    "Mizoram",
    "Nagaland",
    "Odisha",
    "Punjab",
    "Rajasthan",
    "Sikkim",
    "Tamil Nadu",
    "Telangana",
    "Tripura",
    "Uttar Pradesh",
    "Uttarakhand",
    "West Bengal",
];

const UNION_TERRITORIES: &[(&str, &[&str])] = &[
    (
        "Andaman and Nicobar Islands",
        &[
            "andaman and nicobar islands",
            "andaman & nicobar islands",
            "andaman and nicobar",
        ],
    ),
    ("Chandigarh", &["chandigarh"]),
    (
        "Dadra and Nagar Haveli and Daman and Diu",
        &[
            "dadra and nagar haveli and daman and diu",
            "dadra & nagar haveli and daman & diu",
            "dadra and nagar haveli",
            "daman and diu",
        ],
    ),
    (
        "Delhi",
        &[
            "national capital territory of delhi",
            "nct of delhi",
            "delhi",
        ],
    ),
    (
        "Jammu and Kashmir",
        &["jammu and kashmir", "jammu & kashmir"],
    ),
    ("Ladakh", &["ladakh"]),
    ("Lakshadweep", &["lakshadweep"]),
    ("Puducherry", &["puducherry", "pondicherry"]),
];

fn month_prefix_to_num(prefix: &str) -> u32 {
    match prefix {
        "JAN" => 1,
        "FEB" => 2,
        "MAR" => 3,
        "APR" => 4,
        "MAY" => 5,
        "JUN" => 6,
        "JUL" => 7,
        "AUG" => 8,
        "SEP" => 9,
        "OCT" => 10,
        "NOV" => 11,
        "DEC" => 12,
        _ => 0,
    }
}

fn scheme_display_name(sid: &str) -> String {
    match sid.to_lowercase().as_str() {
        "mgnrega" => "MGNREGA (Mahatma Gandhi NREGA)".to_string(),
        "pm_jay" => "Ayushman Bharat PM-JAY".to_string(),
        "pm_kisan" => "PM-KISAN".to_string(),
        "jal_jeevan_mission" => "Jal Jeevan Mission (JJM)".to_string(),
        "pmay" => "Pradhan Mantri Awas Yojana (PMAY)".to_string(),
        "pmay_g" => "PMAY-Gramin".to_string(),
        "pmay_u" => "PMAY-Urban".to_string(),
        "pmgsy" => "Pradhan Mantri Gram Sadak Yojana (PMGSY)".to_string(),
        "poshan" => "Saksham Anganwadi & POSHAN 2.0".to_string(),
        "samagra_shiksha" => "Samagra Shiksha Abhiyan".to_string(),
        _ => title_case(&sid.replace('_', " ")),
    }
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

fn neutralize_text(text: &str) -> String {
    sanitize_external_neutrality_text(text)
}

fn neutralize_value_bounded(val: &Value, depth: usize) -> Value {
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
        Value::String(s) => Value::String(neutralize_text(s)),
        Value::Array(arr) => {
            if depth >= MAX_NEUTRALIZE_VALUE_DEPTH {
                return Value::Null;
            }
            Value::Array(
                arr.iter()
                    .map(|item| neutralize_value_bounded(item, depth + 1))
                    .collect(),
            )
        }
        Value::Object(map) => {
            if depth >= MAX_NEUTRALIZE_VALUE_DEPTH {
                return Value::Null;
            }
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(neutralize_text(k), neutralize_value_bounded(v, depth + 1));
            }
            Value::Object(out)
        }
    }
}

fn neutralize_opt_value(val: Option<&Value>) -> Value {
    match val {
        None | Some(Value::Null) => Value::Null,
        Some(other) => neutralize_value_bounded(other, 0),
    }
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

fn to_float_opt(val: Option<&Value>) -> Option<f64> {
    let v = val?;
    match v {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => {
            let cleaned = s.trim().replace([',', '₹'], "").replace("INR", "");
            let cleaned = cleaned.trim();
            let low = cleaned.to_lowercase();
            if cleaned.is_empty()
                || matches!(low.as_str(), "--" | "-" | "na" | "n/a" | "null" | "none")
            {
                return None;
            }
            cleaned.parse::<f64>().ok().filter(|x| x.is_finite())
        }
    }
}

fn to_float(val: Option<&Value>, default: f64) -> f64 {
    to_float_opt(val).unwrap_or(default)
}

fn safe_int(val: Option<&Value>, default: i64) -> i64 {
    let f = to_float(val, default as f64);
    if !f.is_finite() || f < (i64::MIN as f64) || f > (i64::MAX as f64) {
        return default;
    }
    f.round() as i64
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
                    "na" | "n/a" | "null" | "none" | "unrecorded" | "unknown"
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

fn parse_date_opt(val: Option<&Value>) -> Option<NaiveDate> {
    let raw = val_to_clean_str(val);
    if raw.is_empty() {
        return None;
    }
    if let Some(ist_date) = parse_rfc3339_date_ist(&raw) {
        return Some(ist_date);
    }
    let head = raw.split('T').next().unwrap_or(&raw).trim();
    for fmt in [
        "%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d-%b-%Y", "%d %b %Y", "%d %B %Y",
    ] {
        if let Ok(dt) = NaiveDate::parse_from_str(head, fmt) {
            return Some(dt);
        }
    }
    None
}

fn get_inr_opt(rec: &Record, inr_key: &str, crore_key: &str) -> Option<f64> {
    if !val_to_clean_str(rec.get(inr_key)).is_empty() {
        return to_float_opt(rec.get(inr_key));
    }
    if !val_to_clean_str(rec.get(crore_key)).is_empty() {
        return to_float_opt(rec.get(crore_key))
            .map(|cr| cr * INR_CRORE)
            .filter(|v| v.is_finite());
    }
    None
}

fn get_inr(rec: &Record, inr_key: &str, crore_key: &str) -> f64 {
    get_inr_opt(rec, inr_key, crore_key).unwrap_or(0.0)
}

fn shift_fy_label(fy_raw: &str, delta_years: i32) -> String {
    if let Some(caps) = FY_SHIFT_RE.captures(fy_raw) {
        if let Some(start_m) = caps.get(1) {
            if let Ok(base_y) = start_m.as_str().parse::<i32>() {
                let start_y = base_y + delta_years;
                let end_2 = (start_y + 1).rem_euclid(100);
                return format!("FY {start_y}-{end_2:02}");
            }
        }
    }
    format!("{fy_raw} (offset {delta_years:+})")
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
    });
    let total_detected = leads.len();
    let default_clamped = default_cap.clamp(1, 50);
    let max_leads = ctx
        .get("max_leads")
        .and_then(|v| match v {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        })
        .filter(|&v| v > 0)
        .map(|v| v.clamp(1, 50) as usize)
        .unwrap_or(default_clamped);
    if leads.len() > max_leads {
        leads.truncate(max_leads);
    }
    (leads, total_detected)
}

fn has_unit_token(unit_str: &str, tokens: &[&str]) -> bool {
    let bytes = unit_str.as_bytes();
    for tok in tokens {
        let tlen = tok.len();
        if tlen == 0 || tlen > bytes.len() {
            continue;
        }
        let mut start = 0;
        while let Some(pos) = unit_str[start..].find(tok) {
            let abs_pos = start + pos;
            let prev_ok = abs_pos == 0 || !bytes[abs_pos - 1].is_ascii_lowercase();
            let after_idx = abs_pos + tlen;
            let next_ok = after_idx == bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
            if prev_ok && next_ok {
                return true;
            }
            start = abs_pos + 1;
        }
    }
    false
}

fn obds_unit_scale(unit_raw: &str) -> (Option<f64>, String) {
    let unit_str = unit_raw.trim().to_lowercase();
    if unit_str.is_empty() {
        return (None, "unrecorded".to_string());
    }
    if has_unit_token(&unit_str, &["billions", "billion", "bn"]) {
        return (Some(1_000_000_000.0), "billion".to_string());
    }
    if has_unit_token(&unit_str, &["crores", "crore", "crs", "cr"]) {
        return (Some(INR_CRORE), "crore".to_string());
    }
    if has_unit_token(&unit_str, &["millions", "million", "mn"]) {
        return (Some(1_000_000.0), "million".to_string());
    }
    if has_unit_token(&unit_str, &["lakhs", "lakh", "lacs", "lac"]) {
        return (Some(INR_LAKH), "lakh".to_string());
    }
    if has_unit_token(&unit_str, &["thousands", "thousand"]) {
        return (Some(1_000.0), "thousand".to_string());
    }
    if has_unit_token(&unit_str, &["rupees", "rupee", "inr", "rs"]) || unit_str.contains('₹') {
        return (Some(1.0), "inr".to_string());
    }
    (None, format!("unrecognized:{unit_str}"))
}

fn domain_tokens(text: &str) -> HashSet<String> {
    let lower = text.to_lowercase();
    WORD_LOWER_3_RE
        .find_iter(&lower)
        .map(|m| m.as_str())
        .filter(|w| !OBDS_DOMAIN_STOPWORDS.contains(w))
        .map(ToString::to_string)
        .collect()
}

fn rollup_monthly_treasury(records: &[Record]) -> (Vec<Record>, usize) {
    struct TreasuryEntry {
        demand_no: String,
        ministry_name: String,
        jurisdiction: String,
        fiscal_year: String,
        be_by_subhead: BTreeMap<String, f64>,
        be_unkeyed_by_month: BTreeMap<u32, f64>,
        re_by_subhead: BTreeMap<String, f64>,
        re_unkeyed_by_month: BTreeMap<u32, f64>,
        actual_inr: f64,
        q4_spend_inr: f64,
        march_spend_inr: f64,
        months_seen: HashSet<u32>,
        row_indices: Vec<i64>,
        source_url: String,
        overflowed: bool,
    }

    let mut groups: BTreeMap<(String, String, String, String), TreasuryEntry> = BTreeMap::new();
    let mut skipped_unevaluable: usize = 0;
    for (idx, rec) in records.iter().enumerate() {
        let month_raw = first_nonempty_str(rec, &["Month", "month"], "");
        let prefix: String = month_raw.chars().take(3).collect::<String>().to_uppercase();
        let m_num = month_prefix_to_num(&prefix);
        let year_val = to_float_opt(rec.get("Year"))
            .or_else(|| to_float_opt(rec.get("year")))
            .filter(|f| f.is_finite() && (1901.0..=2100.0).contains(&f.round()))
            .map(|f| f.round() as i64)
            .unwrap_or(0);
        let amt_opt = to_float_opt(rec.get("Amount")).or_else(|| to_float_opt(rec.get("amount")));
        if m_num == 0 || !(1901..=2100).contains(&year_val) {
            skipped_unevaluable += 1;
            continue;
        }
        let Some(amt) = amt_opt else {
            skipped_unevaluable += 1;
            continue;
        };

        let fy_start = if m_num >= 4 { year_val } else { year_val - 1 };
        let Some(fy_next) = fy_start.checked_add(1) else {
            skipped_unevaluable += 1;
            continue;
        };
        let fy_label = format!("FY {fy_start}-{:02}", fy_next.rem_euclid(100));

        let district = title_case(&first_nonempty_str(
            rec,
            &["District", "district"],
            "Statewide",
        ));
        let major_code = first_nonempty_str(rec, &["Major Head", "major_head"], "MH");
        let default_desc = format!("Major Head {major_code}");
        let major_desc = first_nonempty_str(
            rec,
            &["Major Head Description", "major_head_description"],
            &default_desc,
        );
        let subhead_key = first_nonempty_str(
            rec,
            &[
                "Sub Head",
                "sub_head",
                "Sub Head Code",
                "sub_head_code",
                "Minor Head",
                "minor_head",
                "Detailed Head",
                "detailed_head",
                "DDO",
                "ddo",
                "ddo_code",
                "DDO Code",
                "Scheme",
                "scheme",
                "Sub Major Head",
                "sub_major_head",
            ],
            "",
        );

        let key = (
            fy_label.clone(),
            district.clone(),
            major_code.clone(),
            major_desc.clone(),
        );
        let entry = groups.entry(key).or_insert_with(|| TreasuryEntry {
            demand_no: format!("MH-{major_code}"),
            ministry_name: format!("{district} — {major_desc}"),
            jurisdiction: norm_str(rec.get("jurisdiction"), "State:Andhra Pradesh"),
            fiscal_year: fy_label,
            be_by_subhead: BTreeMap::new(),
            be_unkeyed_by_month: BTreeMap::new(),
            re_by_subhead: BTreeMap::new(),
            re_unkeyed_by_month: BTreeMap::new(),
            actual_inr: 0.0,
            q4_spend_inr: 0.0,
            march_spend_inr: 0.0,
            months_seen: HashSet::new(),
            row_indices: Vec::new(),
            source_url: safe_citation_url(rec.get("source_url"), "https://treasury.ap.gov.in"),
            overflowed: false,
        });

        let next_act = entry.actual_inr + amt;
        if !next_act.is_finite() {
            entry.overflowed = true;
        } else {
            entry.actual_inr = next_act;
        }
        entry.months_seen.insert(m_num);
        let row_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
        entry
            .row_indices
            .push(if row_i > 0 { row_i } else { (idx + 1) as i64 });

        if let Some(be_opt) = get_inr_opt(rec, "be_inr", "be_crore").filter(|&v| v > 0.0) {
            if !subhead_key.is_empty() {
                entry
                    .be_by_subhead
                    .entry(subhead_key.clone())
                    .and_modify(|prev| *prev = prev.max(be_opt))
                    .or_insert(be_opt);
            } else {
                let slot = entry.be_unkeyed_by_month.entry(m_num).or_insert(0.0);
                let next = *slot + be_opt;
                if next.is_finite() {
                    *slot = next;
                } else {
                    entry.overflowed = true;
                }
            }
        }
        if let Some(re_opt) = get_inr_opt(rec, "re_inr", "re_crore").filter(|&v| v > 0.0) {
            if !subhead_key.is_empty() {
                entry
                    .re_by_subhead
                    .entry(subhead_key)
                    .and_modify(|prev| *prev = prev.max(re_opt))
                    .or_insert(re_opt);
            } else {
                let slot = entry.re_unkeyed_by_month.entry(m_num).or_insert(0.0);
                let next = *slot + re_opt;
                if next.is_finite() {
                    *slot = next;
                } else {
                    entry.overflowed = true;
                }
            }
        }
        if matches!(m_num, 1..=3) {
            let next_q4 = entry.q4_spend_inr + amt;
            if next_q4.is_finite() {
                entry.q4_spend_inr = next_q4;
            } else {
                entry.overflowed = true;
            }
        }
        if m_num == 3 {
            let next_mar = entry.march_spend_inr + amt;
            if next_mar.is_finite() {
                entry.march_spend_inr = next_mar;
            } else {
                entry.overflowed = true;
            }
        }
    }

    let combine_budget =
        |by_subhead: &BTreeMap<String, f64>, unkeyed: &BTreeMap<u32, f64>| -> Option<f64> {
            let mut sum = 0.0_f64;
            let mut any = false;
            for &v in by_subhead.values() {
                if !v.is_finite() || !(sum + v).is_finite() {
                    return None;
                }
                sum += v;
                any = true;
            }
            if let Some(unkeyed_max) = unkeyed.values().copied().reduce(f64::max) {
                if !unkeyed_max.is_finite() || !(sum + unkeyed_max).is_finite() {
                    return None;
                }
                sum += unkeyed_max;
                any = true;
            }
            any.then_some(sum)
        };

    let mut rolled: Vec<Record> = Vec::new();
    for entry in groups.into_values() {
        let be_total = combine_budget(&entry.be_by_subhead, &entry.be_unkeyed_by_month);
        let re_total = combine_budget(&entry.re_by_subhead, &entry.re_unkeyed_by_month);
        let budget_overflow = (!entry.be_by_subhead.is_empty()
            || !entry.be_unkeyed_by_month.is_empty())
            && be_total.is_none()
            || (!entry.re_by_subhead.is_empty() || !entry.re_unkeyed_by_month.is_empty())
                && re_total.is_none();
        if entry.overflowed
            || budget_overflow
            || entry.months_seen.is_empty()
            || (entry.actual_inr <= 0.0 && be_total.is_none() && re_total.is_none())
        {
            skipped_unevaluable += 1;
            continue;
        }
        let quarters_seen: HashSet<u8> = entry
            .months_seen
            .iter()
            .map(|&m| match m {
                4..=6 => 1,
                7..=9 => 2,
                10..=12 => 3,
                _ => 4,
            })
            .collect();
        let mut m = Record::new();
        m.insert("demand_no".into(), json!(entry.demand_no));
        m.insert("ministry_name".into(), json!(entry.ministry_name));
        m.insert("jurisdiction".into(), json!(entry.jurisdiction));
        m.insert("fiscal_year".into(), json!(entry.fiscal_year));
        m.insert("be_inr".into(), json!(be_total));
        m.insert("re_inr".into(), json!(re_total));
        m.insert("actual_inr".into(), json!(entry.actual_inr));
        m.insert("q4_spend_inr".into(), json!(entry.q4_spend_inr));
        m.insert("march_spend_inr".into(), json!(entry.march_spend_inr));
        m.insert("months_covered".into(), json!(entry.months_seen.len()));
        m.insert("quarters_covered".into(), json!(quarters_seen.len()));
        m.insert(
            "full_year_coverage".into(),
            json!(entry.months_seen.len() == 12),
        );
        m.insert("is_monthly_rollup".into(), json!(true));
        m.insert("row_indices".into(), json!(entry.row_indices));
        m.insert("source_url".into(), json!(entry.source_url));
        rolled.push(m);
    }
    (rolled, skipped_unevaluable)
}

fn rollup_obds_demands(records: &[Record]) -> (Vec<Record>, usize) {
    let mut agencies_per_demand: HashMap<(String, String, String), HashSet<String>> =
        HashMap::new();
    for rec in records {
        let demand_no = norm_str(rec.get("demand_grant_no_en"), "");
        if demand_no.is_empty() {
            continue;
        }
        let state = norm_str(rec.get("state_ut_name_eng"), "Assam");
        let fy = norm_str(rec.get("budget_financial_year"), "");
        let agency = first_nonempty_str(
            rec,
            &[
                "dept_name_en",
                "department_name_en",
                "department_en",
                "ministry_dept_en",
                "agency_name_en",
                "hod_name_en",
            ],
            "",
        );
        if !agency.is_empty() {
            agencies_per_demand
                .entry((state, fy, demand_no))
                .or_default()
                .insert(agency.to_lowercase());
        }
    }

    struct ObdsEntry {
        demand_no: String,
        ministry_name: String,
        jurisdiction: String,
        fiscal_year: String,
        budget_book_fy: String,
        prior_audited_fy: String,
        obds_unit: String,
        obds_agency: String,
        obds_major_head: String,
        obds_demand_mixed_agencies_quarantined: bool,
        be_inr: Option<f64>,
        re_inr: Option<f64>,
        actual_inr: Option<f64>,
        prior_audited_actuals_inr: f64,
        has_same_year_actual: bool,
        row_indices: Vec<i64>,
        source_url: String,
        overflowed: bool,
    }

    let mut groups: BTreeMap<(String, String, String, String, String, String), ObdsEntry> =
        BTreeMap::new();
    let mut unevaluable_rows: usize = 0;

    for (idx, rec) in records.iter().enumerate() {
        let demand_no = norm_str(rec.get("demand_grant_no_en"), "");
        if demand_no.is_empty() {
            unevaluable_rows += 1;
            continue;
        }
        let default_desc = format!("Demand {demand_no}");
        let demand_desc = norm_str(rec.get("demand_grant_desc_en"), &default_desc);
        let state = norm_str(rec.get("state_ut_name_eng"), "Assam");
        let book_fy = norm_str(rec.get("budget_financial_year"), "");
        if book_fy.is_empty() {
            unevaluable_rows += 1;
            continue;
        }

        let (scale_opt, unit_label) = obds_unit_scale(&norm_str(rec.get("budget_amount_unit"), ""));
        let Some(scale) = scale_opt else {
            unevaluable_rows += 1;
            continue;
        };

        let agency = first_nonempty_str(
            rec,
            &[
                "dept_name_en",
                "department_name_en",
                "department_en",
                "ministry_dept_en",
                "agency_name_en",
                "hod_name_en",
            ],
            "",
        );
        let major_head_code = first_nonempty_str(
            rec,
            &["major_head_code", "major_head_code_en", "major_head"],
            "",
        );
        let major_head_desc = first_nonempty_str(
            rec,
            &[
                "major_head_desc_en",
                "major_head_en",
                "major_head_description",
            ],
            "",
        );
        if agency.is_empty() || (major_head_code.is_empty() && major_head_desc.is_empty()) {
            unevaluable_rows += 1;
            continue;
        }

        let d_toks = domain_tokens(&demand_desc);
        let a_toks = domain_tokens(&agency);
        let h_toks = domain_tokens(&major_head_desc);
        if !d_toks.is_empty()
            && !a_toks.is_empty()
            && d_toks.is_disjoint(&a_toks)
            && d_toks.is_disjoint(&h_toks)
        {
            unevaluable_rows += 1;
            continue;
        }

        let prev_fy_label = shift_fy_label(&book_fy, -1);
        let prior_audited_fy_label = shift_fy_label(&book_fy, -2);
        let head_key = if !major_head_code.is_empty() {
            major_head_code.clone()
        } else {
            major_head_desc.clone()
        };

        let key = (
            state.clone(),
            prev_fy_label.clone(),
            demand_no.clone(),
            agency.clone(),
            head_key.clone(),
            unit_label.clone(),
        );
        let mixed_agencies = agencies_per_demand
            .get(&(state.clone(), book_fy.clone(), demand_no.clone()))
            .map(|s| s.len() > 1)
            .unwrap_or(false);

        let entry = groups.entry(key).or_insert_with(|| {
            let head_display = if !major_head_code.is_empty() && !major_head_desc.is_empty() {
                format!("MH {major_head_code} ({major_head_desc})")
            } else if !major_head_code.is_empty() {
                format!("MH {major_head_code}")
            } else {
                major_head_desc.clone()
            };
            let budget_book_fy = if book_fy.to_uppercase().starts_with("FY") {
                book_fy.clone()
            } else {
                format!("FY {book_fy}")
            };
            ObdsEntry {
                demand_no: format!("Demand-{demand_no}/{head_key}"),
                ministry_name: format!(
                    "{agency} — {demand_desc} (Demand {demand_no}, {head_display})"
                ),
                jurisdiction: format!("State:{state}"),
                fiscal_year: prev_fy_label,
                budget_book_fy,
                prior_audited_fy: prior_audited_fy_label,
                obds_unit: unit_label,
                obds_agency: agency,
                obds_major_head: head_display,
                obds_demand_mixed_agencies_quarantined: mixed_agencies,
                be_inr: None,
                re_inr: None,
                actual_inr: None,
                prior_audited_actuals_inr: 0.0,
                has_same_year_actual: false,
                row_indices: Vec::new(),
                source_url: safe_citation_url(
                    rec.get("source_url"),
                    "https://finance.assam.gov.in",
                ),
                overflowed: false,
            }
        });

        let be_prev = to_float_opt(rec.get("budget_estimates_previous_financial_year"));
        let re_prev = to_float_opt(rec.get("revised_estimates_previous_financial_year"));
        let act_last_audited = to_float_opt(rec.get("actuals_last_audited_year"));
        let same_year_act = to_float_opt(rec.get("actuals_previous_financial_year"))
            .or_else(|| to_float_opt(rec.get("actuals_same_fy")));

        if let Some(v) = be_prev {
            let scaled = v * scale;
            let next = entry.be_inr.unwrap_or(0.0) + scaled;
            if scaled.is_finite() && next.is_finite() {
                entry.be_inr = Some(next);
            } else {
                entry.overflowed = true;
            }
        }
        if let Some(v) = re_prev {
            let scaled = v * scale;
            let next = entry.re_inr.unwrap_or(0.0) + scaled;
            if scaled.is_finite() && next.is_finite() {
                entry.re_inr = Some(next);
            } else {
                entry.overflowed = true;
            }
        }
        if let Some(v) = act_last_audited {
            let scaled = v * scale;
            let next = entry.prior_audited_actuals_inr + scaled;
            if scaled.is_finite() && next.is_finite() {
                entry.prior_audited_actuals_inr = next;
            } else {
                entry.overflowed = true;
            }
        }
        if let Some(v) = same_year_act {
            let scaled = v * scale;
            let next = entry.actual_inr.unwrap_or(0.0) + scaled;
            if scaled.is_finite() && next.is_finite() {
                entry.actual_inr = Some(next);
                entry.has_same_year_actual = true;
            } else {
                entry.overflowed = true;
            }
        }
        let row_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
        entry
            .row_indices
            .push(if row_i > 0 { row_i } else { (idx + 1) as i64 });
    }

    let mut out = Vec::new();
    for e in groups.into_values() {
        if e.overflowed {
            unevaluable_rows += 1;
            continue;
        }
        let mut m = Record::new();
        m.insert("demand_no".into(), json!(e.demand_no));
        m.insert("ministry_name".into(), json!(e.ministry_name));
        m.insert("jurisdiction".into(), json!(e.jurisdiction));
        m.insert("fiscal_year".into(), json!(e.fiscal_year));
        m.insert("budget_book_fy".into(), json!(e.budget_book_fy));
        m.insert("prior_audited_fy".into(), json!(e.prior_audited_fy));
        m.insert("obds_unit".into(), json!(e.obds_unit));
        m.insert("obds_agency".into(), json!(e.obds_agency));
        m.insert("obds_major_head".into(), json!(e.obds_major_head));
        m.insert(
            "obds_demand_mixed_agencies_quarantined".into(),
            json!(e.obds_demand_mixed_agencies_quarantined),
        );
        m.insert("be_inr".into(), json!(e.be_inr));
        m.insert("re_inr".into(), json!(e.re_inr));
        m.insert("actual_inr".into(), json!(e.actual_inr));
        m.insert(
            "prior_audited_actuals_inr".into(),
            json!(e.prior_audited_actuals_inr),
        );
        m.insert("has_same_year_actual".into(), json!(e.has_same_year_actual));
        m.insert("row_indices".into(), json!(e.row_indices));
        m.insert("source_url".into(), json!(e.source_url));
        out.push(m);
    }
    (out, unevaluable_rows)
}

fn normalize_policystack_schemes(records: &[Record]) -> Vec<Record> {
    records
        .iter()
        .enumerate()
        .map(|(idx, rec)| {
            let fallback_sid = format!("scheme_{}", idx + 1);
            let sid = norm_str(rec.get("scheme_id"), &fallback_sid);
            let display = scheme_display_name(&sid);
            let fy = norm_str(rec.get("fiscal_year"), "2023-24");
            let fy_label = if fy.to_uppercase().starts_with("FY") {
                fy.clone()
            } else {
                format!("FY {fy}")
            };
            let row_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
            let mut m = Record::new();
            m.insert(
                "demand_no".into(),
                json!(format!("SCHEME-{}-{fy}", sid.to_uppercase())),
            );
            m.insert("ministry_name".into(), json!(display));
            m.insert("jurisdiction".into(), json!("Union of India"));
            m.insert("fiscal_year".into(), json!(fy_label));
            m.insert(
                "be_crore".into(),
                json!(to_float_opt(rec.get("budget_allocated_cr"))),
            );
            m.insert(
                "re_crore".into(),
                json!(to_float_opt(rec.get("budget_revised_cr"))),
            );
            m.insert(
                "actual_crore".into(),
                json!(to_float_opt(rec.get("budget_spent_cr"))),
            );
            m.insert(
                "row_indices".into(),
                json!(vec![if row_i > 0 { row_i } else { (idx + 1) as i64 }]),
            );
            m.insert(
                "source_url".into(),
                json!(safe_citation_url(
                    rec.get("source_url"),
                    "https://indiabudget.gov.in"
                )),
            );
            m
        })
        .collect()
}

fn eval_cga_monthly_accounts(
    records: &[Record],
    ctx: &Context,
) -> Result<EngineOutput, EngineError> {
    let q4_ceiling_pct = positive_finite_ctx(ctx, "q4_ceiling_pct", 33.0, Some(100.0));
    let variance_ceiling_pct = positive_finite_ctx(ctx, "variance_ceiling_pct", 25.0, None);

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_count: usize = 0;
    let mut unevaluable_count: usize = 0;
    let mut total_audited = 0.0_f64;

    for (idx, rec) in records.iter().enumerate() {
        let fallback_ent = format!("Account-{}", idx + 1);
        let entity = neutralize_text(&first_nonempty_str(
            rec,
            &["ministry_name", "entity_name"],
            &fallback_ent,
        ));
        let fallback_d = format!("CGA-{}", idx + 1);
        let demand_no = neutralize_text(&norm_str(rec.get("demand_no"), &fallback_d));
        let fy = norm_str(rec.get("fiscal_year"), "FY 2024-25");
        let safe_fy = neutralize_text(&fy);
        let period = neutralize_text(&norm_str(rec.get("report_period"), "Mid-Year"));
        let months_elapsed_opt: Option<i64> = to_float_opt(rec.get("months_elapsed_fy"))
            .map(|f| f.round() as i64)
            .filter(|&m| (1..=12).contains(&m));
        let be_inr = get_inr(rec, "be_inr", "be_crore");
        let actual_opt = get_inr_opt(rec, "actual_inr", "actual_crore");

        if be_inr <= 0.0 {
            add_audited_finite(&mut total_audited, actual_opt.unwrap_or(0.0).abs());
            unevaluable_count += 1;
            continue;
        }

        let explicit_actual_pct = to_float_opt(rec.get("actual_to_be_pct"));
        let actual_pct = if let Some(ep) = explicit_actual_pct {
            ep
        } else if let Some(act) = actual_opt {
            (act / be_inr) * 100.0
        } else {
            add_audited_finite(&mut total_audited, be_inr.abs());
            unevaluable_count += 1;
            continue;
        };
        if !actual_pct.is_finite() {
            add_audited_finite(&mut total_audited, be_inr.abs());
            unevaluable_count += 1;
            continue;
        }

        let effective_actual_inr = actual_opt.unwrap_or_else(|| be_inr * (actual_pct / 100.0));
        if !effective_actual_inr.is_finite() {
            add_audited_finite(&mut total_audited, be_inr.abs());
            unevaluable_count += 1;
            continue;
        }
        add_audited_finite(
            &mut total_audited,
            be_inr.abs().max(effective_actual_inr.abs()),
        );

        let pro_rata_pct: Option<f64> = months_elapsed_opt.map(|m| (m as f64 / 12.0) * 100.0);
        let implied_remaining_pct = (100.0 - actual_pct).max(0.0);
        let pacing_gap_pp: Option<f64> = pro_rata_pct.map(|pr| actual_pct - pr);

        let lower_ent = entity.to_lowercase();
        let is_receipt_or_financing = ["receipt", "recovery", "borrowing", "market loan"]
            .iter()
            .any(|kw| lower_ent.contains(kw));
        let is_expenditure = !is_receipt_or_financing
            && [
                "expenditure",
                "subsidy",
                "subsidies",
                "capital outlay",
                "grants",
                "loans and advances",
            ]
            .iter()
            .any(|kw| lower_ent.contains(kw));

        let q4_backlog_flag = months_elapsed_opt == Some(9)
            && is_expenditure
            && implied_remaining_pct > q4_ceiling_pct
            && be_inr >= 5000.0 * INR_CRORE;
        let be_exceeded_flag = actual_pct > 100.0 && effective_actual_inr > be_inr;
        let pro_rata_divergence_flag = pacing_gap_pp
            .is_some_and(|gap| gap.abs() > variance_ceiling_pct)
            && be_inr >= 5000.0 * INR_CRORE;

        if !(q4_backlog_flag || be_exceeded_flag || pro_rata_divergence_flag) {
            if months_elapsed_opt.is_none() {
                unevaluable_count += 1;
            } else {
                cleared_count += 1;
            }
            continue;
        }

        let mut rules_hit: Vec<String> = Vec::new();
        if q4_backlog_flag {
            rules_hit.push(format!(
                "implied_Q4_remaining={implied_remaining_pct:.1}% > {q4_ceiling_pct:.0}% GFR Rule 62(3) ceiling (actual={actual_pct:.1}% by {period})"
            ));
        }
        if be_exceeded_flag {
            rules_hit.push(format!(
                "mid_year_BE_exceeded={actual_pct:.1}% (>100% by {period})"
            ));
        }
        if pro_rata_divergence_flag {
            if let (Some(gap), Some(pr)) = (pacing_gap_pp, pro_rata_pct) {
                rules_hit.push(format!(
                    "pro_rata_pacing_gap={gap:+.1}pp (actual={actual_pct:.1}% vs {pr:.1}% linear pace)"
                ));
            }
        }

        let remaining_inr = (be_inr - effective_actual_inr).max(0.0);
        let excess_over_be = (effective_actual_inr - be_inr).max(0.0);
        let pro_rata_inr = pro_rata_pct.map(|pr| be_inr * (pr / 100.0)).unwrap_or(0.0);
        let exposure_inr = (if q4_backlog_flag { remaining_inr } else { 0.0 })
            .max(if be_exceeded_flag {
                excess_over_be
            } else {
                0.0
            })
            .max(if pro_rata_divergence_flag {
                (effective_actual_inr - pro_rata_inr).abs()
            } else {
                0.0
            });
        if !exposure_inr.is_finite() {
            unevaluable_count += 1;
            continue;
        }

        let severity = if exposure_inr >= 50_000.0 * INR_CRORE {
            Severity::Critical
        } else if exposure_inr >= 5_000.0 * INR_CRORE {
            Severity::High
        } else {
            Severity::Medium
        };

        let pro_rata_summary_clause = match pro_rata_pct {
            Some(pr) => format!(" vs {pr:.1}% pro-rata benchmark"),
            None => " (months_elapsed_fy unrecorded)".to_string(),
        };
        let summary = format!(
            "CGA Union Monthly Accounts pacing signal for '{entity}' ({safe_fy}, up to {period}): actual utilization stands at INR {} Cr ({actual_pct:.1}% of BE INR {} Cr{pro_rata_summary_clause}; remaining implied Q4 balance {implied_remaining_pct:.1}%). Indicators: {}.",
            format_commas_2(effective_actual_inr / INR_CRORE),
            format_commas_2(be_inr / INR_CRORE),
            rules_hit.join("; ")
        );

        let row_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
        let row_id = if row_i > 0 { row_i } else { (idx + 1) as i64 };
        let mut cit_extra = Map::new();
        cit_extra.insert("record_id".into(), json!(demand_no));
        cit_extra.insert("row_id".into(), json!(row_id));

        let mut metrics = Map::new();
        metrics.insert("demand_no".into(), json!(demand_no));
        metrics.insert("be_inr".into(), json!(round_dp(be_inr, 2)));
        metrics.insert(
            "actual_inr".into(),
            json!(round_dp(effective_actual_inr, 2)),
        );
        metrics.insert("actual_to_be_pct".into(), json!(round_dp(actual_pct, 2)));
        metrics.insert(
            "pro_rata_pct".into(),
            pro_rata_pct
                .map(|pr| json!(round_dp(pr, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert(
            "implied_remaining_pct".into(),
            json!(round_dp(implied_remaining_pct, 2)),
        );
        metrics.insert("months_elapsed_fy".into(), json!(months_elapsed_opt));
        metrics.insert(
            "coppy_pct".into(),
            neutralize_opt_value(rec.get("coppy_pct")),
        );
        metrics.insert(
            "amount_type".into(),
            json!("budget_provisional_actuals_vs_be"),
        );

        leads.push(AuditLead {
            title: format!(
                "CGA Monthly Pacing Lead: {entity} ({actual_pct:.1}% of BE by {period}) — Union of India"
            ),
            summary,
            methodology_code: "M5".to_string(),
            entity_name: entity.clone(),
            jurisdiction: "Union of India".to_string(),
            fiscal_year: safe_fy.clone(),
            fiscal_year_start: Some(safe_fy.clone()),
            fiscal_year_end: Some(safe_fy),
            source_locator: Some(format!("row={row_id}")),
            amount_type: Some("budget_provisional_actuals_vs_be".to_string()),
            monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure_inr, 2)),
            severity,
            anomaly_metrics: metrics,
            rule_triggered: format!(
                "CGA Monthly Accounts Pacing & GFR 2017 Rule 62(3) ({})",
                rules_hit.join("; ")
            ),
            citations: vec![Citation {
                source_url: Some(safe_citation_url(rec.get("source_url"), "https://cga.nic.in")),
                excerpt: Some(format!(
                    "CGA {entity} ({period}): BE=INR {} Cr, Actual=INR {} Cr ({actual_pct:.1}%)",
                    format_commas_2(be_inr / INR_CRORE),
                    format_commas_2(effective_actual_inr / INR_CRORE)
                )),
                extra: cit_extra,
                ..Default::default()
            }],
            benign_explanations: vec![
                "Capital expenditure and infrastructure milestone disbursements frequently accelerate in Q4 following monsoon completion and tender execution cycles.".to_string(),
                "Mid-year pacing variances in financing, receipts, or subsidies may reflect statutory advance tax schedules, RBI dividend timing, or supplementary grants.".to_string(),
                "Provisional CGA monthly accounts undergo subsequent reconciliation and year-end book adjustments prior to final Union Finance Accounts certification by CAG.".to_string(),
            ],
            suggested_authority: "Controller General of Accounts (Ministry of Finance)".to_string(),
            ..Default::default()
        });
    }

    let (top_leads, total_detected) = cap_leads_deterministically(leads, ctx, 5);
    let omitted_leads = total_detected.saturating_sub(top_leads.len());
    let lead_note = if total_detected > top_leads.len() {
        format!(
            "top {} of {} pacing lead(s)",
            top_leads.len(),
            total_detected
        )
    } else {
        format!("{} pacing lead(s)", top_leads.len())
    };
    let audited_out = clamp_nonneg_finite(round_dp(total_audited, 2));
    let summary_text = format!(
        "M5 scanned {} CGA monthly account rows (INR {} Cr audited): {lead_note}, {cleared_count} cleared row(s).",
        records.len(),
        format_commas_2(audited_out / INR_CRORE)
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert(
        "amount_type".into(),
        json!("budget_provisional_actuals_vs_be"),
    );

    Ok(EngineOutput {
        leads: top_leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: audited_out,
        omitted_leads,
        amount_type: "budget_provisional_actuals_vs_be".to_string(),
        engine_meta,
    })
}

fn is_treasury_schema_row(rec: &Record) -> bool {
    (rec.contains_key("Month") || rec.contains_key("month"))
        && (rec.contains_key("Amount") || rec.contains_key("amount"))
        && (rec.contains_key("District")
            || rec.contains_key("district")
            || rec.contains_key("Major Head Description")
            || rec.contains_key("major_head_description"))
}

fn is_obds_schema_row(rec: &Record) -> bool {
    rec.contains_key("demand_grant_no_en")
        && rec.contains_key("budget_estimates_previous_financial_year")
}

fn is_policystack_schema_row(rec: &Record) -> bool {
    rec.contains_key("scheme_id") && rec.contains_key("budget_allocated_cr")
}

/// M5: March Rush (Q4 > 33% or March > 15% per GFR Rule 62(3)) & >25% same-year BE/RE vs Actuals variance.
pub fn run_m5(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) = digest_gate_failure_engine_output("M5", records, ctx, "budget_expenditure")
    {
        return Ok(fail);
    }

    if records.is_empty() {
        let mut engine_meta = Map::new();
        engine_meta.insert(
            "summary".into(),
            json!("M5 scanned 0 budget/expenditure accounts: 0 lead(s), 0 cleared record(s)."),
        );
        engine_meta.insert("unevaluable_count".into(), json!(0));
        engine_meta.insert("omitted_leads".into(), json!(0));
        engine_meta.insert("amount_type".into(), json!("budget_expenditure"));
        return Ok(EngineOutput {
            leads: Vec::new(),
            cleared_count: 0,
            unevaluable_count: 0,
            monetary_audited_inr: 0.0,
            omitted_leads: 0,
            amount_type: "budget_expenditure".to_string(),
            engine_meta,
        });
    }

    if records
        .iter()
        .any(|r| r.get("record_type").and_then(Value::as_str) == Some("cga_monthly_account"))
    {
        return eval_cga_monthly_accounts(records, ctx);
    }

    let mut unevaluable_count: usize = 0;
    let has_treasury_schema = records.iter().any(is_treasury_schema_row);
    let rolled_owned: Option<Vec<Record>> = if has_treasury_schema {
        let (rows, treas_uneval) = rollup_monthly_treasury(records);
        unevaluable_count += treas_uneval;
        Some(rows)
    } else if records.iter().any(is_obds_schema_row) {
        let (rows, obds_uneval) = rollup_obds_demands(records);
        unevaluable_count += obds_uneval;
        Some(rows)
    } else if records.iter().any(is_policystack_schema_row) {
        Some(normalize_policystack_schemes(records))
    } else {
        None
    };

    let working_records: &[Record] = rolled_owned.as_deref().unwrap_or(records);

    let q4_ceiling_pct = positive_finite_ctx(ctx, "q4_ceiling_pct", 33.0, Some(100.0));
    let march_ceiling_pct = positive_finite_ctx(ctx, "march_ceiling_pct", 15.0, Some(100.0));
    let variance_ceiling_pct = positive_finite_ctx(ctx, "variance_ceiling_pct", 25.0, None);
    let pac_note_threshold_inr =
        positive_finite_ctx(ctx, "pac_note_threshold_inr", 100.0 * INR_CRORE, None);

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_count: usize = 0;
    let mut total_audited = 0.0_f64;

    for (idx, rec) in working_records.iter().enumerate() {
        let fallback_dept = format!("Department #{}", idx + 1);
        let entity = neutralize_text(&first_nonempty_str(
            rec,
            &["ministry_name", "entity_name", "department"],
            &fallback_dept,
        ));
        let jurisdiction = norm_str(rec.get("jurisdiction"), "Union of India");
        let safe_jurisdiction = neutralize_text(&jurisdiction);
        let fiscal_year = norm_str(rec.get("fiscal_year"), "Unspecified");
        let safe_fiscal_year = neutralize_text(&fiscal_year);
        let fallback_grant = format!("Grant-{}", idx + 1);
        let demand_no = neutralize_text(&first_nonempty_str(
            rec,
            &["demand_no", "grant_no"],
            &fallback_grant,
        ));

        let be_inr = get_inr_opt(rec, "be_inr", "be_crore");
        let re_inr = get_inr_opt(rec, "re_inr", "re_crore");
        let actual_inr = get_inr_opt(rec, "actual_inr", "actual_crore");

        let has_be = be_inr.is_some_and(|v| v > 0.0);
        let has_re = re_inr.is_some_and(|v| v >= 0.0);
        let has_actual = actual_inr.is_some();
        let has_re_pos = re_inr.is_some_and(|v| v > 0.0);
        let has_actual_pos = actual_inr.is_some_and(|v| v > 0.0);

        let mut q4_inr_opt = get_inr_opt(rec, "q4_spend_inr", "q4_spend_crore");
        if q4_inr_opt.is_none() {
            let jfm: [Option<f64>; 3] = [
                to_float_opt(rec.get("jan_inr")),
                to_float_opt(rec.get("feb_inr")),
                to_float_opt(rec.get("mar_inr")),
            ];
            if let [Some(jan), Some(feb), Some(mar)] = jfm {
                let sum = jan + feb + mar;
                if sum.is_finite() {
                    q4_inr_opt = Some(sum);
                }
            }
        }
        let mut march_inr_opt = get_inr_opt(rec, "march_spend_inr", "march_spend_crore");
        if march_inr_opt.is_none() {
            march_inr_opt = to_float_opt(rec.get("mar_inr"));
        }
        let mut q4_inr = q4_inr_opt.unwrap_or(0.0);
        let mut march_inr = march_inr_opt.unwrap_or(0.0);

        let annual_denom_opt = get_inr_opt(rec, "annual_budget_inr", "annual_budget_crore")
            .filter(|&v| v > 0.0)
            .or_else(|| {
                get_inr_opt(rec, "annual_actual_inr", "annual_actual_crore").filter(|&v| v > 0.0)
            })
            .or_else(|| {
                get_inr_opt(rec, "annual_total_inr", "annual_total_crore").filter(|&v| v > 0.0)
            });
        let has_annual_denom = annual_denom_opt.is_some();

        let months_covered_opt = to_float_opt(rec.get("months_covered"));
        let quarters_covered_opt = to_float_opt(rec.get("quarters_covered"));
        let months_elapsed_opt = to_float_opt(first_non_blank_value(
            rec,
            &["months_elapsed", "months_elapsed_fy"],
        ));
        let full_year_flag = to_bool_opt(first_non_blank_value(
            rec,
            &["full_year_coverage", "is_full_year"],
        ));
        let has_all_four_quarters_cols = (1..=4).all(|q| {
            let k1 = format!("q{q}_spend_inr");
            let k2 = format!("q{q}_spend_crore");
            get_inr_opt(rec, &k1, &k2).is_some()
        });

        let actual_has_full_year = if full_year_flag == Some(false) {
            false
        } else if let Some(mc) = months_covered_opt {
            mc >= 12.0
        } else if let Some(qc) = quarters_covered_opt {
            qc >= 4.0
        } else if let Some(me) = months_elapsed_opt {
            me >= 12.0
        } else {
            full_year_flag == Some(true) || has_all_four_quarters_cols
        };
        let actual_is_partial_year = full_year_flag == Some(false)
            || months_covered_opt.is_some_and(|mc| mc < 12.0)
            || quarters_covered_opt.is_some_and(|qc| qc < 4.0)
            || months_elapsed_opt.is_some_and(|me| me < 12.0);

        let (alloc_inr, allocation_basis) = if let (true, Some(re)) = (has_re_pos, re_inr) {
            (re, "revised_estimate")
        } else if let (true, Some(be)) = (has_be, be_inr) {
            (be, "budget_estimate")
        } else if let (true, Some(ad)) = (has_annual_denom, annual_denom_opt) {
            (ad, "recorded_annual_denominator")
        } else if let (true, true, Some(act)) = (has_actual_pos, actual_has_full_year, actual_inr) {
            (act, "observed_annual_actuals_estimates_unrecorded")
        } else {
            unevaluable_count += 1;
            continue;
        };

        let explicit_q4_pct = to_float_opt(rec.get("q4_pct"));
        let explicit_march_pct = to_float_opt(rec.get("march_pct"));

        let q4_pct: Option<f64> = if let Some(ep) = explicit_q4_pct {
            if q4_inr_opt.is_none() && ep > 0.0 {
                let derived = alloc_inr * (ep / 100.0);
                if derived.is_finite() {
                    q4_inr = derived;
                    Some(ep)
                } else {
                    None
                }
            } else {
                Some(ep)
            }
        } else {
            q4_inr_opt.and_then(|_| {
                let pct = (q4_inr / alloc_inr) * 100.0;
                pct.is_finite().then_some(pct)
            })
        };

        let march_pct: Option<f64> = if let Some(ep) = explicit_march_pct {
            if march_inr_opt.is_none() && ep > 0.0 {
                let derived = alloc_inr * (ep / 100.0);
                if derived.is_finite() {
                    march_inr = derived;
                    Some(ep)
                } else {
                    None
                }
            } else {
                Some(ep)
            }
        } else {
            march_inr_opt.and_then(|_| {
                let pct = (march_inr / alloc_inr) * 100.0;
                pct.is_finite().then_some(pct)
            })
        };

        // Never compare partial-year actuals against full-year BE/RE as a shortfall;
        // only an already-realized overrun (actual > annual BE/RE) is evaluable mid-year.
        let be_var_pct: Option<f64> = match (has_be, has_actual, be_inr, actual_inr) {
            (true, true, Some(be), Some(act)) if !actual_is_partial_year || act > be => {
                let pct = ((act - be) / be) * 100.0;
                pct.is_finite().then_some(pct)
            }
            _ => None,
        };
        let re_var_pct: Option<f64> = match (has_re_pos, has_actual, re_inr, actual_inr) {
            (true, true, Some(re), Some(act)) if !actual_is_partial_year || act > re => {
                let pct = ((act - re) / re) * 100.0;
                pct.is_finite().then_some(pct)
            }
            _ => None,
        };
        let be_re_shift_pct: Option<f64> = match (has_be, has_re, be_inr, re_inr) {
            (true, true, Some(be), Some(re)) => {
                let pct = ((re - be) / be) * 100.0;
                pct.is_finite().then_some(pct)
            }
            _ => None,
        };

        let mof_waiver = to_bool_opt(rec.get("mof_waiver_recorded"));
        let pac_note_tabled = to_bool_opt(rec.get("pac_explanatory_note_tabled"));

        let q4_breach = mof_waiver != Some(true) && q4_pct.is_some_and(|p| p > q4_ceiling_pct);
        let march_breach =
            mof_waiver != Some(true) && march_pct.is_some_and(|p| p > march_ceiling_pct);
        let be_var_breach = be_var_pct.is_some_and(|v| v.abs() > variance_ceiling_pct);
        let re_var_breach = re_var_pct.is_some_and(|v| v.abs() > variance_ceiling_pct);
        let be_re_shift_breach = be_re_shift_pct.is_some_and(|v| v.abs() > variance_ceiling_pct);
        let variance_breach = be_var_breach || re_var_breach || be_re_shift_breach;
        let has_any_check = q4_pct.is_some()
            || march_pct.is_some()
            || be_var_pct.is_some()
            || re_var_pct.is_some()
            || be_re_shift_pct.is_some();

        if !(q4_breach || march_breach || variance_breach) {
            if actual_is_partial_year || !has_any_check {
                // Incomplete-year spending or rows with zero evaluable pacing/variance checks
                // (e.g. BE-only rows) cannot be certified as cleared.
                unevaluable_count += 1;
            } else {
                add_audited_finite(
                    &mut total_audited,
                    actual_inr.unwrap_or(0.0).max(0.0).max(alloc_inr),
                );
                cleared_count += 1;
            }
            continue;
        }
        add_audited_finite(
            &mut total_audited,
            actual_inr.unwrap_or(0.0).max(0.0).max(alloc_inr),
        );

        let mut rules_hit: Vec<String> = Vec::new();
        if q4_breach {
            if let Some(p) = q4_pct {
                rules_hit.push(format!("Q4_spend={p:.1}% > {q4_ceiling_pct:.0}% ceiling"));
            }
        }
        if march_breach {
            if let Some(p) = march_pct {
                rules_hit.push(format!(
                    "March_spend={p:.1}% > {march_ceiling_pct:.0}% ceiling"
                ));
            }
        }
        if variance_breach {
            let mut vparts: Vec<String> = Vec::new();
            if let Some(v) = be_var_pct {
                vparts.push(format!("BE_variance={v:+.1}%"));
            }
            if let Some(v) = re_var_pct {
                vparts.push(format!("RE_variance={v:+.1}%"));
            }
            if let Some(v) = be_re_shift_pct {
                vparts.push(format!("RE_vs_BE={v:+.1}%"));
            }
            rules_hit.push(format!(
                "{} (>{variance_ceiling_pct:.0}%)",
                vparts.join(", ")
            ));
        }

        let mut comparable_vars: Vec<f64> = Vec::new();
        if re_var_breach {
            if let (true, true, Some(act), Some(re)) = (has_actual, has_re_pos, actual_inr, re_inr)
            {
                if (!actual_is_partial_year || act > re) && (act - re).abs().is_finite() {
                    comparable_vars.push((act - re).abs());
                }
            }
        }
        if be_var_breach {
            if let (true, true, Some(act), Some(be)) = (has_actual, has_be, actual_inr, be_inr) {
                if (!actual_is_partial_year || act > be) && (act - be).abs().is_finite() {
                    comparable_vars.push((act - be).abs());
                }
            }
        }
        if be_re_shift_breach {
            if let (true, true, Some(be), Some(re)) = (has_be, has_re, be_inr, re_inr) {
                if (re - be).abs().is_finite() {
                    comparable_vars.push((re - be).abs());
                }
            }
        }
        let abs_var_inr: Option<f64> = comparable_vars
            .into_iter()
            .fold(None, |acc, v| Some(acc.map_or(v, |a| a.max(v))));

        let pac_note_missing: Option<bool> = match (abs_var_inr, pac_note_tabled) {
            (Some(av), Some(tabled)) => {
                let missing = av >= pac_note_threshold_inr && !tabled;
                if missing {
                    rules_hit.push(
                        "variance>=INR 100 Cr with recorded PAC explanatory note not tabled"
                            .to_string(),
                    );
                }
                Some(missing)
            }
            _ => None,
        };

        let excess_q4 = if q4_breach {
            (q4_inr - (alloc_inr * (q4_ceiling_pct / 100.0))).max(0.0)
        } else {
            0.0
        };
        let excess_mar = if march_breach {
            (march_inr - (alloc_inr * (march_ceiling_pct / 100.0))).max(0.0)
        } else {
            0.0
        };
        let exposure_inr = excess_q4.max(excess_mar).max(if variance_breach {
            abs_var_inr.unwrap_or(0.0)
        } else {
            0.0
        });
        if !exposure_inr.is_finite() {
            unevaluable_count += 1;
            continue;
        }

        let severity = if (march_breach && march_pct.is_some_and(|p| p >= 25.0))
            || (q4_breach && q4_pct.is_some_and(|p| p >= 45.0))
            || exposure_inr >= 500.0 * INR_CRORE
        {
            Severity::Critical
        } else if (q4_breach && march_breach) || exposure_inr >= 100.0 * INR_CRORE {
            Severity::High
        } else {
            Severity::Medium
        };

        let title_tag = if (q4_breach || march_breach) && variance_breach {
            "March Rush & Budget Variance"
        } else if q4_breach || march_breach {
            "Q4/March Expenditure Surge"
        } else {
            "Same-Year BE/RE Budget Variance"
        };

        let metric_badge = if q4_breach || march_breach {
            let q4_lbl = q4_pct
                .map(|p| format!("{p:.1}%"))
                .unwrap_or_else(|| "N/A".to_string());
            let mar_lbl = march_pct
                .map(|p| format!("{p:.1}%"))
                .unwrap_or_else(|| "N/A".to_string());
            format!("Q4 {q4_lbl} / Mar {mar_lbl}")
        } else {
            let mut badge_parts: Vec<String> = Vec::new();
            if let Some(v) = be_var_pct {
                badge_parts.push(format!("BE {v:+.1}%"));
            }
            if let Some(v) = re_var_pct {
                badge_parts.push(format!("RE {v:+.1}%"));
            } else if !has_re {
                badge_parts.push("RE unrecorded".to_string());
            }
            if let Some(v) = be_re_shift_pct {
                badge_parts.push(format!("RE vs BE {v:+.1}%"));
            }
            if badge_parts.is_empty() {
                "Budget Variance".to_string()
            } else {
                badge_parts.join(" / ")
            }
        };

        let pacing_clause = match (q4_pct, march_pct) {
            (Some(qp), Some(mp)) => format!(
                "Q4 spend reached {qp:.1}% (INR {:.2} Cr) and March spend reached {mp:.1}% (INR {:.2} Cr) against {allocation_basis} INR {:.2} Cr",
                q4_inr / INR_CRORE,
                march_inr / INR_CRORE,
                alloc_inr / INR_CRORE
            ),
            (Some(qp), None) => format!(
                "Q4 spend reached {qp:.1}% (INR {:.2} Cr) (March share unrecorded) against {allocation_basis} INR {:.2} Cr",
                q4_inr / INR_CRORE,
                alloc_inr / INR_CRORE
            ),
            (None, Some(mp)) => format!(
                "March spend reached {mp:.1}% (INR {:.2} Cr) (Q4 total unrecorded) against {allocation_basis} INR {:.2} Cr",
                march_inr / INR_CRORE,
                alloc_inr / INR_CRORE
            ),
            (None, None) => format!(
                "annual {allocation_basis} stands at INR {:.2} Cr",
                alloc_inr / INR_CRORE
            ),
        };

        let be_str = match (has_be, be_inr) {
            (true, Some(v)) => format!("INR {:.2} Cr", v / INR_CRORE),
            _ => "unrecorded".to_string(),
        };
        let re_str = match (has_re, re_inr) {
            (true, Some(v)) => format!("INR {:.2} Cr", v / INR_CRORE),
            _ => "unrecorded".to_string(),
        };
        let act_str = match (has_actual, actual_inr) {
            (true, Some(v)) if v < 0.0 => format!("INR {:.2} Cr (net negative)", v / INR_CRORE),
            (true, Some(v)) => format!("INR {:.2} Cr", v / INR_CRORE),
            _ => "unrecorded".to_string(),
        };
        let pac_str = match pac_note_tabled {
            Some(true) => "tabled",
            Some(false) => "not tabled (recorded)",
            None => "unrecorded in source dataset",
        };

        let summary = format!(
            "Public record anomaly in fiscal pacing/variance for {entity} ({demand_no}, {safe_jurisdiction}, {safe_fiscal_year}): {pacing_clause} (BE={be_str}, RE={re_str}, same-year Actual={act_str}; PAC explanatory note status={pac_str}). Rule markers: {}.",
            rules_hit.join("; ")
        );

        let row_ids: Vec<i64> = if let Some(Value::Array(arr)) = rec.get("row_indices") {
            let parsed: Vec<i64> = arr
                .iter()
                .filter_map(|v| {
                    let i = safe_int(Some(v), 0);
                    (i > 0).then_some(i)
                })
                .collect();
            if parsed.is_empty() {
                vec![(idx + 1) as i64]
            } else {
                parsed
            }
        } else {
            let r = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
            vec![if r > 0 { r } else { (idx + 1) as i64 }]
        };
        let locator = format!(
            "rows={}",
            row_ids
                .iter()
                .take(10)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );

        let fy_opt = if fiscal_year != "Unspecified" {
            Some(safe_fiscal_year.clone())
        } else {
            None
        };

        let mut metrics = Map::new();
        metrics.insert("demand_no".into(), json!(demand_no));
        metrics.insert("allocation_basis".into(), json!(allocation_basis));
        metrics.insert(
            "be_inr".into(),
            if has_be {
                json!(round_dp(be_inr.unwrap_or(0.0), 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "re_inr".into(),
            if has_re {
                json!(round_dp(re_inr.unwrap_or(0.0), 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "actual_inr".into(),
            if has_actual {
                json!(round_dp(actual_inr.unwrap_or(0.0), 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "q4_spend_inr".into(),
            if q4_pct.is_some() {
                json!(round_dp(q4_inr, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "march_spend_inr".into(),
            if march_pct.is_some() {
                json!(round_dp(march_inr, 2))
            } else {
                Value::Null
            },
        );
        metrics.insert(
            "q4_share_pct".into(),
            q4_pct.map(|v| json!(round_dp(v, 2))).unwrap_or(Value::Null),
        );
        metrics.insert(
            "march_share_pct".into(),
            march_pct
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert(
            "be_variance_pct".into(),
            be_var_pct
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert(
            "re_variance_pct".into(),
            re_var_pct
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert(
            "re_vs_be_shift_pct".into(),
            be_re_shift_pct
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert("mof_waiver_recorded".into(), json!(mof_waiver));
        metrics.insert("pac_explanatory_note_tabled".into(), json!(pac_note_tabled));
        metrics.insert(
            "pac_explanatory_note_missing".into(),
            json!(pac_note_missing),
        );
        metrics.insert(
            "obds_agency".into(),
            neutralize_opt_value(rec.get("obds_agency")),
        );
        metrics.insert(
            "obds_major_head".into(),
            neutralize_opt_value(rec.get("obds_major_head")),
        );
        metrics.insert(
            "obds_unit".into(),
            neutralize_opt_value(rec.get("obds_unit")),
        );
        metrics.insert(
            "prior_audited_fy".into(),
            neutralize_opt_value(rec.get("prior_audited_fy")),
        );
        metrics.insert(
            "prior_audited_actuals_inr".into(),
            to_float_opt(rec.get("prior_audited_actuals_inr"))
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );

        let mut cit_extra = Map::new();
        cit_extra.insert("record_id".into(), json!(demand_no));
        cit_extra.insert("row_id".into(), json!(row_ids[0]));

        let q4_cite = q4_pct
            .map(|p| format!("{p:.1}%"))
            .unwrap_or_else(|| "N/A".to_string());
        let mar_cite = march_pct
            .map(|p| format!("{p:.1}%"))
            .unwrap_or_else(|| "N/A".to_string());

        leads.push(AuditLead {
            title: format!("Fiscal Pacing Lead: {title_tag} ({metric_badge}) — {entity}"),
            summary,
            methodology_code: "M5".to_string(),
            entity_name: entity.clone(),
            jurisdiction: safe_jurisdiction,
            fiscal_year: safe_fiscal_year.clone(),
            fiscal_year_start: fy_opt.clone(),
            fiscal_year_end: fy_opt,
            source_locator: Some(locator),
            amount_type: Some(allocation_basis.to_string()),
            monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure_inr, 2)),
            severity,
            anomaly_metrics: metrics,
            rule_triggered: format!(
                "GFR 2017 Rule 62(3) & Budget Variance Rules ({})",
                rules_hit.join("; ")
            ),
            citations: vec![Citation {
                source_url: Some(safe_citation_url(rec.get("source_url"), "https://cga.nic.in")),
                excerpt: Some(format!(
                    "{entity} ({demand_no}, {safe_fiscal_year}): BE={be_str}, RE={re_str}, Actual={act_str}, Q4={q4_cite}, March={mar_cite}"
                )),
                extra: cit_extra,
                ..Default::default()
            }],
            benign_explanations: vec![
                "The Ministry of Finance or State Finance Department occasionally issues formal Q4 CapEx relaxation or cash-management waivers for priority infrastructure or capital schemes.".to_string(),
                "Supplementary Demands for Grants approved late in the Parliamentary or Assembly session can lawfully concentrate releases into Q4 or expand RE above BE.".to_string(),
                "Large year-end accounting adjustments, SNA utilization transfers, or final milestone bills can elevate March book expenditure without indicating improper disbursement.".to_string(),
            ],
            suggested_authority: entity,
            ..Default::default()
        });
    }

    let (top_leads, total_detected) = cap_leads_deterministically(leads, ctx, 5);
    let omitted_leads = total_detected.saturating_sub(top_leads.len());
    let lead_note = if total_detected > top_leads.len() {
        format!(
            "top {} of {} pacing/variance lead(s)",
            top_leads.len(),
            total_detected
        )
    } else {
        format!("{} pacing/variance lead(s)", top_leads.len())
    };
    let audited_out = clamp_nonneg_finite(round_dp(total_audited, 2));
    let summary_text = format!(
        "M5 scanned {} evaluable budget/expenditure accounts (INR {:.2} Cr audited): {lead_note}, {cleared_count} cleared record(s), {unevaluable_count} unevaluable record(s).",
        working_records.len(),
        audited_out / INR_CRORE
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert("amount_type".into(), json!("budget_expenditure"));

    Ok(EngineOutput {
        leads: top_leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: audited_out,
        omitted_leads,
        amount_type: "budget_expenditure".to_string(),
        engine_meta,
    })
}

fn extract_amounts_inr(text: &str) -> Vec<f64> {
    let mut amounts: Vec<f64> = Vec::new();
    let bytes = text.as_bytes();
    for caps in RUPEE_AMOUNT_RE.captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        if full.end() < bytes.len() {
            let next_b = bytes[full.end()];
            if next_b.is_ascii_alphanumeric() || next_b == b'_' {
                continue;
            }
        }
        let num_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let unit = caps
            .get(2)
            .map(|m| m.as_str().to_lowercase())
            .unwrap_or_default();
        let num = num_str.replace(',', "").parse::<f64>().unwrap_or(0.0);
        let mult = if unit.starts_with("cr") {
            INR_CRORE
        } else if unit.starts_with("lakh") || unit.starts_with("lac") {
            INR_LAKH
        } else if unit.starts_with("thousand") {
            1_000.0
        } else {
            continue;
        };
        let cand = num * mult;
        if cand.is_finite() && cand > 0.0 {
            amounts.push(cand);
        }
    }
    amounts
}

fn strip_figure_blocks(text: &str) -> Vec<&str> {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_figure_block = false;
    for line in text.lines() {
        let stripped = line.trim();
        if FIGURE_OR_CHART_LINE_RE.is_match(stripped) {
            in_figure_block = true;
            continue;
        }
        if in_figure_block {
            if stripped.is_empty() {
                in_figure_block = false;
                continue;
            }
            let low = stripped.to_lowercase();
            if low.starts_with("source:")
                || low.starts_with("note:")
                || low.starts_with("repayment")
                || low.starts_with("14-day")
                || low.starts_with("treasury")
                || stripped.chars().count() < 45
                || MACRO_AGGREGATE_EXCLUSION_RE.is_match(stripped)
            {
                continue;
            }
            in_figure_block = false;
        }
        kept.push(line);
    }
    kept
}

fn split_sentences(text: &str) -> Vec<String> {
    let protected = ABBREV_DOT_RE.replace_all(text, "$1.__ABBREV_SP__");
    let s = protected.as_ref();
    let mut out: Vec<String> = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0_usize;
    let mut i = 0_usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'.' || b == b'!' || b == b'?') && i + 1 < bytes.len() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j > i + 1 {
                let piece = s[start..=i].replace("__ABBREV_SP__", " ");
                let trimmed = piece.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
                start = j;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    if start < bytes.len() {
        let piece = s[start..].replace("__ABBREV_SP__", " ");
        let trimmed = piece.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_linked_cag_amount(
    heading: &str,
    body_text: &str,
) -> (Option<f64>, &'static str, Option<String>) {
    if AUDIT_IMPACT_LINK_RE.is_match(heading)
        && !MACRO_AGGREGATE_EXCLUSION_RE.is_match(heading)
        && !NON_FINDING_HEADING_RE.is_match(heading)
    {
        let heading_amounts = extract_amounts_inr(heading);
        if let Some(mx) = heading_amounts.into_iter().reduce(f64::max) {
            return (
                Some(mx),
                "heading_explicit",
                Some(heading.trim().to_string()),
            );
        }
    }

    let clean_lines = strip_figure_blocks(body_text);
    let mut best_amount: Option<f64> = None;
    let mut best_kind: &'static str = "unrecorded";
    let mut best_sentence: Option<String> = None;

    let mut prose_lines: Vec<&str> = Vec::new();
    for line in clean_lines {
        let stripped = line.trim();
        if stripped.is_empty() {
            continue;
        }
        if FIGURE_OR_CHART_LINE_RE.is_match(stripped)
            || MACRO_AGGREGATE_EXCLUSION_RE.is_match(stripped)
        {
            continue;
        }
        let is_table_row = stripped.contains('|')
            || line.contains('\t')
            || TABLE_MULTI_SPACE_RE.is_match(stripped);
        if is_table_row && AUDIT_IMPACT_LINK_RE.is_match(stripped) {
            if let Some(cand) = extract_amounts_inr(stripped).into_iter().reduce(f64::max) {
                if best_amount.is_none_or(|b| cand > b) {
                    best_amount = Some(cand);
                    best_kind = "table_cell_explicit";
                    best_sentence = Some(truncate_scrubbed_then_neutralize(
                        &collapse_ws(stripped),
                        260,
                        false,
                    ));
                }
            }
        } else {
            prose_lines.push(stripped);
        }
    }

    let prose = prose_lines.join(" ");
    for s in split_sentences(&prose) {
        if FIGURE_OR_CHART_LINE_RE.is_match(&s) || MACRO_AGGREGATE_EXCLUSION_RE.is_match(&s) {
            continue;
        }
        if !AUDIT_IMPACT_LINK_RE.is_match(&s) {
            continue;
        }
        if let Some(cand) = extract_amounts_inr(&s).into_iter().reduce(f64::max) {
            if best_amount.is_none_or(|b| cand > b) {
                best_amount = Some(cand);
                best_kind = "sentence_explicit";
                best_sentence = Some(truncate_scrubbed_then_neutralize(&s, 260, false));
            }
        }
    }

    (best_amount, best_kind, best_sentence)
}

/// Unwrap single line breaks within a paragraph (`(?<!\n)\r?\n(?!\n)` -> `" "`),
/// preserving blank-line paragraph breaks (`\n\n`) as hard boundaries.
fn unwrap_single_line_breaks(text: &str) -> String {
    let lf = text.replace("\r\n", "\n");
    let bytes = lf.as_bytes();
    let mut out = String::with_capacity(lf.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let prev_nl = i > 0 && bytes[i - 1] == b'\n';
            let next_nl = i + 1 < bytes.len() && bytes[i + 1] == b'\n';
            if !prev_nl && !next_nl {
                out.push(' ');
            } else {
                out.push('\n');
            }
            i += 1;
        } else {
            // Advance by UTF-8 char
            if let Some(ch) = lf[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    out
}

fn find_sentence_start_before(norm_text: &str, verb_end: usize) -> usize {
    let mut sent_start = norm_text[..verb_end]
        .rfind("\n\n")
        .map(|pos| pos + 2)
        .unwrap_or(0);

    let slice = &norm_text[sent_start..verb_end];
    let bytes = slice.as_bytes();
    let mut i = 0_usize;
    let mut last_delim_end = sent_start;

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b';' | b':' | b'?' | b'!') {
            last_delim_end = sent_start + i + 1;
            i += 1;
            continue;
        }
        if b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_whitespace() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let prev_non_alnum = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let prev_three_lower = i >= 3
                && bytes[i - 3].is_ascii_lowercase()
                && bytes[i - 2].is_ascii_lowercase()
                && bytes[i - 1].is_ascii_lowercase();
            if prev_non_alnum || prev_three_lower {
                let abs_start = sent_start + i;
                let abs_end = sent_start + j;
                let mut check_from = abs_start.saturating_sub(6).max(sent_start);
                while check_from > sent_start && !norm_text.is_char_boundary(check_from) {
                    check_from -= 1;
                }
                let before_dot = &norm_text[check_from..abs_end];
                if !ABBREV_DOT_RE.is_match(before_dot) {
                    last_delim_end = abs_end;
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }

    sent_start = last_delim_end;
    sent_start
}

fn extract_dated_disposition(text: &str) -> (String, Option<f64>, Option<String>, Option<bool>) {
    let norm_text = unwrap_single_line_breaks(text);

    let mut atn_status = "unrecorded".to_string();
    for settled_match in ATN_SETTLED_RE.find_iter(&norm_text) {
        let verb_end = ATN_SETTLED_VERB_RE
            .find_iter(settled_match.as_str())
            .last()
            .map(|vm| settled_match.start() + vm.end())
            .unwrap_or_else(|| settled_match.end());
        let sent_start = find_sentence_start_before(&norm_text, verb_end);
        let clause_window = &norm_text[sent_start..verb_end];
        if !ATN_NEGATED_SETTLED_RE.is_match(clause_window) {
            atn_status = "settled".to_string();
            break;
        }
    }
    if atn_status != "settled" && ATN_UNRESOLVED_RE.is_match(&norm_text) {
        atn_status = "unresolved".to_string();
    }

    let pac_atr_filed = if PAC_ATR_NOT_FILED_RE.is_match(&norm_text) {
        Some(false)
    } else if PAC_ATR_FILED_RE.is_match(&norm_text) {
        Some(true)
    } else {
        None
    };

    let mut years_pending: Option<f64> = None;
    let mut evidence_date: Option<String> = None;

    if let Some(dur_match) = EXPLICIT_PENDING_DURATION_RE.captures(&norm_text) {
        if let (Some(num_m), Some(unit_m)) = (dur_match.get(1), dur_match.get(2)) {
            if let Ok(val) = num_m.as_str().parse::<f64>() {
                let unit = unit_m.as_str().to_lowercase();
                years_pending = Some(if unit.starts_with("month") {
                    round_dp(val / 12.0, 2)
                } else {
                    round_dp(val, 2)
                });
                evidence_date = Some("explicit_duration_in_text".to_string());
            }
        }
    } else if atn_status != "settled" {
        for sent in split_sentences(&norm_text) {
            if !ATN_SENTENCE_HINT_RE.is_match(&sent) {
                continue;
            }
            if atn_status != "unresolved" && !ATN_PENDING_CUE_RE.is_match(&sent) {
                continue;
            }
            let mut found_dates: Vec<NaiveDate> = Vec::new();
            for caps in EXPLICIT_DATE_IN_TEXT_RE.captures_iter(&sent) {
                let dt = if let Some(iso_m) = caps.get(6) {
                    NaiveDate::parse_from_str(iso_m.as_str(), "%Y-%m-%d").ok()
                } else if let (Some(d_m), Some(mo_m), Some(y_m)) =
                    (caps.get(1), caps.get(2), caps.get(3))
                {
                    let prefix: String = mo_m
                        .as_str()
                        .chars()
                        .take(3)
                        .collect::<String>()
                        .to_uppercase();
                    let mnum = month_prefix_to_num(&prefix).max(1);
                    let y = y_m.as_str().parse::<i32>().ok();
                    let d = d_m.as_str().parse::<u32>().ok();
                    match (y, d) {
                        (Some(yr), Some(day)) => NaiveDate::from_ymd_opt(yr, mnum, day),
                        _ => None,
                    }
                } else if let (Some(mo_m), Some(y_m)) = (caps.get(4), caps.get(5)) {
                    let prefix: String = mo_m
                        .as_str()
                        .chars()
                        .take(3)
                        .collect::<String>()
                        .to_uppercase();
                    let mnum = month_prefix_to_num(&prefix).max(1);
                    y_m.as_str()
                        .parse::<i32>()
                        .ok()
                        .and_then(|yr| NaiveDate::from_ymd_opt(yr, mnum, 1))
                } else {
                    None
                };
                if let Some(d) = dt {
                    found_dates.push(d);
                }
            }
            if found_dates.len() >= 2 {
                if let (Some(&earliest), Some(&latest)) =
                    (found_dates.iter().min(), found_dates.iter().max())
                {
                    if latest > earliest {
                        years_pending =
                            Some(round_dp((latest - earliest).num_days() as f64 / 365.25, 2));
                        evidence_date = Some(format!(
                            "{}..{}",
                            earliest.format("%Y-%m-%d"),
                            latest.format("%Y-%m-%d")
                        ));
                        break;
                    }
                }
            }
        }
    }

    (atn_status, years_pending, evidence_date, pac_atr_filed)
}

fn detect_report_metadata(full_text: &str, source_ref: &str) -> (String, String, String) {
    let head = truncate_chars(full_text, 8000);
    let report_no = REPORT_NO_RE
        .captures(&head)
        .and_then(|c| c.get(1))
        .map(|m| format!("CAG Report No. {}", m.as_str()))
        .unwrap_or_else(|| "Extracted CAG Report PDF".to_string());

    let mut jurisdiction = "Union of India".to_string();
    let head_2000 = truncate_chars(&head, 2000);
    let lower_ref = format!("{source_ref} {head_2000}").to_lowercase();
    if lower_ref.contains("government of madhya pradesh")
        || lower_ref.contains("/madhya-pradesh/")
        || lower_ref.contains("mp-jjm")
        || lower_ref.contains("mp_jjm")
    {
        jurisdiction = "State:Madhya Pradesh".to_string();
    } else if lower_ref.contains("government of assam") || lower_ref.contains("cag_assam") {
        jurisdiction = "State:Assam".to_string();
    } else {
        let mut matched_ut = false;
        'ut_loop: for &(canonical, aliases) in UNION_TERRITORIES {
            for &alias in aliases {
                let slug = alias.replace(' ', "-");
                if lower_ref.contains(&format!("government of {alias}"))
                    || lower_ref.contains(&format!("government of the {alias}"))
                    || lower_ref.contains(&format!("union territory of {alias}"))
                    || lower_ref.contains(&format!("administration of {alias}"))
                    || lower_ref.contains(&format!("ut of {alias}"))
                    || lower_ref.contains(&format!("/{slug}/"))
                {
                    jurisdiction = format!("UT:{canonical}");
                    matched_ut = true;
                    break 'ut_loop;
                }
            }
        }
        if !matched_ut {
            for &name in STATES {
                let low = name.to_lowercase();
                let slug = low.replace(' ', "-");
                if lower_ref.contains(&format!("government of {low}"))
                    || lower_ref.contains(&format!("/{slug}/"))
                {
                    jurisdiction = format!("State:{name}");
                    break;
                }
            }
        }
    }

    let mut fiscal_year = "Unspecified".to_string();
    for caps in FY_DETECT_RE.captures_iter(&head) {
        let Some(full_m) = caps.get(0) else {
            continue;
        };
        let tail = &head[full_m.end()..];
        if ISO_TAIL_DATE_RE.is_match(tail) {
            continue;
        }
        let Ok(start_y) = caps.get(1).map(|m| m.as_str()).unwrap_or("").parse::<i32>() else {
            continue;
        };
        let (end_y, end_2) = if let Some(m2) = caps.get(2) {
            let Ok(ey) = m2.as_str().parse::<i32>() else {
                continue;
            };
            (ey, ey % 100)
        } else if let Some(m3) = caps.get(3) {
            let Ok(e2) = m3.as_str().parse::<i32>() else {
                continue;
            };
            ((start_y / 100) * 100 + e2, e2)
        } else {
            continue;
        };
        if end_y == start_y + 1 {
            fiscal_year = format!("FY {start_y}-{end_2:02}");
            break;
        }
    }

    (report_no, jurisdiction, fiscal_year)
}

#[derive(Clone)]
struct HeaderMatch {
    start: usize,
    end: usize,
    sec_num: String,
    heading: String,
}

fn extract_paras_from_pages(
    page_records: &[&Record],
    jurisdiction_hint: Option<&str>,
) -> Vec<Record> {
    let mut sorted_pages: Vec<(i64, usize, &Record)> = page_records
        .iter()
        .enumerate()
        .map(|(orig_idx, rec)| (safe_int(rec.get("page"), 1).max(1), orig_idx, *rec))
        .collect();
    sorted_pages.sort_by_key(|&(pg, orig_idx, _)| (pg, orig_idx));

    let doc_source_ref = sorted_pages
        .iter()
        .find_map(|(_, _, rec)| {
            let raw = first_nonempty_str(rec, &["source_url", "source_ref"], "");
            validate_safe_citation_url(&raw)
        })
        .unwrap_or_else(|| "https://cag.gov.in".to_string());

    let mut page_offsets: Vec<(usize, i64, String)> = Vec::new();
    let mut chunks: Vec<String> = Vec::new();
    let mut cursor: usize = 0;

    for (pg, _, rec) in &sorted_pages {
        let txt = scrub_pii(rec.get("raw_text").and_then(Value::as_str).unwrap_or(""));
        let raw_src = first_nonempty_str(rec, &["source_url", "source_ref"], "");
        let page_url =
            validate_safe_citation_url(&raw_src).unwrap_or_else(|| doc_source_ref.clone());
        page_offsets.push((cursor, *pg, page_url));
        cursor += txt.len() + 2;
        chunks.push(txt);
    }

    let full_text = chunks.join("\n\n");
    if full_text.trim().is_empty() {
        return Vec::new();
    }

    let page_and_url_for_offset = |pos: usize| -> (i64, String) {
        let mut found_pg = 1_i64;
        let mut found_url = doc_source_ref.clone();
        for (offset, pg, url) in &page_offsets {
            if *offset <= pos {
                found_pg = *pg;
                found_url = url.clone();
            } else {
                break;
            }
        }
        (found_pg, found_url)
    };

    let (report_no, mut jurisdiction, fiscal_year) =
        detect_report_metadata(&full_text, &doc_source_ref);
    if let Some(hint) = jurisdiction_hint {
        if !hint.trim().is_empty() {
            jurisdiction = hint.trim().to_string();
        }
    }

    let legacy_matches: Vec<HeaderMatch> = LEGACY_PARA_HEADER_RE
        .captures_iter(&full_text)
        .filter_map(|caps| {
            let full = caps.get(0)?;
            let sec_num = caps.get(1)?.as_str().trim().to_string();
            let heading = collapse_ws(caps.get(2)?.as_str());
            if TOC_LINE_RE.is_match(&heading) || UNIT_FALSE_POS_RE.is_match(&heading) {
                return None;
            }
            Some(HeaderMatch {
                start: full.start(),
                end: full.end(),
                sec_num,
                heading,
            })
        })
        .collect();

    let numbered_matches: Vec<HeaderMatch> = NUMBERED_SECTION_RE
        .captures_iter(&full_text)
        .filter_map(|caps| {
            let full = caps.get(0)?;
            let sec_num = caps.get(1)?.as_str().trim().to_string();
            let heading = collapse_ws(caps.get(2)?.as_str());
            let mut parts = sec_num.split('.');
            let first_n = parts.next()?.parse::<i32>().ok()?;
            let second_n = parts.next()?.parse::<i32>().ok()?;
            if first_n <= 0 || first_n > 25 || second_n > 60 {
                return None;
            }
            if UNIT_FALSE_POS_RE.is_match(&heading) || TOC_LINE_RE.is_match(&heading) {
                return None;
            }
            if heading.contains(';') && DECIMAL_NUMBER_RE.is_match(&heading) {
                return None;
            }
            let lower_h = heading.to_lowercase();
            let has_typ = TYPOLOGY_KEYWORDS.iter().any(|(kw, _)| lower_h.contains(kw));
            if (BOILERPLATE_HEADING_RE.is_match(&heading)
                || NON_FINDING_HEADING_RE.is_match(&heading))
                && !has_typ
            {
                return None;
            }
            Some(HeaderMatch {
                start: full.start(),
                end: full.end(),
                sec_num,
                heading,
            })
        })
        .collect();

    if numbered_matches.is_empty() && legacy_matches.is_empty() {
        return Vec::new();
    }

    let extract_pass = |use_numbered: bool, matches: &[HeaderMatch]| -> Vec<Record> {
        let mut extracted: Vec<Record> = Vec::new();
        let mut seen_keys: HashMap<(String, String), usize> = HashMap::new();

        for (i, hm) in matches.iter().enumerate() {
            let start = hm.start;
            let next_start = matches
                .get(i + 1)
                .map(|m| m.start)
                .unwrap_or(full_text.len());
            let mut end = next_start.min(start + 3000);
            while end < full_text.len() && !full_text.is_char_boundary(end) {
                end -= 1;
            }
            let snippet = full_text[start..end].trim();
            let body_start = hm.end.min(end);
            let body_only = full_text[body_start..end].trim();
            let lower_snip = snippet.to_lowercase();
            let lower_heading = hm.heading.to_lowercase();

            let mut typology = "compliance_observation";
            let mut has_typology_keyword = false;
            for &(kw, label) in TYPOLOGY_KEYWORDS {
                if lower_heading.contains(kw) || lower_snip.contains(kw) {
                    typology = label;
                    has_typology_keyword = true;
                    break;
                }
            }

            if use_numbered
                && (BOILERPLATE_HEADING_RE.is_match(&hm.heading)
                    || NON_FINDING_HEADING_RE.is_match(&hm.heading))
                && !has_typology_keyword
            {
                continue;
            }

            let (amount_inr, amount_linkage, linked_sentence) =
                extract_linked_cag_amount(&hm.heading, body_only);

            if use_numbered && amount_inr.is_none_or(|a| a <= 0.0) {
                continue;
            }

            let (atn_status, years_pending, disposition_date, pac_atr_filed) =
                extract_dated_disposition(snippet);
            let repeat_count = if ["repeat", "recurring", "earlier audit", "previous audit"]
                .iter()
                .any(|w| lower_snip.contains(w))
            {
                2
            } else {
                1
            };
            let (page_num, page_source_url) = page_and_url_for_offset(start);

            let para_id = format!("Para {}", hm.sec_num);
            let norm_head: String = lower_heading
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(40)
                .collect();
            let dedup_key = (para_id.clone(), norm_head);

            let mut record = Record::new();
            record.insert("para_id".into(), json!(para_id));
            record.insert("report_no".into(), json!(report_no));
            record.insert(
                "ministry_name".into(),
                json!(truncate_scrubbed_then_neutralize(&hm.heading, 85, false)),
            );
            record.insert(
                "title".into(),
                json!(neutralize_text(&scrub_pii(&hm.heading))),
            );
            record.insert(
                "summary_text".into(),
                json!(truncate_scrubbed_then_neutralize(
                    &collapse_ws(snippet),
                    360,
                    false
                )),
            );
            record.insert("typology".into(), json!(typology));
            record.insert("quantified_impact_inr".into(), json!(amount_inr));
            record.insert("amount_linkage".into(), json!(amount_linkage));
            record.insert(
                "linked_evidence_sentence".into(),
                json!(linked_sentence.as_deref().map(neutralize_text)),
            );
            record.insert("atn_status".into(), json!(atn_status));
            record.insert("years_pending".into(), json!(years_pending));
            record.insert("disposition_evidence_date".into(), json!(disposition_date));
            record.insert("pac_atr_filed".into(), json!(pac_atr_filed));
            record.insert("repeat_cycle_count".into(), json!(repeat_count));
            record.insert("page".into(), json!(page_num));
            record.insert("source_url".into(), json!(page_source_url));
            record.insert("jurisdiction".into(), json!(jurisdiction));
            record.insert("fiscal_year".into(), json!(fiscal_year));

            if let Some(&existing_idx) = seen_keys.get(&dedup_key) {
                let existing_amt =
                    to_float(extracted[existing_idx].get("quantified_impact_inr"), 0.0);
                if amount_inr.unwrap_or(0.0) > existing_amt {
                    extracted[existing_idx] = record;
                }
            } else {
                seen_keys.insert(dedup_key, extracted.len());
                extracted.push(record);
            }
        }
        extracted
    };

    let numbered_extracted = if !numbered_matches.is_empty() {
        extract_pass(true, &numbered_matches)
    } else {
        Vec::new()
    };
    let legacy_extracted = if !legacy_matches.is_empty() {
        extract_pass(false, &legacy_matches)
    } else {
        Vec::new()
    };

    let legacy_actionable = legacy_extracted
        .iter()
        .filter(|r| {
            to_float_opt(r.get("quantified_impact_inr")).is_some_and(|v| v > 0.0)
                || to_float_opt(r.get("years_pending")).is_some_and(|v| v >= 2.0)
                || safe_int(r.get("repeat_cycle_count"), 1) >= 2
        })
        .count();

    if numbered_extracted.len() > legacy_extracted.len()
        || (!numbered_extracted.is_empty() && legacy_actionable == 0)
    {
        numbered_extracted
    } else if !legacy_extracted.is_empty() {
        legacy_extracted
    } else {
        numbered_extracted
    }
}

/// M6: CAG Audit Para extraction and quantified observation tracker.
pub fn run_m6(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) =
        digest_gate_failure_engine_output("M6", records, ctx, "cag_quantified_impact")
    {
        return Ok(fail);
    }

    let min_impact_inr = positive_finite_ctx(ctx, "min_impact_inr", 1.0 * INR_CRORE, None);

    let mut raw_pages: Vec<&Record> = Vec::new();
    let mut normalized_records: Vec<Record> = Vec::new();

    for rec in records {
        let has_para_id = !val_to_clean_str(rec.get("para_id")).is_empty();
        if rec.get("raw_text").is_some_and(Value::is_string) && !has_para_id {
            raw_pages.push(rec);
        } else {
            normalized_records.push(rec.clone());
        }
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_count: usize = 0;
    let mut unevaluable_count: usize = 0;
    let mut total_audited = 0.0_f64;

    if !raw_pages.is_empty() {
        let hint = ctx.get("jurisdiction").and_then(Value::as_str);
        let extracted = extract_paras_from_pages(&raw_pages, hint);
        if extracted.is_empty() {
            unevaluable_count += raw_pages.len();
        } else {
            normalized_records.extend(extracted);
        }
    }

    for (idx, rec) in normalized_records.iter().enumerate() {
        let raw_impact_inr = get_inr_opt(rec, "quantified_impact_inr", "impact_crore");
        let negative_impact = raw_impact_inr.is_some_and(|v| v < 0.0);
        let impact_inr = raw_impact_inr.filter(|&v| v >= 0.0);
        if let Some(imp) = impact_inr {
            if imp > 0.0 {
                add_audited_finite(&mut total_audited, imp);
            }
        }

        let status =
            first_nonempty_str(rec, &["atn_status", "status"], "unrecorded").to_lowercase();
        let safe_status = neutralize_text(&status);
        let raw_years_pending = to_float_opt(rec.get("years_pending"));
        let negative_years_pending = raw_years_pending.is_some_and(|v| v < 0.0);
        let mut years_pending_val = raw_years_pending.filter(|&v| v >= 0.0);
        let mut disposition_date = {
            let s = norm_str(rec.get("disposition_evidence_date"), "");
            if s.is_empty() {
                None
            } else {
                Some(neutralize_text(&s))
            }
        };

        if years_pending_val.is_none() && !negative_years_pending {
            let ref_dt =
                parse_date_opt(first_non_blank_value(rec, &["audit_date", "tabling_date"]));
            let follow_dt = parse_date_opt(
                first_non_blank_value(rec, &["follow_up_date", "disposition_date"])
                    .or_else(|| first_non_blank_value(ctx, &["as_of_date"])),
            );
            if let (Some(rd), Some(fd)) = (ref_dt, follow_dt) {
                if fd > rd && matches!(status.as_str(), "pending" | "unresolved") {
                    years_pending_val = Some(round_dp((fd - rd).num_days() as f64 / 365.25, 2));
                    disposition_date = Some(format!(
                        "{}..{}",
                        rd.format("%Y-%m-%d"),
                        fd.format("%Y-%m-%d")
                    ));
                }
            }
        }

        let raw_repeat_cycles = safe_int(rec.get("repeat_cycle_count"), 1);
        let negative_repeat_cycles = raw_repeat_cycles < 0;
        let repeat_cycles = if negative_repeat_cycles {
            1
        } else {
            raw_repeat_cycles
        };
        let pac_atr_filed = to_bool_opt(rec.get("pac_atr_filed"));
        let default_linkage = if impact_inr.is_some_and(|v| v > 0.0) {
            "structured_record"
        } else {
            "unrecorded"
        };
        let amount_linkage = neutralize_text(&norm_str(rec.get("amount_linkage"), default_linkage));
        let linked_sentence = {
            let s = norm_str(rec.get("linked_evidence_sentence"), "");
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };

        if matches!(
            status.as_str(),
            "settled" | "resolved" | "closed" | "dropped"
        ) {
            cleared_count += 1;
            continue;
        }

        let mut triggers: Vec<String> = Vec::new();
        if let Some(imp) = impact_inr {
            if imp >= min_impact_inr {
                triggers.push(format!(
                    "quantified_para_impact=INR {:.2} Cr (>= INR {:.1} Cr; linkage={amount_linkage})",
                    imp / INR_CRORE,
                    min_impact_inr / INR_CRORE
                ));
            }
        }
        if let Some(yp) = years_pending_val {
            if yp >= 2.0 {
                triggers.push(format!(
                    "atn_pending={yp}_years (dated_evidence={})",
                    disposition_date.as_deref().unwrap_or("recorded")
                ));
            }
        }
        if repeat_cycles >= 2 {
            triggers.push(format!("repeat_audit_cycles={repeat_cycles}"));
        }

        if triggers.is_empty() {
            if negative_impact
                || negative_years_pending
                || negative_repeat_cycles
                || (impact_inr.is_none() && years_pending_val.is_none())
            {
                unevaluable_count += 1;
            } else {
                cleared_count += 1;
            }
            continue;
        }

        let fallback_pid = format!("Para-{}", idx + 1);
        let para_id = neutralize_text(&norm_str(rec.get("para_id"), &fallback_pid));
        let report_no = neutralize_text(&norm_str(rec.get("report_no"), "CAG Audit Report"));
        let entity = neutralize_text(&first_nonempty_str(
            rec,
            &["ministry_name", "entity_name", "department"],
            "Concerned Ministry / Department",
        ));
        let ctx_juris = ctx
            .get("jurisdiction")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Union of India");
        let jurisdiction = norm_str(rec.get("jurisdiction"), ctx_juris);
        let safe_jurisdiction = neutralize_text(&jurisdiction);
        let fiscal_year = norm_str(rec.get("fiscal_year"), "Unspecified");
        let safe_fiscal_year = neutralize_text(&fiscal_year);
        let typology = neutralize_text(&norm_str(rec.get("typology"), "compliance_observation"));
        let default_title = format!("{report_no} {para_id}");
        let para_title = neutralize_text(&norm_str(rec.get("title"), &default_title));
        let raw_excerpt = linked_sentence
            .clone()
            .unwrap_or_else(|| first_nonempty_str(rec, &["summary_text", "excerpt"], &para_title));
        let para_excerpt = neutralize_text(&scrub_pii(&raw_excerpt));
        let page_num = safe_int(rec.get("page"), 1).max(1);

        let exposure_val = impact_inr.filter(|&v| v > 0.0).unwrap_or(0.0);
        let yp_or_zero = years_pending_val.unwrap_or(0.0);
        let severity =
            if exposure_val >= 100.0 * INR_CRORE || (repeat_cycles >= 3 && yp_or_zero >= 3.0) {
                Severity::Critical
            } else if exposure_val >= 25.0 * INR_CRORE || repeat_cycles >= 2 || yp_or_zero >= 3.0 {
                Severity::High
            } else {
                Severity::Medium
            };

        let impact_text = if impact_inr.is_some_and(|v| v > 0.0) {
            format!(
                "INR {:.2} Cr (linkage: {amount_linkage})",
                exposure_val / INR_CRORE
            )
        } else {
            "unrecorded".to_string()
        };
        let age_text = match years_pending_val {
            Some(yp) => format!(
                "{yp} yr(s) pending (evidence: {})",
                disposition_date.as_deref().unwrap_or("recorded")
            ),
            None => "follow-up age unrecorded".to_string(),
        };
        let pac_text = match pac_atr_filed {
            Some(true) => "filed",
            Some(false) => "not filed (recorded)",
            None => "unrecorded",
        };
        let lead_prefix = if matches!(status.as_str(), "pending" | "unresolved") {
            "CAG Unresolved Para Lead"
        } else {
            "CAG Audit Observation Lead"
        };

        let summary = format!(
            "Public record audit follow-up lead on {report_no} ({para_id}, PDF p. {page_num}) concerning {entity} ({safe_jurisdiction}, {safe_fiscal_year}): typology '{typology}' with linked fiscal impact {impact_text}; ATN status='{safe_status}' ({age_text}, {repeat_cycles} audit cycle(s), PAC ATR={pac_text}). Evidence excerpt: {para_excerpt}"
        );

        let fy_opt = if fiscal_year != "Unspecified" {
            Some(safe_fiscal_year.clone())
        } else {
            None
        };

        let mut metrics = Map::new();
        metrics.insert("report_no".into(), json!(report_no));
        metrics.insert("para_id".into(), json!(para_id));
        metrics.insert("page".into(), json!(page_num));
        metrics.insert("typology".into(), json!(typology));
        metrics.insert(
            "quantified_impact_inr".into(),
            impact_inr
                .map(|v| json!(round_dp(v, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert(
            "quantified_impact_crore".into(),
            impact_inr
                .map(|v| json!(round_dp(v / INR_CRORE, 2)))
                .unwrap_or(Value::Null),
        );
        metrics.insert("amount_linkage".into(), json!(amount_linkage));
        metrics.insert(
            "linked_evidence_sentence".into(),
            json!(linked_sentence.as_deref().map(neutralize_text)),
        );
        metrics.insert("atn_status".into(), json!(safe_status));
        metrics.insert("years_pending".into(), json!(years_pending_val));
        metrics.insert("disposition_evidence_date".into(), json!(disposition_date));
        metrics.insert("repeat_cycle_count".into(), json!(repeat_cycles));
        metrics.insert("pac_atr_filed".into(), json!(pac_atr_filed));
        metrics.insert("amount_type".into(), json!("cag_quantified_impact"));

        let mut cit_extra = Map::new();
        cit_extra.insert("record_id".into(), json!(format!("{report_no}:{para_id}")));
        cit_extra.insert("para_id".into(), json!(para_id));
        cit_extra.insert("row_id".into(), json!(idx + 1));

        leads.push(AuditLead {
            title: format!(
                "{lead_prefix}: {para_id} ({}) — {entity}",
                typology.replace('_', " ")
            ),
            summary,
            methodology_code: "M6".to_string(),
            entity_name: entity.clone(),
            jurisdiction: safe_jurisdiction,
            fiscal_year: safe_fiscal_year,
            fiscal_year_start: fy_opt.clone(),
            fiscal_year_end: fy_opt,
            source_locator: Some(format!("page={page_num};para={para_id}")),
            amount_type: Some("cag_quantified_impact".to_string()),
            monetary_exposure_inr: clamp_nonneg_finite(round_dp(exposure_val, 2)),
            severity,
            anomaly_metrics: metrics,
            rule_triggered: format!(
                "CAG Audit Para / APMS ATN Follow-Up Tracker ({})",
                triggers.join("; ")
            ),
            citations: vec![Citation {
                source_url: Some(safe_citation_url(
                    rec.get("source_url"),
                    "https://cag.gov.in",
                )),
                page: u32::try_from(page_num).ok(),
                excerpt: Some(truncate_scrubbed_then_neutralize(&raw_excerpt, 240, false)),
                extra: cit_extra,
                ..Default::default()
            }],
            benign_explanations: vec![
                "The department may have submitted an updated Action Taken Note (ATN) on APMS currently awaiting vetting by the Office of the CAG or the Public Accounts Committee.".to_string(),
                "Quantified audit figures sometimes represent gross project outlay where partial recoveries, asset commissioning, or contractual arbitration occurred after audit cut-off.".to_string(),
                "Where ATN disposition or follow-up dates are unrecorded in the tabled report PDF, separate APMS or PAC Action Taken Report records are needed to verify current closure status.".to_string(),
            ],
            suggested_authority: entity,
            ..Default::default()
        });
    }

    let (top_leads, total_detected) = cap_leads_deterministically(leads, ctx, 5);
    let omitted_leads = total_detected.saturating_sub(top_leads.len());
    let lead_note = if total_detected > top_leads.len() {
        format!(
            "top {} of {} audit para lead(s)",
            top_leads.len(),
            total_detected
        )
    } else {
        format!("{} audit para lead(s)", top_leads.len())
    };
    let audited_out = clamp_nonneg_finite(round_dp(total_audited, 2));
    let summary_text = format!(
        "M6 scanned {} linked CAG audit para record(s) (INR {:.2} Cr quantified): {lead_note}, {cleared_count} settled/cleared para(s), {unevaluable_count} unevaluable para(s).",
        normalized_records.len(),
        audited_out / INR_CRORE
    );

    let mut engine_meta = Map::new();
    engine_meta.insert("summary".into(), json!(summary_text));
    engine_meta.insert("unevaluable_count".into(), json!(unevaluable_count));
    engine_meta.insert("omitted_leads".into(), json!(omitted_leads));
    engine_meta.insert("amount_type".into(), json!("cag_quantified_impact"));

    Ok(EngineOutput {
        leads: top_leads,
        cleared_count,
        unevaluable_count,
        monetary_audited_inr: audited_out,
        omitted_leads,
        amount_type: "cag_quantified_impact".to_string(),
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
    fn m5_partial_year_actuals_only_is_unevaluable_while_full_year_or_be_evaluates() {
        let records = vec![
            // Partial-year (6 months) actuals-only with no BE/RE/annual denom -> unevaluable!
            rec(json!({
                "ministry_name": "Partial Dept",
                "actual_inr": 100_000_000.0,
                "q4_spend_inr": 50_000_000.0,
                "months_covered": 6
            })),
            // Full 12 months actuals-only -> evaluable & flags Q4 > 33%!
            rec(json!({
                "ministry_name": "FullYear Dept",
                "actual_inr": 100_000_000.0,
                "q4_spend_inr": 50_000_000.0,
                "months_covered": 12
            })),
        ];
        let out = run_m5(&records, &Context::new()).expect("m5");
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].entity_name, "FullYear Dept");
    }

    #[test]
    fn m5_preserves_literal_zero_actuals_and_na_march_pct_and_re_unrecorded_badge() {
        let records = vec![rec(json!({
            "ministry_name": "Zero Spend Ministry",
            "be_inr": 200_000_000.0,
            "actual_inr": 0.0,
            "march_pct": "NA",
            "q4_pct": "NA",
            "fiscal_year": "FY 2024-25"
        }))];
        let out = run_m5(&records, &Context::new()).expect("m5 zero actuals");
        assert_eq!(out.leads.len(), 1);
        let lead = &out.leads[0];
        assert_eq!(lead.anomaly_metrics.get("actual_inr"), Some(&json!(0.0)));
        assert_eq!(
            lead.anomaly_metrics.get("be_variance_pct"),
            Some(&json!(-100.0))
        );
        assert_eq!(
            lead.anomaly_metrics.get("march_share_pct"),
            Some(&Value::Null)
        );
        assert_eq!(lead.anomaly_metrics.get("q4_share_pct"), Some(&Value::Null));
        assert!(
            lead.title.contains("RE unrecorded"),
            "title should accurately state RE unrecorded: {}",
            lead.title
        );
    }

    #[test]
    fn m5_obds_scales_millions_and_billions_accurately() {
        assert_eq!(
            obds_unit_scale("Rs. in Millions"),
            (Some(1_000_000.0), "million".to_string())
        );
        assert_eq!(
            obds_unit_scale("INR in Billions"),
            (Some(1_000_000_000.0), "billion".to_string())
        );
        let records = vec![rec(json!({
            "demand_grant_no_en": "12",
            "demand_grant_desc_en": "Health Services",
            "state_ut_name_eng": "Assam",
            "budget_financial_year": "2024-25",
            "budget_amount_unit": "Rs. in Millions",
            "dept_name_en": "Health Department",
            "major_head_code": "2210",
            "major_head_desc_en": "Medical and Public Health",
            "budget_estimates_previous_financial_year": 100.0,
            "revised_estimates_previous_financial_year": 150.0
        }))];
        let out = run_m5(&records, &Context::new()).expect("m5 obds");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("be_inr"),
            Some(&json!(100_000_000.0))
        );
        assert_eq!(
            out.leads[0].anomaly_metrics.get("re_inr"),
            Some(&json!(150_000_000.0))
        );
    }

    #[test]
    fn m6_settlement_negation_handles_parenthetical_comma_and_newline_and_toc_filtering() {
        let (st1, _, _, _) = extract_dated_disposition(
            "The audit para was not, however, settled by the department.",
        );
        assert_ne!(
            st1, "settled",
            "parenthetical comma negation must not mark settled"
        );

        let (st2, _, _, _) = extract_dated_disposition("The audit observation was not\nsettled.");
        assert_ne!(st2, "settled", "newline negation must not mark settled");

        let (st3, _, _, _) = extract_dated_disposition(
            "The audit para was reconciled and settled by the department.",
        );
        assert_eq!(st3, "settled");

        // TOC line + real Para + bad page string
        let raw_pages = vec![rec(json!({
            "page": "not-a-number",
            "raw_text": "Para 2.1 Infructuous expenditure on bridge ...... 14\nPara 2.2 Infructuous expenditure on stalled highway project\nAudit observed infructuous expenditure of Rs. 15.50 crore. The audit para was not, however, settled and ATN remained pending for 3 years."
        }))];
        let out = run_m6(&raw_pages, &Context::new()).expect("m6");
        assert_eq!(out.leads.len(), 1);
        assert_eq!(
            out.leads[0].anomaly_metrics.get("para_id"),
            Some(&json!("Para 2.2"))
        );
        assert_eq!(out.leads[0].anomaly_metrics.get("page"), Some(&json!(1)));
        assert_ne!(
            out.leads[0].anomaly_metrics.get("atn_status"),
            Some(&json!("settled"))
        );
    }

    #[test]
    fn m5_and_m6_emit_omitted_leads_when_capped() {
        let mut recs = Vec::new();
        for i in 0..7 {
            recs.push(rec(json!({
                "para_id": format!("Para 1.{i}"),
                "ministry_name": format!("Ministry {i}"),
                "quantified_impact_inr": (i as f64 + 2.0) * INR_CRORE,
                "atn_status": "unresolved"
            })));
        }
        let mut ctx = Context::new();
        ctx.insert("max_leads".into(), json!(2));
        let out = run_m6(&recs, &ctx).expect("m6 cap");
        assert_eq!(out.leads.len(), 2);
        assert_eq!(out.omitted_leads, 5);
        assert_eq!(out.engine_meta.get("omitted_leads"), Some(&json!(5)));
    }

    #[test]
    fn m5_partial_year_spending_against_annual_be_is_not_flagged_as_shortfall() {
        // D-9: 50 Cr spent in 6 months against 100 Cr annual BE must NOT flag as -50% shortfall.
        let partial_cases = vec![
            rec(json!({
                "ministry_name": "Six Month Dept",
                "be_crore": 100.0,
                "actual_crore": 50.0,
                "months_covered": 6
            })),
            rec(json!({
                "ministry_name": "Incomplete Flag Dept",
                "be_crore": 100.0,
                "actual_crore": 50.0,
                "full_year_coverage": false
            })),
            rec(json!({
                "ministry_name": "IsFullYear False Dept",
                "be_crore": 100.0,
                "actual_crore": 50.0,
                "is_full_year": false
            })),
            rec(json!({
                "ministry_name": "Two Quarter Dept",
                "be_crore": 100.0,
                "actual_crore": 50.0,
                "quarters_covered": 2
            })),
            rec(json!({
                "ministry_name": "Elapsed Six Months Dept",
                "be_crore": 100.0,
                "actual_crore": 50.0,
                "months_elapsed": 6
            })),
        ];
        let out = run_m5(&partial_cases, &Context::new()).expect("m5 partial year");
        assert!(
            out.leads.is_empty(),
            "partial-year spending below annual BE must not emit shortfall leads: {:?}",
            out.leads
        );
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 5);

        // Partial-year monthly treasury rollup carrying be_inr (6 months Apr-Sep, 50 Cr / 100 Cr BE)
        let monthly_rows: Vec<Record> = ["Apr", "May", "Jun", "Jul", "Aug", "Sep"]
            .into_iter()
            .map(|m| {
                rec(json!({
                    "District": "Guntur",
                    "Major Head": "2210",
                    "Major Head Description": "Medical and Public Health",
                    "Year": 2025,
                    "Month": m,
                    "Amount": (50.0 / 6.0) * INR_CRORE,
                    "be_inr": 100.0 * INR_CRORE
                }))
            })
            .collect();
        let rollup_out = run_m5(&monthly_rows, &Context::new()).expect("m5 monthly partial");
        assert!(rollup_out.leads.is_empty());
        assert_eq!(rollup_out.unevaluable_count, 1);

        // Partial-year mid-year overrun (140 Cr spent in 6 months vs 100 Cr annual BE) DOES flag!
        let overrun = vec![rec(json!({
            "ministry_name": "Midyear Overrun Dept",
            "be_crore": 100.0,
            "actual_crore": 140.0,
            "months_covered": 6
        }))];
        let overrun_out = run_m5(&overrun, &Context::new()).expect("m5 partial overrun");
        assert_eq!(overrun_out.leads.len(), 1);
        assert_eq!(
            overrun_out.leads[0].anomaly_metrics.get("be_variance_pct"),
            Some(&json!(40.0))
        );

        // Partial-year RE-vs-BE shift (BE=100, RE=140, partial actual=50) flags ONLY the 40 Cr RE-vs-BE shift, not 90 Cr!
        let re_shift = vec![rec(json!({
            "ministry_name": "RE Shift Partial Dept",
            "be_crore": 100.0,
            "re_crore": 140.0,
            "actual_crore": 50.0,
            "months_covered": 6
        }))];
        let shift_out = run_m5(&re_shift, &Context::new()).expect("m5 partial re shift");
        assert_eq!(shift_out.leads.len(), 1);
        assert_eq!(
            shift_out.leads[0].anomaly_metrics.get("be_variance_pct"),
            Some(&Value::Null)
        );
        assert_eq!(
            shift_out.leads[0].anomaly_metrics.get("re_variance_pct"),
            Some(&Value::Null)
        );
        assert_eq!(
            shift_out.leads[0].anomaly_metrics.get("re_vs_be_shift_pct"),
            Some(&json!(40.0))
        );
        assert!((shift_out.leads[0].monetary_exposure_inr - 40.0 * INR_CRORE).abs() < 1.0);
    }

    #[test]
    fn checked_in_sovereign_lies_sgb_tasks_do_not_double_count_principal_exposure() {
        // D-32: Only the SGB anchor (67,322 Cr outstanding stock) and the separate CAG prior-period
        // adjustment (2,022 Cr) carry non-null SGB exposure; individual tranches and summary views
        // (0002..0043, 0071, 0072) must have null estimated_exposure_inr to avoid double-counting.
        let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../projects/sovereign-lies.json");
        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(&manifest_path).expect("read sovereign-lies.json"),
        )
        .expect("parse sovereign-lies.json");
        let tasks = manifest
            .get("tasks")
            .and_then(Value::as_array)
            .expect("tasks");

        let mut sgb_nonnull: Vec<(String, f64)> = Vec::new();
        for task in tasks {
            let tid = task.get("id").and_then(Value::as_str).unwrap_or("");
            let sl = task
                .get("payload")
                .and_then(|p| p.get("context"))
                .and_then(|c| c.get("sovereign_lies"))
                .and_then(Value::as_object)
                .expect("sovereign_lies");
            if sl.get("scheme_slug").and_then(Value::as_str) != Some("sovereign-gold-bond") {
                continue;
            }
            if let Some(exp) = sl.get("estimated_exposure_inr").and_then(Value::as_f64) {
                sgb_nonnull.push((tid.to_string(), exp));
            }
        }
        assert_eq!(
            sgb_nonnull.len(),
            2,
            "unexpected non-null SGB exposures: {sgb_nonnull:?}"
        );
        assert_eq!(sgb_nonnull[0].0, "p8-union-sgb-anchor-0001");
        assert!((sgb_nonnull[0].1 - 673_220_000_000.0).abs() < 1.0);
        assert_eq!(sgb_nonnull[1].0, "p8-union-sovereign-gold-bond-scheme-0069");
        assert!((sgb_nonnull[1].1 - 20_220_000_000.0).abs() < 1.0);
    }

    #[test]
    fn ec11_ec13_ec18_cga_effective_actual_treasury_and_m6_unevaluable_and_neutrality() {
        // EC-13 & EC-11: CGA row with be_inr=0 -> unevaluable; CGA row with actual_to_be_pct=120 & omitted actual_inr
        let cga_rows = vec![
            rec(json!({
                "record_type": "cga_monthly_account",
                "ministry_name": "Zero BE Head",
                "be_crore": 0.0,
                "actual_crore": 10.0
            })),
            rec(json!({
                "record_type": "cga_monthly_account",
                "ministry_name": "Capital Expenditure",
                "be_crore": 10_000.0,
                "actual_to_be_pct": 120.0,
                "months_elapsed_fy": 9
            })),
        ];
        let cga_out = run_m5(&cga_rows, &Context::new()).expect("m5 cga");
        assert_eq!(cga_out.unevaluable_count, 1);
        assert_eq!(cga_out.cleared_count, 0);
        assert_eq!(cga_out.leads.len(), 1);
        let lead = &cga_out.leads[0];
        assert!(lead.rule_triggered.contains("mid_year_BE_exceeded"));
        assert_eq!(
            lead.anomaly_metrics.get("actual_inr"),
            Some(&json!(12_000.0 * INR_CRORE))
        );
        assert!((lead.monetary_exposure_inr - 4_500.0 * INR_CRORE).abs() < 1.0);
        assert!(!lead.summary.contains("INR 0.00 Cr"));

        // EC-11: Lowercase monthly treasury with malformed rows -> counted in unevaluable_count
        let bad_treasury = vec![rec(json!({
            "month": "INVALID",
            "year": 0,
            "amount": 100.0,
            "district": "Guntur"
        }))];
        let treas_out = run_m5(&bad_treasury, &Context::new()).expect("m5 bad treasury");
        assert!(treas_out.leads.is_empty());
        assert_eq!(treas_out.cleared_count, 0);
        assert_eq!(treas_out.unevaluable_count, 1);

        // EC-11: M6 raw pages yielding zero paras -> unevaluable_count == raw_pages.len()
        let unparseable_pages = vec![
            rec(json!({"page": 1, "raw_text": "Scanned image cover page without paras"})),
            rec(json!({"page": 2, "raw_text": "Blank table of contents"})),
        ];
        let m6_empty = run_m6(&unparseable_pages, &Context::new()).expect("m6 unparseable");
        assert!(m6_empty.leads.is_empty());
        assert_eq!(m6_empty.cleared_count, 0);
        assert_eq!(m6_empty.unevaluable_count, 2);

        // EC-18: M6 neutralizes linked_evidence_sentence in anomaly_metrics
        let m6_neut = run_m6(
            &[rec(json!({
                "para_id": "Para 3.1",
                "ministry_name": "Ministry of Roads",
                "quantified_impact_inr": 5.0 * INR_CRORE,
                "atn_status": "unresolved",
                "linked_evidence_sentence": "Audit observed Rs 5 crore siphoned from grant"
            }))],
            &Context::new(),
        )
        .expect("m6 neut");
        assert_eq!(m6_neut.leads.len(), 1);
        let sent = m6_neut.leads[0]
            .anomaly_metrics
            .get("linked_evidence_sentence")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(sent).is_empty());
    }

    #[test]
    fn audit_19_and_25_m6_pac_atr_negation_line_wrap_and_reply_not_pending() {
        // #19: Passive negations ("has not been tabled", "had not been filed", "was never tabled",
        // parentheticals, and line-wrapped text) must return Some(false), NEVER Some(true)!
        for neg_case in [
            "PAC ATR has not been tabled in Parliament.",
            "PAC ATR had not been filed by the ministry.",
            "PAC ATR has not yet been submitted to the Committee.",
            "PAC ATR was never tabled before the House.",
            "PAC ATR has not, however, been filed.",
            "PAC ATR has not\nbeen tabled in Parliament.",
        ] {
            let (_, _, _, pac) = extract_dated_disposition(neg_case);
            assert_eq!(
                pac,
                Some(false),
                "negated PAC ATR must be Some(false): {neg_case}"
            );
        }
        let (_, _, _, pac_pos) = extract_dated_disposition("PAC ATR was tabled in Parliament.");
        assert_eq!(pac_pos, Some(true));

        // #19: Line-wrapped pending duration must extract years_pending from norm_text
        let (_, yp_wrap, _, _) = extract_dated_disposition("ATN remained\npending for 3 years.");
        assert_eq!(yp_wrap, Some(3.0));

        // #25: Furnished reply sentence with two dates when atn_status == "unrecorded" must NOT compute years_pending
        let (st_reply, yp_reply, _, _) = extract_dated_disposition(
            "The department furnished its reply in May 2024 on the audit observation of January 2021.",
        );
        assert_eq!(st_reply, "unrecorded");
        assert_eq!(
            yp_reply, None,
            "submitted reply with unrecorded status must not fabricate years_pending"
        );

        // Truly unresolved sentence with two dates still computes years_pending
        let (st_unres, yp_unres, _, _) = extract_dated_disposition(
            "Audit issued the observation in January 2021 and the departmental reply remained awaited as of May 2024.",
        );
        assert_eq!(st_unres, "unresolved");
        assert!(yp_unres.is_some_and(|y| y > 3.0));
    }

    #[test]
    fn audit_21_monthly_treasury_na_amount_not_coerced_to_zero() {
        // #21: Apr-Feb "NA" + March 10M must NOT roll up as 12 months / 100% March Rush!
        let mut rows: Vec<Record> = [
            "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec", "Jan", "Feb",
        ]
        .into_iter()
        .map(|m| {
            let yr = if matches!(m, "Jan" | "Feb") {
                2025
            } else {
                2024
            };
            rec(json!({
                "District": "Guntur",
                "Major Head": "2210",
                "Major Head Description": "Medical",
                "Year": yr,
                "Month": m,
                "Amount": "NA"
            }))
        })
        .collect();
        rows.push(rec(json!({
            "District": "Guntur",
            "Major Head": "2210",
            "Major Head Description": "Medical",
            "Year": 2025,
            "Month": "Mar",
            "Amount": 10_000_000.0
        })));
        let out = run_m5(&rows, &Context::new()).expect("m5 #21");
        assert!(
            out.leads.is_empty(),
            "11 NA months + 1 March row must not fabricate a Critical 100% March Rush lead: {:?}",
            out.leads
        );
        assert!(out.unevaluable_count >= 12);
    }

    #[test]
    fn audit_22_cga_receipts_not_expenditure_and_missing_months_elapsed_not_fabricated() {
        // #22(a): Capital/loan receipt rows must NOT fire GFR Rule 62(3) Q4 expenditure backlog alerts
        let receipt_rows = vec![
            rec(json!({
                "record_type": "cga_monthly_account",
                "ministry_name": "Non-Debt Capital Receipts",
                "be_crore": 50_000.0,
                "actual_crore": 25_000.0,
                "months_elapsed_fy": 9
            })),
            rec(json!({
                "record_type": "cga_monthly_account",
                "ministry_name": "Recovery of Loans",
                "be_crore": 20_000.0,
                "actual_crore": 10_000.0,
                "months_elapsed_fy": 9
            })),
            rec(json!({
                "record_type": "cga_monthly_account",
                "ministry_name": "Market Loans",
                "be_crore": 100_000.0,
                "actual_crore": 50_000.0,
                "months_elapsed_fy": 9
            })),
        ];
        let out_rcpt = run_m5(&receipt_rows, &Context::new()).expect("m5 #22 receipts");
        for lead in &out_rcpt.leads {
            assert!(
                !lead.rule_triggered.contains("implied_Q4_remaining"),
                "receipt/financing row must not trigger GFR Rule 62(3) expenditure backlog: {}",
                lead.rule_triggered
            );
        }

        // #22(b): Missing/null months_elapsed_fy must NOT fabricate months_elapsed=9 (75% benchmark)
        let null_month_rows = vec![
            rec(json!({
                "record_type": "cga_monthly_account",
                "ministry_name": "Capital Expenditure",
                "be_crore": 10_000.0,
                "actual_crore": 1_500.0,
                "months_elapsed_fy": Value::Null
            })),
            rec(json!({
                "record_type": "cga_monthly_account",
                "ministry_name": "Revenue Expenditure",
                "be_crore": 10_000.0,
                "actual_crore": 12_000.0,
                "months_elapsed_fy": Value::Null
            })),
        ];
        let out_nm = run_m5(&null_month_rows, &Context::new()).expect("m5 #22 null months");
        assert_eq!(
            out_nm.unevaluable_count, 1,
            "missing months_elapsed_fy without BE overrun must be unevaluable"
        );
        assert_eq!(out_nm.cleared_count, 0);
        assert_eq!(
            out_nm.leads.len(),
            1,
            "BE overrun still fires even when months_elapsed_fy is null"
        );
        assert!(out_nm.leads[0]
            .rule_triggered
            .contains("mid_year_BE_exceeded"));
        assert!(!out_nm.leads[0]
            .rule_triggered
            .contains("pro_rata_pacing_gap"));
        assert_eq!(
            out_nm.leads[0].anomaly_metrics.get("months_elapsed_fy"),
            Some(&Value::Null)
        );
    }

    #[test]
    fn audit_23_m5_be_only_and_m6_unresolved_impactless_are_unevaluable() {
        // #23 M5: BE-only row has 0 computable ratios -> unevaluable, NOT cleared
        let be_only = vec![rec(json!({
            "ministry_name": "BE Only Ministry",
            "be_crore": 500.0
        }))];
        let out_m5 = run_m5(&be_only, &Context::new()).expect("m5 #23");
        assert!(out_m5.leads.is_empty());
        assert_eq!(out_m5.cleared_count, 0);
        assert_eq!(out_m5.unevaluable_count, 1);

        // #23 M6: Unresolved/pending CAG para with neither quantified_impact_inr nor years_pending -> unevaluable, NOT cleared!
        let m6_unresolved = vec![
            rec(json!({
                "para_id": "Para 4.1",
                "ministry_name": "Ministry of Finance",
                "atn_status": "unresolved"
            })),
            rec(json!({
                "para_id": "Para 4.2",
                "ministry_name": "Ministry of Finance",
                "atn_status": "pending"
            })),
        ];
        let out_m6 = run_m6(&m6_unresolved, &Context::new()).expect("m6 #23");
        assert!(out_m6.leads.is_empty());
        assert_eq!(out_m6.cleared_count, 0);
        assert_eq!(out_m6.unevaluable_count, 2);
    }

    #[test]
    fn audit_24_m5_waived_pacing_severity_and_non_breaching_variance_exposure() {
        // #24(a): MoF-waived 26% March spend on a small variance lead must NOT escalate severity to Critical
        let waived = vec![rec(json!({
            "ministry_name": "Waived Dept",
            "be_crore": 100.0,
            "re_crore": 130.0,
            "march_pct": 26.0,
            "mof_waiver_recorded": true
        }))];
        let out_w = run_m5(&waived, &Context::new()).expect("m5 #24 waived");
        assert_eq!(out_w.leads.len(), 1);
        assert_eq!(
            out_w.leads[0].severity,
            Severity::Medium,
            "MoF-waived March spend must not escalate variance lead to Critical"
        );

        // #24(b): BE=1000 Cr, RE=760 Cr (-24%, non-breaching, diff 240 Cr), Actual=955 Cr (+25.66% vs RE, breaching, diff 195 Cr)
        // Exposure must be 195 Cr from breaching pair, NOT 240 Cr from non-breaching BE-vs-RE pair!
        let non_breach_pair = vec![rec(json!({
            "ministry_name": "Variance Dept",
            "be_crore": 1000.0,
            "re_crore": 760.0,
            "actual_crore": 955.0
        }))];
        let out_v = run_m5(&non_breach_pair, &Context::new()).expect("m5 #24 pair");
        assert_eq!(out_v.leads.len(), 1);
        assert!(
            (out_v.leads[0].monetary_exposure_inr - 195.0 * INR_CRORE).abs() < 1.0,
            "exposure must come from breaching RE-vs-Actual pair (195 Cr), not non-breaching BE-vs-RE (240 Cr): {}",
            out_v.leads[0].monetary_exposure_inr
        );
    }

    #[test]
    fn audit_30_m6_short_pdf_falls_back_to_numbered_matches() {
        // #30: Short CAG PDF with 1 unquantified legacy "Para 1.1" reference + 2 quantified numbered findings
        let raw_text = [
            "Para 1.1 Overview of departmental audit background",
            "This report covers audit observations for FY 2023-24.",
            "2.1 Infructuous expenditure on stalled bridge works",
            "Audit observed infructuous expenditure of Rs. 12.50 crore on incomplete piers.",
            "2.2 Avoidable expenditure on delayed procurement",
            "The department incurred avoidable expenditure of Rs. 8.00 crore due to contract delays.",
        ]
        .join("\n");
        let pages = vec![rec(json!({
            "page": 1,
            "raw_text": raw_text
        }))];
        let out = run_m6(&pages, &Context::new()).expect("m6 #30");
        assert_eq!(
            out.leads.len(),
            2,
            "short PDF with 2 quantified numbered findings and 1 inline Para 1.1 ref must extract both findings"
        );
    }

    #[test]
    fn audit_12_fiscal_m5_and_m6_pass_run_engine_neutrality_lint() {
        // #12 M5 OBDS: Real Assam OBDS row with "Directorate of Vigilance and Anti-Corruption"
        let obds_rows = vec![rec(json!({
            "demand_grant_no_en": "CORRUPTION-12",
            "demand_grant_desc_en": "Vigilance and Anti-Corruption Directorate",
            "state_ut_name_eng": "Assam",
            "budget_financial_year": "2024-25",
            "budget_amount_unit": "Rs. in Lakhs",
            "dept_name_en": "Directorate of Vigilance and Anti-Corruption",
            "major_head_code": "2055",
            "major_head_desc_en": "Anti-Corruption and Fraud Control",
            "budget_estimates_previous_financial_year": 100.0,
            "revised_estimates_previous_financial_year": 200.0
        }))];
        let out_obds = crate::run_engine("M5", &obds_rows, &Context::new())
            .expect("run_engine M5 must neutralize obds_agency/obds_major_head/demand_no");
        assert_eq!(out_obds.leads.len(), 1);

        // #12 M5 CGA: Forbidden term in demand_no / report_period
        let cga_toxic = vec![rec(json!({
            "record_type": "cga_monthly_account",
            "demand_no": "CGA-FRAUD-01",
            "ministry_name": "Capital Expenditure (Anti-Corruption)",
            "report_period": "Dec 2024 Anti-Theft Review",
            "be_crore": 10_000.0,
            "actual_crore": 12_000.0,
            "months_elapsed_fy": 9
        }))];
        let out_cga = crate::run_engine("M5", &cga_toxic, &Context::new())
            .expect("run_engine M5 CGA must pass neutrality lint");
        assert_eq!(out_cga.leads.len(), 1);

        // #12 M6: Forbidden terms in para_id, typology, status, amount_linkage, disposition_evidence_date
        let m6_toxic = vec![rec(json!({
            "para_id": "Para-FRAUD-1.1",
            "ministry_name": "Directorate of Anti-Corruption",
            "typology": "anti_corruption_fraud_review",
            "atn_status": "unresolved_bribery_inquiry",
            "amount_linkage": "theft_audit_table",
            "disposition_evidence_date": "2024-05-01-scam-note",
            "quantified_impact_inr": 5.0 * INR_CRORE,
            "years_pending": 3.0
        }))];
        let out_m6 = crate::run_engine("M6", &m6_toxic, &Context::new())
            .expect("run_engine M6 must pass neutrality lint on para_id/typology/status/amount_linkage/disposition_date");
        assert_eq!(out_m6.leads.len(), 1);
    }

    #[test]
    fn vb_hardening_fiscal_year_overflow_finiteness_nested_neutralize_schema_subheads_q4_and_m6_uts(
    ) {
        // VB-H60: Year 1e20 must NOT panic/wrap; tiny denominator be=1e-308 must NOT emit +inf% breach
        let overflow_treasury = vec![rec(json!({
            "District": "Guntur",
            "Major Head": "2210",
            "Major Head Description": "Medical",
            "Year": 1e20,
            "Month": "Apr",
            "Amount": 100.0
        }))];
        let out_yr = run_m5(&overflow_treasury, &Context::new()).expect("m5 huge year");
        assert!(out_yr.leads.is_empty());
        assert_eq!(out_yr.unevaluable_count, 1);

        let tiny_denom = vec![rec(json!({
            "ministry_name": "Tiny BE Dept",
            "be_inr": 1e-308,
            "actual_inr": 1000.0
        }))];
        let out_tiny = run_m5(&tiny_denom, &Context::new()).expect("m5 tiny denom");
        assert!(
            out_tiny.leads.is_empty(),
            "overflowing +inf% variance must NOT emit a false breach: {:?}",
            out_tiny.leads
        );
        assert_eq!(out_tiny.unevaluable_count, 1);

        // VB-M103 + VB-H57 + VB-H58 + VB-M102: Nested array/object with forbidden terms & deep nesting
        // in obds_agency / coppy_pct, hostile source_url, hostile jurisdiction/FY, and max_leads=0
        let mut deep_arr = json!(["fraud", {"bribery": "siphoning"}]);
        for _ in 0..40 {
            deep_arr = json!([deep_arr]);
        }
        let m5_hostile = vec![rec(json!({
            "ministry_name": "Hostile Meta Ministry",
            "jurisdiction": "State:Fraud Pradesh",
            "fiscal_year": "FY-Scam-2024",
            "be_crore": 100.0,
            "actual_crore": -10.0,
            "obds_agency": deep_arr,
            "source_url": "javascript:alert(1)"
        }))];
        let mut ctx_zero = Context::new();
        ctx_zero.insert("max_leads".into(), json!(0));
        ctx_zero.insert("q4_ceiling_pct".into(), json!(-5.0));
        ctx_zero.insert("variance_ceiling_pct".into(), json!(0.0));
        let out_hostile =
            crate::run_engine("M5", &m5_hostile, &ctx_zero).expect("run_engine M5 nested hostile");
        assert_eq!(out_hostile.leads.len(), 1);
        let lead = &out_hostile.leads[0];
        // Net-negative actual preserved instead of "unrecorded"
        assert_eq!(
            lead.anomaly_metrics.get("actual_inr"),
            Some(&json!(-10.0 * INR_CRORE))
        );
        assert!(lead.summary.contains("net negative"));
        assert_eq!(
            lead.citations[0].source_url.as_deref(),
            Some("https://cga.nic.in/")
        );
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(&lead.jurisdiction).is_empty());
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(&lead.fiscal_year).is_empty());

        // VB-M102: direct cap_leads_deterministically clamps <=0 to default and >50 to 50
        let many_leads: Vec<AuditLead> = (0..60)
            .map(|i| AuditLead {
                title: format!("Lead {i}"),
                entity_name: format!("Ministry {i:02}"),
                monetary_exposure_inr: (i + 1) as f64,
                ..Default::default()
            })
            .collect();
        let (capped_zero, _) = cap_leads_deterministically(many_leads.clone(), &ctx_zero, 5);
        assert_eq!(capped_zero.len(), 5);
        let mut ctx_huge = Context::new();
        ctx_huge.insert("max_leads".into(), json!(1000));
        let (capped_huge, _) = cap_leads_deterministically(many_leads, &ctx_huge, 5);
        assert_eq!(capped_huge.len(), 50);

        // VB-M104: Multi-record schema detection (stray header at index 0), multi-subhead BE sum,
        // and partial-Q4 (jan_inr only) NOT synthesizing full Q4
        let multi_subhead_treasury = vec![
            rec(json!({"header_note": "Treasury Export"})),
            rec(json!({
                "District": "Guntur",
                "Major Head": "2210",
                "Major Head Description": "Medical",
                "Sub Head": "01-Primary",
                "Year": 2024,
                "Month": "Apr",
                "Amount": 50.0 * INR_CRORE,
                "be_inr": 60.0 * INR_CRORE
            })),
            rec(json!({
                "District": "Guntur",
                "Major Head": "2210",
                "Major Head Description": "Medical",
                "Sub Head": "02-Secondary",
                "Year": 2024,
                "Month": "Apr",
                "Amount": 35.0 * INR_CRORE,
                "be_inr": 40.0 * INR_CRORE
            })),
        ];
        let (rolled, skipped) = rollup_monthly_treasury(&multi_subhead_treasury);
        assert_eq!(skipped, 1, "stray header row skipped");
        assert_eq!(rolled.len(), 1);
        assert_eq!(
            rolled[0].get("be_inr"),
            Some(&json!(100.0 * INR_CRORE)),
            "distinct subhead BEs must sum (60 + 40 = 100 Cr)"
        );

        let partial_q4 = vec![rec(json!({
            "ministry_name": "Jan Only Dept",
            "be_crore": 100.0,
            "jan_inr": 50.0 * INR_CRORE
        }))];
        let out_pq4 = run_m5(&partial_q4, &Context::new()).expect("m5 partial q4");
        assert!(
            out_pq4.leads.is_empty(),
            "single-month jan_inr must NOT synthesize full Q4 spend"
        );
        assert_eq!(out_pq4.unevaluable_count, 1);

        // VB-L69: M6 sorts pages, tracks per-page source_url, does NOT map bare "bhopal" to MP,
        // and maps all 8 UTs with "UT:" prefix.
        let (_, jur_bhopal, _) = detect_report_metadata(
            "Report No. 1 of 2025 Union Audit of AIIMS Bhopal operations",
            "https://cag.gov.in/union.pdf",
        );
        assert_eq!(jur_bhopal, "Union of India");
        let (_, jur_ladakh, _) = detect_report_metadata(
            "Report No. 2 of 2025 Administration of Ladakh finance accounts",
            "https://cag.gov.in/ladakh.pdf",
        );
        assert_eq!(jur_ladakh, "UT:Ladakh");
        let (_, jur_delhi, _) = detect_report_metadata(
            "Report No. 3 of 2025 Government of NCT of Delhi",
            "https://cag.gov.in/delhi.pdf",
        );
        assert_eq!(jur_delhi, "UT:Delhi");

        let unsorted_pages = vec![
            rec(json!({
                "page": 5,
                "source_url": "https://cag.gov.in/page5.pdf",
                "raw_text": "Para 2.2 Avoidable expenditure on delayed highway\nAudit observed avoidable expenditure of Rs. 20.00 crore."
            })),
            rec(json!({
                "page": 2,
                "source_url": "https://cag.gov.in/page2.pdf",
                "raw_text": "Para 2.1 Infructuous expenditure on stalled bridge\nAudit observed infructuous expenditure of Rs. 15.00 crore."
            })),
        ];
        let out_m6_pages = run_m6(&unsorted_pages, &Context::new()).expect("m6 unsorted pages");
        assert_eq!(out_m6_pages.leads.len(), 2);
        let p2 = out_m6_pages
            .leads
            .iter()
            .find(|l| l.anomaly_metrics["para_id"] == json!("Para 2.1"))
            .expect("Para 2.1");
        let p5 = out_m6_pages
            .leads
            .iter()
            .find(|l| l.anomaly_metrics["para_id"] == json!("Para 2.2"))
            .expect("Para 2.2");
        assert_eq!(p2.anomaly_metrics["page"], json!(2));
        assert_eq!(
            p2.citations[0].source_url.as_deref(),
            Some("https://cag.gov.in/page2.pdf")
        );
        assert_eq!(p5.anomaly_metrics["page"], json!(5));
        assert_eq!(
            p5.citations[0].source_url.as_deref(),
            Some("https://cag.gov.in/page5.pdf")
        );
    }

    #[test]
    fn vb2_h27_h28_m33_l10_l16_l17_fiscal_fixes() {
        // VB2-AWD-M33: negative impact -> unevaluable (never cleared), negative years/cycles never emitted
        let neg_impact = rec(json!({
            "para_id": "Para 1.1",
            "quantified_impact_inr": -50_000_000.0
        }));
        let out_neg = run_m6(&[neg_impact], &Context::new()).unwrap();
        assert_eq!(out_neg.cleared_count, 0);
        assert_eq!(out_neg.unevaluable_count, 1);

        let mixed_neg = rec(json!({
            "para_id": "Para 1.2",
            "quantified_impact_inr": 50_000_000.0,
            "years_pending": -4,
            "repeat_cycle_count": -2
        }));
        let out_mixed = run_m6(&[mixed_neg], &Context::new()).unwrap();
        assert_eq!(out_mixed.leads.len(), 1);
        assert_eq!(
            out_mixed.leads[0].anomaly_metrics["years_pending"],
            Value::Null
        );
        assert_eq!(
            out_mixed.leads[0].anomaly_metrics["repeat_cycle_count"],
            json!(1)
        );
        assert!(!out_mixed.leads[0].summary.contains("-4"));
        assert!(!out_mixed.leads[0].summary.contains("-2"));

        // VB2-AWD-L16: bare "Madhya Pradesh" in Union CAG report must NOT misattribute to State:Madhya Pradesh
        let (_, jur_union, _) = detect_report_metadata(
            "Report No. 5 of 2025 Union Government Audit sampled works in Bihar, Gujarat, and Madhya Pradesh.",
            "https://cag.gov.in/union/report-5.pdf",
        );
        assert_eq!(jur_union, "Union of India");
        let (_, jur_mp, _) = detect_report_metadata(
            "Report No. 2 of 2025 Government of Madhya Pradesh Finance Accounts",
            "https://cag.gov.in/state/madhya-pradesh.pdf",
        );
        assert_eq!(jur_mp, "State:Madhya Pradesh");

        // VB2-AWD-H27 & H28: M6 excerpt scrubs PII before slicing AND neutralizes after truncation
        let long_pad =
            "Audit observed avoidable expenditure of Rs. 25.00 crore across district works "
                .repeat(3);
        let pii_and_statute_rec = rec(json!({
            "para_id": "Para 3.1",
            "quantified_impact_inr": 250_000_000.0,
            "summary_text": format!("{long_pad}Prevention of Corruption Act 1988 and Aadhaar 2345 6789 0124")
        }));
        let res_m6 = crate::registry::run_engine("M6", &[pii_and_statute_rec], &Context::new())
            .expect("M6 must pass registry neutrality & PII lint even when statutory phrase crosses 240-char boundary");
        assert_eq!(res_m6.leads.len(), 1);
        let cit_exc = res_m6.leads[0].citations[0]
            .excerpt
            .as_deref()
            .unwrap_or("");
        assert!(!cit_exc.contains("2345 6789"));
        assert!(aiwatchdogs_core::safety::scan_forbidden_terms(cit_exc).is_empty());

        // VB2-AWD-L17: round_dp overflow guard & M5 q4 ceiling arithmetic without overflow
        assert_eq!(round_dp(1e307, 2), 1e307);
        let huge_m5 = rec(json!({
            "entity_name": "Dept Extreme",
            "be_inr": 1e307_f64,
            "q4_spend_inr": 5e306_f64,
            "actual_inr": 1e307_f64,
            "fiscal_year": "2024-25"
        }));
        let out_m5_big = run_m5(&[huge_m5], &Context::new()).unwrap();
        assert_eq!(out_m5_big.leads.len(), 1);
        assert!(out_m5_big.leads[0].monetary_exposure_inr > 0.0);
        assert!(out_m5_big.leads[0].monetary_exposure_inr.is_finite());

        // VB2-AWD-L10: direct run_m5 and run_m6 enforce internal digest gate
        let mut bad_ctx = Context::new();
        bad_ctx.insert("digest_verified".into(), json!(false));
        assert_eq!(run_m5(&[], &bad_ctx).unwrap().unevaluable_count, 1);
        assert_eq!(run_m6(&[], &bad_ctx).unwrap().unevaluable_count, 1);
    }
}
