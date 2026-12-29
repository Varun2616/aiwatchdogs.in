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
use aiwatchdogs_core::numbers::{parse_decimal, to_float_opt_strict as to_float_opt, to_int_opt};
use aiwatchdogs_core::safety::{sanitize_external_neutrality_text, scrub_pii};
use chrono::{Datelike, Months, NaiveDate};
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

// Real CAG numbered audit section heading format (2-, 3-, or 4-level numbering, e.g. 3.4, 3.4.3, 3.4.3.3)
static NUMBERED_SECTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(\d+\.\d+(?:\.\d+){0,2})[ \t]+([A-Z][^\n]{12,130})$")
        .expect("valid static regex")
});

// Chapter header marking transition into a different chapter (must not match running same-chapter page headers).
static CHAPTER_BOUNDARY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t]*Chapter[ \t]*(?:[-–:][ \t]*|[ \t]+)(\d{1,2})(?:[ \t]*[-–:][ \t]*|[ \t]{2,})[A-Z]")
        .expect("valid static regex")
});

// Standalone Appendix / Annexure / Recommendations section boundary preventing cross-section bleed.
static SECTION_END_BOUNDARY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)^[ \t]*(?:Appendix|Annexure)[ \t]*[-–:]?[ \t]*(?:\d+(?:\.\d+)*(?:\s*\([a-z0-9]+\))?|[IVX]+|[A-Z])[ \t]*$|^[ \t]*Recommendations[ \t]*:?[ \t]*$",
    )
    .expect("valid static regex")
});

const MAX_CAG_SECTION_SCAN_BYTES: usize = 16_000;

// Prefer compound units before their shorter prefixes.
static RUPEE_AMOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:₹|\bINR|\bRs\.?)\s*([0-9,]+(?:\.[0-9]+)?)\s*((?:(?:lakhs?|lacs?|thousands?|hundreds?)\s+)?(?:crores?\b|crs?\b\.?)|(?:(?:hundreds?\s+)?(?:lakhs?|lacs?)|thousands?|millions?|billions?)\b)",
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
        r"(?i)\b(?:infructuous|unfruitful|avoidable|excess\s+payment|excess\s+expenditure|extra\s+expenditure|extra\s+cost|idle\s+(?:outlay|investment|expenditure|funds?|machinery|equipment|asset)|irregular(?:ly)?|diversion|non[\s-]?recovery|short\s+recovery|non[\s-]?levy|short\s+levy|undue\s+benefit|cost\s+overrun|loss\s+of|wasteful|overpayment|unauthorised|unauthorized|unrecovered|unutilised|unutilized|remained\s+unspent|blocking\s+of\s+funds|under[\s-]?assessment|short\s+collection|non[\s-]?realisation|non[\s-]?realization|non[\s-]?release|depletion|financial\s+impact|quantified\s+impact|audit\s+impact|incurred\s+(?:an?\s+)?(?:avoidable|infructuous|unfruitful|extra|irregular|wasteful)|resulted\s+in\s+(?:a\s+)?(?:loss|excess|avoidable|extra|unfruitful|infructuous))\b",
    )
    .expect("valid static regex")
});

// Require a local connection to the amount. A sanction, allocation or
// second figure in the same sentence does not quantify an observation.
static SPAN_BOUNDARY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:budget|allocat(?:ed|ion)|sanction(?:ed)?|approved|project\s+cost|total\s+cost|contract\s+value|out\s+of|against\s+a|received\s+a|unquantified)\b",
    )
    .expect("valid static regex")
});
static AMOUNT_CONTEXT_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:budget|allocat(?:ed|ion)|sanction(?:ed)?|approved|project\s+cost|total\s+cost|contract\s+value|out\s+of|against\s+a|received\s+a)\b[^.;!?\n]{0,25}$",
    )
    .expect("valid static regex")
});
static NEGATED_IMPACT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:(?:no|not|never|without|nil)\s+(?:(?:any|such|further|direct|actual|financial|audit|evidence\s+of|proof\s+of|instance\s+of|case\s+of|finding\s+of|trace\s+of|sign\s+of|establish(?:ed)?|found|observed|incurred|resulted\s+in|a|an|the)\s+){0,4}|(?:denied|refuted|disputed|alleged|allegation\s+of|unsubstantiated)\s+(?:(?:a|an|the)\s+)?)$").expect("valid static regex")
});
static IMPACT_DENIAL_AFTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:(?:has|was|is|were|could|had|been|be|found|later)\s+){0,5}(?:(?:not|never)\s+(?:yet\s+)?(?:(?:be|been|found)\s+)?(?:substantiated|established|proved|proven|confirmed|sustained|corroborated|tenable|incurred|occur(?:red)?|exist(?:ed)?)|refuted|denied|disputed|unsubstantiated|ruled\s+out)\b").expect("valid static regex")
});

static EXPLICIT_PENDING_DURATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:atn|action\s+taken\s+note|reply|response|para(?:graph)?|observation)\b[^\n.;]{0,90}?\b(?:pending|unresolved|awaited|overdue)\s+(?:for\s+)?(?:over\s+|more\s+than\s+)?(\d+(?:\.\d+)?)\s*(years?|yrs?|months?)\b",
    )
    .expect("valid static regex")
});

static EXPLICIT_DATE_IN_TEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(\d{1,2})\s+(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(20\d{2})|(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(20\d{2})|(20\d{2}-\d{2}-\d{2}))\b",
    )
    .expect("valid static regex")
});

static OBDS_BOOK_FY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:f\.?\s*y\.?\s*)?(20[0-9]{2})\s*[-–/]\s*([0-9]{2}|[0-9]{4})$")
        .expect("valid static regex")
});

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
        r"(?i)\b(?:atn|action\s+taken\s+note|departmental\s+reply|reply|response|para(?:graph)?|observation)\b[^\n.;]{0,90}?\b(?:overdue|unresolved|awaited|not\s+furnished|not\s+received|pending|still\s+awaited|no\s+reply)\b",
    )
    .expect("valid static regex")
});

static PAC_ATR_NOT_FILED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\bpac\s+atr\b[^\n.;:]{0,70}?\b(?:(?:(?:(?:can|could|will|would|shall|should|may|might|has|have|had|is|are|was|were|do|does|did)\s+not|cannot|can't|couldn't|won't|wouldn't|hasn't|haven't|isn't|aren't|wasn't|weren't|not|never|nor|neither\s+(?:[a-z]+\s+){0,3}nor)(?:\s+(?:yet|still|so\s+far|as\s+yet|finally|fully|properly|formally|duly|however|therefore|to\s+be|been|be)){0,4}(?:\s*,\s*[^.,;:\n]{1,40},)?(?:\s+(?:yet|still|so\s+far|as\s+yet|finally|fully|properly|formally|duly|however|therefore|to\s+be|been|be)){0,4}|yet\s+to\s+be(?:\s+(?:finally|fully|properly|formally|duly))?)\s+(?:tabled|filed|submitted|received|furnished)|pending|awaited)\b|\bno\s+pac\s+atr\b[^\n.;:]{0,50}?\b(?:tabled|filed|submitted|received|furnished)\b)",
    )
    .expect("valid static regex")
});

static PAC_ATR_FILED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bpac\s+atr\b[^\n.]{0,40}?\b(?:tabled|filed|submitted)\b")
        .expect("valid static regex")
});

static ATN_NOT_PENDING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:(?:not|never|no\s+longer)\s+(?:(?:yet|still|any\s+longer|be|been|remaining|remained|considered|treated\s+as)\s+){0,3}|no\s+(?:(?:further|such|audit|departmental)\s+){0,2}(?:atns?|action\s+taken\s+notes?|repl(?:y|ies)|responses?|para(?:graph)?s?|observations?)\s+(?:(?:is|are|was|were|remains?|remained|stood)\s+)?(?:still\s+)?)\b(?:pending|unresolved|awaited|overdue)\b").expect("valid static regex")
});
static PLANNED_ACTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:(?:will|would|could|should|shall|can|might|may|must)\s+(?:still\s+)?(?:be|have\s+been)|(?:proposed|planned|expected|likely|due|requested|scheduled|recommended|yet|remains)\s+to\s+be|(?:if|unless)\s+(?:it\s+is\s+)?)(?:\s+(?:yet|still|finally|fully|properly|formally|soon|shortly|eventually|duly))?\s*(?:settled|dropped|closed|tabled|filed|submitted)\b\z").expect("valid static regex")
});

static REPEATED_OBSERVATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:(?:repeat(?:ed)?|recurring)\s+(?:audit\s+)?(?:(?:finding|observation|objection|para(?:graph)?)s?|irregularit(?:y|ies))|(?:same|similar)\s+(?:audit\s+)?(?:(?:finding|observation|objection|issue)s?|irregularit(?:y|ies))\s+(?:was\s+|were\s+|had\s+been\s+)?(?:also\s+)?(?:raised|reported|noted|observed|flagged|pointed\s+out)\s+(?:in|during)\s+(?:(?:the|a|an)\s+)?(?:earlier|previous|prior)\s+audit)\b").expect("valid static regex")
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

fn to_float(val: Option<&Value>, default: f64) -> f64 {
    to_float_opt(val).unwrap_or(default)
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
    for dt_fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
    ] {
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(&raw, dt_fmt) {
            return Some(dt.date());
        }
    }
    for fmt in [
        "%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d-%b-%Y", "%d %b %Y", "%d %B %Y",
    ] {
        if let Ok(dt) = NaiveDate::parse_from_str(&raw, fmt) {
            return Some(dt);
        }
    }
    None
}

fn is_missing_placeholder(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "" | "na" | "n/a" | "n.a." | "null" | "none" | "nil" | "-" | "--"
    )
}

fn get_inr_opt(rec: &Record, inr_key: &str, crore_key: &str) -> Option<f64> {
    let inr_str = val_to_clean_str(rec.get(inr_key));
    if !is_missing_placeholder(&inr_str) {
        return to_float_opt(rec.get(inr_key));
    }
    let crore_str = val_to_clean_str(rec.get(crore_key));
    if !is_missing_placeholder(&crore_str) {
        return to_float_opt(rec.get(crore_key))
            .map(|cr| cr * INR_CRORE)
            .filter(|v| v.is_finite());
    }
    None
}

fn get_inr(rec: &Record, inr_key: &str, crore_key: &str) -> f64 {
    get_inr_opt(rec, inr_key, crore_key).unwrap_or(0.0)
}

fn obds_book_year(rec: &Record) -> Option<u32> {
    let raw = rec.get("budget_financial_year")?.as_str()?.trim();
    let year = OBDS_BOOK_FY_RE.captures(raw)?;
    let start = year[1].parse::<u32>().ok()?;
    let end = year[2].parse::<u32>().ok()?;
    let expected = if year[2].len() == 2 {
        (start + 1) % 100
    } else {
        start + 1
    };
    (end == expected).then_some(start)
}

fn fiscal_label(start: u32) -> String {
    format!("FY {start}-{:02}", (start + 1) % 100)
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

fn obds_unit_scale(unit_raw: &str) -> (Option<f64>, String) {
    // Reject slash-separated alternative scale cells like "lakh/crore" or
    // "crore / lakh" (never treat "/" between two scale units as compound
    // multiplication, while still allowing currency/unit like "Rs./Crore").
    if unit_raw.contains('/') {
        let scale_sides = unit_raw
            .split('/')
            .filter(|part| {
                let trimmed = part
                    .trim()
                    .trim_matches(|c| matches!(c, '(' | ')' | '[' | ']'));
                aiwatchdogs_verifiers::reading_verifier::try_amount_unit_cell(trimmed)
                    .is_some_and(|s| s > 1.0)
            })
            .count();
        if scale_sides >= 2 {
            return (None, "unrecorded".to_string());
        }
    }
    let scale = aiwatchdogs_verifiers::reading_verifier::try_amount_unit_cell(unit_raw);
    let label = match scale {
        Some(1.0) => "inr",
        Some(1e3) => "thousand",
        Some(INR_LAKH) => "lakh",
        Some(1e6) => "million",
        Some(INR_CRORE) => "crore",
        Some(1e9) => "billion",
        Some(1e10) => "thousand crore",
        Some(1e12) => "lakh crore",
        _ => return (None, "unrecorded".to_string()),
    };
    (scale, label.to_string())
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

fn state_or_ut_label(raw: &str) -> String {
    for &(canonical, aliases) in UNION_TERRITORIES {
        if aliases.iter().any(|alias| raw.eq_ignore_ascii_case(alias)) {
            return format!("UT:{canonical}");
        }
    }
    if let Some(state) = STATES.iter().find(|state| state.eq_ignore_ascii_case(raw)) {
        return format!("State:{state}");
    }
    raw.to_string()
}

fn fiscal_jurisdiction(rec: &Record, hint: Option<&str>) -> String {
    let explicit = norm_str(rec.get("jurisdiction"), "");
    if !explicit.is_empty() {
        return state_or_ut_label(&explicit);
    }
    let state = first_nonempty_str(rec, &["State", "state", "state_ut_name_eng"], "");
    if !state.is_empty() {
        return state_or_ut_label(&state);
    }
    if let Some(j) = hint.map(str::trim).filter(|s| !s.is_empty()) {
        return state_or_ut_label(j);
    }
    if let Some(url) = rec
        .get("source_url")
        .and_then(Value::as_str)
        .and_then(|s| url::Url::parse(s).ok())
    {
        match url.host_str() {
            Some("treasury.ap.gov.in" | "apfinance.gov.in") => {
                return "State:Andhra Pradesh".to_string()
            }
            Some("finance.assam.gov.in") => return "State:Assam".to_string(),
            Some("raw.githubusercontent.com" | "github.com" | "www.github.com") => {
                let path = url.path().to_ascii_lowercase();
                if path.starts_with("/civicdatalab/child-budget-tracker/") {
                    return "State:Andhra Pradesh".to_string();
                }
                if path.starts_with("/civicdatalab/assam-budget-obds/") {
                    return "State:Assam".to_string();
                }
            }
            _ => {}
        }
    }
    "Unspecified".to_string()
}

fn calendar_month(month: &str) -> Option<u32> {
    let name = month.strip_suffix('.').unwrap_or(month);
    let name = if name.eq_ignore_ascii_case("Sept") {
        "Sep"
    } else {
        name
    };
    name.parse::<chrono::Month>()
        .ok()
        .map(|m| m.number_from_month())
}

// Codes are local to their parents. Retain each level to distinguish
// like-numbered subheads while counting each repeated annual budget once.
type TreasurySubhead = [String; 6];

fn treasury_subhead(row: &Record) -> TreasurySubhead {
    [
        first_nonempty_str(row, &["Sub Major Head", "sub_major_head"], ""),
        first_nonempty_str(row, &["Minor Head", "minor_head"], ""),
        first_nonempty_str(
            row,
            &["Sub Head Code", "sub_head_code", "Sub Head", "sub_head"],
            "",
        ),
        first_nonempty_str(row, &["Detailed Head", "detailed_head"], ""),
        first_nonempty_str(row, &["DDO Code", "ddo_code", "DDO", "ddo"], ""),
        first_nonempty_str(row, &["Scheme", "scheme"], ""),
    ]
}

// A repeated annual field must agree within the account. Choosing its
// largest monthly value can turn an uncertain comparison into a lead.
fn observe_consistent<T: PartialEq>(seen: &mut Option<T>, value: Option<T>) -> bool {
    match (seen.as_ref(), value) {
        (_, None) => true,
        (Some(previous), Some(current)) => *previous == current,
        (None, Some(current)) => {
            *seen = Some(current);
            true
        }
    }
}

#[derive(Default)]
struct TreasuryAccount {
    months: HashSet<u32>,
    be: Option<f64>,
    re: Option<f64>,
    waiver: Option<bool>,
    note: Option<bool>,
}

impl TreasuryAccount {
    fn observe(&mut self, rec: &Record, month: u32) -> bool {
        self.months.insert(month);
        observe_consistent(
            &mut self.be,
            get_inr_opt(rec, "be_inr", "be_crore").filter(|v| *v >= 0.0),
        ) && observe_consistent(
            &mut self.re,
            get_inr_opt(rec, "re_inr", "re_crore").filter(|v| *v >= 0.0),
        ) && observe_consistent(
            &mut self.waiver,
            to_bool_opt(rec.get("mof_waiver_recorded")),
        ) && observe_consistent(
            &mut self.note,
            to_bool_opt(rec.get("pac_explanatory_note_tabled")),
        )
    }
}

fn unanimous(mut values: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let first = values.next()??;
    values.all(|value| value == Some(first)).then_some(first)
}

fn rollup_monthly_treasury(
    records: &[Record],
    jurisdiction_hint: Option<&str>,
) -> (Vec<Record>, usize) {
    struct TreasuryEntry {
        demand_no: String,
        ministry_name: String,
        jurisdiction: String,
        fiscal_year: String,
        accounts: BTreeMap<TreasurySubhead, TreasuryAccount>,
        has_unkeyed: bool,
        be_unkeyed_by_month: BTreeMap<u32, f64>,
        re_unkeyed_by_month: BTreeMap<u32, f64>,
        unkeyed_missing_be: bool,
        unkeyed_missing_re: bool,
        unkeyed_waivers: Vec<Option<bool>>,
        unkeyed_notes: Vec<Option<bool>>,
        months_seen: HashSet<u32>,
        incomplete_months: HashSet<u32>,
        actual_inr: f64,
        q4_spend_inr: f64,
        march_spend_inr: f64,
        row_indices: Vec<i64>,
        source_url: String,
        invalid: bool,
    }

    let mut groups: BTreeMap<(String, String, String, String, String), TreasuryEntry> =
        BTreeMap::new();
    let mut skipped_unevaluable: usize = 0;
    for (idx, rec) in records.iter().enumerate() {
        let month_raw = first_nonempty_str(rec, &["Month", "month"], "");
        let Some(m_num) = calendar_month(&month_raw) else {
            skipped_unevaluable += 1;
            continue;
        };
        let Some(year_val) = to_int_opt(first_non_blank_value(rec, &["Year", "year"]))
            .filter(|y| (1901..=2100).contains(y))
        else {
            skipped_unevaluable += 1;
            continue;
        };
        let amt_opt = to_float_opt(first_non_blank_value(rec, &["Amount", "amount"]));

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
        let jurisdiction = fiscal_jurisdiction(rec, jurisdiction_hint);
        let subhead_key = treasury_subhead(rec);
        let keyed = subhead_key.iter().any(|s| !s.is_empty());
        let key = (
            jurisdiction.clone(),
            fy_label.clone(),
            district.clone(),
            major_code.clone(),
            major_desc.clone(),
        );
        let row_source_url = safe_citation_url(rec.get("source_url"), "");
        let entry = groups.entry(key).or_insert_with(|| TreasuryEntry {
            demand_no: format!("MH-{major_code}"),
            ministry_name: format!("{district} — {major_desc}"),
            jurisdiction,
            fiscal_year: fy_label,
            accounts: BTreeMap::new(),
            has_unkeyed: false,
            be_unkeyed_by_month: BTreeMap::new(),
            re_unkeyed_by_month: BTreeMap::new(),
            unkeyed_missing_be: false,
            unkeyed_missing_re: false,
            unkeyed_waivers: Vec::new(),
            unkeyed_notes: Vec::new(),
            months_seen: HashSet::new(),
            incomplete_months: HashSet::new(),
            actual_inr: 0.0,
            q4_spend_inr: 0.0,
            march_spend_inr: 0.0,
            row_indices: Vec::new(),
            source_url: String::new(),
            invalid: false,
        });
        if !row_source_url.is_empty()
            && (entry.source_url.is_empty() || row_source_url < entry.source_url)
        {
            entry.source_url = row_source_url;
        }

        if keyed {
            let account = entry.accounts.entry(subhead_key).or_default();
            if !account.observe(rec, m_num) {
                entry.invalid = true;
            }
        } else {
            entry.has_unkeyed = true;
            if let Some(be_val) = get_inr_opt(rec, "be_inr", "be_crore").filter(|v| *v >= 0.0) {
                let slot = entry.be_unkeyed_by_month.entry(m_num).or_insert(0.0);
                let next = *slot + be_val;
                if next.is_finite() {
                    *slot = next;
                } else {
                    entry.invalid = true;
                }
            } else {
                entry.unkeyed_missing_be = true;
            }
            if let Some(re_val) = get_inr_opt(rec, "re_inr", "re_crore").filter(|v| *v >= 0.0) {
                let slot = entry.re_unkeyed_by_month.entry(m_num).or_insert(0.0);
                let next = *slot + re_val;
                if next.is_finite() {
                    *slot = next;
                } else {
                    entry.invalid = true;
                }
            } else {
                entry.unkeyed_missing_re = true;
            }
            entry
                .unkeyed_waivers
                .push(to_bool_opt(rec.get("mof_waiver_recorded")));
            entry
                .unkeyed_notes
                .push(to_bool_opt(rec.get("pac_explanatory_note_tabled")));
        }
        let Some(amt) = amt_opt else {
            entry.incomplete_months.insert(m_num);
            skipped_unevaluable += 1;
            continue;
        };
        entry.months_seen.insert(m_num);
        let next_act = entry.actual_inr + amt;
        if !next_act.is_finite() {
            entry.invalid = true;
        } else {
            entry.actual_inr = next_act;
        }
        let row_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
        entry
            .row_indices
            .push(if row_i > 0 { row_i } else { (idx + 1) as i64 });

        if matches!(m_num, 1..=3) {
            let next_q4 = entry.q4_spend_inr + amt;
            if next_q4.is_finite() {
                entry.q4_spend_inr = next_q4;
            } else {
                entry.invalid = true;
            }
        }
        if m_num == 3 {
            let next_mar = entry.march_spend_inr + amt;
            if next_mar.is_finite() {
                entry.march_spend_inr = next_mar;
            } else {
                entry.invalid = true;
            }
        }
    }

    let combine_budget = |accounts: &BTreeMap<TreasurySubhead, TreasuryAccount>,
                          keyed_getter: fn(&TreasuryAccount) -> Option<f64>,
                          has_unkeyed: bool,
                          unkeyed_missing: bool,
                          unkeyed_by_month: &BTreeMap<u32, f64>|
     -> Option<f64> {
        let keyed_sum: Option<f64> = if accounts.is_empty() {
            None
        } else {
            accounts.values().map(keyed_getter).sum()
        };
        let unkeyed_max: Option<f64> = if !has_unkeyed || unkeyed_missing {
            None
        } else {
            unkeyed_by_month.values().copied().reduce(f64::max)
        };
        match (!accounts.is_empty(), has_unkeyed) {
            (true, true) => keyed_sum.zip(unkeyed_max).map(|(a, b)| a + b),
            (true, false) => keyed_sum,
            (false, true) => unkeyed_max,
            (false, false) => None,
        }
    };

    let mut rolled: Vec<Record> = Vec::new();
    for mut entry in groups.into_values() {
        if entry.row_indices.is_empty() {
            // Every row has already been counted as unevaluable.
            continue;
        }
        // Only sum an estimate if every contributing account/unkeyed bucket has it.
        let accounts = &entry.accounts;
        let be_total = combine_budget(
            accounts,
            |a| a.be,
            entry.has_unkeyed,
            entry.unkeyed_missing_be,
            &entry.be_unkeyed_by_month,
        );
        let re_total = combine_budget(
            accounts,
            |a| a.re,
            entry.has_unkeyed,
            entry.unkeyed_missing_re,
            &entry.re_unkeyed_by_month,
        );
        if entry.invalid
            || be_total.is_some_and(|v| !v.is_finite())
            || re_total.is_some_and(|v| !v.is_finite())
            || (entry.actual_inr <= 0.0 && be_total.is_none() && re_total.is_none())
        {
            skipped_unevaluable += 1;
            continue;
        }
        // Real Indian state treasury disbursement CSVs are sparse across DDOs/subheads
        // (zero-spend months omit rows — e.g. March-only capital schemes). A month is
        // covered for the Major Head rollup whenever the group reported valid spending
        // in that month with no missing/NA amount rows for that month.
        let covered =
            |m: &u32| entry.months_seen.contains(m) && !entry.incomplete_months.contains(m);
        let months_covered = (1..=12).filter(covered).count();
        let quarters_covered = [1, 4, 7, 10]
            .into_iter()
            .filter(|&first| (first..first + 3).all(|m| covered(&m)))
            .count();
        let waiver = unanimous(
            accounts
                .values()
                .map(|a| a.waiver)
                .chain(entry.unkeyed_waivers.iter().copied()),
        );
        let note = unanimous(
            accounts
                .values()
                .map(|a| a.note)
                .chain(entry.unkeyed_notes.iter().copied()),
        );
        let mixed_waivers = waiver.is_none()
            && accounts
                .values()
                .map(|a| a.waiver)
                .chain(entry.unkeyed_waivers.iter().copied())
                .any(|w| w == Some(true));
        let q4 = (!mixed_waivers && (1..=3).all(|m| covered(&m))).then_some(entry.q4_spend_inr);
        let march = (!mixed_waivers && covered(&3)).then_some(entry.march_spend_inr);
        entry.row_indices.sort_unstable();
        entry.row_indices.dedup();
        let mut m = Record::new();
        m.insert("demand_no".into(), json!(entry.demand_no));
        m.insert("ministry_name".into(), json!(entry.ministry_name));
        m.insert("jurisdiction".into(), json!(entry.jurisdiction));
        m.insert("fiscal_year".into(), json!(entry.fiscal_year));
        m.insert("be_inr".into(), json!(be_total));
        m.insert("re_inr".into(), json!(re_total));
        m.insert("actual_inr".into(), json!(entry.actual_inr));
        m.insert("q4_spend_inr".into(), json!(q4));
        m.insert("march_spend_inr".into(), json!(march));
        m.insert("months_covered".into(), json!(months_covered));
        m.insert("quarters_covered".into(), json!(quarters_covered));
        m.insert("full_year_coverage".into(), json!(months_covered == 12));
        m.insert("mof_waiver_recorded".into(), json!(waiver));
        m.insert("pac_explanatory_note_tabled".into(), json!(note));
        m.insert("is_monthly_rollup".into(), json!(true));
        m.insert("row_indices".into(), json!(entry.row_indices));
        m.insert("source_url".into(), json!(entry.source_url));
        rolled.push(m);
    }
    (rolled, skipped_unevaluable)
}

fn rollup_obds_demands(
    records: &[Record],
    jurisdiction_hint: Option<&str>,
) -> (Vec<Record>, usize) {
    let mut agencies_per_demand: HashMap<(String, String, String), HashSet<String>> =
        HashMap::new();
    for rec in records {
        let demand_no = norm_str(rec.get("demand_grant_no_en"), "");
        if demand_no.is_empty() {
            continue;
        }
        let state = fiscal_jurisdiction(rec, jurisdiction_hint);
        let Some(year) = obds_book_year(rec) else {
            continue;
        };
        let fy = fiscal_label(year);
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
                .insert(collapse_ws(&agency).to_lowercase());
        }
    }

    struct ObdsEntry {
        demand_no: String,
        raw_demand_no: String,
        demand_desc: String,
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
        prior_audited_actuals_inr: Option<f64>,
        partial: bool,
        pac_notes: Vec<Option<bool>>,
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
        let state = fiscal_jurisdiction(rec, jurisdiction_hint);
        let Some(year) = obds_book_year(rec) else {
            unevaluable_rows += 1;
            continue;
        };
        let book_fy = fiscal_label(year);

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

        let prev_fy_label = fiscal_label(year - 1);
        let prior_audited_fy_label = fiscal_label(year - 2);
        let head_key = if !major_head_code.is_empty() {
            major_head_code.clone()
        } else {
            major_head_desc.clone()
        };
        let agency_clean = collapse_ws(&agency);
        let agency_norm = agency_clean.to_lowercase();

        let key = (
            state.clone(),
            prev_fy_label.clone(),
            demand_no.clone(),
            agency_norm,
            head_key.clone(),
            unit_label.clone(),
        );
        let mixed_agencies = agencies_per_demand
            .get(&(state.clone(), book_fy.clone(), demand_no.clone()))
            .map(|s| s.len() > 1)
            .unwrap_or(false);

        let row_source_url = safe_citation_url(rec.get("source_url"), "");
        let head_display = if !major_head_code.is_empty() && !major_head_desc.is_empty() {
            format!("MH {major_head_code} ({major_head_desc})")
        } else if !major_head_code.is_empty() {
            format!("MH {major_head_code}")
        } else {
            major_head_desc.clone()
        };
        let entry = groups.entry(key).or_insert_with(|| ObdsEntry {
            demand_no: format!("Demand-{demand_no}/{head_key}"),
            raw_demand_no: demand_no.clone(),
            demand_desc: demand_desc.clone(),
            jurisdiction: state,
            fiscal_year: prev_fy_label,
            budget_book_fy: book_fy,
            prior_audited_fy: prior_audited_fy_label,
            obds_unit: unit_label,
            obds_agency: agency_clean.clone(),
            obds_major_head: head_display.clone(),
            obds_demand_mixed_agencies_quarantined: mixed_agencies,
            // Blank BE/RE sub-lines are normal in Indian OBDS budget books
            // (mid-year supplementary grants leave BE blank; unrevised lines
            // leave RE blank). Accumulate observed BE/RE/prior-audited cells
            // without collapsing the entire Demand on one blank sub-line,
            // while keeping same-year actuals strict so partial actuals never
            // fabricate an underspend.
            be_inr: None,
            re_inr: None,
            actual_inr: Some(0.0),
            prior_audited_actuals_inr: None,
            partial: false,
            pac_notes: Vec::new(),
            row_indices: Vec::new(),
            source_url: String::new(),
            overflowed: false,
        });
        if agency_clean < entry.obds_agency {
            entry.obds_agency = agency_clean;
        }
        if demand_desc < entry.demand_desc {
            entry.demand_desc = demand_desc;
        }
        if !head_display.is_empty()
            && (entry.obds_major_head.is_empty() || head_display < entry.obds_major_head)
        {
            entry.obds_major_head = head_display;
        }
        if !row_source_url.is_empty()
            && (entry.source_url.is_empty() || row_source_url < entry.source_url)
        {
            entry.source_url = row_source_url;
        }

        let be_prev = to_float_opt(rec.get("budget_estimates_previous_financial_year"));
        let re_prev = to_float_opt(rec.get("revised_estimates_previous_financial_year"));
        let act_last_audited = to_float_opt(rec.get("actuals_last_audited_year"));
        let mut same_year_act = to_float_opt(rec.get("actuals_previous_financial_year"));
        if !observe_consistent(&mut same_year_act, to_float_opt(rec.get("actuals_same_fy"))) {
            same_year_act = None;
        }
        entry.partial |= full_year_coverage(rec) == Some(false);
        entry
            .pac_notes
            .push(to_bool_opt(rec.get("pac_explanatory_note_tabled")));
        for (total, amount) in [
            (&mut entry.be_inr, be_prev),
            (&mut entry.re_inr, re_prev),
            (&mut entry.prior_audited_actuals_inr, act_last_audited),
        ] {
            if let Some(v) = amount {
                let next = total.unwrap_or(0.0) + v * scale;
                *total = Some(next);
                entry.overflowed |= !next.is_finite();
            }
        }
        entry.actual_inr = entry
            .actual_inr
            .zip(same_year_act)
            .map(|(sum, v)| sum + v * scale);
        entry.overflowed |= entry.actual_inr.is_some_and(|sum| !sum.is_finite());
        let row_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
        entry
            .row_indices
            .push(if row_i > 0 { row_i } else { (idx + 1) as i64 });
    }

    let mut out = Vec::new();
    for mut e in groups.into_values() {
        if e.overflowed {
            unevaluable_rows += 1;
            continue;
        }
        e.row_indices.sort_unstable();
        e.row_indices.dedup();
        let ministry_name = format!(
            "{} — {} (Demand {}, {})",
            e.obds_agency, e.demand_desc, e.raw_demand_no, e.obds_major_head
        );
        let mut m = Record::new();
        m.insert("demand_no".into(), json!(e.demand_no));
        m.insert("ministry_name".into(), json!(ministry_name));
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
        m.insert("has_same_year_actual".into(), json!(e.actual_inr.is_some()));
        if e.partial {
            m.insert("full_year_coverage".into(), json!(false));
        }
        if let Some(pac_note) = unanimous(e.pac_notes.into_iter()) {
            m.insert("pac_explanatory_note_tabled".into(), json!(pac_note));
        }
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
            let fy = norm_str(rec.get("fiscal_year"), "");
            let fy_label = if fy.is_empty() {
                "Unspecified".to_string()
            } else if fy.to_uppercase().starts_with("FY") {
                fy.clone()
            } else {
                format!("FY {fy}")
            };
            let row_i = safe_int(rec.get("source_row_index"), (idx + 1) as i64);
            let mut m = Record::new();
            let mut demand_no = format!("SCHEME-{}", sid.to_uppercase());
            if !fy.is_empty() {
                demand_no.push('-');
                demand_no.push_str(&fy);
            }
            m.insert("demand_no".into(), json!(demand_no));
            if let Some(complete) = full_year_coverage(rec) {
                m.insert("full_year_coverage".into(), json!(complete));
            }
            for field in ["mof_waiver_recorded", "pac_explanatory_note_tabled"] {
                m.insert(field.into(), json!(to_bool_opt(rec.get(field))));
            }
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

// The amount is the primary evidence when both figures are available.
// Exports often round the percentage or include last year's share beside it.
fn spending_and_share(
    allocation: f64,
    amount: Option<f64>,
    reported_share: Option<f64>,
) -> Option<(f64, f64)> {
    if !allocation.is_finite() || allocation <= 0.0 {
        return None;
    }
    let (spend, share) = if let Some(spend) = amount {
        (spend, spend / allocation * 100.0)
    } else {
        let share = reported_share?;
        (allocation * (share / 100.0), share)
    };
    (spend.is_finite() && share.is_finite()).then_some((spend, share))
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
        let fy = norm_str(rec.get("fiscal_year"), "Unspecified");
        let safe_fy = neutralize_text(&fy);
        let months_elapsed_opt =
            to_int_opt(rec.get("months_elapsed_fy")).filter(|m| (1..=12).contains(m));
        let default_period = months_elapsed_opt
            .map(|months| format!("month {months} of the fiscal year"))
            .unwrap_or_else(|| "the reporting date".to_string());
        let period = neutralize_text(&norm_str(rec.get("report_period"), &default_period));
        let be_inr = get_inr(rec, "be_inr", "be_crore");
        let actual_opt = get_inr_opt(rec, "actual_inr", "actual_crore");

        let Some((effective_actual_inr, actual_pct)) = spending_and_share(
            be_inr,
            actual_opt,
            to_float_opt(rec.get("actual_to_be_pct")),
        ) else {
            unevaluable_count += 1;
            continue;
        };
        let audited_amount = be_inr.max(effective_actual_inr.abs());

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
        let be_exceeded_flag = effective_actual_inr > be_inr;
        let pro_rata_divergence_flag = pacing_gap_pp
            .is_some_and(|gap| gap.abs() > variance_ceiling_pct)
            && be_inr >= 5000.0 * INR_CRORE;

        if !(q4_backlog_flag || be_exceeded_flag || pro_rata_divergence_flag) {
            if months_elapsed_opt.is_none() {
                unevaluable_count += 1;
            } else {
                add_audited_finite(&mut total_audited, audited_amount);
                cleared_count += 1;
            }
            continue;
        }

        // A small positive overrun must not render as "100.0% (>100%)".
        let display_pct = if be_exceeded_flag && round_dp(actual_pct, 1) == 100.0 {
            format!("{}", round_dp(actual_pct, 6))
        } else {
            format!("{actual_pct:.1}")
        };
        let mut rules_hit: Vec<String> = Vec::new();
        if q4_backlog_flag {
            rules_hit.push(format!(
                "implied_Q4_remaining={implied_remaining_pct:.1}% > {q4_ceiling_pct:.0}% GFR Rule 62(3) ceiling (actual={display_pct}% by {period})"
            ));
        }
        if be_exceeded_flag {
            rules_hit.push(format!(
                "mid_year_BE_exceeded={display_pct}% (>100% by {period})"
            ));
        }
        if pro_rata_divergence_flag {
            if let (Some(gap), Some(pr)) = (pacing_gap_pp, pro_rata_pct) {
                rules_hit.push(format!(
                    "pro_rata_pacing_gap={gap:+.1}pp (actual={display_pct}% vs {pr:.1}% linear pace)"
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

        add_audited_finite(&mut total_audited, audited_amount);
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
            "CGA Union Monthly Accounts pacing signal for '{entity}' ({safe_fy}, up to {period}): actual utilization stands at INR {} Cr ({display_pct}% of BE INR {} Cr{pro_rata_summary_clause}; remaining implied Q4 balance {implied_remaining_pct:.1}%). Indicators: {}.",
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
        metrics.insert("actual_to_be_pct".into(), json!(round_dp(actual_pct, 6)));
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
                "CGA Monthly Pacing Lead: {entity} ({display_pct}% of BE by {period}) — Union of India"
            ),
            summary,
            methodology_code: "M5".to_string(),
            entity_name: entity.clone(),
            jurisdiction: "Union of India".to_string(),
            fiscal_year: safe_fy.clone(),
            fiscal_year_start: (fy != "Unspecified").then(|| safe_fy.clone()),
            fiscal_year_end: (fy != "Unspecified").then_some(safe_fy),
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
                    "CGA {entity} ({period}): BE=INR {} Cr, Actual=INR {} Cr ({display_pct}%)",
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
        "M5 scanned {} CGA monthly account rows (INR {} Cr audited): {lead_note}, {cleared_count} cleared row(s), {unevaluable_count} unevaluable row(s).",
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum BudgetSchema {
    Cga,
    Treasury,
    Obds,
    Scheme,
    Annual,
}

// Each provider has a different aggregation key or amount basis. One
// M5 result has a single basis, so don't let one row select the parser
// for a different export. A preamble or all-blank column is not evidence.
fn budget_schema(records: &[Record]) -> Result<BudgetSchema, EngineError> {
    use BudgetSchema::*;
    let has_treasury_shape = |row: &Record| {
        (row.contains_key("Month") || row.contains_key("month"))
            && (row.contains_key("Amount") || row.contains_key("amount"))
            && (row.contains_key("District")
                || row.contains_key("district")
                || row.contains_key("Major Head Description")
                || row.contains_key("major_head_description"))
    };
    let dataset_has_treasury = records.iter().any(|row| {
        has_treasury_shape(row)
            && first_non_blank_value(row, &["Month", "month", "Amount", "amount"]).is_some()
    });
    let mut selected = None;
    for (idx, row) in records.iter().enumerate() {
        let observed = |keys: &[&str]| first_non_blank_value(row, keys).is_some();
        let mut schema = None;
        let conflict = || {
            EngineError::InvalidContext(format!(
                "M5 has incompatible budget schemas at row {}. Run each export separately.",
                idx + 1
            ))
        };
        let treasury_shape = has_treasury_shape(row);
        for (candidate, active) in [
            (
                Cga,
                row.get("record_type").and_then(Value::as_str) == Some("cga_monthly_account"),
            ),
            (
                Treasury,
                treasury_shape && observed(&["Month", "month", "Amount", "amount"]),
            ),
            (
                Obds,
                row.contains_key("demand_grant_no_en")
                    && row.contains_key("budget_estimates_previous_financial_year")
                    && observed(&[
                        "demand_grant_no_en",
                        "budget_estimates_previous_financial_year",
                        "revised_estimates_previous_financial_year",
                    ]),
            ),
            (
                Scheme,
                row.contains_key("scheme_id")
                    && row.contains_key("budget_allocated_cr")
                    && observed(&[
                        "scheme_id",
                        "budget_allocated_cr",
                        "budget_revised_cr",
                        "budget_spent_cr",
                    ]),
            ),
        ] {
            if active && schema.replace(candidate).is_some() {
                return Err(conflict());
            }
        }
        if schema.is_none() {
            let has_annual_only = observed(&[
                "actual_inr",
                "actual_crore",
                "annual_budget_inr",
                "annual_budget_crore",
                "annual_actual_inr",
                "annual_actual_crore",
                "annual_total_inr",
                "annual_total_crore",
            ]);
            let has_budget_estimate = observed(&["be_inr", "be_crore", "re_inr", "re_crore"]);
            // A blank-Month/Amount subtotal or header row inside a Treasury CSV can
            // carry be_inr/re_inr without constituting an Annual schema conflict.
            if has_annual_only || (has_budget_estimate && !(dataset_has_treasury && treasury_shape))
            {
                schema = Some(Annual);
            }
        }
        if let Some(source) = schema {
            if selected.is_some_and(|prior| prior != source) {
                return Err(conflict());
            }
            selected = Some(source);
        }
    }
    Ok(selected.unwrap_or(Annual))
}

// No coverage metadata is common for annual estimates. Using actuals
// as the annual denominator requires positive evidence of coverage,
// with every supplied period field in agreement.
fn full_year_coverage(rec: &Record) -> Option<bool> {
    let mut complete = false;
    for (key, expected) in [
        ("months_covered", 12),
        ("quarters_covered", 4),
        ("months_elapsed", 12),
        ("months_elapsed_fy", 12),
    ] {
        if let Some(value) = first_non_blank_value(rec, &[key]) {
            if to_int_opt(Some(value)) != Some(expected) {
                return Some(false);
            }
            complete = true;
        }
    }
    for key in ["full_year_coverage", "is_full_year"] {
        if let Some(value) = first_non_blank_value(rec, &[key]) {
            if to_bool_opt(Some(value)) != Some(true) {
                return Some(false);
            }
            complete = true;
        }
    }
    if complete
        || (1..=4).all(|q| {
            get_inr_opt(
                rec,
                &format!("q{q}_spend_inr"),
                &format!("q{q}_spend_crore"),
            )
            .is_some()
        })
    {
        Some(true)
    } else {
        None
    }
}

/// M5 evaluates one budget schema per run. Separate exports use distinct
/// aggregation keys and, for CGA, a distinct amount type.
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

    let (rolled_owned, mut unevaluable_count) = match budget_schema(records)? {
        BudgetSchema::Cga => return eval_cga_monthly_accounts(records, ctx),
        BudgetSchema::Treasury => {
            let (rows, skipped) =
                rollup_monthly_treasury(records, ctx.get("jurisdiction").and_then(Value::as_str));
            (Some(rows), skipped)
        }
        BudgetSchema::Obds => {
            let (rows, skipped) =
                rollup_obds_demands(records, ctx.get("jurisdiction").and_then(Value::as_str));
            (Some(rows), skipped)
        }
        BudgetSchema::Scheme => (Some(normalize_policystack_schemes(records)), 0),
        BudgetSchema::Annual => (None, 0),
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

        let annual_denom_opt = get_inr_opt(rec, "annual_budget_inr", "annual_budget_crore")
            .filter(|&v| v > 0.0)
            .or_else(|| {
                get_inr_opt(rec, "annual_actual_inr", "annual_actual_crore").filter(|&v| v > 0.0)
            })
            .or_else(|| {
                get_inr_opt(rec, "annual_total_inr", "annual_total_crore").filter(|&v| v > 0.0)
            });
        let has_annual_denom = annual_denom_opt.is_some();

        let coverage = full_year_coverage(rec);
        let actual_has_full_year = coverage == Some(true);
        let actual_is_partial_year = coverage == Some(false);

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

        let q4 = spending_and_share(alloc_inr, q4_inr_opt, to_float_opt(rec.get("q4_pct")));
        let march =
            spending_and_share(alloc_inr, march_inr_opt, to_float_opt(rec.get("march_pct")));
        let q4_inr = q4.map_or(0.0, |(amount, _)| amount);
        let march_inr = march.map_or(0.0, |(amount, _)| amount);
        let q4_pct = q4.map(|(_, pct)| pct);
        let march_pct = march.map(|(_, pct)| pct);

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

        add_audited_finite(
            &mut total_audited,
            actual_inr.unwrap_or(0.0).max(0.0).max(alloc_inr),
        );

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
                source_url: if rec.get("is_monthly_rollup") == Some(&Value::Bool(true)) || rec.contains_key("budget_book_fy") {
                    rec.get("source_url").and_then(Value::as_str).and_then(validate_safe_citation_url)
                } else {
                    Some(safe_citation_url(rec.get("source_url"), "https://cga.nic.in"))
                },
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
        total_detected + cleared_count,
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

fn is_local_impact_span(span: &str, allow_pipe: bool) -> bool {
    if span.chars().count() > 75 || span.contains(['.', ';', '!', '?']) {
        return false;
    }
    let max_pipes = usize::from(allow_pipe);
    if span.matches('|').count() > max_pipes || span.split_whitespace().count() > 10 {
        return false;
    }
    !RUPEE_AMOUNT_RE.is_match(span) && !SPAN_BOUNDARY_RE.is_match(span)
}

fn linked_cag_figure(text: &str) -> Option<(f64, String)> {
    if !AUDIT_IMPACT_LINK_RE.is_match(text) {
        return None;
    }
    let mut best = None;
    for caps in RUPEE_AMOUNT_RE.captures_iter(text) {
        let Some(full) = caps.get(0) else { continue };
        let Some(num) = parse_decimal(&caps[1]) else {
            continue;
        };
        let Some(mult) = aiwatchdogs_verifiers::reading_verifier::try_amount_unit_cell(&caps[2])
        else {
            continue;
        };
        let amount = num * mult;
        if !amount.is_finite() || amount <= 0.0 {
            continue;
        }
        let prefix = &text[..full.start()];
        let suffix = &text[full.end()..];
        let start = prefix.char_indices().rev().nth(149).map_or(0, |(i, _)| i);
        let end = suffix
            .char_indices()
            .nth(100)
            .map_or(suffix.len(), |(i, _)| i);
        let before = &prefix[start..];
        let after = &suffix[..end];
        let before = before.rsplit([';', '!', '?']).next().unwrap_or_default();
        let after = after.split([';', '!', '?']).next().unwrap_or_default();
        let linked_before = AUDIT_IMPACT_LINK_RE.find_iter(before).any(|m| {
            let lead_in = before[..m.start()]
                .rsplit([',', '|'])
                .next()
                .unwrap_or_default();
            is_local_impact_span(&before[m.end()..], true) && !NEGATED_IMPACT_RE.is_match(lead_in)
        });
        let before_clause = before.rsplit([',', '|']).next().unwrap_or_default();
        let linked_after = !AMOUNT_CONTEXT_PREFIX_RE.is_match(before_clause)
            && !NEGATED_IMPACT_RE.is_match(before_clause)
            && AUDIT_IMPACT_LINK_RE.find(after).is_some_and(|m| {
                let between = &after[..m.start()];
                let impact_has_own_forward_amount = RUPEE_AMOUNT_RE
                    .find(&after[m.end()..])
                    .is_some_and(|next_amt| {
                        is_local_impact_span(&after[m.end()..m.end() + next_amt.start()], true)
                    });
                is_local_impact_span(between, false)
                    && !NEGATED_IMPACT_RE.is_match(between)
                    && !impact_has_own_forward_amount
            });
        if (!linked_before && !linked_after) || IMPACT_DENIAL_AFTER_RE.is_match(after) {
            continue;
        }
        if best.is_none_or(|(prev, _, _)| amount > prev) {
            best = Some((amount, start, full.end() + end));
        }
    }
    // Keep the selected amount visible even in a long sentence.
    best.map(|(amount, start, end)| {
        (
            amount,
            truncate_scrubbed_then_neutralize(&collapse_ws(&text[start..end]), 260, false),
        )
    })
}

fn strip_figure_blocks(text: &str) -> Vec<&str> {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_figure_block = false;
    for line in text.lines() {
        let stripped = line.trim();
        if FIGURE_OR_CHART_LINE_RE.is_match(stripped) {
            kept.push(""); // Keep the figure as a paragraph boundary.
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
    if !MACRO_AGGREGATE_EXCLUSION_RE.is_match(heading) && !NON_FINDING_HEADING_RE.is_match(heading)
    {
        if let Some((amount, evidence)) = linked_cag_figure(heading) {
            return (Some(amount), "heading_explicit", Some(evidence));
        }
    }

    let clean_lines = strip_figure_blocks(body_text);
    let mut best_amount: Option<f64> = None;
    let mut best_kind: &'static str = "unrecorded";
    let mut best_sentence: Option<String> = None;

    let mut prose_lines: Vec<&str> = Vec::new();
    for line in clean_lines {
        let stripped = line.trim();
        if stripped.is_empty() || MACRO_AGGREGATE_EXCLUSION_RE.is_match(stripped) {
            prose_lines.push("");
            continue;
        }
        let is_table_row = stripped.contains('|')
            || line.contains('\t')
            || TABLE_MULTI_SPACE_RE.is_match(stripped);
        if is_table_row {
            prose_lines.push("");
            if let Some((cand, evidence)) = linked_cag_figure(stripped) {
                if best_amount.is_none_or(|b| cand > b) {
                    best_amount = Some(cand);
                    best_kind = "table_cell_explicit";
                    best_sentence = Some(evidence);
                }
            }
        } else {
            prose_lines.push(stripped);
        }
    }

    // Join ordinary line wraps but never bridge an omitted table, chart or paragraph.
    for paragraph in prose_lines
        .split(|line| line.is_empty())
        .filter(|p| !p.is_empty())
    {
        for s in split_sentences(&paragraph.join(" ")) {
            if FIGURE_OR_CHART_LINE_RE.is_match(&s) || MACRO_AGGREGATE_EXCLUSION_RE.is_match(&s) {
                continue;
            }
            if let Some((cand, evidence)) = linked_cag_figure(&s) {
                if best_amount.is_none_or(|b| cand > b) {
                    best_amount = Some(cand);
                    best_kind = "sentence_explicit";
                    best_sentence = Some(evidence);
                }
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
            let mut tok_start = i;
            while tok_start > 0 && bytes[tok_start - 1].is_ascii_alphanumeric() {
                tok_start -= 1;
            }
            let tok = &bytes[tok_start..i];
            let is_single_letter_initial = tok.len() == 1 && tok[0].is_ascii_alphabetic();
            let is_dotted_section_num = tok_start > 0
                && bytes[tok_start - 1] == b'.'
                && !tok.is_empty()
                && tok.iter().all(u8::is_ascii_digit);
            let is_short_list_marker = !tok.is_empty()
                && tok.len() <= 2
                && tok.iter().all(u8::is_ascii_digit)
                && (tok_start == 0 || matches!(bytes[tok_start - 1], b'\n' | b'\r' | b' ' | b'\t'));
            if !is_single_letter_initial && !is_dotted_section_num && !is_short_list_marker {
                let abs_tok_start = sent_start + tok_start;
                let abs_end = sent_start + j;
                let before_dot = &norm_text[abs_tok_start..abs_end];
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

// Compute completed calendar anniversaries before the fractional year.
// Gregorian leap years and display rounding must not advance the trigger.
fn pending_years(start: NaiveDate, end: NaiveDate) -> Option<f64> {
    if end <= start {
        return None;
    }
    let mut whole = u32::try_from(end.year() - start.year()).ok()?;
    let anniversary = |n| start.checked_add_months(Months::new(12 * n));
    if anniversary(whole)? > end {
        whole = whole.checked_sub(1)?;
    }
    let last = anniversary(whole)?;
    let next = anniversary(whole + 1)?;
    let fraction = (end - last).num_days() as f64 / (next - last).num_days() as f64;
    Some(whole as f64 + round_dp(fraction, 4))
}

fn pending_milestone(caps: regex::Captures<'_>, start: bool) -> Option<(NaiveDate, String)> {
    if let Some(iso) = caps.get(6) {
        let date = NaiveDate::parse_from_str(iso.as_str(), "%Y-%m-%d").ok()?;
        return Some((date, date.to_string()));
    }
    if let Some(day) = caps.get(1) {
        let date = NaiveDate::from_ymd_opt(
            caps[3].parse().ok()?,
            calendar_month(&caps[2])?,
            day.as_str().parse().ok()?,
        )?;
        return Some((date, date.to_string()));
    }
    // For month-only evidence take the shortest supported interval,
    // preserving the original precision in the citation.
    let month = NaiveDate::from_ymd_opt(caps[5].parse().ok()?, calendar_month(&caps[4])?, 1)?;
    let bound = if start {
        month.checked_add_months(Months::new(1))?.pred_opt()?
    } else {
        month
    };
    Some((bound, month.format("%Y-%m").to_string()))
}

fn pending_evidence(clause: &str) -> Option<(f64, String)> {
    let mut best_explicit: Option<f64> = None;
    for duration in EXPLICIT_PENDING_DURATION_RE.captures_iter(clause) {
        if let Some(value) = parse_decimal(&duration[1]) {
            let years = if duration[2].to_ascii_lowercase().starts_with("month") {
                value / 12.0
            } else {
                value
            };
            if best_explicit.is_none_or(|prev| years > prev) {
                best_explicit = Some(years);
            }
        }
    }
    if let Some(years) = best_explicit {
        return Some((years, "explicit_duration_in_text".to_string()));
    }
    let mut dates = EXPLICIT_DATE_IN_TEXT_RE.captures_iter(clause);
    let (from, from_label) = pending_milestone(dates.next()?, true)?;
    let (to, to_label) = pending_milestone(dates.next()?, false)?;
    if dates.next().is_some() {
        return None;
    }
    Some((
        pending_years(from, to)?,
        format!("{from_label}..{to_label}"),
    ))
}

fn pending_clause(clause: &str) -> bool {
    ATN_UNRESOLVED_RE.is_match(clause) && !ATN_NOT_PENDING_RE.is_match(clause)
}

fn pending_quote(text: &str, years: f64) -> Option<String> {
    for sentence in split_sentences(&unwrap_single_line_breaks(text)) {
        for clause in sentence.split([';', '\n']) {
            if pending_clause(clause)
                && pending_evidence(clause).is_some_and(|(duration, _)| duration == years)
            {
                return Some(truncate_scrubbed_then_neutralize(clause, 240, false));
            }
        }
    }
    None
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
        if !ATN_NEGATED_SETTLED_RE.is_match(clause_window)
            && !PLANNED_ACTION_RE.is_match(clause_window)
        {
            atn_status = "settled".to_string();
            break;
        }
    }
    let mut years_pending: Option<f64> = None;
    let mut evidence_date: Option<String> = None;
    if atn_status != "settled" {
        for sentence in split_sentences(&norm_text) {
            for clause in sentence.split([';', '\n']) {
                if !pending_clause(clause) {
                    continue;
                }
                atn_status = "unresolved".into();
                if let Some((years, date)) = pending_evidence(clause) {
                    // Retain the maximum pending duration across all pending clauses (ENG-16).
                    if years_pending.is_none_or(|prev| years > prev) {
                        years_pending = Some(years);
                        evidence_date = Some(date);
                    }
                }
            }
        }
    }

    let pac_atr_filed = if PAC_ATR_NOT_FILED_RE.is_match(&norm_text) {
        Some(false)
    } else if PAC_ATR_FILED_RE
        .find_iter(&norm_text)
        .any(|m| !PLANNED_ACTION_RE.is_match(m.as_str()))
    {
        Some(true)
    } else {
        None
    };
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

fn repeated_observation(text: &str) -> Option<usize> {
    REPEATED_OBSERVATION_RE.find_iter(text).find_map(|hit| {
        let clause = text[..hit.start()]
            .rsplit(['.', ';', '!', '?'])
            .next()
            .unwrap_or_default();
        (!NEGATED_IMPACT_RE.is_match(clause)
            && !IMPACT_DENIAL_AFTER_RE.is_match(&text[hit.end()..]))
        .then_some(hit.start())
    })
}

#[derive(Clone)]
struct HeaderMatch {
    numbered: bool,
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
                numbered: false,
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
            for sub in parts {
                let n = sub.parse::<i32>().ok()?;
                if !(0..=60).contains(&n) {
                    return None;
                }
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
                numbered: true,
                start: full.start(),
                end: full.end(),
                sec_num,
                heading,
            })
        })
        .collect();

    // A report can change heading convention between chapters.
    // Both styles mark paragraph boundaries for the same pass.
    let mut matches = legacy_matches;
    matches.extend(numbered_matches);
    matches.sort_by_key(|m| m.start);
    let mut extracted: Vec<Record> = Vec::new();
    let mut seen_keys: HashMap<(String, String), usize> = HashMap::new();

    for (i, hm) in matches.iter().enumerate() {
        let start = hm.start;
        let next_start = matches
            .get(i + 1)
            .map(|m| m.start)
            .unwrap_or(full_text.len());
        let mut end = next_start.min(start.saturating_add(MAX_CAG_SECTION_SCAN_BYTES));
        while end < full_text.len() && !full_text.is_char_boundary(end) {
            end -= 1;
        }
        let body_start = hm.end.min(end);
        let section_chapter = hm
            .sec_num
            .split('.')
            .next()
            .and_then(|s| s.parse::<i32>().ok());
        if body_start < end {
            let tail = &full_text[body_start..end];
            let mut boundary_rel = tail.len();
            if let Some(m) = SECTION_END_BOUNDARY_RE.find(tail) {
                boundary_rel = boundary_rel.min(m.start());
            }
            if let Some(ch) = section_chapter {
                for caps in CHAPTER_BOUNDARY_RE.captures_iter(tail) {
                    if let (Some(full_m), Some(num_m)) = (caps.get(0), caps.get(1)) {
                        if full_m.start() >= boundary_rel {
                            break;
                        }
                        if num_m.as_str().parse::<i32>().ok() != Some(ch) {
                            boundary_rel = full_m.start();
                            break;
                        }
                    }
                }
            }
            end = body_start + boundary_rel;
        }
        let snippet = full_text[start..end].trim();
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

        if hm.numbered
            && (BOILERPLATE_HEADING_RE.is_match(&hm.heading)
                || NON_FINDING_HEADING_RE.is_match(&hm.heading))
            && !has_typology_keyword
        {
            continue;
        }

        // Track the page where the selected evidence appears, even
        // when the heading is at the bottom of the preceding page.
        let heading_page = page_offsets
            .partition_point(|(offset, _, _)| *offset <= start)
            .saturating_sub(1);
        let mut evidence_page = heading_page;
        let mut linked = (None, "unrecorded", None);
        for (page, (offset, _, _)) in page_offsets.iter().enumerate().skip(heading_page) {
            if *offset >= end {
                break;
            }
            let page_end = page_offsets
                .get(page + 1)
                .map_or(end, |next| next.0.min(end));
            let body = &full_text[body_start.max(*offset)..page_end];
            let heading = if page == heading_page {
                &hm.heading[..]
            } else {
                ""
            };
            let candidate = extract_linked_cag_amount(heading, body.trim());
            if candidate.0 > linked.0 {
                evidence_page = page;
                linked = candidate;
                if linked.1 == "heading_explicit" {
                    break;
                }
            }
        }
        let (amount_inr, amount_linkage, mut linked_sentence) = linked;
        let (atn_status, years_pending, disposition_date, pac_atr_filed) =
            extract_dated_disposition(snippet);
        let repeat_offset = repeated_observation(&full_text[start..end]);
        let repeat_count = if repeat_offset.is_some() { 2 } else { 1 };
        let overdue = years_pending.is_some_and(|years| years >= 2.0);
        let para_id = format!("Para {}", hm.sec_num);
        let norm_head: String = lower_heading
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(40)
            .collect();
        let dedup_key = (para_id.clone(), norm_head);
        let updates_existing_disposition = seen_keys.contains_key(&dedup_key)
            && (atn_status != "unrecorded" || pac_atr_filed.is_some());
        if hm.numbered
            && amount_inr.is_none()
            && !overdue
            && repeat_offset.is_none()
            && !updates_existing_disposition
        {
            continue;
        }

        // A follow-up lead need not carry money. Point to the supporting
        // passage, even if the paragraph title is on the previous page.
        if amount_inr.is_none() {
            if let Some(offset) = repeat_offset {
                let at = start + offset;
                evidence_page = page_offsets
                    .partition_point(|(pos, _, _)| *pos <= at)
                    .saturating_sub(1);
                let excerpt_start = full_text[start..at]
                    .rfind(['.', '\n', ';'])
                    .map_or(start, |i| start + i + 1);
                linked_sentence = Some(truncate_scrubbed_then_neutralize(
                    &collapse_ws(&full_text[excerpt_start..end]),
                    240,
                    false,
                ));
            } else if let Some(age) = years_pending.filter(|age| *age >= 2.0) {
                for (page, (offset, _, _)) in page_offsets.iter().enumerate().skip(heading_page) {
                    if *offset >= end {
                        break;
                    }
                    let page_end = page_offsets
                        .get(page + 1)
                        .map_or(end, |next| next.0.min(end));
                    if let Some(quote) =
                        pending_quote(&full_text[start.max(*offset)..page_end], age)
                    {
                        evidence_page = page;
                        linked_sentence = Some(quote);
                        break;
                    }
                }
            }
        }
        let (_, page_num, page_source_url) = &page_offsets[evidence_page];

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
        if let Some(member) = sorted_pages[evidence_page]
            .2
            .get("archive_member")
            .and_then(Value::as_str)
        {
            record.insert("archive_member".into(), json!(member));
        }
        record.insert("page".into(), json!(page_num));
        record.insert("source_url".into(), json!(page_source_url));
        record.insert("jurisdiction".into(), json!(jurisdiction));
        record.insert("fiscal_year".into(), json!(fiscal_year));

        if let Some(&existing_idx) = seen_keys.get(&dedup_key) {
            let existing = &extracted[existing_idx];
            let existing_status = existing
                .get("atn_status")
                .and_then(Value::as_str)
                .unwrap_or("unrecorded")
                .to_string();
            let cand_status = atn_status.as_str();
            let existing_amt = to_float(existing.get("quantified_impact_inr"), 0.0);
            let existing_yp = to_float(existing.get("years_pending"), 0.0);
            let existing_has_yp = existing.get("years_pending").is_some_and(|v| !v.is_null());
            let existing_has_disp_date = existing
                .get("disposition_evidence_date")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let existing_rep = safe_int(existing.get("repeat_cycle_count"), 1);
            let existing_has_pac = existing.get("pac_atr_filed").is_some_and(|v| !v.is_null());
            let existing_len = existing
                .get("summary_text")
                .and_then(Value::as_str)
                .map_or(0, str::len);
            let existing_page = safe_int(existing.get("page"), 0);

            let cand_amt = amount_inr.unwrap_or(0.0);
            let cand_yp = years_pending.unwrap_or(0.0);
            let cand_has_yp = years_pending.is_some();
            let cand_has_disp_date = disposition_date
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let cand_rep = i64::from(repeat_count);
            let cand_has_pac = pac_atr_filed.is_some();
            let cand_len = record
                .get("summary_text")
                .and_then(Value::as_str)
                .map_or(0, str::len);
            let cand_page = *page_num;

            // Rank recorded dispositions strictly above "unrecorded", PAC ATR presence above None,
            // and longer/later chapter body text over Executive Summary stubs (ENG-15).
            if existing_status == "unrecorded" && cand_status != "unrecorded" {
                if cand_amt >= existing_amt {
                    if !cand_has_pac && existing_has_pac {
                        record.insert(
                            "pac_atr_filed".into(),
                            existing
                                .get("pac_atr_filed")
                                .cloned()
                                .unwrap_or(Value::Null),
                        );
                    }
                    record.insert(
                        "repeat_cycle_count".into(),
                        json!(existing_rep.max(cand_rep)),
                    );
                    extracted[existing_idx] = record;
                } else {
                    let existing_mut = &mut extracted[existing_idx];
                    existing_mut.insert("atn_status".into(), json!(atn_status));
                    existing_mut.insert("years_pending".into(), json!(years_pending));
                    existing_mut
                        .insert("disposition_evidence_date".into(), json!(disposition_date));
                    if cand_has_pac {
                        existing_mut.insert("pac_atr_filed".into(), json!(pac_atr_filed));
                    }
                    existing_mut.insert(
                        "repeat_cycle_count".into(),
                        json!(existing_rep.max(cand_rep)),
                    );
                }
            } else if existing_status != "unrecorded" && cand_status == "unrecorded" {
                if cand_amt > existing_amt {
                    if existing_status == "settled" {
                        let existing_mut = &mut extracted[existing_idx];
                        existing_mut.insert("quantified_impact_inr".into(), json!(amount_inr));
                        existing_mut.insert("amount_linkage".into(), json!(amount_linkage));
                        existing_mut.insert(
                            "linked_evidence_sentence".into(),
                            json!(linked_sentence.as_deref().map(neutralize_text)),
                        );
                        if !existing_has_pac && cand_has_pac {
                            existing_mut.insert("pac_atr_filed".into(), json!(pac_atr_filed));
                        }
                        existing_mut.insert(
                            "repeat_cycle_count".into(),
                            json!(existing_rep.max(cand_rep)),
                        );
                    } else {
                        record.insert("atn_status".into(), json!(existing_status));
                        record.insert(
                            "years_pending".into(),
                            existing
                                .get("years_pending")
                                .cloned()
                                .unwrap_or(Value::Null),
                        );
                        record.insert(
                            "disposition_evidence_date".into(),
                            existing
                                .get("disposition_evidence_date")
                                .cloned()
                                .unwrap_or(Value::Null),
                        );
                        if !cand_has_pac && existing_has_pac {
                            record.insert(
                                "pac_atr_filed".into(),
                                existing
                                    .get("pac_atr_filed")
                                    .cloned()
                                    .unwrap_or(Value::Null),
                            );
                        }
                        record.insert(
                            "repeat_cycle_count".into(),
                            json!(existing_rep.max(cand_rep)),
                        );
                        extracted[existing_idx] = record;
                    }
                } else {
                    let existing_mut = &mut extracted[existing_idx];
                    if cand_has_pac && !existing_has_pac {
                        existing_mut.insert("pac_atr_filed".into(), json!(pac_atr_filed));
                    }
                    if cand_rep > existing_rep {
                        existing_mut.insert("repeat_cycle_count".into(), json!(cand_rep));
                    }
                }
            } else if existing_status != cand_status {
                // Both have recorded dispositions (settled vs unresolved): later/fuller chapter body wins.
                if cand_page > existing_page
                    || (cand_page == existing_page && cand_len > existing_len)
                {
                    if cand_amt == 0.0 && existing_amt > 0.0 {
                        record.insert(
                            "quantified_impact_inr".into(),
                            existing
                                .get("quantified_impact_inr")
                                .cloned()
                                .unwrap_or(Value::Null),
                        );
                        record.insert(
                            "amount_linkage".into(),
                            existing
                                .get("amount_linkage")
                                .cloned()
                                .unwrap_or(Value::Null),
                        );
                        record.insert(
                            "linked_evidence_sentence".into(),
                            existing
                                .get("linked_evidence_sentence")
                                .cloned()
                                .unwrap_or(Value::Null),
                        );
                    }
                    if !cand_has_pac && existing_has_pac {
                        record.insert(
                            "pac_atr_filed".into(),
                            existing
                                .get("pac_atr_filed")
                                .cloned()
                                .unwrap_or(Value::Null),
                        );
                    }
                    record.insert(
                        "repeat_cycle_count".into(),
                        json!(existing_rep.max(cand_rep)),
                    );
                    extracted[existing_idx] = record;
                }
            } else if cand_amt
                .total_cmp(&existing_amt)
                .then_with(|| cand_yp.total_cmp(&existing_yp))
                .then_with(|| cand_rep.cmp(&existing_rep))
                .then_with(|| cand_has_pac.cmp(&existing_has_pac))
                .then_with(|| cand_len.cmp(&existing_len))
                .then_with(|| cand_page.cmp(&existing_page))
                .is_gt()
            {
                if existing_has_yp && (!cand_has_yp || existing_yp > cand_yp) {
                    record.insert(
                        "years_pending".into(),
                        existing
                            .get("years_pending")
                            .cloned()
                            .unwrap_or(Value::Null),
                    );
                    if existing_has_disp_date {
                        record.insert(
                            "disposition_evidence_date".into(),
                            existing
                                .get("disposition_evidence_date")
                                .cloned()
                                .unwrap_or(Value::Null),
                        );
                    }
                } else if !cand_has_disp_date && existing_has_disp_date {
                    record.insert(
                        "disposition_evidence_date".into(),
                        existing
                            .get("disposition_evidence_date")
                            .cloned()
                            .unwrap_or(Value::Null),
                    );
                }
                if !cand_has_pac && existing_has_pac {
                    record.insert(
                        "pac_atr_filed".into(),
                        existing
                            .get("pac_atr_filed")
                            .cloned()
                            .unwrap_or(Value::Null),
                    );
                }
                record.insert(
                    "repeat_cycle_count".into(),
                    json!(existing_rep.max(cand_rep)),
                );
                extracted[existing_idx] = record;
            } else {
                let existing_mut = &mut extracted[existing_idx];
                if cand_has_yp && (!existing_has_yp || cand_yp > existing_yp) {
                    existing_mut.insert("years_pending".into(), json!(years_pending));
                    if cand_has_disp_date {
                        existing_mut
                            .insert("disposition_evidence_date".into(), json!(disposition_date));
                    }
                } else if !existing_has_disp_date && cand_has_disp_date {
                    existing_mut
                        .insert("disposition_evidence_date".into(), json!(disposition_date));
                }
                if !existing_has_pac && cand_has_pac {
                    existing_mut.insert("pac_atr_filed".into(), json!(pac_atr_filed));
                }
                existing_mut.insert(
                    "repeat_cycle_count".into(),
                    json!(existing_rep.max(cand_rep)),
                );
            }
        } else {
            seen_keys.insert(dedup_key, extracted.len());
            extracted.push(record);
        }
    }
    extracted
}

fn cag_document_key(rec: &Record) -> (String, String, String) {
    let source = first_nonempty_str(rec, &["source_url", "source_ref"], "");
    // A viewer's page fragment identifies a page in the same PDF. An
    // archive member or distinct source identifies a separate report.
    let document = source
        .split_once("#page=")
        .map_or(&*source, |(base, _)| base);
    (
        document.to_string(),
        norm_str(rec.get("archive_member"), ""),
        norm_str(rec.get("document_id"), ""),
    )
}

/// M6: CAG Audit Para extraction and quantified observation tracker.
pub fn run_m6(records: &[Record], ctx: &Context) -> Result<EngineOutput, EngineError> {
    if let Some(fail) =
        digest_gate_failure_engine_output("M6", records, ctx, "cag_quantified_impact")
    {
        return Ok(fail);
    }

    let min_impact_inr = positive_finite_ctx(ctx, "min_impact_inr", 1.0 * INR_CRORE, None);

    let mut documents: BTreeMap<_, Vec<&Record>> = BTreeMap::new();
    let mut normalized_records: Vec<Record> = Vec::new();

    for rec in records {
        let has_para_id = !val_to_clean_str(rec.get("para_id")).is_empty();
        if rec.get("raw_text").is_some_and(Value::is_string) && !has_para_id {
            documents
                .entry(cag_document_key(rec))
                .or_default()
                .push(rec);
        } else {
            normalized_records.push(rec.clone());
        }
    }

    let mut leads: Vec<AuditLead> = Vec::new();
    let mut cleared_count: usize = 0;
    let mut unevaluable_count: usize = 0;
    let mut total_audited = 0.0_f64;

    for raw_pages in documents.into_values() {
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
        let linkage = norm_str(rec.get("amount_linkage"), "").to_ascii_lowercase();
        let unlinked = matches!(
            linkage.as_str(),
            "unrecorded" | "unlinked" | "not_linked" | "none" | "unknown"
        );
        let impact_inr = raw_impact_inr.filter(|&v| v >= 0.0 && !unlinked);

        let status =
            first_nonempty_str(rec, &["atn_status", "status"], "unrecorded").to_lowercase();
        let safe_status = neutralize_text(&status);
        let raw_years_pending = to_float_opt(rec.get("years_pending"));
        let negative_years_pending = raw_years_pending.is_some_and(|v| v < 0.0);
        let pending = matches!(
            status.as_str(),
            "pending" | "unresolved" | "awaited" | "overdue"
        );
        let mut years_pending_val = raw_years_pending.filter(|&v| v >= 0.0 && pending);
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
                if fd > rd && pending {
                    years_pending_val = pending_years(rd, fd);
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
        let default_linkage = if impact_inr.is_some() {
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
            if let Some(imp) = impact_inr.filter(|&v| v > 0.0) {
                add_audited_finite(&mut total_audited, imp);
            }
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
                    "atn_pending={yp:.2}_years (dated_evidence={})",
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
                if let Some(imp) = impact_inr.filter(|&v| v > 0.0) {
                    add_audited_finite(&mut total_audited, imp);
                }
                cleared_count += 1;
            }
            continue;
        }

        if let Some(imp) = impact_inr.filter(|&v| v > 0.0) {
            add_audited_finite(&mut total_audited, imp);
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

        let impact_text = if impact_inr.is_some() {
            format!(
                "INR {:.2} Cr (linkage: {amount_linkage})",
                exposure_val / INR_CRORE
            )
        } else {
            "unrecorded".to_string()
        };
        let age_text = match years_pending_val {
            Some(yp) => format!(
                "{yp:.2} yr(s) pending (evidence: {})",
                disposition_date.as_deref().unwrap_or("recorded")
            ),
            None => "follow-up age unrecorded".to_string(),
        };
        let pac_text = match pac_atr_filed {
            Some(true) => "filed",
            Some(false) => "not filed (recorded)",
            None => "unrecorded",
        };
        let lead_prefix = if pending {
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
        metrics.insert(
            "years_pending".into(),
            json!(years_pending_val.map(|yp| round_dp(yp, 4))),
        );
        metrics.insert("disposition_evidence_date".into(), json!(disposition_date));
        metrics.insert("repeat_cycle_count".into(), json!(repeat_cycles));
        metrics.insert("pac_atr_filed".into(), json!(pac_atr_filed));
        metrics.insert("amount_type".into(), json!("cag_quantified_impact"));

        let mut cit_extra = Map::new();
        cit_extra.insert("record_id".into(), json!(format!("{report_no}:{para_id}")));
        cit_extra.insert("para_id".into(), json!(para_id));
        if let Some(member) = rec
            .get("archive_member")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            cit_extra.insert(
                "archive_member".into(),
                json!(truncate_scrubbed_then_neutralize(member, 256, false)),
            );
        }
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
    fn m5_scheme_input_preserves_period_evidence_and_missing_years() {
        let out = run_m5(&[
            rec(json!({"scheme_id":"midyear", "budget_allocated_cr":100, "budget_spent_cr":50, "months_covered":6})),
            rec(json!({"scheme_id":"complete", "budget_allocated_cr":100, "budget_spent_cr":50})),
        ], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 1);
        let lead = &out.leads[0];
        assert_eq!(lead.fiscal_year, "Unspecified");
        assert_eq!(lead.fiscal_year_start, None);
        assert!(!lead.anomaly_metrics["demand_no"]
            .as_str()
            .unwrap()
            .contains("2023-24"));
    }

    #[test]
    fn m5_share_and_exposure_use_the_same_spending_amounts() {
        let rows = [
            rec(
                json!({"ministry_name":"Low", "be_inr":1000, "q4_spend_inr":100, "q4_pct":90, "march_spend_inr":50, "march_pct":70}),
            ),
            rec(
                json!({"ministry_name":"High", "be_inr":1000, "q4_spend_inr":500, "q4_pct":10, "march_spend_inr":300, "march_pct":0}),
            ),
            rec(json!({"ministry_name":"Actual", "be_inr":1000, "q4_pct":36.0, "march_pct":16.0})),
        ];
        let out = run_m5(&rows, &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 2);
        assert_eq!(out.cleared_count, 1);
        let high = out
            .leads
            .iter()
            .find(|l| l.entity_name == "High")
            .expect("recorded amounts exceed the ceilings");
        assert_eq!(high.anomaly_metrics["q4_share_pct"], json!(50.0));
        assert_eq!(high.anomaly_metrics["march_share_pct"], json!(30.0));
        assert_eq!(high.monetary_exposure_inr, 170.0);
        let percentages = out
            .leads
            .iter()
            .find(|l| l.entity_name == "Actual")
            .unwrap();
        assert_eq!(percentages.anomaly_metrics["q4_spend_inr"], json!(360.0));
        assert_eq!(percentages.anomaly_metrics["march_spend_inr"], json!(160.0));
    }

    #[test]
    fn cga_uses_observed_actuals_even_when_exported_percent_is_rounded() {
        let out = run_m5(&[
            rec(json!({"record_type":"cga_monthly_account", "ministry_name":"Capital Expenditure",
                "months_elapsed_fy":9, "be_crore":10000, "actual_crore":7500, "actual_to_be_pct":1})),
            rec(json!({"record_type":"cga_monthly_account", "ministry_name":"Grants",
                "months_elapsed_fy":9, "be_crore":10, "actual_crore":10.0001, "actual_to_be_pct":100})),
        ], &Context::new()).unwrap();
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].entity_name, "Grants");
        assert_eq!(
            out.leads[0].anomaly_metrics["actual_to_be_pct"],
            json!(100.001)
        );
        assert!(out.leads[0].title.contains("100.001%"));
        assert_eq!(out.leads[0].monetary_exposure_inr, 1000.0);
    }

    #[test]
    fn cga_unevaluable_records_contribute_no_audited_amount() {
        let out = run_m5(&[
            rec(json!({"record_type":"cga_monthly_account", "be_inr":2000})),
            rec(json!({"record_type":"cga_monthly_account", "be_inr":0, "actual_inr":500})),
            rec(json!({"record_type":"cga_monthly_account", "be_inr":1000, "actual_inr":500})),
            rec(json!({"record_type":"cga_monthly_account", "be_inr":3000, "months_elapsed_fy":6, "actual_inr":1500})),
        ], &Context::new()).unwrap();
        assert_eq!(out.unevaluable_count, 3);
        assert_eq!(out.cleared_count, 1);
        assert_eq!(out.monetary_audited_inr, 3000.0);
    }

    #[test]
    fn m5_inconsistent_coverage_cannot_supply_the_annual_denominator() {
        for mut record in [
            json!({"months_covered":12,"quarters_covered":3}),
            json!({"months_covered":12,"months_elapsed_fy":6}),
            json!({"months_elapsed":12,"months_elapsed_fy":6}),
            json!({"full_year_coverage":true,"is_full_year":false}),
            json!({"full_year_coverage":true,"months_covered":"unknown"}),
            json!({"quarters_covered":4.5}),
            json!({"months_covered":12.1}),
            json!({"months_elapsed_fy":13}),
        ] {
            record["actual_inr"] = json!(1000);
            record["q4_spend_inr"] = json!(500);
            let out = run_m5(&[rec(record.clone())], &Context::new()).unwrap();
            assert_eq!(out.unevaluable_count, 1, "{record}");
            assert!(out.leads.is_empty());
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
        let records = [
            rec(
                json!({"actual_inr":1000,"q4_spend_inr":500,"months_covered":"12","quarters_covered":4,"is_full_year":true}),
            ),
            rec(json!({"be_inr":1000,"actual_inr":1500,"months_covered":6})),
            rec(json!({"actual_inr":1000,"q4_spend_inr":500,"months_covered":9})),
        ];
        let out = run_m5(&records, &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 2);
        assert_eq!(out.unevaluable_count, 1);
        assert!(out.engine_meta["summary"]
            .as_str()
            .unwrap()
            .contains("2 evaluable"));
    }

    #[test]
    fn m5_elapsed_months_are_discrete_and_unrecorded_dates_remain_unknown() {
        for duration in [json!(8.8), json!(9.1), json!(12.4), json!("9.45")] {
            let out = run_m5(
                &[rec(json!({
                    "record_type":"cga_monthly_account","entity_name":"Capital Expenditure",
                    "be_crore":10000, "actual_crore":6000, "months_elapsed_fy":duration
                }))],
                &Context::new(),
            )
            .unwrap();
            assert_eq!(out.unevaluable_count, 1, "{duration}");
            assert!(out.leads.is_empty());
            assert_eq!(out.cleared_count, 0);
        }
        let out = run_m5(
            &[rec(json!({
                "record_type":"cga_monthly_account","entity_name":"Capital Expenditure",
                "be_crore":10000, "actual_crore":6000, "months_elapsed_fy":"9"
            }))],
            &Context::new(),
        )
        .unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].fiscal_year, "Unspecified");
        assert!(!out.leads[0].summary.contains("Mid-Year"));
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
    fn m5_distinct_account_schemas_cannot_silently_replace_each_other() {
        let cases = [
            rec(json!({"record_type":"cga_monthly_account","be_inr":100,"actual_inr":150})),
            rec(json!({"District":"Guntur","Month":"Mar","Year":2025,"Amount":50,"be_inr":100})),
            rec(json!({"scheme_id":"food","budget_allocated_cr":200,"budget_spent_cr":40})),
            rec(
                json!({"demand_grant_no_en":"44","budget_estimates_previous_financial_year":20,"budget_amount_unit":"INR"}),
            ),
            rec(json!({"be_inr":100,"actual_inr":160})),
        ];
        for (i, first) in cases.iter().enumerate() {
            for (j, second) in cases.iter().enumerate() {
                if i == j {
                    continue;
                }
                let result = run_m5(&[first.clone(), second.clone()], &Context::new());
                assert!(
                    matches!(result,Err(EngineError::InvalidContext(message)) if message.contains("schema")),
                    "mixed rows {i},{j}"
                );
            }
        }
    }

    #[test]
    fn m5_metadata_and_empty_export_columns_do_not_choose_an_accounts_schema() {
        let rows = [
            rec(json!({"header_note":"export header"})),
            rec(
                json!({"Month":null,"Amount":"","District":"","demand_grant_no_en":null,
                "budget_estimates_previous_financial_year":null,"scheme_id":"","budget_allocated_cr":null,
                "be_inr":100,"actual_inr":200}),
            ),
        ];
        let result = run_m5(&rows, &Context::new()).unwrap();
        assert_eq!(result.leads.len(), 1);
        assert_eq!(result.unevaluable_count, 1);
        assert_eq!(result.monetary_audited_inr, 200.0);
    }

    #[test]
    fn m5_conflicting_specialized_columns_on_one_row_are_ambiguous() {
        let row = rec(json!({"scheme_id":"health","budget_allocated_cr":200,
            "District":"Guntur","Month":"Mar","Year":2025,"Amount":75,"be_inr":100}));
        assert!(matches!(
            run_m5(&[row], &Context::new()),
            Err(EngineError::InvalidContext(_))
        ));
    }

    #[test]
    fn treasury_respects_jurisdiction_and_source_in_each_rollup() {
        let rows = [
            rec(
                json!({"jurisdiction":"State:Odisha","District":"Central","Major Head":"2210","Year":2025,"Month":"March","Amount":20,"be_inr":100,"source_row_index":10}),
            ),
            rec(
                json!({"State":"Punjab","District":"Central","Major Head":"2210","Year":2025,"Month":"March","Amount":10,"be_inr":100,"source_row_index":19}),
            ),
        ];
        let out = run_m5(&rows, &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(out.leads[0].jurisdiction, "State:Odisha");
        assert_eq!(out.leads[0].source_locator.as_deref(), Some("rows=10"));
        assert_eq!(out.leads[0].citations[0].source_url, None);
        let (rolled, _) = rollup_monthly_treasury(&rows, None);
        assert_eq!(rolled[1]["jurisdiction"], "State:Punjab");
    }

    #[test]
    fn treasury_unknown_state_does_not_claim_a_specific_government() {
        let rows = [rec(
            json!({"District":"Central","Major Head":"2210","Year":2025,"Month":"March","Amount":20,"be_inr":100}),
        )];
        let out = run_m5(&rows, &Context::new()).unwrap();
        assert_eq!(out.leads[0].jurisdiction, "Unspecified");
        let mut ctx = Context::new();
        ctx.insert("jurisdiction".into(), json!("UT:Delhi"));
        let out = run_m5(&rows, &ctx).unwrap();
        assert_eq!(out.leads[0].jurisdiction, "UT:Delhi");
    }

    #[test]
    fn treasury_attribution_requires_specific_source_or_state_evidence() {
        let mut row = rec(json!({"source_url":"https://treasury.ap.gov.in/report"}));
        assert_eq!(fiscal_jurisdiction(&row, None), "State:Andhra Pradesh");
        row.insert(
            "source_url".into(),
            json!("https://raw.githubusercontent.com/CivicDataLab/child-budget-tracker/main/a.csv"),
        );
        assert_eq!(fiscal_jurisdiction(&row, None), "State:Andhra Pradesh");
        row.insert(
            "source_url".into(),
            json!("https://example.org/child-budget-tracker/a.csv"),
        );
        assert_eq!(fiscal_jurisdiction(&row, None), "Unspecified");
        row.insert("state_ut_name_eng".into(), json!("nct of delhi"));
        assert_eq!(fiscal_jurisdiction(&row, Some("State:Assam")), "UT:Delhi");
    }

    #[test]
    fn treasury_uses_distinct_account_codes_and_repeated_monthly_budgets_once() {
        let mut rows = Vec::new();
        for (minor, ddo, be, re) in [
            ("01", "X", 100, 120),
            ("02", "X", 150, 180),
            ("02", "Y", 50, 60),
        ] {
            for month in ["Apr", "Sept."] {
                rows.push(rec(json!({"District":"Central","Major Head":"2210","Sub Head":"04","Minor Head":minor,"DDO Code":ddo,
                    "Year":2024,"Month":month,"Amount":10,"be_inr":be,"re_inr":re})));
            }
        }
        let (rolled, skipped) = rollup_monthly_treasury(&rows, None);
        assert_eq!(skipped, 0);
        assert_eq!(rolled.len(), 1);
        assert_eq!(rolled[0]["be_inr"], 300.0);
        assert_eq!(rolled[0]["re_inr"], 360.0);
        assert_eq!(rolled[0]["actual_inr"], 60.0);
    }

    #[test]
    fn treasury_invalid_periods_never_create_march_spending() {
        for (year, month) in [
            (2024.6, "March"),
            (2025.0, "Markets"),
            (2025.0, "March 2023"),
        ] {
            let rows = [rec(
                json!({"District":"Central","Major Head":"2210","Year":year,"Month":month,"Amount":20,"be_inr":100}),
            )];
            let out = run_m5(&rows, &Context::new()).unwrap();
            assert!(out.leads.is_empty(), "{year} {month}");
            assert_eq!(out.unevaluable_count, 1);
            assert_eq!(out.monetary_audited_inr, 0.0);
        }
    }

    fn treasury_row(month: &str, account: &str, amount: f64) -> Record {
        let year = if matches!(month, "Jan" | "Feb" | "Mar") {
            2025
        } else {
            2024
        };
        rec(
            json!({"District":"Central","Major Head":"2210","Sub Head":account,
            "Year":year,"Month":month,"Amount":amount,"be_inr":100}),
        )
    }

    #[test]
    fn treasury_never_fills_in_a_missing_quarter_or_march_with_zero() {
        let jan = treasury_row("Jan", "A", 40.);
        let out = run_m5(std::slice::from_ref(&jan), &Context::new()).unwrap();
        assert!(out.leads.is_empty());
        assert_eq!(out.unevaluable_count, 1);
        let over = treasury_row("Apr", "A", 160.);
        let out = run_m5(&[over], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        for key in [
            "q4_spend_inr",
            "march_spend_inr",
            "q4_share_pct",
            "march_share_pct",
        ] {
            assert!(out.leads[0].anomaly_metrics[key].is_null(), "{key}");
        }
        let out = run_m5(
            &[
                jan,
                treasury_row("Feb", "A", 0.),
                treasury_row("Mar", "A", 0.),
            ],
            &Context::new(),
        )
        .unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].anomaly_metrics["q4_spend_inr"], 40.);
        assert_eq!(out.leads[0].anomaly_metrics["march_spend_inr"], 0.);
    }

    #[test]
    fn treasury_sparse_subheads_preserve_march_rush_and_full_year_coverage() {
        // Real Indian state treasury disbursement CSVs omit zero-spend months per DDO/subhead.
        // DDO A spends steadily across all 12 months while capital DDO B spends only in March:
        // the combined Major Head still has full 12-month coverage and must flag March Rush.
        let mut rows: Vec<Record> = [
            "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec", "Jan", "Feb", "Mar",
        ]
        .iter()
        .map(|m| treasury_row(m, "A", 5.))
        .collect();
        rows.push(treasury_row("Mar", "B", 60.));
        let (rolled, skipped) = rollup_monthly_treasury(&rows, None);
        assert_eq!(skipped, 0);
        assert_eq!(rolled.len(), 1);
        assert_eq!(rolled[0]["full_year_coverage"], true);
        assert_eq!(rolled[0]["months_covered"], 12);
        assert_eq!(rolled[0]["quarters_covered"], 4);
        assert_eq!(rolled[0]["be_inr"], 200.);
        assert_eq!(rolled[0]["q4_spend_inr"], 75.);
        assert_eq!(rolled[0]["march_spend_inr"], 65.);
        let out = run_m5(&rows, &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].anomaly_metrics["march_share_pct"], 32.5);
    }

    #[test]
    fn treasury_does_not_compare_spending_to_partial_or_conflicting_budgets() {
        let april = treasury_row("Apr", "A", 90.);
        let mut may = treasury_row("May", "A", 90.);
        may.insert("be_inr".into(), json!(120));
        let mut other = treasury_row("Apr", "B", 90.);
        other.remove("be_inr");
        for rows in [[april.clone(), may], [april, other]] {
            let out = run_m5(&rows, &Context::new()).unwrap();
            assert!(out.leads.is_empty());
            assert_eq!(out.unevaluable_count, 1);
            assert_eq!(out.monetary_audited_inr, 0.);
        }
    }

    #[test]
    fn treasury_and_scheme_preserve_waivers_and_pac_evidence() {
        let mut march = treasury_row("Mar", "A", 30.);
        march.insert("mof_waiver_recorded".into(), json!(true));
        let out = run_m5(&[march], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 0);
        assert_eq!(out.unevaluable_count, 1);

        let mut april = treasury_row("Apr", "A", 300. * INR_CRORE);
        april.insert("be_inr".into(), json!(100. * INR_CRORE));
        april.insert("pac_explanatory_note_tabled".into(), json!(false));
        let scheme = rec(
            json!({"scheme_id":"example","budget_allocated_cr":100,"budget_spent_cr":300,"pac_explanatory_note_tabled":false}),
        );
        for row in [april, scheme] {
            let out = run_m5(&[row], &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 1);
            assert_eq!(
                out.leads[0].anomaly_metrics["pac_explanatory_note_missing"],
                true
            );
        }
    }

    #[test]
    fn treasury_one_missing_contribution_keeps_march_incomplete() {
        let mut unknown = treasury_row("Mar", "A", 0.);
        unknown.insert("Amount".into(), json!("NA"));
        for rows in [
            [treasury_row("Mar", "A", 20.), unknown.clone()],
            [unknown.clone(), treasury_row("Mar", "A", 20.)],
            [treasury_row("Mar", "B", 40.), unknown],
        ] {
            let out = run_m5(&rows, &Context::new()).unwrap();
            assert!(out.leads.is_empty());
            assert_eq!(out.cleared_count, 0);
            assert_eq!(out.unevaluable_count, 2);
        }
    }

    fn obds_row(year: &str, unit: &str) -> Record {
        rec(json!({
            "demand_grant_no_en":"10","state_ut_name_eng":"Punjab","budget_financial_year":year,
            "budget_amount_unit":unit,"dept_name_en":"Health Department","major_head_code":"2210",
            "budget_estimates_previous_financial_year":100,"revised_estimates_previous_financial_year":150
        }))
    }

    #[test]
    fn obds_requires_one_valid_book_year_before_shifting_the_period() {
        for invalid in [
            "2024-26",
            "2024-2023",
            "2024-25 / 2025-26",
            "no date",
            "2024-251",
            "20241-25",
        ] {
            let out = run_m5(&[obds_row(invalid, "INR")], &Context::new()).unwrap();
            assert_eq!(out.unevaluable_count, 1, "{invalid}");
            assert!(out.leads.is_empty());
            assert_eq!(out.monetary_audited_inr, 0.);
        }
        for valid in ["FY2024-2025", "F.Y. 2024–25", "2024-25"] {
            let out = run_m5(&[obds_row(valid, "INR")], &Context::new()).unwrap();
            assert_eq!(out.leads[0].fiscal_year, "FY 2023-24");
            assert_eq!(
                out.leads[0].anomaly_metrics["prior_audited_fy"],
                "FY 2022-23"
            );
        }
    }

    #[test]
    fn obds_uses_explicit_scales_including_compounds() {
        for (unit, multiplier) in [
            ("Rs. in lakh crore", 1e12),
            ("₹ thousand crore", 1e10),
            ("INR hundred crore", 1e9),
            ("Rs. '000", 1e3),
            ("INR in Crores", 1e7),
            ("₹ लाख", 1e5),
        ] {
            let out = run_m5(&[obds_row("2024-25", unit)], &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 1, "{unit}");
            assert_eq!(
                out.leads[0].anomaly_metrics["be_inr"],
                100. * multiplier,
                "{unit}"
            );
            assert_eq!(out.leads[0].monetary_exposure_inr, 50. * multiplier);
        }
    }

    #[test]
    fn obds_never_resolves_an_ambiguous_scale_by_priority() {
        for unit in [
            "crore / lakh",
            "lakh/crore",
            "US Dollars in millions",
            "INR percent",
            "Rs in unknown",
            "USD billion",
            "millions or billions",
            "INR per person",
        ] {
            let out = run_m5(&[obds_row("2024-25", unit)], &Context::new()).unwrap();
            assert_eq!(out.unevaluable_count, 1, "{unit}");
            assert!(out.leads.is_empty());
        }
    }

    #[test]
    fn obds_comparisons_keep_actuals_strict_without_collapsing_blank_be_or_re_sublines() {
        let mut first = obds_row("2024-25", "INR");
        first.insert(
            "revised_estimates_previous_financial_year".into(),
            json!(100),
        );
        first.insert("actuals_previous_financial_year".into(), json!(100));
        let mut second = first.clone();
        second.remove("actuals_previous_financial_year");
        for rows in [
            [first.clone(), second.clone()],
            [second.clone(), first.clone()],
        ] {
            let out = run_m5(&rows, &Context::new()).unwrap();
            assert!(out.leads.is_empty());
            assert_eq!(out.cleared_count, 1);
            assert_eq!(out.monetary_audited_inr, 200.);
        }
        // A mid-year supplementary sub-line (blank BE, populated RE) or unrevised line
        // (populated BE, blank RE) must NOT collapse the entire OBDS Demand to unevaluable.
        let mut supplementary = obds_row("2024-25", "INR");
        supplementary.remove("budget_estimates_previous_financial_year");
        supplementary.insert(
            "revised_estimates_previous_financial_year".into(),
            json!(200),
        );
        let mut unrevised = obds_row("2024-25", "INR");
        unrevised.insert(
            "budget_estimates_previous_financial_year".into(),
            json!(100),
        );
        unrevised.remove("revised_estimates_previous_financial_year");
        let out = run_m5(&[supplementary, unrevised], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].anomaly_metrics["be_inr"], 100.);
        assert_eq!(out.leads[0].anomaly_metrics["re_inr"], 200.);
    }

    #[test]
    fn obds_unknown_previous_audit_stays_unknown_and_pac_evidence_survives() {
        let mut row = obds_row("2024-25", "crore");
        row.insert(
            "revised_estimates_previous_financial_year".into(),
            json!(250),
        );
        row.insert("pac_explanatory_note_tabled".into(), json!(false));
        let out = run_m5(&[row.clone()], &Context::new()).unwrap();
        let metrics = &out.leads[0].anomaly_metrics;
        assert!(metrics["prior_audited_actuals_inr"].is_null());
        assert_eq!(metrics["pac_explanatory_note_missing"], true);
        row.insert("actuals_last_audited_year".into(), json!(0));
        let out = run_m5(&[row], &Context::new()).unwrap();
        assert_eq!(
            out.leads[0].anomaly_metrics["prior_audited_actuals_inr"],
            0.
        );
    }

    #[test]
    fn obds_unidentified_or_other_states_are_never_assigned_an_assam_portal() {
        let mut row = obds_row("2024-25", "INR");
        for (state, label) in [
            (json!("Punjab"), "State:Punjab"),
            (json!("Delhi"), "UT:Delhi"),
            (Value::Null, "Unspecified"),
        ] {
            row.insert("state_ut_name_eng".into(), state);
            let out = run_m5(&[row.clone()], &Context::new()).unwrap();
            assert_eq!(out.leads[0].jurisdiction, label);
            assert_eq!(out.leads[0].citations[0].source_url, None);
        }
        let url = "https://raw.githubusercontent.com/CivicDataLab/assam-budget-obds/main/book.csv";
        row.insert("source_url".into(), json!(url));
        let out = run_m5(&[row], &Context::new()).unwrap();
        assert_eq!(out.leads[0].jurisdiction, "State:Assam");
        assert_eq!(out.leads[0].citations[0].source_url.as_deref(), Some(url));
    }

    #[test]
    fn obds_partial_coverage_and_conflicting_aliases_cannot_imply_an_annual_shortfall() {
        let mut row = obds_row("2024-25", "INR");
        row.remove("revised_estimates_previous_financial_year");
        row.insert("actuals_previous_financial_year".into(), json!(10));
        for (key, value) in [("months_covered", 6), ("actuals_same_fy", 120)] {
            let mut partial = row.clone();
            partial.insert(key.into(), json!(value));
            let out = run_m5(&[partial], &Context::new()).unwrap();
            assert!(out.leads.is_empty(), "{key}");
            assert_eq!(out.unevaluable_count, 1);
        }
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
    fn cag_an_approved_budget_is_not_the_quantified_loss() {
        for (heading,body,kind) in [
            ("Avoidable expenditure of ₹2 crore in a ₹500 crore project","","heading_explicit"),
            ("","Against a budget of ₹500 crore the department incurred avoidable expenditure of ₹2 crore.","sentence_explicit"),
            ("","Excess payment of ₹2 crore out of ₹500 crore sanctioned.","sentence_explicit"),
            ("","Total cost | ₹500 crore | Excess payment | ₹2 crore","table_cell_explicit"),
            ("","₹2 crore remained unspent out of a ₹500 crore allocation.","sentence_explicit"),
        ] {
            let (amount,link,evidence) = extract_linked_cag_amount(heading,body);
            assert_eq!(amount,Some(2.*INR_CRORE),"{heading} {body}");
            assert_eq!(link,kind);
            assert!(evidence.unwrap().contains("₹2 crore"));
        }
    }

    #[test]
    fn cag_generic_observations_and_negated_impacts_do_not_create_money() {
        for text in [
            "Audit observed that the department received a budget of ₹500 crore.",
            "Audit observed no avoidable expenditure of ₹9 crore.",
            "Audit did not establish any loss of ₹7 crore.",
            "An alleged excess payment of ₹10 crore was not substantiated.",
            "No evidence of diversion of Rs. 10 crore was found.",
            "Avoidable expenditure could not be established. The approved budget was ₹500 crore.",
            "Extra cost | Unquantified | Budget | ₹500 crore",
        ] {
            assert_eq!(extract_linked_cag_amount("", text).0, None, "{text}");
        }
    }

    #[test]
    fn cag_impact_units_and_digit_groups_are_checked_before_scaling() {
        for (text, expected) in [
            ("Excess payment of Rs. 12,3,45 crore.", None),
            ("Avoidable expenditure of ₹1.25 lakh crore.", Some(1.25e12)),
            ("Financial impact of INR 2 thousand crore.", Some(2e10)),
            ("Loss of ₹1,25,000.5 lakh.", Some(125000.5 * INR_LAKH)),
            (
                "An expenditure of Rs. 42.75 crore remained unfruitful.",
                Some(42.75 * INR_CRORE),
            ),
        ] {
            assert_eq!(extract_linked_cag_amount("", text).0, expected, "{text}");
        }
    }

    #[test]
    fn cag_evidence_excerpt_includes_the_amount_even_after_a_long_preamble() {
        let text = format!(
            "{} the department incurred avoidable expenditure of ₹5 crore.",
            "Recorded in the public account ".repeat(16)
        );
        let (amount, _, excerpt) = extract_linked_cag_amount("", &text);
        assert_eq!(amount, Some(5. * INR_CRORE));
        let excerpt = excerpt.unwrap();
        assert!(excerpt.contains("avoidable expenditure of ₹5 crore"));
        assert!(excerpt.chars().count() <= 260);
    }

    #[test]
    fn cag_hard_boundaries_cannot_connect_unrelated_amounts() {
        for gap in [
            "\n\n",
            "\nFigure 3.1\nAllocation\n\n",
            "\nYear | Budget | Actual\n",
        ] {
            let text = format!("Excess payment of{gap}₹500 crore was sanctioned.");
            assert_eq!(extract_linked_cag_amount("", &text).0, None, "{gap:?}");
        }
        let linked = "Excess payment of\n₹2 crore to a contractor.";
        assert_eq!(
            extract_linked_cag_amount("", linked).0,
            Some(2. * INR_CRORE)
        );
    }

    #[test]
    fn cag_pending_threshold_uses_the_anniversary_and_exact_duration() {
        for (start, end, flag) in [
            ("2021-04-01", "2023-03-31", false),
            ("2021-04-01", "2023-04-01", true),
            ("2023-04-01", "2025-03-31", false),
            ("2023-04-01", "2025-04-01", true),
            ("2020-02-29", "2022-02-27", false),
            ("2020-02-29", "2022-02-28", true),
            ("2020-01-01Tbad", "2025-01-02", false),
        ] {
            let row = rec(
                json!({"para_id":"4.2","atn_status":"pending","audit_date":start,"follow_up_date":end}),
            );
            let out = run_m6(&[row], &Context::new()).unwrap();
            assert_eq!(!out.leads.is_empty(), flag, "{start} {end}");
        }
        for (duration, flag) in [
            ("23.99 months", false),
            ("1.999 years", false),
            ("24 months", true),
        ] {
            let text = format!(
                "Para 2.1 Pending response on equipment\nThe ATN remained pending for {duration}."
            );
            let out = run_m6(&[rec(json!({"page":1,"raw_text":text}))], &Context::new()).unwrap();
            assert_eq!(!out.leads.is_empty(), flag, "{duration}");
        }
    }

    #[test]
    fn cag_no_duration_from_negation_an_unrelated_reply_or_reversed_milestones() {
        for text in [
            "The ATN was not pending for three years.",
            "The reply was never pending for 3 years.",
            "The ATN is no longer pending for 4 years.",
            "The ATN remained awaited. A reply was issued in January 2020 and received in May 2024.",
            "The audit observation dated 1 January 2025 was still awaiting a reply, pending as of 1 January 2020.",
            "The reply was pending in May 2020, June 2021 and July 2024.",
        ] {
            let (status,age,evidence,_) = extract_dated_disposition(text);
            assert_eq!(age,None,"{text}");
            assert_eq!(evidence,None,"{text}");
            if text.contains("never") || text.contains("not pending") || text.contains("no longer") {
                assert_eq!(status,"unrecorded","{text}");
            }
        }
    }

    #[test]
    fn cag_month_precision_does_not_invent_dates_or_a_second_anniversary() {
        let (_,age,dates,_) = extract_dated_disposition("Audit issued the observation in January 2021 and the reply remained awaited as of January 2023.");
        assert!(age.is_some_and(|v| v < 2.0));
        assert_eq!(dates.as_deref(), Some("2021-01..2023-01"));
        let (_, age, dates, _) = extract_dated_disposition(
            "The observation of 1 January 2021 remained pending as of 1 January 2023.",
        );
        assert_eq!(age, Some(2.));
        assert_eq!(dates.as_deref(), Some("2021-01-01..2023-01-01"));
    }

    #[test]
    fn cag_planned_settlement_and_pac_filing_are_not_completed_actions() {
        for text in [
            "The audit para may be settled after reconciliation.",
            "The observation will be closed next month.",
            "The audit objection was proposed to be dropped.",
        ] {
            assert_ne!(extract_dated_disposition(text).0, "settled", "{text}");
        }
        assert_eq!(
            extract_dated_disposition("The PAC ATR will be filed next month.").3,
            None
        );
        assert_eq!(
            extract_dated_disposition(
                "The ATN was pending for 3 years. The audit para was settled."
            )
            .1,
            None
        );
    }

    #[test]
    fn cag_matching_paragraph_numbers_from_two_reports_are_independent() {
        for via_archive in [false, true] {
            let mut pages = Vec::new();
            for (n, state, cr) in [(1, "Assam", 2), (2, "Punjab", 5)] {
                let src = if via_archive {
                    "https://cag.gov.in/books.zip".to_string()
                } else {
                    format!("https://cag.gov.in/book{n}.pdf")
                };
                let mut page = rec(json!({"page":1,"source_url":src,
                    "raw_text":format!("Report No. {n} of 2025 Government of {state}\nPara 2.1 Avoidable expenditure on highways\nAvoidable expenditure of Rs. {cr} crore.")}));
                if via_archive {
                    page.insert("archive_member".into(), json!(format!("r{n}.pdf")));
                }
                pages.push(page);
            }
            pages.push(rec(json!({"page":1,"source_url":"https://cag.gov.in/blank.pdf","raw_text":"Uninterpretable export"})));
            let out = run_m6(&pages, &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 2);
            assert_eq!(out.unevaluable_count, 1);
            assert_eq!(out.monetary_audited_inr, 7. * INR_CRORE);
            for (n, state, cr) in [(1, "Assam", 2.), (2, "Punjab", 5.)] {
                let lead = out
                    .leads
                    .iter()
                    .find(|l| l.jurisdiction == format!("State:{state}"))
                    .unwrap();
                assert_eq!(
                    lead.anomaly_metrics["report_no"],
                    format!("CAG Report No. {n} of 2025")
                );
                if via_archive {
                    assert_eq!(
                        lead.citations[0].extra["archive_member"],
                        format!("r{n}.pdf")
                    );
                }
                assert_eq!(lead.monetary_exposure_inr, cr * INR_CRORE);
            }
        }
    }

    #[test]
    fn cag_mixed_heading_styles_share_boundaries_but_keep_both_observations() {
        let page = rec(
            json!({"page":4,"raw_text":"Para 2.1 Excess payment on bridges\nExcess payment of Rs. 2 crore.\n2.2 Avoidable expenditure on highways\nAvoidable expenditure of Rs. 5 crore."}),
        );
        let out = run_m6(&[page], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 2);
        assert_eq!(out.monetary_audited_inr, 7. * INR_CRORE);
        let first = out
            .leads
            .iter()
            .find(|l| l.anomaly_metrics["para_id"] == "Para 2.1")
            .unwrap();
        assert_eq!(first.monetary_exposure_inr, 2. * INR_CRORE);
    }

    #[test]
    fn cag_cites_the_page_with_the_impact_and_does_not_cross_sources() {
        let header = rec(
            json!({"page":2,"source_url":"https://cag.gov.in/report.pdf#page=2","raw_text":"Para 4.2 Excess payment for village roads"}),
        );
        for (url, same) in [
            ("https://cag.gov.in/report.pdf#page=3", true),
            ("https://cag.gov.in/unrelated.pdf", false),
        ] {
            let continuation =
                rec(json!({"page":3,"source_url":url,"raw_text":"Excess payment of Rs. 9 crore."}));
            let out = run_m6(&[continuation, header.clone()], &Context::new()).unwrap();
            if same {
                assert_eq!(out.leads[0].anomaly_metrics["page"], 3);
                assert_eq!(out.leads[0].citations[0].page, Some(3));
                assert_eq!(out.leads[0].citations[0].source_url.as_deref(), Some(url));
            } else {
                assert!(out.leads.is_empty());
            }
        }
    }

    #[test]
    fn cag_repeat_claims_require_an_affirmative_observation() {
        for body in [
            "This is not a repeat audit observation.",
            "There was no recurring audit finding.",
            "A previous audit examined a separate district.",
            "The agency repeated the tender process.",
            "The schedule records recurring expenditure.",
        ] {
            let page = rec(
                json!({"page":3,"raw_text":format!("Para 4.5 Departmental grant review\n{body}")}),
            );
            let out = run_m6(&[page], &Context::new()).unwrap();
            assert!(out.leads.is_empty(), "{body}");
            assert_eq!(out.unevaluable_count, 1);
        }
        for body in [
            "The same observation was raised in the previous audit.",
            "This is a recurring audit finding.",
        ] {
            let page = rec(
                json!({"page":3,"raw_text":format!("Para 4.5 Departmental grant review\n{body}")}),
            );
            let out = run_m6(&[page], &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 1, "{body}");
            assert_eq!(out.leads[0].anomaly_metrics["repeat_cycle_count"], 2);
        }
    }

    #[test]
    fn cag_numbered_follow_up_can_be_actionable_without_any_impact_amount() {
        for body in [
            "The ATN remained pending for 3 years.",
            "The same observation was raised in the previous audit.",
        ] {
            let pages = [
                rec(json!({"page":4,"raw_text":"3.2 Observations on departmental records"})),
                rec(json!({"page":5,"raw_text":body})),
            ];
            let out = run_m6(&pages, &Context::new()).unwrap();
            assert_eq!(out.leads.len(), 1, "{body}");
            assert_eq!(out.monetary_audited_inr, 0.);
            assert!(out.leads[0].anomaly_metrics["quantified_impact_inr"].is_null());
            assert_eq!(out.leads[0].citations[0].page, Some(5));
            assert!(out.leads[0].citations[0]
                .excerpt
                .as_deref()
                .unwrap()
                .contains(body));
        }
    }

    #[test]
    fn cag_unsupported_status_or_unlinked_figure_cannot_trigger_a_structured_lead() {
        for status in ["unrecorded", "not pending", "withdrawn"] {
            let row = rec(json!({"para_id":"4.1","years_pending":4,"atn_status":status}));
            let out = run_m6(&[row], &Context::new()).unwrap();
            assert!(out.leads.is_empty(), "{status}");
            assert_eq!(out.unevaluable_count, 1);
        }
        let row = rec(
            json!({"para_id":"4.1","quantified_impact_inr":4.*INR_CRORE,"amount_linkage":"unrecorded"}),
        );
        let out = run_m6(&[row], &Context::new()).unwrap();
        assert!(out.leads.is_empty());
        assert_eq!(out.monetary_audited_inr, 0.);
        assert_eq!(out.unevaluable_count, 1);
        let row = rec(
            json!({"para_id":"4.1","atn_status":"pending","years_pending":2,"quantified_impact_inr":0}),
        );
        let out = run_m6(&[row], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].anomaly_metrics["quantified_impact_inr"], 0.);
        assert!(out.leads[0].summary.contains("INR 0.00 Cr"));
    }

    #[test]
    fn cag_follow_up_quote_points_to_the_duration_across_wrapped_lines() {
        let pages = [
            rec(json!({"page":3,"raw_text":"Para 4.1 Access to records\nThe reply was pending."})),
            rec(json!({"page":4,"raw_text":"The ATN remained\npending for 36 months."})),
        ];
        let out = run_m6(&pages, &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        let citation = &out.leads[0].citations[0];
        assert_eq!(citation.page, Some(4));
        assert!(citation.excerpt.as_deref().unwrap().contains("36 months"));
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
        let (rolled, skipped) = rollup_monthly_treasury(&multi_subhead_treasury, None);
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

    #[test]
    fn dec13_audit_m5_treasury_schema_unkeyed_and_obds_pac_unanimity() {
        // PR #322: Blank Month/Amount row carrying be_inr inside a Treasury CSV must not
        // trigger a false Treasury vs Annual schema conflict.
        let blank_subtotal = rec(json!({
            "District": "Guntur",
            "Major Head": "2210",
            "Month": "",
            "Year": "",
            "Amount": "",
            "be_inr": 100
        }));
        let valid_mar = rec(json!({
            "District": "Guntur",
            "Major Head": "2210",
            "Month": "Mar",
            "Year": 2025,
            "Amount": 25,
            "be_inr": 100
        }));
        for rows in [
            [blank_subtotal.clone(), valid_mar.clone()],
            [valid_mar, blank_subtotal],
        ] {
            let out = run_m5(&rows, &Context::new()).expect("treasury blank row must not fail");
            assert_eq!(out.leads.len(), 1);
            assert_eq!(out.unevaluable_count, 1);
        }

        // PR #324: Unkeyed multi-row treasury budgets sum per month instead of colliding.
        let unkeyed_rows = [
            rec(json!({
                "District": "Guntur",
                "Major Head": "2210",
                "Year": 2024,
                "Month": "Apr",
                "Amount": 20,
                "be_inr": 60
            })),
            rec(json!({
                "District": "Guntur",
                "Major Head": "2210",
                "Year": 2024,
                "Month": "Apr",
                "Amount": 15,
                "be_inr": 40
            })),
            rec(json!({
                "District": "Guntur",
                "Major Head": "2210",
                "Year": 2025,
                "Month": "Mar",
                "Amount": 25,
                "be_inr": 60
            })),
        ];
        let (rolled, skipped) = rollup_monthly_treasury(&unkeyed_rows, None);
        assert_eq!(skipped, 0);
        assert_eq!(rolled.len(), 1);
        assert_eq!(rolled[0]["be_inr"], 100.0);
        assert_eq!(rolled[0]["march_spend_inr"], 25.0);

        // PR #326: OBDS pac_note uses unanimity like #324 — 1 false + 1 None must not flag
        // pac_explanatory_note_missing for the whole Demand.
        let mut with_false = obds_row("2024-25", "crore");
        with_false.insert(
            "revised_estimates_previous_financial_year".into(),
            json!(250),
        );
        with_false.insert("pac_explanatory_note_tabled".into(), json!(false));
        let mut without_note = obds_row("2024-25", "crore");
        without_note.insert(
            "revised_estimates_previous_financial_year".into(),
            json!(250),
        );
        let out_mixed_pac = run_m5(&[with_false, without_note], &Context::new()).unwrap();
        assert_eq!(out_mixed_pac.leads.len(), 1);
        assert_eq!(
            out_mixed_pac.leads[0].anomaly_metrics["pac_explanatory_note_missing"],
            Value::Null
        );
    }

    #[test]
    fn dec13_audit_m6_cag_phrasing_negations_atn_dedup_and_formatting() {
        // PR #327 H1 + #330 H1: bare "was not" predicates (not recovered / not regularised / not settled)
        // are NOT denials of the finding!
        for (text, expected) in [
            (
                "Excess payment of ₹8.00 crore was not recovered from the contractor.",
                Some(8.0 * INR_CRORE),
            ),
            (
                "Irregular expenditure of ₹5.00 crore was not regularised by the department.",
                Some(5.0 * INR_CRORE),
            ),
            // M1: Cr. with trailing period
            (
                "An expenditure of Rs. 42.75 Cr. remained unfruitful.",
                Some(42.75 * INR_CRORE),
            ),
            ("Excess payment of Rs. 42.75 Cr. was refuted.", None),
            // H2: local anchored negation does not drop "without inviting tenders" / "did not obtain prior approval"
            (
                "Purchase without inviting tenders resulted in irregular expenditure of ₹14 crore.",
                Some(14.0 * INR_CRORE),
            ),
            (
                "Department did not obtain prior approval and incurred avoidable expenditure of ₹15 crore.",
                Some(15.0 * INR_CRORE),
            ),
            // H3: canonical Indian CAG phrasings
            (
                "Undue benefit to the contractor of Rs. 5.60 crore.",
                Some(5.60 * INR_CRORE),
            ),
            (
                "Non-recovery of liquidated damages of Rs. 3.10 crore.",
                Some(3.10 * INR_CRORE),
            ),
            (
                "Short levy of stamp duty of Rs. 6.50 crore.",
                Some(6.50 * INR_CRORE),
            ),
            (
                "Loss of revenue to the State exchequer of Rs. 15.20 crore.",
                Some(15.20 * INR_CRORE),
            ),
            (
                "Avoidable expenditure on delayed procurement of ₹12.50 crore.",
                Some(12.50 * INR_CRORE),
            ),
            (
                "Idle investment in medical equipment of Rs. 5.00 crore.",
                Some(5.00 * INR_CRORE),
            ),
            (
                "Rs. 12.50 crore spent on the building remained unfruitful.",
                Some(12.50 * INR_CRORE),
            ),
            (
                "Rs. 12.50 crore (avoidable expenditure).",
                Some(12.50 * INR_CRORE),
            ),
        ] {
            assert_eq!(extract_linked_cag_amount("", text).0, expected, "{text}");
        }

        // H1/H2/M3 on repeated observations
        for text in [
            "This repeat audit observation was not settled.",
            "No corrective action was taken on the recurring audit finding.",
            "Audit flagged recurring audit irregularities across divisions.",
            "Similar audit irregularities were also reported in the earlier audit.",
        ] {
            assert!(
                repeated_observation(text).is_some(),
                "expected repeat observation match: {text}"
            );
        }

        // PR #328 H4: unresolved ATNs with "not furnished" / "not received" / "No reply was received"
        for (text, expect_years) in [
            (
                "Reply was not furnished and remains pending for 3 years.",
                Some(3.0),
            ),
            ("Reply was not received and is still awaited.", None),
            (
                "No reply was received and ATN is pending for 3 years.",
                Some(3.0),
            ),
        ] {
            let (status, years, _, _) = extract_dated_disposition(text);
            assert_eq!(status, "unresolved", "{text}");
            assert_eq!(years, expect_years, "{text}");
        }

        // PR #329 + #330 M2: richer non-monetary overdue/repeat body replaces exec-summary stub
        let stub_and_body = [
            rec(json!({
                "page": 1,
                "raw_text": "Para 4.1 Delay in hospital equipment procurement\nExecutive summary overview."
            })),
            rec(json!({
                "page": 12,
                "raw_text": "Para 4.1 Delay in hospital equipment procurement\nReply was not furnished and remains pending for 3 years."
            })),
        ];
        let out_dedup = run_m6(&stub_and_body, &Context::new()).unwrap();
        assert_eq!(out_dedup.leads.len(), 1);
        assert_eq!(out_dedup.leads[0].anomaly_metrics["years_pending"], 3.0);
        assert_eq!(out_dedup.leads[0].anomaly_metrics["page"], 12);

        // PR #328 L1 & L2: naive ISO datetimes in parse_date_opt + {yp:.2} display / 4dp metric rounding
        assert_eq!(
            parse_date_opt(Some(&json!("2025-01-01T12:00:00"))),
            NaiveDate::from_ymd_opt(2025, 1, 1)
        );
        let iso_dt_row = rec(json!({
            "para_id": "Para 5.1",
            "atn_status": "pending",
            "audit_date": "2022-01-01T09:30:00",
            "follow_up_date": "2024-05-01T17:45:00"
        }));
        let out_dt = run_m6(&[iso_dt_row], &Context::new()).unwrap();
        assert_eq!(out_dt.leads.len(), 1);
        let yp_metric = out_dt.leads[0].anomaly_metrics["years_pending"]
            .as_f64()
            .unwrap();
        assert_eq!(yp_metric, round_dp(yp_metric, 4));
        assert!(
            out_dt.leads[0]
                .rule_triggered
                .contains("atn_pending=2.33_years"),
            "rule_triggered: {}",
            out_dt.leads[0].rule_triggered
        );
        assert!(
            out_dt.leads[0].summary.contains("2.33 yr(s) pending"),
            "summary: {}",
            out_dt.leads[0].summary
        );
    }

    #[test]
    fn m6_extracts_four_level_and_multipage_cag_sections_without_cross_chapter_bleed() {
        let padding =
            "Detailed audit scrutiny of procurement milestones and delivery records. ".repeat(60);
        let raw_pages = vec![
            rec(json!({
                "page": 51,
                "raw_text": format!(
                    "3.4.3.3 Additional expenditure on procurement of PPE kits\n{padding}\n\
                     Chapter - 3: Healthcare Services\n\
                     In the instant case, the State Government met the additional cost of ₹1.54 crore, which resulted in undue benefit to the supplier.\n\
                     KSMSCL paid IGST of ₹4.09 crore against ₹3.06 crore payable resulting in excess payment of IGST of ₹1.03 crore."
                )
            })),
            rec(json!({
                "page": 96,
                "raw_text": format!(
                    "4.5.6 Bio-Medical Equipment Maintenance Project\n{padding}\n\
                     Recommendations\n\
                     Chapter 5: Healthcare Infrastructure\n\
                     Six constructed hospital buildings remained unused, resulting in unfruitful expenditure of ₹228.36 crore."
                )
            })),
            rec(json!({
                "page": 103,
                "raw_text": format!(
                    "5.6 Infrastructure not put to use appropriately in the health\n{padding}\n\
                     The non-utilisation of the buildings resulted in unfruitful expenditure of ₹228.36 crore and non-availability of specialized services."
                )
            })),
        ];
        let out = run_m6(&raw_pages, &Context::new()).expect("m6 4-level & multi-page");
        let para_ids: Vec<&str> = out
            .leads
            .iter()
            .filter_map(|l| l.anomaly_metrics.get("para_id").and_then(Value::as_str))
            .collect();
        assert!(
            para_ids.contains(&"Para 3.4.3.3"),
            "4-level CAG sub-paragraph must be extracted: {para_ids:?}"
        );
        assert!(
            para_ids.contains(&"Para 5.6"),
            "long multi-page CAG section must be extracted: {para_ids:?}"
        );
        assert!(
            !para_ids.contains(&"Para 4.5.6"),
            "Chapter 5 overview must not bleed into Chapter 4 final section 4.5.6: {para_ids:?}"
        );
    }

    #[test]
    fn eng15_m6_dedup_prefers_chapter_body_settled_disposition_over_exec_summary() {
        let pages = vec![
            rec(json!({
                "page": 1,
                "raw_text": "Report No. 4 of 2025\nPara 4.1 Avoidable expenditure on canal works\nExecutive Summary: Avoidable expenditure of Rs. 15.00 crore was noticed."
            })),
            rec(json!({
                "page": 42,
                "raw_text": "Para 4.1 Avoidable expenditure on canal works\nChapter Body: Audit observed avoidable expenditure of Rs. 15.00 crore during implementation. Following departmental reconciliation, the audit para was settled. PAC ATR was tabled in Parliament."
            })),
        ];
        let out = run_m6(&pages, &Context::new()).unwrap();
        assert!(
            out.leads.is_empty(),
            "settled chapter body must override Executive Summary stub, got {:?}",
            out.leads
        );
        assert_eq!(out.cleared_count, 1);

        // Even when chapter body does not repeat Rs. 15.00 crore, settled disposition propagates
        let pages_no_repeat_amt = vec![
            rec(json!({
                "page": 1,
                "raw_text": "Report No. 5 of 2025\n4.2 Avoidable expenditure on hospital equipment\nAvoidable expenditure of Rs. 15.00 crore."
            })),
            rec(json!({
                "page": 45,
                "raw_text": "4.2 Avoidable expenditure on hospital equipment\nThe audit para was settled after verification."
            })),
        ];
        let out_no_amt = run_m6(&pages_no_repeat_amt, &Context::new()).unwrap();
        assert!(out_no_amt.leads.is_empty());
        assert_eq!(out_no_amt.cleared_count, 1);
    }

    #[test]
    fn eng16_m6_retains_max_pending_duration_across_multiple_clauses() {
        // Multi-sentence case (clean sentence split)
        let multi_sent = "Reply was initially awaited for 6 months after audit inspection. As of March 2025, the ATN remained pending for 3 years.";
        let (st_multi, yrs_multi, _, _) = extract_dated_disposition(multi_sent);
        assert_eq!(st_multi, "unresolved");
        assert_eq!(yrs_multi, Some(3.0));

        // Same-clause / abbreviation-dot case ("draft para. ")
        let text = "3.2 Delays in departmental compliance\nReply was initially awaited for 6 months after draft para. As of March 2025, the ATN remained pending for 3 years.";
        let (status, years, _, _) = extract_dated_disposition(text);
        assert_eq!(status, "unresolved");
        assert_eq!(years, Some(3.0));

        // Non-monetary para 3.2 must now satisfy overdue >= 2.0 years and emit a High lead (>= 3.0 yr)
        let page = rec(json!({
            "page": 10,
            "raw_text": format!("Report No. 9 of 2025\n{text}")
        }));
        let out = run_m6(&[page], &Context::new()).unwrap();
        assert_eq!(out.leads.len(), 1);
        assert_eq!(out.leads[0].severity, Severity::High);
        assert_eq!(out.leads[0].anomaly_metrics["years_pending"], json!(3.0));
    }

    #[test]
    fn eng31_m6_sentence_boundaries_planned_action_anchor_and_pac_atr_negations() {
        // 1. Year / acronym / short-word sentence boundary + anchored PLANNED_ACTION_RE must not mask settled status
        for settled_text in [
            "The PAC ATR was expected to be tabled by 2023. The audit para was settled.",
            "Action was expected to be closed by PAC. The audit para was settled.",
            "Reply was proposed to be filed on it. The audit para was settled.",
            "Although the PAC ATR was expected to be tabled earlier, the audit para was settled.",
        ] {
            let (status, _, _, _) = extract_dated_disposition(settled_text);
            assert_eq!(
                status, "settled",
                "genuine settled clause must not be masked: {settled_text}"
            );
        }

        // 2. Expanded PAC ATR negations & adverbs must yield Some(false), never Some(true)
        for neg_pac in [
            "PAC ATR cannot be tabled in Parliament.",
            "PAC ATR can't be filed until audit verification.",
            "PAC ATR hasn't been filed by the ministry.",
            "PAC ATR wasn't tabled before the House.",
            "PAC ATR was not formally tabled.",
            "PAC ATR was not finally submitted to the Committee.",
        ] {
            let (_, _, _, pac) = extract_dated_disposition(neg_pac);
            assert_eq!(
                pac,
                Some(false),
                "negated PAC ATR must return Some(false): {neg_pac}"
            );
        }
    }

    #[test]
    fn eng32_run_m6_excludes_unevaluable_structured_records_from_monetary_audited_inr() {
        let bad_rec = rec(json!({
            "para_id": "Para 1.1",
            "quantified_impact_inr": 5_000_000.0,
            "years_pending": -4
        }));
        let out = run_m6(&[bad_rec], &Context::new()).unwrap();
        assert!(out.leads.is_empty());
        assert_eq!(out.cleared_count, 0);
        assert_eq!(out.unevaluable_count, 1);
        assert_eq!(out.monetary_audited_inr, 0.0);
    }

    #[test]
    fn eng33_m5_rollups_merge_source_url_sort_row_indices_and_fold_obds_agency_case() {
        // 1. OBDS mixed-case agency names for same Demand/Major Head merge into one group (0% variance, 0 leads)
        let obds_1 = rec(json!({
            "demand_grant_no_en": "12",
            "demand_grant_desc_en": "Health and Family Welfare",
            "dept_name_en": "Health Department",
            "major_head_code": "2210",
            "major_head_desc_en": "Medical and Public Health",
            "budget_financial_year": "2025-26",
            "budget_amount_unit": "crore",
            "budget_estimates_previous_financial_year": 100.0,
            "revised_estimates_previous_financial_year": 200.0,
            "source_row_index": 20,
            "source_url": ""
        }));
        let obds_2 = rec(json!({
            "demand_grant_no_en": "12",
            "demand_grant_desc_en": "Health and Family Welfare",
            "dept_name_en": "HEALTH  DEPARTMENT",
            "major_head_code": "2210",
            "major_head_desc_en": "Medical and Public Health",
            "budget_financial_year": "2025-26",
            "budget_amount_unit": "crore",
            "budget_estimates_previous_financial_year": 300.0,
            "revised_estimates_previous_financial_year": 200.0,
            "source_row_index": 10,
            "source_url": "https://finance.state.gov.in/obds.csv"
        }));
        let (rolled_ab, _) =
            rollup_obds_demands(&[obds_1.clone(), obds_2.clone()], Some("State:Assam"));
        let (rolled_ba, _) =
            rollup_obds_demands(&[obds_2.clone(), obds_1.clone()], Some("State:Assam"));
        assert_eq!(
            rolled_ab.len(),
            1,
            "mixed-case OBDS agency must merge into 1 group"
        );
        assert_eq!(rolled_ba.len(), 1);
        assert_eq!(rolled_ab[0]["row_indices"], json!([10, 20]));
        assert_eq!(rolled_ba[0]["row_indices"], json!([10, 20]));
        assert_eq!(
            rolled_ab[0]["source_url"],
            json!("https://finance.state.gov.in/obds.csv")
        );
        assert_eq!(rolled_ab[0]["source_url"], rolled_ba[0]["source_url"]);
        let out_m5 = run_m5(&[obds_1, obds_2], &Context::new()).unwrap();
        assert!(
            out_m5.leads.is_empty(),
            "combined BE=400 vs RE=400 has 0% variance"
        );

        // 2. Monthly treasury rollup preserves non-blank source_url from row 1 and sorts row_indices
        let tr_1 = rec(json!({
            "Month": "March",
            "Year": 2025,
            "District": "Kamrup",
            "Major Head": "2210",
            "Amount": 80_000_000.0,
            "source_row_index": 50,
            "source_url": ""
        }));
        let tr_2 = rec(json!({
            "Month": "April",
            "Year": 2024,
            "District": "Kamrup",
            "Major Head": "2210",
            "Amount": 20_000_000.0,
            "source_row_index": 5,
            "source_url": "https://treasury.assam.gov.in/monthly.csv"
        }));
        let (tr_rolled, _) = rollup_monthly_treasury(&[tr_1, tr_2], Some("State:Assam"));
        assert_eq!(tr_rolled.len(), 1);
        assert_eq!(tr_rolled[0]["row_indices"], json!([5, 50]));
        assert_eq!(
            tr_rolled[0]["source_url"],
            json!("https://treasury.assam.gov.in/monthly.csv")
        );
    }

    #[test]
    fn eng52_get_inr_opt_skips_na_placeholders_and_uses_crore_alias() {
        for placeholder in ["NA", "N/A", "n.a.", "null", "none", "-", "--"] {
            let r = rec(json!({
                "be_inr": placeholder,
                "be_crore": 12.5
            }));
            assert_eq!(
                get_inr_opt(&r, "be_inr", "be_crore"),
                Some(12.5 * INR_CRORE),
                "placeholder '{placeholder}' must not shadow be_crore"
            );
        }
        // Genuine non-placeholder garbage still returns None (fail-closed)
        let bad = rec(json!({"be_inr": "corrupted", "be_crore": 12.5}));
        assert_eq!(get_inr_opt(&bad, "be_inr", "be_crore"), None);
    }

    #[test]
    fn eng15_and_eng33_dedup_metadata_merge_and_obds_major_head_canonicalization() {
        // 1. ENG-15: settled existing (0 Cr, no PAC/repeat) + unrecorded candidate (15 Cr, PAC tabled, repeat=2)
        let settled_then_unrec = [
            rec(json!({
                "page": 1,
                "raw_text": "Report No. 10 of 2025\nPara 4.1 Avoidable expenditure on canal works\nThe audit para was settled."
            })),
            rec(json!({
                "page": 10,
                "raw_text": "Para 4.1 Avoidable expenditure on canal works\nAvoidable expenditure of Rs. 15.00 crore was noticed. PAC ATR was tabled in Parliament. Audit flagged recurring audit irregularities across divisions."
            })),
        ];
        let settled_refs: Vec<&Record> = settled_then_unrec.iter().collect();
        let ext_settled = extract_paras_from_pages(&settled_refs, None);
        assert_eq!(ext_settled.len(), 1);
        assert_eq!(ext_settled[0]["atn_status"], json!("settled"));
        assert_eq!(
            ext_settled[0]["quantified_impact_inr"],
            json!(150_000_000.0)
        );
        assert_eq!(ext_settled[0]["pac_atr_filed"], json!(true));
        assert_eq!(ext_settled[0]["repeat_cycle_count"], json!(2));

        // 2. ENG-15: same status ("unresolved") where candidate loses tie-break (0 Cr < 15 Cr)
        //    must still merge years_pending, disposition_evidence_date, repeat_cycle_count, pac_atr_filed.
        let same_status_pages = [
            rec(json!({
                "page": 1,
                "raw_text": "Report No. 11 of 2025\nPara 4.2 Avoidable expenditure on bridge works\nExecutive Summary: Avoidable expenditure of Rs. 15.00 crore was noticed. Reply was awaited."
            })),
            rec(json!({
                "page": 42,
                "raw_text": "Para 4.2 Avoidable expenditure on bridge works\nChapter Body: ATN remained pending since 2022-03-01 as on 2025-03-01. PAC ATR was not filed. Audit flagged recurring audit irregularities across divisions."
            })),
        ];
        let same_refs: Vec<&Record> = same_status_pages.iter().collect();
        let ext_same = extract_paras_from_pages(&same_refs, None);
        assert_eq!(ext_same.len(), 1);
        assert_eq!(ext_same[0]["atn_status"], json!("unresolved"));
        assert_eq!(ext_same[0]["quantified_impact_inr"], json!(150_000_000.0));
        assert_eq!(ext_same[0]["years_pending"], json!(3.0));
        assert_eq!(
            ext_same[0]["disposition_evidence_date"],
            json!("2022-03-01..2025-03-01")
        );
        assert_eq!(ext_same[0]["pac_atr_filed"], json!(false));
        assert_eq!(ext_same[0]["repeat_cycle_count"], json!(2));

        // 3. ENG-33: rollup_obds_demands canonicalizes obds_major_head order-independently.
        let obds_a = rec(json!({
            "demand_grant_no_en": "12",
            "demand_grant_desc_en": "Health and Family Welfare",
            "dept_name_en": "Health Department",
            "major_head_code": "2210",
            "major_head_desc_en": "Public Health Services",
            "budget_financial_year": "2025-26",
            "budget_amount_unit": "crore",
            "budget_estimates_previous_financial_year": 100.0,
            "revised_estimates_previous_financial_year": 100.0
        }));
        let obds_b = rec(json!({
            "demand_grant_no_en": "12",
            "demand_grant_desc_en": "Health and Family Welfare",
            "dept_name_en": "Health Department",
            "major_head_code": "2210",
            "major_head_desc_en": "Medical and Public Health",
            "budget_financial_year": "2025-26",
            "budget_amount_unit": "crore",
            "budget_estimates_previous_financial_year": 100.0,
            "revised_estimates_previous_financial_year": 100.0
        }));
        let (ab, _) = rollup_obds_demands(&[obds_a.clone(), obds_b.clone()], Some("State:Assam"));
        let (ba, _) = rollup_obds_demands(&[obds_b, obds_a], Some("State:Assam"));
        assert_eq!(ab.len(), 1);
        assert_eq!(ba.len(), 1);
        assert_eq!(
            ab[0]["obds_major_head"],
            json!("MH 2210 (Medical and Public Health)")
        );
        assert_eq!(ab[0]["obds_major_head"], ba[0]["obds_major_head"]);
        assert_eq!(ab[0]["ministry_name"], ba[0]["ministry_name"]);
    }
}
